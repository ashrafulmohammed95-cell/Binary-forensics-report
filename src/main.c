/* Binary Data Forensics and Recovery System
 * Build: gcc -Wall -Wextra -std=c11 -o forensics src/main.c
 * Run:   ./forensics evidence/evidence.bin
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define HEADER_SIZE   16
#define RECORD_SIZE   48
#define RECORD_COUNT  20
#define FILE_SIZE     (HEADER_SIZE + RECORD_COUNT * RECORD_SIZE)
#define PAYLOAD_SIZE  24
#define MAX_ID        999
#define ST_ACTIVE     0xA1
#define ST_DELETED    0xD0
#define REPORT_FILE   "recovery_report.txt"

typedef enum {
    R_VALID_ACTIVE, R_RECOVERED, R_DAMAGED_STATUS, R_DAMAGED_TYPE,
    R_INVALID_LENGTH, R_BAD_CHECKSUM, R_INVALID_ID, R_DUPLICATE_ID, R_COUNT
} Result;

static const char *RESULT_NAME[R_COUNT] = {
    "VALID_ACTIVE", "RECOVERED", "DAMAGED_STATUS", "DAMAGED_TYPE",
    "INVALID_LENGTH", "BAD_CHECKSUM", "INVALID_ID", "DUPLICATE_ID"
};

typedef union {
    uint8_t raw[PAYLOAD_SIZE];
    char    text[PAYLOAD_SIZE];
    int32_t ints[PAYLOAD_SIZE / 4];
    float   coord[2];
} Payload;

typedef struct {
    uint16_t id;
    uint8_t  status;
    uint8_t  type;
    uint16_t data_length;
    uint16_t checksum;
    char     filename[17];
    Payload  payload;
    Result   result;
} Record;

typedef struct {
    uint16_t version, record_count, record_size, header_size, evidence_no, reserved;
} Header;

/* ---------- byte helpers (endianness-safe) ---------- */
static uint16_t rd16(const uint8_t *b) { return (uint16_t)(b[0] | (b[1] << 8)); }

static int32_t rd32s(const uint8_t *b)
{
    uint32_t u = (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
                 ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    int32_t s;
    memcpy(&s, &u, sizeof s);
    return s;
}

static float rdf32(const uint8_t *b)
{
    uint32_t u = (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
                 ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    float f;
    memcpy(&f, &u, sizeof f);
    return f;
}

/* ---------- header ---------- */
static int validate_header(const uint8_t *b, long file_size, Header *h)
{
    static const uint8_t magic[4] = { 0x43, 0x49, 0x55, 0x46 };

    if (memcmp(b, magic, 4) != 0)  { fprintf(stderr, "Error: bad magic (expected CIUF)\n"); return 0; }
    h->version      = rd16(b + 4);
    h->record_count = rd16(b + 6);
    h->record_size  = rd16(b + 8);
    h->header_size  = rd16(b + 10);
    h->evidence_no  = rd16(b + 12);
    h->reserved     = rd16(b + 14);

    if (h->version != 1)                  { fprintf(stderr, "Error: version must be 1 (got %u)\n", h->version); return 0; }
    if (h->record_count != RECORD_COUNT)  { fprintf(stderr, "Error: record_count must be 20 (got %u)\n", h->record_count); return 0; }
    if (h->record_size != RECORD_SIZE)    { fprintf(stderr, "Error: record_size must be 48 (got %u)\n", h->record_size); return 0; }
    if (h->header_size != HEADER_SIZE)    { fprintf(stderr, "Error: header_size must be 16 (got %u)\n", h->header_size); return 0; }
    if (h->reserved != 0)                 { fprintf(stderr, "Error: reserved must be 0 (got %u)\n", h->reserved); return 0; }

    long expected = (long)h->header_size + (long)h->record_count * h->record_size;
    if (file_size != expected || file_size != FILE_SIZE) {
        fprintf(stderr, "Error: file size %ld does not match expected %ld\n", file_size, expected);
        return 0;
    }
    return 1;
}

/* ---------- record parsing / classification ---------- */
static void parse_record(const uint8_t *b, Record *r)
{
    r->id          = rd16(b);
    r->status      = b[2];
    r->type        = b[3];
    r->data_length = rd16(b + 4);
    r->checksum    = rd16(b + 6);
    memcpy(r->filename, b + 8, 16);
    r->filename[16] = '\0';
    memcpy(r->payload.raw, b + 24, PAYLOAD_SIZE);
}

static int length_valid(uint8_t type, uint16_t len)
{
    switch (type) {
    case 1:  return len >= 1 && len <= 24;
    case 2:  return len >= 4 && len <= 24 && len % 4 == 0;
    case 3:  return len == 8;
    default: return 0;
    }
}

static uint16_t compute_checksum(const Record *r)
{
    uint32_t sum = 0;
    for (uint16_t k = 0; k < r->data_length; k++) sum += r->payload.raw[k];
    return (uint16_t)(sum % 65536u);
}

/* Checks run in the order: ID, status, type, length, checksum (dup handled later). */
static Result classify(const Record *r)
{
    if (r->id < 1 || r->id > MAX_ID)                      return R_INVALID_ID;
    if (r->status != ST_ACTIVE && r->status != ST_DELETED) return R_DAMAGED_STATUS;
    if (r->type < 1 || r->type > 3)                       return R_DAMAGED_TYPE;
    if (!length_valid(r->type, r->data_length))           return R_INVALID_LENGTH;
    if (compute_checksum(r) != r->checksum)               return R_BAD_CHECKSUM;
    return r->status == ST_ACTIVE ? R_VALID_ACTIVE : R_RECOVERED;
}

/* ---------- reporting ---------- */
static void print_payload(FILE *out, const Record *r)
{
    if (r->type == 1) {
        fprintf(out, "      TEXT: \"");
        for (uint16_t i = 0; i < r->data_length; i++) {
            unsigned char c = (unsigned char)r->payload.text[i];
            fputc((c >= 32 && c < 127) ? c : '.', out);
        }
        fprintf(out, "\"\n");
    } else if (r->type == 2) {
        fprintf(out, "      INT32:");
        for (int i = 0; i < r->data_length / 4; i++)
            fprintf(out, "%s %ld", i ? "," : "", (long)rd32s(r->payload.raw + 4 * i));
        fprintf(out, "\n");
    } else if (r->type == 3) {
        fprintf(out, "      COORD: lat=%.6f lon=%.6f\n",
                (double)rdf32(r->payload.raw), (double)rdf32(r->payload.raw + 4));
    }
}

static void write_report(FILE *out, const Record *recs, int n,
                         const int *recovered_idx, size_t n_rec,
                         const uint16_t *dup_ids, size_t n_dup)
{
    int counts[R_COUNT] = {0};
    int deleted = 0;

    fprintf(out, "=== RECORD ANALYSIS ===\n");
    for (int i = 0; i < n; i++) {
        const Record *r = &recs[i];
        counts[r->result]++;
        if (r->status == ST_DELETED) deleted++;
        fprintf(out, "[%02d] ID=%u STATUS=0x%02X TYPE=%u LEN=%u -> %s\n",
                i, r->id, r->status, r->type, r->data_length, RESULT_NAME[r->result]);
        if (r->result == R_RECOVERED) print_payload(out, r);
    }

    int invalid = n - counts[R_VALID_ACTIVE] - counts[R_RECOVERED];
    fprintf(out, "\n=== SUMMARY ===\n");
    fprintf(out, "Total records: %d\n", n);
    fprintf(out, "Valid active records: %d\n", counts[R_VALID_ACTIVE]);
    fprintf(out, "Deleted records: %d   (every record whose status byte is 0xD0, valid or not)\n", deleted);
    fprintf(out, "Recovered records: %d\n", counts[R_RECOVERED]);
    fprintf(out, "Invalid records: %d\n", invalid);
    fprintf(out, "  Damaged status: %d   Damaged type: %d   Invalid ID: %d\n",
            counts[R_DAMAGED_STATUS], counts[R_DAMAGED_TYPE], counts[R_INVALID_ID]);
    fprintf(out, "  Invalid length: %d   Bad checksum: %d   Duplicate ID: %d\n",
            counts[R_INVALID_LENGTH], counts[R_BAD_CHECKSUM], counts[R_DUPLICATE_ID]);
    fprintf(out, "Duplicate IDs detected:");
    if (n_dup == 0) fprintf(out, " none");
    for (size_t i = 0; i < n_dup; i++) fprintf(out, " %u", dup_ids[i]);
    fprintf(out, "\nRecovered indexes:");
    if (n_rec == 0) fprintf(out, " none");
    for (size_t i = 0; i < n_rec; i++) fprintf(out, " %d", recovered_idx[i]);
    fprintf(out, "\nCheck: %d + %d + %d = %d\n",
            counts[R_VALID_ACTIVE], counts[R_RECOVERED], invalid,
            counts[R_VALID_ACTIVE] + counts[R_RECOVERED] + invalid);
}

/* ---------- main ---------- */
int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <evidence.bin>\n", argv[0]);
        return 1;
    }

    FILE *fp = fopen(argv[1], "rb");
    if (!fp) { perror("fopen"); return 1; }

    if (fseek(fp, 0, SEEK_END) != 0) { perror("fseek"); fclose(fp); return 1; }
    long size = ftell(fp);
    if (size < 0 || fseek(fp, 0, SEEK_SET) != 0) { perror("ftell/fseek"); fclose(fp); return 1; }

    if (size < HEADER_SIZE) {
        fprintf(stderr, "Error: file too small (%ld bytes) to hold a header\n", size);
        fclose(fp);
        return 1;
    }

    uint8_t hbuf[HEADER_SIZE];
    if (fread(hbuf, 1, HEADER_SIZE, fp) != HEADER_SIZE) {
        fprintf(stderr, "Error: could not read header\n");
        fclose(fp);
        return 1;
    }

    Header h;
    if (!validate_header(hbuf, size, &h)) { fclose(fp); return 1; }

    int n = h.record_count;
    Record  *recs = calloc((size_t)n, sizeof *recs);
    uint8_t *buf  = malloc(h.record_size);
    int     *recovered = NULL;
    uint16_t *dups = NULL;
    size_t n_rec = 0, n_dup = 0, cap_rec = 0, cap_dup = 0;
    int rc = 1;

    if (!recs || !buf) { fprintf(stderr, "Error: out of memory\n"); goto cleanup; }

    for (int i = 0; i < n; i++) {
        if (fread(buf, 1, h.record_size, fp) != h.record_size) {
            fprintf(stderr, "Error: short read on record %d\n", i);
            goto cleanup;
        }
        parse_record(buf, &recs[i]);
        recs[i].result = classify(&recs[i]);
    }

    /* Duplicate IDs: first occurrence of an ID keeps its result,
       every later occurrence becomes DUPLICATE_ID. */
    unsigned char seen[MAX_ID + 1] = {0};
    unsigned char dup_listed[MAX_ID + 1] = {0};
    for (int i = 0; i < n; i++) {
        uint16_t id = recs[i].id;
        if (id < 1 || id > MAX_ID) continue;
        if (!seen[id]) { seen[id] = 1; continue; }
        recs[i].result = R_DUPLICATE_ID;
        if (!dup_listed[id]) {
            dup_listed[id] = 1;
            if (n_dup == cap_dup) {
                size_t nc = cap_dup ? cap_dup * 2 : 4;
                uint16_t *t = realloc(dups, nc * sizeof *dups);
                if (!t) { fprintf(stderr, "Error: out of memory\n"); goto cleanup; }
                dups = t; cap_dup = nc;
            }
            dups[n_dup++] = id;
        }
    }

    /* The first holder of a duplicated ID is also suspect, but per the spec only
       later reuse is flagged. Collect recovered indexes (growing list). */
    for (int i = 0; i < n; i++) {
        if (recs[i].result != R_RECOVERED) continue;
        if (n_rec == cap_rec) {
            size_t nc = cap_rec ? cap_rec * 2 : 4;
            int *t = realloc(recovered, nc * sizeof *recovered);
            if (!t) { fprintf(stderr, "Error: out of memory\n"); goto cleanup; }
            recovered = t; cap_rec = nc;
        }
        recovered[n_rec++] = i;
    }

    write_report(stdout, recs, n, recovered, n_rec, dups, n_dup);

    FILE *out = fopen(REPORT_FILE, "w");
    if (!out) {
        perror("fopen " REPORT_FILE);
    } else {
        write_report(out, recs, n, recovered, n_rec, dups, n_dup);
        if (fclose(out) != 0) perror("fclose " REPORT_FILE);
    }
    rc = 0;

cleanup:
    free(recovered);
    free(dups);
    free(buf);
    free(recs);
    fclose(fp);
    return rc;
}
