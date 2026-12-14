/*
 * cbf_blackbox.h — Zero-Allocation, 0 B __DATA / 0 B .bss Tamper-Evident
 *                  SHA-256 Hash-Chained Black-Box Flight Recorder for QNX-Shield
 *
 * Design invariants:
 *   - Pure C99, zero external crypto dependencies (built-in FIPS 180-4 SHA-256)
 *   - 0 B mutable global __DATA and 0 B .bss (all state lives in caller-owned cbf_bb_ctx_t)
 *   - Zero dynamic allocation (no malloc/calloc/free in any code path)
 *   - Fixed 128-byte naturally aligned record with zero padding bytes:
 *       bytes [0..63]   : header + telemetry payload (all 64 bytes covered)
 *       bytes [64..95]  : prev_hash[32] (genesis = 0x00..00)
 *       bytes [96..127] : record_hash[32] = SHA256(prev_hash || canonical_le(bytes[0..63]))
 *   - On QNX 8.0 (__QNX__), emits tamper-evident chain head checkpoints to slog2 (<sys/slog2.h>)
 */
#ifndef QNX_SHIELD_CBF_BLACKBOX_H
#define QNX_SHIELD_CBF_BLACKBOX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __QNX__
#include <sys/slog2.h>
#endif

#define CBF_BB_RECORD_SIZE   128u
#define CBF_BB_HASH_SIZE     32u
#define CBF_BB_RECORD_MAGIC  0x4342464242303031ULL /* "CBFBB001" */

/* Flight recorder event classes */
typedef enum {
    CBF_BB_EVT_NORMAL         = 0u,
    CBF_BB_EVT_CLAMP          = 1u,
    CBF_BB_EVT_WARRANT_REJECT = 2u,
    CBF_BB_EVT_WATCHDOG_BRAKE = 3u,
    CBF_BB_EVT_AI_RESTART     = 4u
} cbf_bb_event_type_t;

/* Verification status codes */
typedef enum {
    CBF_BB_OK                      = 0,
    CBF_BB_ERR_INVALID_ARG         = -1,
    CBF_BB_ERR_EMPTY               = -2,
    CBF_BB_ERR_TRUNCATED           = -3,
    CBF_BB_ERR_BAD_MAGIC           = -4,
    CBF_BB_ERR_SEQ_MISMATCH        = -5,
    CBF_BB_ERR_BAD_EVENT           = -6,
    CBF_BB_ERR_PREV_HASH_MISMATCH  = -7,
    CBF_BB_ERR_HASH_MISMATCH       = -8,
    CBF_BB_ERR_COUNT_MISMATCH      = -9,
    CBF_BB_ERR_HEAD_MISMATCH       = -10,
    CBF_BB_ERR_IO                  = -11
} cbf_bb_status_t;

/*
 * Fixed 128-byte aligned flight recorder record with zero implicit padding.
 * Every byte in [0..95] is covered by record_hash[32] in [96..127].
 */
typedef struct {
    uint64_t seq;                          /* offset  0 (8B): monotonic 0, 1, 2, ...            */
    uint64_t timestamp_ns;                 /* offset  8 (8B): CLOCK_MONOTONIC timestamp         */
    uint32_t event_type;                   /* offset 16 (4B): cbf_bb_event_type_t               */
    uint32_t flags;                        /* offset 20 (4B): mode | clamp/watchdog bitflags    */
    float    u_cmd[2];                     /* offset 24 (8B): raw untrusted AI command (ax, ay) */
    float    u_safe[2];                    /* offset 32 (8B): certified safe command (ax, ay)   */
    double   min_h;                        /* offset 40 (8B): min CBF barrier h(x)              */
    uint64_t aux_data;                     /* offset 48 (8B): solve_time_ns or warrant code     */
    uint64_t magic_ver;                    /* offset 56 (8B): CBF_BB_RECORD_MAGIC               */
    uint8_t  prev_hash[CBF_BB_HASH_SIZE];  /* offset 64 (32B): SHA-256 of previous record       */
    uint8_t  record_hash[CBF_BB_HASH_SIZE];/* offset 96 (32B): SHA-256 of this record           */
} cbf_bb_record_t;

_Static_assert(sizeof(cbf_bb_record_t) == CBF_BB_RECORD_SIZE,
               "cbf_bb_record_t must be exactly 128 bytes");

/* Pure C99 FIPS 180-4 SHA-256 streaming context (caller-owned, zero globals) */
typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t  buffer[64];
    size_t   buf_len;
} cbf_sha256_ctx_t;

/* Caller-owned flight recorder context (0 B globals, 0 heap) */
typedef struct {
    uint64_t next_seq;
    uint64_t record_count;
    uint64_t slog2_checkpoints;
    uint32_t checkpoint_interval;
    uint32_t slog2_enabled;
    uint8_t  head_hash[CBF_BB_HASH_SIZE];
#ifdef __QNX__
    slog2_buffer_t slog_buf;
#else
    void *slog_buf;
#endif
} cbf_bb_ctx_t;

/* Verification result returned by cbf_bb_verify_chain() / cbf_bb_verify_fd() */
typedef struct {
    cbf_bb_status_t status;
    size_t          records_verified;
    size_t          first_corrupt_index; /* SIZE_MAX if chain is valid */
    uint8_t         chain_head[CBF_BB_HASH_SIZE];
} cbf_bb_verify_result_t;

/* --- Built-in FIPS 180-4 SHA-256 API --- */
void cbf_sha256_init(cbf_sha256_ctx_t *ctx);
void cbf_sha256_update(cbf_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void cbf_sha256_final(cbf_sha256_ctx_t *ctx, uint8_t out_digest[CBF_BB_HASH_SIZE]);
void cbf_sha256(const uint8_t *data, size_t len, uint8_t out_digest[CBF_BB_HASH_SIZE]);

/* Constant-time 32-byte digest comparison. Returns 1 if equal, 0 otherwise. */
int cbf_bb_ct_memeq32(const uint8_t a[CBF_BB_HASH_SIZE], const uint8_t b[CBF_BB_HASH_SIZE]);

/* Format 32-byte digest as lowercase 64-char hex + NUL terminator. */
void cbf_bb_format_hash_hex(const uint8_t hash[CBF_BB_HASH_SIZE], char out_hex[65]);

/* --- Flight Recorder API --- */

/*
 * Initialize caller-owned black-box context from genesis (prev_hash = 0x00..00).
 * checkpoint_interval: emit slog2 checkpoint every N records on QNX (0 disables periodic).
 * enable_slog2: if non-zero on QNX (__QNX__), registers slog2 buffer in ctx->slog_buf.
 */
void cbf_bb_init(cbf_bb_ctx_t *ctx, uint32_t checkpoint_interval, int enable_slog2);

/* Compute the canonical SHA-256 record_hash for a populated record into out_hash. */
void cbf_bb_compute_record_hash(const cbf_bb_record_t *rec, uint8_t out_hash[CBF_BB_HASH_SIZE]);

/*
 * Append a new cryptographically chained record into *out_rec and advance ctx.
 * On QNX, emits a slog2 checkpoint on critical events or every checkpoint_interval records.
 * Returns CBF_BB_OK (0) on success, or negative cbf_bb_status_t on invalid args.
 */
int cbf_bb_append_record(
    cbf_bb_ctx_t *ctx,
    uint64_t timestamp_ns,
    cbf_bb_event_type_t event_type,
    uint32_t flags,
    float u_cmd_x,
    float u_cmd_y,
    float u_safe_x,
    float u_safe_y,
    double min_h,
    uint64_t aux_data,
    cbf_bb_record_t *out_rec
);

/* Write a 128-byte record to fd (handling short writes/EINTR); optionally calls fsync(fd). */
int cbf_bb_write_record_fd(int fd, const cbf_bb_record_t *rec, int do_fsync);

/* Explicitly emit a tamper-evident chain head checkpoint to QNX slog2 (no-op on host). */
void cbf_bb_log_checkpoint(cbf_bb_ctx_t *ctx, const char *tag);

/*
 * Verify an in-memory array of records from genesis (seq 0, prev_hash 0x00..00).
 * Validates magic_ver, monotonic seq, valid event_type, prev_hash linkage, and SHA-256 digest.
 * Returns CBF_BB_OK (0) on full chain validity, or the exact negative error code with
 * out_res->first_corrupt_index set to the first corrupted record index.
 */
int cbf_bb_verify_chain(
    const cbf_bb_record_t *records,
    size_t count,
    cbf_bb_verify_result_t *out_res
);

/*
 * Zero-allocation streaming verification of a binary flight log file descriptor.
 * Checks partial-record truncation (size % 128 != 0), full chain linkage & SHA-256 digests,
 * and optional sealed checkpoint (expected_count > 0 and/or expected_head != NULL).
 */
int cbf_bb_verify_fd(
    int fd,
    size_t expected_count,
    const uint8_t *expected_head,
    cbf_bb_verify_result_t *out_res
);

/* Human-readable status string (returns pointer to static const literal in .rodata). */
const char *cbf_bb_status_str(cbf_bb_status_t st);

#endif /* QNX_SHIELD_CBF_BLACKBOX_H */
