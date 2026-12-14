/*
 * cbf_blackbox.c — Pure C99, Zero-Allocation, 0 B __DATA / 0 B .bss
 *                  Tamper-Evident SHA-256 Hash-Chained Black-Box Flight Recorder
 *
 * All constants are `static const` (.rodata / __TEXT,__const).
 * All mutable state lives exclusively in caller-owned `cbf_bb_ctx_t` or stack frames.
 */
#define _POSIX_C_SOURCE 200809L
#include "cbf_blackbox.h"

#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Verify exact zero-padding layout of the 128-byte record */
_Static_assert(offsetof(cbf_bb_record_t, seq)          == 0u,  "seq offset");
_Static_assert(offsetof(cbf_bb_record_t, timestamp_ns) == 8u,  "timestamp_ns offset");
_Static_assert(offsetof(cbf_bb_record_t, event_type)   == 16u, "event_type offset");
_Static_assert(offsetof(cbf_bb_record_t, flags)        == 20u, "flags offset");
_Static_assert(offsetof(cbf_bb_record_t, u_cmd)        == 24u, "u_cmd offset");
_Static_assert(offsetof(cbf_bb_record_t, u_safe)       == 32u, "u_safe offset");
_Static_assert(offsetof(cbf_bb_record_t, min_h)        == 40u, "min_h offset");
_Static_assert(offsetof(cbf_bb_record_t, aux_data)     == 48u, "aux_data offset");
_Static_assert(offsetof(cbf_bb_record_t, magic_ver)    == 56u, "magic_ver offset");
_Static_assert(offsetof(cbf_bb_record_t, prev_hash)    == 64u, "prev_hash offset");
_Static_assert(offsetof(cbf_bb_record_t, record_hash)  == 96u, "record_hash offset");
_Static_assert(sizeof(cbf_bb_record_t)                 == 128u,"record size");

/* FIPS 180-4 SHA-256 round constants (strictly read-only .rodata) */
static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static const uint32_t SHA256_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static const char HEX_DIGITS[16] = {
    '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t load_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void store_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline void store_le32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void store_le64(uint8_t p[8], uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (uint32_t i = 0u; i < 16u; ++i) {
        w[i] = load_be32(block + (i * 4u));
    }
    for (uint32_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u)  ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t S1    = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch    = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0    = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj   = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

void cbf_sha256_init(cbf_sha256_ctx_t *ctx) {
    if (!ctx) return;
    memcpy(ctx->state, SHA256_IV, sizeof(SHA256_IV));
    ctx->bit_count = 0ULL;
    ctx->buf_len   = 0u;
    memset(ctx->buffer, 0, sizeof(ctx->buffer));
}

void cbf_sha256_update(cbf_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!ctx || (!data && len > 0u)) return;
    ctx->bit_count += (uint64_t)len * 8ULL;

    size_t offset = 0u;
    if (ctx->buf_len > 0u) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buffer + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset       += take;
        if (ctx->buf_len == 64u) {
            sha256_transform(ctx->state, ctx->buffer);
            ctx->buf_len = 0u;
        }
    }

    while (offset + 64u <= len) {
        sha256_transform(ctx->state, data + offset);
        offset += 64u;
    }

    if (offset < len) {
        size_t rem = len - offset;
        memcpy(ctx->buffer, data + offset, rem);
        ctx->buf_len = rem;
    }
}

void cbf_sha256_final(cbf_sha256_ctx_t *ctx, uint8_t out_digest[CBF_BB_HASH_SIZE]) {
    if (!ctx || !out_digest) return;

    uint64_t total_bits = ctx->bit_count;
    ctx->buffer[ctx->buf_len++] = 0x80u;

    if (ctx->buf_len > 56u) {
        memset(ctx->buffer + ctx->buf_len, 0, 64u - ctx->buf_len);
        sha256_transform(ctx->state, ctx->buffer);
        ctx->buf_len = 0u;
    }

    memset(ctx->buffer + ctx->buf_len, 0, 56u - ctx->buf_len);
    store_be32(ctx->buffer + 56u, (uint32_t)(total_bits >> 32));
    store_be32(ctx->buffer + 60u, (uint32_t)(total_bits & 0xffffffffu));
    sha256_transform(ctx->state, ctx->buffer);

    for (uint32_t i = 0u; i < 8u; ++i) {
        store_be32(out_digest + (i * 4u), ctx->state[i]);
    }

    ctx->buf_len = 0u;
}

void cbf_sha256(const uint8_t *data, size_t len, uint8_t out_digest[CBF_BB_HASH_SIZE]) {
    cbf_sha256_ctx_t ctx;
    cbf_sha256_init(&ctx);
    cbf_sha256_update(&ctx, data, len);
    cbf_sha256_final(&ctx, out_digest);
}

int cbf_bb_ct_memeq32(const uint8_t a[CBF_BB_HASH_SIZE], const uint8_t b[CBF_BB_HASH_SIZE]) {
    if (!a || !b) return 0;
    uint32_t acc = 0u;
    for (size_t i = 0u; i < CBF_BB_HASH_SIZE; ++i) {
        acc |= (uint32_t)(a[i] ^ b[i]);
    }
    volatile uint32_t vacc = acc;
    return (vacc == 0u) ? 1 : 0;
}

void cbf_bb_format_hash_hex(const uint8_t hash[CBF_BB_HASH_SIZE], char out_hex[65]) {
    if (!hash || !out_hex) return;
    for (size_t i = 0u; i < CBF_BB_HASH_SIZE; ++i) {
        out_hex[i * 2u]      = HEX_DIGITS[(hash[i] >> 4) & 0x0fu];
        out_hex[i * 2u + 1u] = HEX_DIGITS[hash[i] & 0x0fu];
    }
    out_hex[64] = '\0';
}

void cbf_bb_compute_record_hash(const cbf_bb_record_t *rec, uint8_t out_hash[CBF_BB_HASH_SIZE]) {
    if (!rec || !out_hash) return;

    /*
     * Canonical 96-byte preimage:
     *   prev_hash[32] || seq_le || timestamp_ns_le || event_type_le || flags_le
     *   || u_cmd[0..1]_le || u_safe[0..1]_le || min_h_le || aux_data_le || magic_ver_le
     * Covers every single non-digest byte of the 128-byte record with zero blind gaps.
     */
    uint8_t preimage[96];
    uint32_t u_cmd0 = 0u, u_cmd1 = 0u, u_safe0 = 0u, u_safe1 = 0u;
    uint64_t min_h_bits = 0ULL;

    memcpy(&u_cmd0,     &rec->u_cmd[0],  sizeof(uint32_t));
    memcpy(&u_cmd1,     &rec->u_cmd[1],  sizeof(uint32_t));
    memcpy(&u_safe0,    &rec->u_safe[0], sizeof(uint32_t));
    memcpy(&u_safe1,    &rec->u_safe[1], sizeof(uint32_t));
    memcpy(&min_h_bits, &rec->min_h,     sizeof(uint64_t));

    memcpy(preimage + 0u, rec->prev_hash, CBF_BB_HASH_SIZE);
    store_le64(preimage + 32u, rec->seq);
    store_le64(preimage + 40u, rec->timestamp_ns);
    store_le32(preimage + 48u, rec->event_type);
    store_le32(preimage + 52u, rec->flags);
    store_le32(preimage + 56u, u_cmd0);
    store_le32(preimage + 60u, u_cmd1);
    store_le32(preimage + 64u, u_safe0);
    store_le32(preimage + 68u, u_safe1);
    store_le64(preimage + 72u, min_h_bits);
    store_le64(preimage + 80u, rec->aux_data);
    store_le64(preimage + 88u, rec->magic_ver);

    cbf_sha256(preimage, sizeof(preimage), out_hash);
}

void cbf_bb_init(cbf_bb_ctx_t *ctx, uint32_t checkpoint_interval, int enable_slog2) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    ctx->checkpoint_interval = checkpoint_interval;
    ctx->slog2_enabled       = enable_slog2 ? 1u : 0u;

#ifdef __QNX__
    if (enable_slog2) {
        slog2_buffer_set_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.buffer_set_name              = "qnx_shield_blackbox";
        cfg.num_buffers                  = 1;
        cfg.verbosity_level              = SLOG2_INFO;
        cfg.buffer_config[0].buffer_name = "bb_chain";
        cfg.buffer_config[0].num_pages   = 4;
        if (slog2_register(&cfg, &ctx->slog_buf, 0) == 0 && ctx->slog_buf != NULL) {
            slog2f(ctx->slog_buf, 0x200, SLOG2_INFO,
                   "QNX-Shield BlackBox initialized (genesis=0x00..00, 128B SHA-256 chain)");
        } else {
            ctx->slog_buf = NULL;
        }
    }
#else
    (void)enable_slog2;
#endif
}

void cbf_bb_log_checkpoint(cbf_bb_ctx_t *ctx, const char *tag) {
    if (!ctx) return;
#ifdef __QNX__
    if (ctx->slog2_enabled && ctx->slog_buf != NULL) {
        char hex[65];
        cbf_bb_format_hash_hex(ctx->head_hash, hex);
        if (slog2f(ctx->slog_buf, 0x201, SLOG2_INFO,
                   "BB_CHECKPOINT tag=%s records=%llu head=%s",
                   tag ? tag : "periodic",
                   (unsigned long long)ctx->record_count,
                   hex) == 0) {
            ctx->slog2_checkpoints++;
        }
    }
#else
    (void)tag;
#endif
}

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
) {
    if (!ctx || !out_rec) return CBF_BB_ERR_INVALID_ARG;
    if ((uint32_t)event_type > (uint32_t)CBF_BB_EVT_AI_RESTART) {
        return CBF_BB_ERR_BAD_EVENT;
    }

    cbf_bb_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.seq          = ctx->next_seq;
    rec.timestamp_ns = timestamp_ns;
    rec.event_type   = (uint32_t)event_type;
    rec.flags        = flags;
    rec.u_cmd[0]     = u_cmd_x;
    rec.u_cmd[1]     = u_cmd_y;
    rec.u_safe[0]    = u_safe_x;
    rec.u_safe[1]    = u_safe_y;
    rec.min_h        = min_h;
    rec.aux_data     = aux_data;
    rec.magic_ver    = CBF_BB_RECORD_MAGIC;
    memcpy(rec.prev_hash, ctx->head_hash, CBF_BB_HASH_SIZE);

    cbf_bb_compute_record_hash(&rec, rec.record_hash);

    memcpy(ctx->head_hash, rec.record_hash, CBF_BB_HASH_SIZE);
    ctx->next_seq++;
    ctx->record_count++;
    *out_rec = rec;

#ifdef __QNX__
    if (ctx->slog2_enabled && ctx->slog_buf != NULL) {
        int is_critical = (event_type == CBF_BB_EVT_WARRANT_REJECT ||
                           event_type == CBF_BB_EVT_WATCHDOG_BRAKE ||
                           event_type == CBF_BB_EVT_AI_RESTART);
        int is_periodic = (ctx->checkpoint_interval > 0u &&
                           (ctx->record_count % (uint64_t)ctx->checkpoint_interval) == 0ULL);
        if (is_critical || is_periodic) {
            cbf_bb_log_checkpoint(ctx, is_critical ? "critical_evt" : "periodic");
        }
    }
#endif

    return CBF_BB_OK;
}

int cbf_bb_write_record_fd(int fd, const cbf_bb_record_t *rec, int do_fsync) {
    if (fd < 0 || !rec) return CBF_BB_ERR_INVALID_ARG;

    const uint8_t *ptr = (const uint8_t *)rec;
    size_t remaining   = sizeof(*rec);

    while (remaining > 0u) {
        ssize_t n = write(fd, ptr, remaining);
        if (n < 0) {
            if (errno == EINTR) continue;
            return CBF_BB_ERR_IO;
        }
        if (n == 0) {
            return CBF_BB_ERR_IO;
        }
        ptr       += (size_t)n;
        remaining -= (size_t)n;
    }

    if (do_fsync) {
        if (fsync(fd) != 0) {
            return CBF_BB_ERR_IO;
        }
    }
    return CBF_BB_OK;
}

static cbf_bb_status_t verify_single_record(
    const cbf_bb_record_t *rec,
    uint64_t expected_seq,
    const uint8_t expected_prev[CBF_BB_HASH_SIZE]
) {
    if (rec->magic_ver != CBF_BB_RECORD_MAGIC) {
        return CBF_BB_ERR_BAD_MAGIC;
    }
    if (rec->seq != expected_seq) {
        return CBF_BB_ERR_SEQ_MISMATCH;
    }
    if (rec->event_type > (uint32_t)CBF_BB_EVT_AI_RESTART) {
        return CBF_BB_ERR_BAD_EVENT;
    }
    if (!cbf_bb_ct_memeq32(rec->prev_hash, expected_prev)) {
        return CBF_BB_ERR_PREV_HASH_MISMATCH;
    }
    uint8_t recomputed[CBF_BB_HASH_SIZE];
    cbf_bb_compute_record_hash(rec, recomputed);
    if (!cbf_bb_ct_memeq32(recomputed, rec->record_hash)) {
        return CBF_BB_ERR_HASH_MISMATCH;
    }
    return CBF_BB_OK;
}

int cbf_bb_verify_chain(
    const cbf_bb_record_t *records,
    size_t count,
    cbf_bb_verify_result_t *out_res
) {
    cbf_bb_verify_result_t local;
    memset(&local, 0, sizeof(local));
    local.first_corrupt_index = (size_t)-1;

    if (!records && count > 0u) {
        local.status = CBF_BB_ERR_INVALID_ARG;
        if (out_res) *out_res = local;
        return (int)local.status;
    }
    if (count == 0u) {
        local.status = CBF_BB_ERR_EMPTY;
        if (out_res) *out_res = local;
        return (int)local.status;
    }

    uint8_t expected_prev[CBF_BB_HASH_SIZE];
    memset(expected_prev, 0, sizeof(expected_prev));

    for (size_t i = 0u; i < count; ++i) {
        cbf_bb_status_t st = verify_single_record(&records[i], (uint64_t)i, expected_prev);
        if (st != CBF_BB_OK) {
            local.status              = st;
            local.records_verified    = i;
            local.first_corrupt_index = i;
            if (out_res) *out_res = local;
            return (int)st;
        }
        memcpy(expected_prev, records[i].record_hash, CBF_BB_HASH_SIZE);
    }

    local.status              = CBF_BB_OK;
    local.records_verified    = count;
    local.first_corrupt_index = (size_t)-1;
    memcpy(local.chain_head, expected_prev, CBF_BB_HASH_SIZE);
    if (out_res) *out_res = local;
    return CBF_BB_OK;
}

int cbf_bb_verify_fd(
    int fd,
    size_t expected_count,
    const uint8_t *expected_head,
    cbf_bb_verify_result_t *out_res
) {
    cbf_bb_verify_result_t local;
    memset(&local, 0, sizeof(local));
    local.first_corrupt_index = (size_t)-1;

    if (fd < 0) {
        local.status = CBF_BB_ERR_INVALID_ARG;
        if (out_res) *out_res = local;
        return (int)local.status;
    }

    struct stat st_buf;
    if (fstat(fd, &st_buf) != 0) {
        local.status = CBF_BB_ERR_IO;
        if (out_res) *out_res = local;
        return (int)local.status;
    }
    if (lseek(fd, 0, SEEK_SET) != 0) {
        local.status = CBF_BB_ERR_IO;
        if (out_res) *out_res = local;
        return (int)local.status;
    }

    if (st_buf.st_size <= 0) {
        local.status = CBF_BB_ERR_EMPTY;
        if (out_res) *out_res = local;
        return (int)local.status;
    }

    uint64_t file_bytes = (uint64_t)st_buf.st_size;
    if ((file_bytes % CBF_BB_RECORD_SIZE) != 0ULL) {
        local.status              = CBF_BB_ERR_TRUNCATED;
        local.records_verified    = 0u;
        local.first_corrupt_index = (size_t)(file_bytes / CBF_BB_RECORD_SIZE);
        if (out_res) *out_res = local;
        return (int)local.status;
    }

    uint8_t expected_prev[CBF_BB_HASH_SIZE];
    memset(expected_prev, 0, sizeof(expected_prev));

    /* Zero-heap streaming buffer: 32 records (4096 bytes) on stack */
    cbf_bb_record_t chunk[32];
    size_t index = 0u;
    size_t total_records = (size_t)(file_bytes / CBF_BB_RECORD_SIZE);

    while (index < total_records) {
        size_t want_recs = total_records - index;
        if (want_recs > 32u) want_recs = 32u;
        size_t want_bytes = want_recs * CBF_BB_RECORD_SIZE;
        uint8_t *dst      = (uint8_t *)chunk;
        size_t got        = 0u;

        while (got < want_bytes) {
            ssize_t n = read(fd, dst + got, want_bytes - got);
            if (n < 0) {
                if (errno == EINTR) continue;
                local.status              = CBF_BB_ERR_IO;
                local.records_verified    = index;
                local.first_corrupt_index = index;
                if (out_res) *out_res = local;
                return (int)local.status;
            }
            if (n == 0) {
                local.status              = CBF_BB_ERR_TRUNCATED;
                local.records_verified    = index;
                local.first_corrupt_index = index;
                if (out_res) *out_res = local;
                return (int)local.status;
            }
            got += (size_t)n;
        }

        for (size_t j = 0u; j < want_recs; ++j) {
            cbf_bb_status_t vst = verify_single_record(&chunk[j], (uint64_t)(index + j), expected_prev);
            if (vst != CBF_BB_OK) {
                local.status              = vst;
                local.records_verified    = index + j;
                local.first_corrupt_index = index + j;
                if (out_res) *out_res = local;
                return (int)vst;
            }
            memcpy(expected_prev, chunk[j].record_hash, CBF_BB_HASH_SIZE);
        }
        index += want_recs;
    }

    if (expected_count > 0u && index != expected_count) {
        local.status              = CBF_BB_ERR_COUNT_MISMATCH;
        local.records_verified    = index;
        local.first_corrupt_index = (index < expected_count) ? index : expected_count;
        if (out_res) *out_res = local;
        return (int)local.status;
    }

    if (expected_head != NULL && !cbf_bb_ct_memeq32(expected_prev, expected_head)) {
        local.status              = CBF_BB_ERR_HEAD_MISMATCH;
        local.records_verified    = index;
        local.first_corrupt_index = (index > 0u) ? (index - 1u) : 0u;
        if (out_res) *out_res = local;
        return (int)local.status;
    }

    local.status              = CBF_BB_OK;
    local.records_verified    = index;
    local.first_corrupt_index = (size_t)-1;
    memcpy(local.chain_head, expected_prev, CBF_BB_HASH_SIZE);
    if (out_res) *out_res = local;
    return CBF_BB_OK;
}

const char *cbf_bb_status_str(cbf_bb_status_t st) {
    static const char NAMES[13][24] = {
        "OK",
        "ERR_INVALID_ARG",
        "ERR_EMPTY",
        "ERR_TRUNCATED",
        "ERR_BAD_MAGIC",
        "ERR_SEQ_MISMATCH",
        "ERR_BAD_EVENT",
        "ERR_PREV_HASH_MISMATCH",
        "ERR_HASH_MISMATCH",
        "ERR_COUNT_MISMATCH",
        "ERR_HEAD_MISMATCH",
        "ERR_IO",
        "ERR_UNKNOWN"
    };
    int idx = -(int)st;
    if (idx < 0 || idx >= 12) {
        return NAMES[12];
    }
    return NAMES[idx];
}
