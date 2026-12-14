/*
 * cbf_pqc_wots.c — Pure C99, 0 B __DATA / 0 B .bss, Zero-Allocation
 *                  NIST SP 800-208 / RFC 8554 LMS-SHA256 / WOTS+ Verifier & Signer
 *
 * Security & Determinism Properties:
 *   - Self-contained FIPS 180-4 SHA-256 (zero external library dependencies)
 *   - All constants are strictly `static const` (.rodata / __TEXT,__const)
 *   - Zero mutable globals, zero static locals, zero dynamic heap allocation
 *   - Zero recursion (100% iterative Merkle tree and WOTS+ chain evaluation)
 *   - Domain-separated SHA-256 hashing per RFC 8554 Sections 4.3, 4.4, 5.3:
 *       * Secret chain seed : SHA256(I || u32(q) || u16(i) || 0xFF || SEED)
 *       * WOTS+ chain step  : SHA256(I || u32(q) || u16(i) || u8(j) || tmp)
 *       * WOTS+ public key  : SHA256(I || u32(q) || u16(0x8080) || y[0] || ... || y[66])
 *       * Message hash Q    : SHA256(I || u32(q) || u16(0x8181) || C || msg)
 *       * Merkle leaf hash  : SHA256(I || u32(2^H + q) || u16(0x8282) || K_q)
 *       * Merkle inner node : SHA256(I || u32(r) || u16(0x8383) || T[2r] || T[2r+1])
 *   - Constant-time 32-byte Merkle root equality check with __asm__ volatile barrier
 */
#include "cbf_pqc_wots.h"

#include <string.h>

/* Verify zero-padding layout of cbf_pqc_sig_t */
_Static_assert(offsetof(cbf_pqc_sig_t, leaf_idx)  == 0u,    "leaf_idx offset");
_Static_assert(offsetof(cbf_pqc_sig_t, reserved)  == 4u,    "reserved offset");
_Static_assert(offsetof(cbf_pqc_sig_t, rand_c)    == 8u,    "rand_c offset");
_Static_assert(offsetof(cbf_pqc_sig_t, wots_sig)  == 40u,   "wots_sig offset");
_Static_assert(offsetof(cbf_pqc_sig_t, auth_path) == 2184u, "auth_path offset");
_Static_assert(sizeof(cbf_pqc_sig_t)              == 2312u, "sig total size");

/* ============================================================================
 * Section 1: Self-Contained FIPS 180-4 SHA-256 (0 B data / 0 B bss)
 * ============================================================================ */

static const uint32_t PQC_SHA256_K[64] = {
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

static const uint32_t PQC_SHA256_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static const char PQC_HEX_DIGITS[16] = {
    '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'
};

typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t  buffer[64];
    size_t   buf_len;
} pqc_sha256_ctx_t;

static inline uint32_t pqc_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t pqc_load_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void pqc_store_be16(uint8_t p[2], uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

static inline void pqc_store_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static void pqc_sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (uint32_t i = 0u; i < 16u; ++i) {
        w[i] = pqc_load_be32(block + (i * 4u));
    }
    for (uint32_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = pqc_rotr32(w[i - 15u], 7u) ^ pqc_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        uint32_t s1 = pqc_rotr32(w[i - 2u], 17u) ^ pqc_rotr32(w[i - 2u], 19u)  ^ (w[i - 2u] >> 10u);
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
        uint32_t S1    = pqc_rotr32(e, 6u) ^ pqc_rotr32(e, 11u) ^ pqc_rotr32(e, 25u);
        uint32_t ch    = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + PQC_SHA256_K[i] + w[i];
        uint32_t S0    = pqc_rotr32(a, 2u) ^ pqc_rotr32(a, 13u) ^ pqc_rotr32(a, 22u);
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

static void pqc_sha256_init(pqc_sha256_ctx_t *ctx) {
    for (uint32_t i = 0u; i < 8u; ++i) {
        ctx->state[i] = PQC_SHA256_IV[i];
    }
    ctx->bit_count = 0ULL;
    ctx->buf_len   = 0u;
}

static void pqc_sha256_update(pqc_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0u) return;
    ctx->bit_count += (uint64_t)len * 8ULL;

    size_t offset = 0u;
    if (ctx->buf_len > 0u) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buffer + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset += take;
        if (ctx->buf_len == 64u) {
            pqc_sha256_transform(ctx->state, ctx->buffer);
            ctx->buf_len = 0u;
        }
    }

    while (offset + 64u <= len) {
        pqc_sha256_transform(ctx->state, data + offset);
        offset += 64u;
    }

    if (offset < len) {
        size_t rem = len - offset;
        memcpy(ctx->buffer, data + offset, rem);
        ctx->buf_len = rem;
    }
}

static void pqc_sha256_final(pqc_sha256_ctx_t *ctx, uint8_t out[CBF_PQC_HASH_LEN]) {
    uint64_t total_bits = ctx->bit_count;

    ctx->buffer[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        while (ctx->buf_len < 64u) {
            ctx->buffer[ctx->buf_len++] = 0x00u;
        }
        pqc_sha256_transform(ctx->state, ctx->buffer);
        ctx->buf_len = 0u;
    }
    while (ctx->buf_len < 56u) {
        ctx->buffer[ctx->buf_len++] = 0x00u;
    }

    pqc_store_be32(ctx->buffer + 56u, (uint32_t)(total_bits >> 32));
    pqc_store_be32(ctx->buffer + 60u, (uint32_t)(total_bits));
    pqc_sha256_transform(ctx->state, ctx->buffer);

    for (uint32_t i = 0u; i < 8u; ++i) {
        pqc_store_be32(out + (i * 4u), ctx->state[i]);
    }
}

static void pqc_sha256_oneshot(const uint8_t *data, size_t len, uint8_t out[CBF_PQC_HASH_LEN]) {
    pqc_sha256_ctx_t ctx;
    pqc_sha256_init(&ctx);
    pqc_sha256_update(&ctx, data, len);
    pqc_sha256_final(&ctx, out);
}

/*
 * Fast single-block SHA-256 for exact 55-byte WOTS+ chain inputs:
 *   I (16B) || u32(q) (4B) || u16(i) (2B) || u8(j) (1B) || hash (32B) = 55 bytes.
 * 55 + 1 (0x80) + 8 (bitlen = 440) = 64 bytes -> exactly 1 compression block!
 */
static void pqc_sha256_block55(const uint8_t in55[55], uint8_t out[CBF_PQC_HASH_LEN]) {
    uint32_t state[8];
    uint8_t  block[64];
    for (uint32_t i = 0u; i < 8u; ++i) {
        state[i] = PQC_SHA256_IV[i];
    }
    memcpy(block, in55, 55u);
    block[55] = 0x80u;
    /* 55 * 8 = 440 = 0x00000000000001B8 */
    block[56] = 0x00u;
    block[57] = 0x00u;
    block[58] = 0x00u;
    block[59] = 0x00u;
    block[60] = 0x00u;
    block[61] = 0x00u;
    block[62] = 0x01u;
    block[63] = 0xB8u;

    pqc_sha256_transform(state, block);
    for (uint32_t i = 0u; i < 8u; ++i) {
        pqc_store_be32(out + (i * 4u), state[i]);
    }
}

/* ============================================================================
 * Section 2: Constant-Time Comparison & Diagnostics
 * ============================================================================ */

int cbf_pqc_ct_memeq32(const uint8_t a[CBF_PQC_HASH_LEN],
                       const uint8_t b[CBF_PQC_HASH_LEN]) {
    if (!a || !b) return 0;

    uint64_t a0 = 0ULL, a1 = 0ULL, a2 = 0ULL, a3 = 0ULL;
    uint64_t b0 = 0ULL, b1 = 0ULL, b2 = 0ULL, b3 = 0ULL;
    memcpy(&a0, a + 0u,  sizeof(a0));
    memcpy(&a1, a + 8u,  sizeof(a1));
    memcpy(&a2, a + 16u, sizeof(a2));
    memcpy(&a3, a + 24u, sizeof(a3));
    memcpy(&b0, b + 0u,  sizeof(b0));
    memcpy(&b1, b + 8u,  sizeof(b1));
    memcpy(&b2, b + 16u, sizeof(b2));
    memcpy(&b3, b + 24u, sizeof(b3));

    uint64_t d0 = a0 ^ b0;
    uint64_t d1 = a1 ^ b1;
    uint64_t d2 = a2 ^ b2;
    uint64_t d3 = a3 ^ b3;
    uint64_t diff = 0ULL;

#if defined(__x86_64__)
    /*
     * x86_64 inline asm barrier: branchless 64-bit OR across all 4 limbs prevents
     * the optimizer from short-circuiting or introducing timing side-channels.
     */
    __asm__ volatile(
        "orq %2, %0\n\t"
        "orq %3, %0\n\t"
        "orq %4, %0"
        : "=r"(diff)
        : "0"(d0), "r"(d1), "r"(d2), "r"(d3)
        : "cc"
    );
#elif defined(__aarch64__)
    /*
     * ARM64 inline asm barrier: branchless 64-bit ORR across all 4 limbs.
     */
    __asm__ volatile(
        "orr %0, %1, %2\n\t"
        "orr %0, %0, %3\n\t"
        "orr %0, %0, %4"
        : "=&r"(diff)
        : "r"(d0), "r"(d1), "r"(d2), "r"(d3)
    );
#else
    volatile uint64_t vdiff = d0 | d1 | d2 | d3;
    diff = vdiff;
#endif

    /* Branchless reduction: returns 1 iff diff == 0, else 0 */
    uint64_t nonzero = (diff | (uint64_t)(0ULL - diff)) >> 63;
    return (int)(1ULL ^ nonzero);
}

int cbf_pqc_sha256_kat(void) {
    static const uint8_t exp_empty[32] = {
        0xe3u, 0xb0u, 0xc4u, 0x42u, 0x98u, 0xfcu, 0x1cu, 0x14u,
        0x9au, 0xfbu, 0xf4u, 0xc8u, 0x99u, 0x6fu, 0xb9u, 0x24u,
        0x27u, 0xaeu, 0x41u, 0xe4u, 0x64u, 0x9bu, 0x93u, 0x4cu,
        0xa4u, 0x95u, 0x99u, 0x1bu, 0x78u, 0x52u, 0xb8u, 0x55u
    };
    static const uint8_t exp_abc[32] = {
        0xbau, 0x78u, 0x16u, 0xbfu, 0x8fu, 0x01u, 0xcfu, 0xeau,
        0x41u, 0x41u, 0x40u, 0xdeu, 0x5du, 0xaeu, 0x22u, 0x23u,
        0xb0u, 0x03u, 0x61u, 0xa3u, 0x96u, 0x17u, 0x7au, 0x9cu,
        0xb4u, 0x10u, 0xffu, 0x61u, 0xf2u, 0x00u, 0x15u, 0xadu
    };
    static const uint8_t msg_abc[3] = { 'a', 'b', 'c' };
    static const uint8_t msg_2blk[57] =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    static const uint8_t exp_2blk[32] = {
        0x24u, 0x8du, 0x6au, 0x61u, 0xd2u, 0x06u, 0x38u, 0xb8u,
        0xe5u, 0xc0u, 0x26u, 0x93u, 0x0cu, 0x3eu, 0x60u, 0x39u,
        0xa3u, 0x3cu, 0xe4u, 0x59u, 0x64u, 0xffu, 0x21u, 0x67u,
        0xf6u, 0xecu, 0xedu, 0xd4u, 0x19u, 0xdbu, 0x06u, 0xc1u
    };

    uint8_t d0[32], d1[32], d2[32];
    pqc_sha256_oneshot(msg_abc, 0u, d0);
    pqc_sha256_oneshot(msg_abc, 3u, d1);
    pqc_sha256_oneshot(msg_2blk, 56u, d2);

    return cbf_pqc_ct_memeq32(d0, exp_empty) &
           cbf_pqc_ct_memeq32(d1, exp_abc)   &
           cbf_pqc_ct_memeq32(d2, exp_2blk);
}

void cbf_pqc_format_hex32(const uint8_t hash[CBF_PQC_HASH_LEN], char out_hex[65]) {
    if (!hash || !out_hex) return;
    for (uint32_t i = 0u; i < CBF_PQC_HASH_LEN; ++i) {
        out_hex[i * 2u]      = PQC_HEX_DIGITS[(hash[i] >> 4) & 0x0Fu];
        out_hex[i * 2u + 1u] = PQC_HEX_DIGITS[hash[i] & 0x0Fu];
    }
    out_hex[64] = '\0';
}

const char *cbf_pqc_status_str(cbf_pqc_status_t st) {
    static const char STATUS_NAMES[12][24] = {
        "OK",
        "ERR_INVALID_ARG",
        "ERR_LEAF_OUT_OF_RANGE",
        "ERR_LEAF_REPLAY",
        "ERR_RESERVED_NONZERO",
        "ERR_BAD_SIGNATURE",
        "ERR_KEYS_EXHAUSTED",
        "ERR_WARRANT_MAGIC",
        "ERR_WARRANT_VERSION",
        "ERR_WARRANT_MODE",
        "ERR_WARRANT_EXPIRED",
        "ERR_UNKNOWN"
    };
    int idx = -(int)st;
    if (idx < 0 || idx > 10) {
        idx = 11;
    }
    return STATUS_NAMES[idx];
}

/* ============================================================================
 * Section 3: RFC 8554 / NIST SP 800-208 WOTS+ & LMS Core Primitives
 * ============================================================================ */

/*
 * Extract 64 4-bit message digits + 3 4-bit Winternitz checksum digits from Q[32].
 * RFC 8554 Section 4.4 (w = 4, ls = 4):
 *   sum = sum_{i=0}^{63} (15 - coef(Q, i)) in [0, 960] (fits in 12 bits)
 *   checksum digits (MSB first): (sum >> 8) & 0xF, (sum >> 4) & 0xF, sum & 0xF
 */
static void wots_extract_digits(const uint8_t q_hash[CBF_PQC_HASH_LEN],
                                uint8_t digits[CBF_PQC_TOTAL_CHAINS]) {
    uint32_t csum = 0u;
    for (uint32_t b = 0u; b < CBF_PQC_HASH_LEN; ++b) {
        uint8_t hi = (uint8_t)((q_hash[b] >> 4) & 0x0Fu);
        uint8_t lo = (uint8_t)(q_hash[b] & 0x0Fu);
        digits[b * 2u]      = hi;
        digits[b * 2u + 1u] = lo;
        csum += (CBF_PQC_W_MAX_DIGIT - (uint32_t)hi);
        csum += (CBF_PQC_W_MAX_DIGIT - (uint32_t)lo);
    }
    digits[64] = (uint8_t)((csum >> 8) & 0x0Fu);
    digits[65] = (uint8_t)((csum >> 4) & 0x0Fu);
    digits[66] = (uint8_t)(csum & 0x0Fu);
}

/*
 * Derive secret WOTS+ chain starting value x[i] for leaf q, chain i:
 *   x[i] = SHA256(I || u32(q) || u16(i) || 0xFF || SEED)   (RFC 8554 Appendix A)
 */
static void wots_derive_chain_secret(
    const uint8_t key_id[CBF_PQC_KEY_ID_LEN],
    const uint8_t seed[CBF_PQC_HASH_LEN],
    uint32_t leaf_idx,
    uint16_t chain_idx,
    uint8_t out_x[CBF_PQC_HASH_LEN]
) {
    uint8_t buf[55];
    memcpy(buf, key_id, CBF_PQC_KEY_ID_LEN);
    pqc_store_be32(buf + 16u, leaf_idx);
    pqc_store_be16(buf + 20u, chain_idx);
    buf[22] = 0xFFu;
    memcpy(buf + 23u, seed, CBF_PQC_HASH_LEN);
    pqc_sha256_block55(buf, out_x);
}

/*
 * Advance a WOTS+ chain in-place from step `start_j` through `end_j - 1`:
 *   for j = start_j; j < end_j; ++j:
 *       val = SHA256(I || u32(q) || u16(i) || u8(j) || val)
 */
static void wots_chain_advance(
    const uint8_t key_id[CBF_PQC_KEY_ID_LEN],
    uint32_t leaf_idx,
    uint16_t chain_idx,
    uint32_t start_j,
    uint32_t end_j,
    uint8_t val[CBF_PQC_HASH_LEN]
) {
    uint8_t buf[55];
    memcpy(buf, key_id, CBF_PQC_KEY_ID_LEN);
    pqc_store_be32(buf + 16u, leaf_idx);
    pqc_store_be16(buf + 20u, chain_idx);

    for (uint32_t j = start_j; j < end_j; ++j) {
        buf[22] = (uint8_t)j;
        memcpy(buf + 23u, val, CBF_PQC_HASH_LEN);
        pqc_sha256_block55(buf, val);
    }
}

/*
 * Compute RFC 8554 randomized message digest Q:
 *   Q = SHA256(I || u32(q) || u16(D_MESG) || C || msg)
 */
static void lms_hash_message(
    const uint8_t key_id[CBF_PQC_KEY_ID_LEN],
    uint32_t leaf_idx,
    const uint8_t rand_c[CBF_PQC_HASH_LEN],
    const uint8_t *msg,
    size_t msg_len,
    uint8_t out_q[CBF_PQC_HASH_LEN]
) {
    uint8_t hdr[22];
    memcpy(hdr, key_id, CBF_PQC_KEY_ID_LEN);
    pqc_store_be32(hdr + 16u, leaf_idx);
    pqc_store_be16(hdr + 20u, (uint16_t)CBF_PQC_D_MESG);

    pqc_sha256_ctx_t ctx;
    pqc_sha256_init(&ctx);
    pqc_sha256_update(&ctx, hdr, sizeof(hdr));
    pqc_sha256_update(&ctx, rand_c, CBF_PQC_HASH_LEN);
    if (msg_len > 0u) {
        pqc_sha256_update(&ctx, msg, msg_len);
    }
    pqc_sha256_final(&ctx, out_q);
}

/*
 * Compute RFC 8554 Merkle leaf node T[2^H + q]:
 *   T[node_idx] = SHA256(I || u32(node_idx) || u16(D_LEAF) || K_q)
 */
static void lms_hash_leaf(
    const uint8_t key_id[CBF_PQC_KEY_ID_LEN],
    uint32_t node_idx,
    const uint8_t k_q[CBF_PQC_HASH_LEN],
    uint8_t out_leaf[CBF_PQC_HASH_LEN]
) {
    uint8_t hdr[22];
    memcpy(hdr, key_id, CBF_PQC_KEY_ID_LEN);
    pqc_store_be32(hdr + 16u, node_idx);
    pqc_store_be16(hdr + 20u, (uint16_t)CBF_PQC_D_LEAF);

    pqc_sha256_ctx_t ctx;
    pqc_sha256_init(&ctx);
    pqc_sha256_update(&ctx, hdr, sizeof(hdr));
    pqc_sha256_update(&ctx, k_q, CBF_PQC_HASH_LEN);
    pqc_sha256_final(&ctx, out_leaf);
}

/*
 * Compute RFC 8554 Merkle internal node T[r]:
 *   T[r] = SHA256(I || u32(r) || u16(D_INTR) || left || right)
 */
static void lms_hash_internal(
    const uint8_t key_id[CBF_PQC_KEY_ID_LEN],
    uint32_t node_idx,
    const uint8_t left[CBF_PQC_HASH_LEN],
    const uint8_t right[CBF_PQC_HASH_LEN],
    uint8_t out_node[CBF_PQC_HASH_LEN]
) {
    uint8_t hdr[22];
    memcpy(hdr, key_id, CBF_PQC_KEY_ID_LEN);
    pqc_store_be32(hdr + 16u, node_idx);
    pqc_store_be16(hdr + 20u, (uint16_t)CBF_PQC_D_INTR);

    pqc_sha256_ctx_t ctx;
    pqc_sha256_init(&ctx);
    pqc_sha256_update(&ctx, hdr, sizeof(hdr));
    pqc_sha256_update(&ctx, left, CBF_PQC_HASH_LEN);
    pqc_sha256_update(&ctx, right, CBF_PQC_HASH_LEN);
    pqc_sha256_final(&ctx, out_node);
}

/* ============================================================================
 * Section 4: Offline Supervisor Keygen & Signing
 * ============================================================================ */

cbf_pqc_status_t cbf_pqc_keygen(
    cbf_pqc_signer_ctx_t *signer,
    const uint8_t seed[CBF_PQC_HASH_LEN],
    const uint8_t key_id[CBF_PQC_KEY_ID_LEN],
    cbf_pqc_pubkey_t *out_pubkey
) {
    if (!signer || !seed || !key_id) {
        return CBF_PQC_ERR_INVALID_ARG;
    }

    memset(signer, 0, sizeof(*signer));
    memcpy(signer->seed, seed, CBF_PQC_HASH_LEN);
    memcpy(signer->pubkey.key_id, key_id, CBF_PQC_KEY_ID_LEN);
    signer->next_leaf_idx = 0u;

    /* Step 1: Compute all 16 WOTS+ public keys K_q and Merkle leaves T[16..31] */
    for (uint32_t q = 0u; q < CBF_PQC_MAX_LEAVES; ++q) {
        uint8_t pblc_hdr[22];
        memcpy(pblc_hdr, key_id, CBF_PQC_KEY_ID_LEN);
        pqc_store_be32(pblc_hdr + 16u, q);
        pqc_store_be16(pblc_hdr + 20u, (uint16_t)CBF_PQC_D_PBLC);

        pqc_sha256_ctx_t kq_ctx;
        pqc_sha256_init(&kq_ctx);
        pqc_sha256_update(&kq_ctx, pblc_hdr, sizeof(pblc_hdr));

        for (uint16_t i = 0u; i < (uint16_t)CBF_PQC_TOTAL_CHAINS; ++i) {
            uint8_t y[CBF_PQC_HASH_LEN];
            wots_derive_chain_secret(key_id, seed, q, i, y);
            wots_chain_advance(key_id, q, i, 0u, CBF_PQC_W_MAX_DIGIT, y);
            pqc_sha256_update(&kq_ctx, y, CBF_PQC_HASH_LEN);
        }

        uint8_t k_q[CBF_PQC_HASH_LEN];
        pqc_sha256_final(&kq_ctx, k_q);

        uint32_t leaf_node = CBF_PQC_MAX_LEAVES + q;
        lms_hash_leaf(key_id, leaf_node, k_q, signer->tree[leaf_node]);
    }

    /* Step 2: Iteratively build internal Merkle nodes T[15] down to T[1] (zero recursion) */
    for (uint32_t r = CBF_PQC_MAX_LEAVES - 1u; r >= 1u; --r) {
        lms_hash_internal(
            key_id,
            r,
            signer->tree[r * 2u],
            signer->tree[r * 2u + 1u],
            signer->tree[r]
        );
    }

    memcpy(signer->pubkey.root_pk, signer->tree[1], CBF_PQC_HASH_LEN);
    if (out_pubkey) {
        *out_pubkey = signer->pubkey;
    }
    return CBF_PQC_OK;
}

cbf_pqc_status_t cbf_pqc_sign_message(
    cbf_pqc_signer_ctx_t *signer,
    const uint8_t *msg,
    size_t msg_len,
    cbf_pqc_sig_t *out_sig
) {
    if (!signer || !out_sig || (!msg && msg_len > 0u)) {
        return CBF_PQC_ERR_INVALID_ARG;
    }
    if (signer->next_leaf_idx >= CBF_PQC_MAX_LEAVES) {
        return CBF_PQC_ERR_KEYS_EXHAUSTED;
    }

    uint32_t q = signer->next_leaf_idx;
    signer->next_leaf_idx = q + 1u;

    memset(out_sig, 0, sizeof(*out_sig));
    out_sig->leaf_idx = q;
    out_sig->reserved = 0u;

    /*
     * Deterministic per-signature randomizer C = SHA256(I || u32(q) || 0xFE || SEED || msg).
     * Domain byte 0xFE is disjoint from chain steps (0..14) and secret derivation (0xFF).
     */
    {
        uint8_t c_hdr[21];
        memcpy(c_hdr, signer->pubkey.key_id, CBF_PQC_KEY_ID_LEN);
        pqc_store_be32(c_hdr + 16u, q);
        c_hdr[20] = 0xFEu;

        pqc_sha256_ctx_t c_ctx;
        pqc_sha256_init(&c_ctx);
        pqc_sha256_update(&c_ctx, c_hdr, sizeof(c_hdr));
        pqc_sha256_update(&c_ctx, signer->seed, CBF_PQC_HASH_LEN);
        if (msg_len > 0u) {
            pqc_sha256_update(&c_ctx, msg, msg_len);
        }
        pqc_sha256_final(&c_ctx, out_sig->rand_c);
    }

    /* Compute randomized message digest Q and 67 Winternitz base-16 digits */
    uint8_t q_hash[CBF_PQC_HASH_LEN];
    uint8_t digits[CBF_PQC_TOTAL_CHAINS];
    lms_hash_message(signer->pubkey.key_id, q, out_sig->rand_c, msg, msg_len, q_hash);
    wots_extract_digits(q_hash, digits);

    /* Generate 67 WOTS+ signature chain values: advance from 0 to digits[i] */
    for (uint16_t i = 0u; i < (uint16_t)CBF_PQC_TOTAL_CHAINS; ++i) {
        uint8_t val[CBF_PQC_HASH_LEN];
        wots_derive_chain_secret(signer->pubkey.key_id, signer->seed, q, i, val);
        wots_chain_advance(signer->pubkey.key_id, q, i, 0u, (uint32_t)digits[i], val);
        memcpy(out_sig->wots_sig[i], val, CBF_PQC_HASH_LEN);
    }

    /* Extract H = 4 Merkle authentication path sibling hashes from bottom up */
    uint32_t node_idx = CBF_PQC_MAX_LEAVES + q;
    for (uint32_t level = 0u; level < CBF_PQC_TREE_HEIGHT; ++level) {
        uint32_t sibling_idx = node_idx ^ 1u;
        memcpy(out_sig->auth_path[level], signer->tree[sibling_idx], CBF_PQC_HASH_LEN);
        node_idx >>= 1;
    }

    return CBF_PQC_OK;
}

cbf_pqc_status_t cbf_pqc_sign_warrant(
    cbf_pqc_signer_ctx_t *signer,
    const shield_warrant_128b_t *warrant,
    cbf_pqc_warrant_t *out_pqc_warrant
) {
    if (!signer || !warrant || !out_pqc_warrant) {
        return CBF_PQC_ERR_INVALID_ARG;
    }

    out_pqc_warrant->warrant = *warrant;
    out_pqc_warrant->warrant.magic   = SHIELD_WARRANT_MAGIC;
    out_pqc_warrant->warrant.version = SHIELD_WARRANT_VERSION;
    memset(out_pqc_warrant->warrant.reserved, 0, sizeof(out_pqc_warrant->warrant.reserved));

    return cbf_pqc_sign_message(
        signer,
        (const uint8_t *)&out_pqc_warrant->warrant,
        sizeof(out_pqc_warrant->warrant),
        &out_pqc_warrant->sig
    );
}

/* ============================================================================
 * Section 5: On-Robot Verifier (Zero Private Keys, Constant-Time Root Check)
 * ============================================================================ */

cbf_pqc_status_t cbf_pqc_verifier_init(
    cbf_pqc_verifier_ctx_t *ctx,
    const cbf_pqc_pubkey_t *pubkey
) {
    if (!ctx || !pubkey) {
        return CBF_PQC_ERR_INVALID_ARG;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->pubkey             = *pubkey;
    ctx->last_used_leaf_idx = -1;
    ctx->verified_count     = 0u;
    ctx->rejected_count     = 0u;
    return CBF_PQC_OK;
}

cbf_pqc_status_t cbf_pqc_verify_message(
    cbf_pqc_verifier_ctx_t *ctx,
    const uint8_t *msg,
    size_t msg_len,
    const cbf_pqc_sig_t *sig
) {
    if (!ctx || !sig || (!msg && msg_len > 0u)) {
        return CBF_PQC_ERR_INVALID_ARG;
    }

    /* 1. Strict leaf index bounds check */
    if (sig->leaf_idx >= CBF_PQC_MAX_LEAVES) {
        ctx->rejected_count++;
        return CBF_PQC_ERR_LEAF_OUT_OF_RANGE;
    }

    /* 2. Strict monotonic anti-replay check (leaf_idx > last_used_leaf_idx) */
    if ((int32_t)sig->leaf_idx <= ctx->last_used_leaf_idx) {
        ctx->rejected_count++;
        return CBF_PQC_ERR_LEAF_REPLAY;
    }

    /* 3. Canonical zero-reserved field check */
    if (sig->reserved != 0u) {
        ctx->rejected_count++;
        return CBF_PQC_ERR_RESERVED_NONZERO;
    }

    uint32_t q = sig->leaf_idx;

    /* 4. Recompute message digest Q and 67 Winternitz base-16 digits */
    uint8_t q_hash[CBF_PQC_HASH_LEN];
    uint8_t digits[CBF_PQC_TOTAL_CHAINS];
    lms_hash_message(ctx->pubkey.key_id, q, sig->rand_c, msg, msg_len, q_hash);
    wots_extract_digits(q_hash, digits);

    /* 5. Complete all 67 WOTS+ chains to step 15 and stream into K_q */
    uint8_t pblc_hdr[22];
    memcpy(pblc_hdr, ctx->pubkey.key_id, CBF_PQC_KEY_ID_LEN);
    pqc_store_be32(pblc_hdr + 16u, q);
    pqc_store_be16(pblc_hdr + 20u, (uint16_t)CBF_PQC_D_PBLC);

    pqc_sha256_ctx_t kq_ctx;
    pqc_sha256_init(&kq_ctx);
    pqc_sha256_update(&kq_ctx, pblc_hdr, sizeof(pblc_hdr));

    for (uint16_t i = 0u; i < (uint16_t)CBF_PQC_TOTAL_CHAINS; ++i) {
        uint8_t tmp[CBF_PQC_HASH_LEN];
        memcpy(tmp, sig->wots_sig[i], CBF_PQC_HASH_LEN);
        wots_chain_advance(ctx->pubkey.key_id, q, i, (uint32_t)digits[i], CBF_PQC_W_MAX_DIGIT, tmp);
        pqc_sha256_update(&kq_ctx, tmp, CBF_PQC_HASH_LEN);
    }

    uint8_t k_q[CBF_PQC_HASH_LEN];
    pqc_sha256_final(&kq_ctx, k_q);

    /* 6. Hash candidate leaf T[16 + q] and walk H = 4 Merkle levels to candidate root T[1] */
    uint32_t node_idx = CBF_PQC_MAX_LEAVES + q;
    uint8_t cur[CBF_PQC_HASH_LEN];
    uint8_t next[CBF_PQC_HASH_LEN];
    lms_hash_leaf(ctx->pubkey.key_id, node_idx, k_q, cur);

    for (uint32_t level = 0u; level < CBF_PQC_TREE_HEIGHT; ++level) {
        uint32_t parent_idx = node_idx >> 1;
        if ((node_idx & 1u) == 1u) {
            /* Current node is right child: parent = H(I || parent || D_INTR || sibling || cur) */
            lms_hash_internal(ctx->pubkey.key_id, parent_idx, sig->auth_path[level], cur, next);
        } else {
            /* Current node is left child:  parent = H(I || parent || D_INTR || cur || sibling) */
            lms_hash_internal(ctx->pubkey.key_id, parent_idx, cur, sig->auth_path[level], next);
        }
        memcpy(cur, next, CBF_PQC_HASH_LEN);
        node_idx = parent_idx;
    }

    /* 7. Constant-time 32-byte Merkle root comparison with arch asm barrier */
    if (!cbf_pqc_ct_memeq32(cur, ctx->pubkey.root_pk)) {
        ctx->rejected_count++;
        return CBF_PQC_ERR_BAD_SIGNATURE;
    }

    /* 8. Commit monotonic anti-replay state ONLY after full cryptographic pass */
    ctx->last_used_leaf_idx = (int32_t)q;
    ctx->verified_count++;
    return CBF_PQC_OK;
}

cbf_pqc_status_t cbf_pqc_verify_warrant(
    cbf_pqc_verifier_ctx_t *ctx,
    const cbf_pqc_warrant_t *pqc_warrant,
    uint64_t now_ns
) {
    if (!ctx || !pqc_warrant) {
        return CBF_PQC_ERR_INVALID_ARG;
    }

    const shield_warrant_128b_t *w = &pqc_warrant->warrant;
    if (w->magic != SHIELD_WARRANT_MAGIC) {
        ctx->rejected_count++;
        return CBF_PQC_ERR_WARRANT_MAGIC;
    }
    if (w->version != SHIELD_WARRANT_VERSION) {
        ctx->rejected_count++;
        return CBF_PQC_ERR_WARRANT_VERSION;
    }
    if (w->requested_mode > (uint16_t)SHIELD_MODE_ESTOP) {
        ctx->rejected_count++;
        return CBF_PQC_ERR_WARRANT_MODE;
    }
    if (now_ns > 0ULL && (w->expires_ns < now_ns || w->issued_ns > now_ns)) {
        ctx->rejected_count++;
        return CBF_PQC_ERR_WARRANT_EXPIRED;
    }

    return cbf_pqc_verify_message(
        ctx,
        (const uint8_t *)w,
        sizeof(*w),
        &pqc_warrant->sig
    );
}
