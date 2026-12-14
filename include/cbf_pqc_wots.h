/*
 * cbf_pqc_wots.h — RFC 8554 / NIST SP 800-208-Style LM-OTS (W4, p=67) + Compact H=4 Merkle
 *                  Post-Quantum Asymmetric Supervisor Warrant Verifier for QNX-Shield
 *
 * Parameter Profile (RFC 8554 / NIST SP 800-208-style LM-OTS_SHA256_N32_W4 + compact H=4):
 *   - Hash primitive : FIPS 180-4 SHA-256 (n = 32 bytes, 128-bit post-quantum security)
 *   - One-time sig   : LM-OTS W4 (4 bits/digit -> Winternitz base W = 16, chain steps 0..15)
 *   - Chains per sig : p = 64 message chains + 3 checksum chains = 67 chains
 *   - Merkle tree    : Compact embedded H = 4 profile (2^4 = 16 one-time leaves, q in 0..15;
 *                      RFC 8554 / SP 800-208 minimum standardized height is H = 5)
 *   - Signature ABI  : Fixed 2,312-byte C struct layout (leaf_idx + reserved + C_rand +
 *                      67*32B WOTS+ chains + 4*32B Merkle auth path; zero implicit padding)
 *   - Robot storage  : 32-byte Merkle root public key + 16-byte key ID + monotonic leaf index
 *                      (ZERO private key material on the robot -> flash dump cannot forge!)
 *
 * Design Invariants:
 *   - Pure C99, zero external crypto dependencies (self-contained FIPS 180-4 SHA-256)
 *   - 0 B mutable global __DATA and 0 B .bss (all state lives in caller-owned structs)
 *   - Zero dynamic allocation (no malloc/calloc/realloc/free in any code path)
 *   - Zero recursion (100% iterative Merkle tree construction and authentication-path walk)
 *   - Constant-time 32-byte Merkle root comparison with arch-specific __asm__ volatile barrier
 *   - Strict monotonic leaf-index anti-replay (leaf_idx > last_used_leaf_idx, leaf_idx < 16)
 */
#ifndef QNX_SHIELD_CBF_PQC_WOTS_H
#define QNX_SHIELD_CBF_PQC_WOTS_H

#include "shield_protocol.h"
#include "cbf_qp_core.h"

#include <stddef.h>
#include <stdint.h>

/* RFC 8554 / NIST SP 800-208-style LM-OTS (W4, p=67) + compact H=4 Merkle constants */
#define CBF_PQC_HASH_LEN        32u    /* SHA-256 digest size in bytes (n = m = 32)         */
#define CBF_PQC_KEY_ID_LEN      16u    /* RFC 8554 public key identifier I (16 bytes)       */
#define CBF_PQC_W_BITS          4u     /* LM-OTS W4 bits per digit (w = 4 -> base 16)       */
#define CBF_PQC_W_BASE          16u    /* Winternitz base W = 2^w = 16                      */
#define CBF_PQC_W_MAX_DIGIT     15u    /* Maximum chain step (W - 1 = 15)                   */
#define CBF_PQC_MSG_CHAINS      64u    /* p1 = ceil(8*n / w) = 256 / 4 = 64                 */
#define CBF_PQC_CSUM_CHAINS     3u     /* p2 = floor(log2(p1*(W-1))/w) + 1 = 3              */
#define CBF_PQC_TOTAL_CHAINS    67u    /* p  = p1 + p2 = 67 LM-OTS W4 chains                */
#define CBF_PQC_TREE_HEIGHT     4u     /* Compact embedded Merkle height H = 4 (std min: 5) */
#define CBF_PQC_MAX_LEAVES      16u    /* 2^H = 16 one-time leaves (q in 0..15)             */
#define CBF_PQC_TREE_NODES      32u    /* 1-indexed binary heap T[1..31], T[0] unused       */

/* RFC 8554 Section 4.3 / 5.3 domain separation tags (big-endian uint16_t) */
#define CBF_PQC_D_PBLC          0x8080u
#define CBF_PQC_D_MESG          0x8181u
#define CBF_PQC_D_LEAF          0x8282u
#define CBF_PQC_D_INTR          0x8383u

/* Exact serialized signature size: 4 + 4 + 32 + 67*32 + 4*32 = 2312 bytes */
#define CBF_PQC_SIG_SIZE        2312u

typedef enum {
    CBF_PQC_OK                    = 0,
    CBF_PQC_ERR_INVALID_ARG       = -1,
    CBF_PQC_ERR_LEAF_OUT_OF_RANGE = -2,
    CBF_PQC_ERR_LEAF_REPLAY       = -3,
    CBF_PQC_ERR_RESERVED_NONZERO  = -4,
    CBF_PQC_ERR_BAD_SIGNATURE     = -5,
    CBF_PQC_ERR_KEYS_EXHAUSTED    = -6,
    CBF_PQC_ERR_WARRANT_MAGIC     = -7,
    CBF_PQC_ERR_WARRANT_VERSION   = -8,
    CBF_PQC_ERR_WARRANT_MODE      = -9,
    CBF_PQC_ERR_WARRANT_EXPIRED   = -10
} cbf_pqc_status_t;

/*
 * RFC 8554 / NIST SP 800-208-style LM-OTS (W4, p=67) + compact H=4 Merkle Signature
 * Fixed 2,312-byte C struct layout with zero implicit padding.
 */
typedef struct {
    uint32_t leaf_idx;                                         /* offset    0 (4 B): q in 0..15   */
    uint32_t reserved;                                         /* offset    4 (4 B): must be 0    */
    uint8_t  rand_c[CBF_PQC_HASH_LEN];                         /* offset    8 (32 B): C randomizer*/
    uint8_t  wots_sig[CBF_PQC_TOTAL_CHAINS][CBF_PQC_HASH_LEN]; /* offset   40 (2144 B): 67 chains */
    uint8_t  auth_path[CBF_PQC_TREE_HEIGHT][CBF_PQC_HASH_LEN]; /* offset 2184 (128 B): H siblings */
} cbf_pqc_sig_t;

_Static_assert(sizeof(cbf_pqc_sig_t) == CBF_PQC_SIG_SIZE,
               "cbf_pqc_sig_t must be exactly 2312 bytes");

/*
 * Public key provisioned onto the robot (48 bytes total, zero secret material).
 */
typedef struct {
    uint8_t key_id[CBF_PQC_KEY_ID_LEN];  /* 16-byte public LMS identifier I */
    uint8_t root_pk[CBF_PQC_HASH_LEN];   /* 32-byte Merkle root T[1]        */
} cbf_pqc_pubkey_t;

_Static_assert(sizeof(cbf_pqc_pubkey_t) == 48u,
               "cbf_pqc_pubkey_t must be exactly 48 bytes");

/*
 * On-robot verifier context (caller-owned, 0 B global data/bss, ZERO private keys).
 * last_used_leaf_idx starts at -1 so leaf 0 is the first valid leaf; every accepted
 * signature advances last_used_leaf_idx strictly monotonically up to 15.
 */
typedef struct {
    cbf_pqc_pubkey_t pubkey;
    int32_t          last_used_leaf_idx;
    uint32_t         verified_count;
    uint32_t         rejected_count;
    uint32_t         _pad;
} cbf_pqc_verifier_ctx_t;

/*
 * Offline supervisor signer context (NEVER deployed to the robot!).
 * Holds the 32-byte master seed and precomputed 31-node Merkle tree T[1..31].
 */
typedef struct {
    uint8_t          seed[CBF_PQC_HASH_LEN];
    cbf_pqc_pubkey_t pubkey;
    uint8_t          tree[CBF_PQC_TREE_NODES][CBF_PQC_HASH_LEN];
    uint32_t         next_leaf_idx;
    uint32_t         _pad;
} cbf_pqc_signer_ctx_t;

/*
 * Post-Quantum Signed Supervisor Warrant: 128-byte Ring-0 Warrant + 2,312-byte LMS/WOTS+ sig.
 */
typedef struct {
    shield_warrant_128b_t warrant;
    cbf_pqc_sig_t         sig;
} cbf_pqc_warrant_t;

_Static_assert(sizeof(cbf_pqc_warrant_t) == 128u + CBF_PQC_SIG_SIZE,
               "cbf_pqc_warrant_t must be exactly 2440 bytes");

/* --- Constant-Time & Diagnostics Helpers --- */

/*
 * Constant-time 32-byte equality check with arch-specific __asm__ volatile barrier
 * on __x86_64__ and __aarch64__ (portable volatile fallback elsewhere).
 * Returns 1 if equal, 0 otherwise.
 */
int cbf_pqc_ct_memeq32(const uint8_t a[CBF_PQC_HASH_LEN],
                       const uint8_t b[CBF_PQC_HASH_LEN]);

/* Run FIPS 180-4 SHA-256 Known-Answer Tests. Returns 1 if all pass, 0 on failure. */
int cbf_pqc_sha256_kat(void);

/* Format 32-byte hash as lowercase 64-char hex + NUL terminator. */
void cbf_pqc_format_hex32(const uint8_t hash[CBF_PQC_HASH_LEN], char out_hex[65]);

/* Human-readable status string (static const .rodata). */
const char *cbf_pqc_status_str(cbf_pqc_status_t st);

/* --- Offline Supervisor API (Keygen & Sign) --- */

/*
 * Generate a 16-leaf LMS-SHA256 / WOTS+ keypair deterministically from a 32-byte seed
 * and 16-byte key identifier I. Populates *signer and outputs the 48-byte public key.
 */
cbf_pqc_status_t cbf_pqc_keygen(
    cbf_pqc_signer_ctx_t *signer,
    const uint8_t seed[CBF_PQC_HASH_LEN],
    const uint8_t key_id[CBF_PQC_KEY_ID_LEN],
    cbf_pqc_pubkey_t *out_pubkey
);

/*
 * Sign an arbitrary message using the next unused one-time leaf (signer->next_leaf_idx)
 * and advance signer->next_leaf_idx. Fails closed with CBF_PQC_ERR_KEYS_EXHAUSTED
 * once all 16 leaves have been consumed.
 */
cbf_pqc_status_t cbf_pqc_sign_message(
    cbf_pqc_signer_ctx_t *signer,
    const uint8_t *msg,
    size_t msg_len,
    cbf_pqc_sig_t *out_sig
);

/*
 * Sign a 128-byte QNX-Shield supervisor warrant using the next unused LMS leaf.
 * Populates out_pqc_warrant->warrant (with canonical magic/version) and ->sig.
 */
cbf_pqc_status_t cbf_pqc_sign_warrant(
    cbf_pqc_signer_ctx_t *signer,
    const shield_warrant_128b_t *warrant,
    cbf_pqc_warrant_t *out_pqc_warrant
);

/* --- On-Robot Verifier API (Zero Private Key Material) --- */

/*
 * Initialize robot-side verifier with ONLY the 48-byte public key (key_id + 32B root).
 * Sets last_used_leaf_idx = -1 (no leaves consumed yet).
 */
cbf_pqc_status_t cbf_pqc_verifier_init(
    cbf_pqc_verifier_ctx_t *ctx,
    const cbf_pqc_pubkey_t *pubkey
);

/*
 * Verify an LMS-SHA256 / WOTS+ signature over (msg, msg_len) against ctx->pubkey.
 * Enforces:
 *   1. sig->leaf_idx < CBF_PQC_MAX_LEAVES (16)
 *   2. (int32_t)sig->leaf_idx > ctx->last_used_leaf_idx (strict monotonic anti-replay)
 *   3. sig->reserved == 0
 *   4. Domain-separated WOTS+ (w=16, 64 msg + 3 checksum chains) + H=4 Merkle path
 *   5. Constant-time 32-byte Merkle root comparison
 * Advances ctx->last_used_leaf_idx ONLY on cryptographic verification success.
 */
cbf_pqc_status_t cbf_pqc_verify_message(
    cbf_pqc_verifier_ctx_t *ctx,
    const uint8_t *msg,
    size_t msg_len,
    const cbf_pqc_sig_t *sig
);

/*
 * Verify a Post-Quantum Signed Supervisor Warrant (metadata + expiry + LMS/WOTS+ sig).
 * If now_ns > 0, enforces warrant.expires_ns >= now_ns and warrant.issued_ns <= now_ns.
 * Returns CBF_PQC_OK (0) on accept, or negative cbf_pqc_status_t on reject.
 */
cbf_pqc_status_t cbf_pqc_verify_warrant(
    cbf_pqc_verifier_ctx_t *ctx,
    const cbf_pqc_warrant_t *pqc_warrant,
    uint64_t now_ns
);

#endif /* QNX_SHIELD_CBF_PQC_WOTS_H */
