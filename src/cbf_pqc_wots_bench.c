/*
 * cbf_pqc_wots_bench.c — Live QNX 8.0 / Host Benchmark & Forgery/Replay Proof Suite
 *                        for NIST SP 800-208 / RFC 8554 LMS-SHA256 / WOTS+ Verifier
 *
 * Usage:
 *   ./cbf_pqc_wots_bench [--json <output_path>]
 */
#define _POSIX_C_SOURCE 200809L

#include "cbf_pqc_wots.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __QNX__
#include <sys/utsname.h>
#endif

#define BENCH_EPOCHS       16u
#define BENCH_SAMPLES      (BENCH_EPOCHS * CBF_PQC_MAX_LEAVES) /* 256 samples */

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static uint64_t percentile_u64(const uint64_t *sorted, size_t n, double pct) {
    if (n == 0u) return 0ULL;
    size_t idx = (size_t)((pct / 100.0) * (double)(n - 1u));
    if (idx >= n) idx = n - 1u;
    return sorted[idx];
}

static void populate_warrant(shield_warrant_128b_t *w, uint32_t leaf_idx, uint64_t base_ns) {
    memset(w, 0, sizeof(*w));
    w->magic           = SHIELD_WARRANT_MAGIC;
    w->version         = SHIELD_WARRANT_VERSION;
    w->requested_mode  = (uint16_t)(leaf_idx % 3u);
    w->issuer_pid      = 1000ULL + (uint64_t)leaf_idx;
    w->issued_ns       = base_ns;
    w->expires_ns      = base_ns + 60000000000ULL; /* +60 s validity window */
    w->nonce           = 100ULL + (uint64_t)leaf_idx;
    w->max_speed_mps   = (w->requested_mode == SHIELD_MODE_CAGED_FAST) ? 2.8 : 1.2;
    w->max_accel_mps2  = (w->requested_mode == SHIELD_MODE_CAGED_FAST) ? 4.5 : 2.0;
    w->safety_margin_m = (w->requested_mode == SHIELD_MODE_CAGED_FAST) ? 0.20 : 0.45;
    w->cbf_gamma       = 1.5;
    snprintf((char *)w->policy_label, sizeof(w->policy_label), "PQC_SUPERVISOR_LEAF_%02u", leaf_idx);
}

static const char *detect_arch(void) {
#if defined(__x86_64__)
    return "x86_64";
#elif defined(__aarch64__)
    return "aarch64";
#else
    return "unknown";
#endif
}

static const char *detect_rdcycle_source(void) {
#if defined(__x86_64__)
    return "lfence; rdtsc";
#elif defined(__aarch64__)
    return "isb; mrs cntvct_el0";
#else
    return "clock_gettime(CLOCK_MONOTONIC)";
#endif
}

int main(int argc, char **argv) {
    const char *json_path = NULL;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) {
            json_path = argv[++i];
        } else {
            fprintf(stderr, "Usage: %s [--json <path>]\n", argv[0]);
            return 2;
        }
    }

    /* 1. FIPS 180-4 SHA-256 KATs */
    int kat_ok = cbf_pqc_sha256_kat();
    if (!kat_ok) {
        fprintf(stderr, "FATAL: FIPS 180-4 SHA-256 KAT failed!\n");
        return 1;
    }

    /* 2. Generate fresh 16-leaf LMS-SHA256 / WOTS+ keypair */
    static const uint8_t master_seed[CBF_PQC_HASH_LEN] = {
        0x4eu, 0x49u, 0x53u, 0x54u, 0x53u, 0x50u, 0x38u, 0x30u,
        0x30u, 0x2du, 0x32u, 0x30u, 0x38u, 0x5fu, 0x52u, 0x46u,
        0x43u, 0x38u, 0x35u, 0x35u, 0x34u, 0x5fu, 0x51u, 0x4eu,
        0x58u, 0x53u, 0x48u, 0x49u, 0x45u, 0x4cu, 0x44u, 0x21u
    };
    static const uint8_t key_id[CBF_PQC_KEY_ID_LEN] = {
        0x51u, 0x4eu, 0x58u, 0x53u, 0x48u, 0x49u, 0x45u, 0x4cu,
        0x44u, 0x50u, 0x51u, 0x43u, 0x32u, 0x30u, 0x32u, 0x36u
    };

    cbf_pqc_signer_ctx_t signer;
    cbf_pqc_pubkey_t     pubkey;

    uint64_t kg_t0 = monotonic_ns();
    cbf_pqc_status_t st = cbf_pqc_keygen(&signer, master_seed, key_id, &pubkey);
    uint64_t kg_t1 = monotonic_ns();
    if (st != CBF_PQC_OK) {
        fprintf(stderr, "FATAL: keygen failed (%s)\n", cbf_pqc_status_str(st));
        return 1;
    }
    double keygen_ms = (double)(kg_t1 - kg_t0) / 1e6;

    char root_hex[65];
    cbf_pqc_format_hex32(pubkey.root_pk, root_hex);

    /* 3. Sign all 16 supervisor warrants (leaves 0..15) and confirm 17th fails closed */
    cbf_pqc_warrant_t warrants[CBF_PQC_MAX_LEAVES];
    uint64_t base_ns = 1000000000ULL;
    uint64_t valid_now_ns = base_ns + 1000000ULL;

    uint64_t sign_t0 = monotonic_ns();
    for (uint32_t q = 0u; q < CBF_PQC_MAX_LEAVES; ++q) {
        shield_warrant_128b_t raw_w;
        populate_warrant(&raw_w, q, base_ns);
        st = cbf_pqc_sign_warrant(&signer, &raw_w, &warrants[q]);
        if (st != CBF_PQC_OK) {
            fprintf(stderr, "FATAL: sign leaf %u failed (%s)\n", q, cbf_pqc_status_str(st));
            return 1;
        }
    }
    uint64_t sign_t1 = monotonic_ns();
    double sign_avg_us = ((double)(sign_t1 - sign_t0) / 1e3) / (double)CBF_PQC_MAX_LEAVES;

    /* Confirm key exhaustion on 17th leaf */
    cbf_pqc_warrant_t extra_w;
    shield_warrant_128b_t raw_extra;
    populate_warrant(&raw_extra, 16u, base_ns);
    cbf_pqc_status_t exhaust_st = cbf_pqc_sign_warrant(&signer, &raw_extra, &extra_w);
    int key_exhaustion_enforced = (exhaust_st == CBF_PQC_ERR_KEYS_EXHAUSTED);

    /* 4. Verify all 16 leaves across BENCH_EPOCHS (256 verifications) for latency stats */
    uint64_t verify_ns[BENCH_SAMPLES];
    uint64_t verify_cyc[BENCH_SAMPLES];
    uint32_t valid_leaves_verified = 0u;

    for (uint32_t ep = 0u; ep < BENCH_EPOCHS; ++ep) {
        cbf_pqc_verifier_ctx_t vctx;
        cbf_pqc_verifier_init(&vctx, &pubkey);
        for (uint32_t q = 0u; q < CBF_PQC_MAX_LEAVES; ++q) {
            uint64_t c0 = cbf_rdcycle();
            uint64_t t0 = monotonic_ns();
            st = cbf_pqc_verify_warrant(&vctx, &warrants[q], valid_now_ns);
            uint64_t t1 = monotonic_ns();
            uint64_t c1 = cbf_rdcycle();
            if (st != CBF_PQC_OK) {
                fprintf(stderr, "FATAL: valid leaf %u rejected (%s)\n", q, cbf_pqc_status_str(st));
                return 1;
            }
            uint32_t idx = ep * CBF_PQC_MAX_LEAVES + q;
            verify_ns[idx]  = t1 - t0;
            verify_cyc[idx] = (c1 >= c0) ? (c1 - c0) : 0ULL;
            if (ep == 0u) {
                valid_leaves_verified++;
            }
        }
    }

    qsort(verify_ns, BENCH_SAMPLES, sizeof(uint64_t), cmp_u64);
    qsort(verify_cyc, BENCH_SAMPLES, sizeof(uint64_t), cmp_u64);

    double verify_p50_us = (double)percentile_u64(verify_ns, BENCH_SAMPLES, 50.0) / 1e3;
    double verify_p95_us = (double)percentile_u64(verify_ns, BENCH_SAMPLES, 95.0) / 1e3;
    double verify_p99_us = (double)percentile_u64(verify_ns, BENCH_SAMPLES, 99.0) / 1e3;
    double verify_max_us = (double)verify_ns[BENCH_SAMPLES - 1u] / 1e3;

    uint64_t cyc_p50 = percentile_u64(verify_cyc, BENCH_SAMPLES, 50.0);
    uint64_t cyc_p95 = percentile_u64(verify_cyc, BENCH_SAMPLES, 95.0);
    uint64_t cyc_p99 = percentile_u64(verify_cyc, BENCH_SAMPLES, 99.0);
    uint64_t cyc_max = verify_cyc[BENCH_SAMPLES - 1u];

    /* 5. Exhaustive Forgery & Replay Rejection Suite (640 attacks) */
    uint32_t total_attacks       = 0u;
    uint32_t total_rejected      = 0u;
    uint32_t accepted_forgeries  = 0u;
    int      state_untouched_ok  = 1;

    uint32_t cat_payload_attacks  = 0u, cat_payload_rejected  = 0u;
    uint32_t cat_wots_attacks     = 0u, cat_wots_rejected     = 0u;
    uint32_t cat_auth_attacks     = 0u, cat_auth_rejected     = 0u;
    uint32_t cat_randc_attacks    = 0u, cat_randc_rejected    = 0u;
    uint32_t cat_rootpk_attacks   = 0u, cat_rootpk_rejected   = 0u;
    uint32_t cat_leafidx_attacks  = 0u, cat_leafidx_rejected  = 0u;
    uint32_t cat_replay_attacks   = 0u, cat_replay_rejected   = 0u;
    uint32_t cat_meta_attacks     = 0u, cat_meta_rejected     = 0u;

    uint64_t atk_t0 = monotonic_ns();

    /* Cat 1: 128 single-bit flips across every byte of the 128-byte warrant payload */
    for (size_t byte_i = 0u; byte_i < sizeof(shield_warrant_128b_t); ++byte_i) {
        cbf_pqc_verifier_ctx_t vctx;
        cbf_pqc_verifier_init(&vctx, &pubkey);
        uint32_t leaf = (uint32_t)(byte_i % CBF_PQC_MAX_LEAVES);
        cbf_pqc_warrant_t forged = warrants[leaf];
        uint8_t *raw = (uint8_t *)&forged.warrant;
        raw[byte_i] ^= (uint8_t)(1u << (byte_i & 7u));

        st = cbf_pqc_verify_warrant(&vctx, &forged, valid_now_ns);
        total_attacks++;
        cat_payload_attacks++;
        if (st != CBF_PQC_OK) {
            total_rejected++;
            cat_payload_rejected++;
            if (vctx.last_used_leaf_idx != -1) state_untouched_ok = 0;
        } else {
            accepted_forgeries++;
        }
    }

    /* Cat 2: 268 single-bit flips across all 67 WOTS+ chains (4 per chain: 64 msg + 3 csum) */
    for (uint32_t chain_i = 0u; chain_i < CBF_PQC_TOTAL_CHAINS; ++chain_i) {
        for (uint32_t probe = 0u; probe < 4u; ++probe) {
            cbf_pqc_verifier_ctx_t vctx;
            cbf_pqc_verifier_init(&vctx, &pubkey);
            uint32_t leaf = (chain_i + probe) % CBF_PQC_MAX_LEAVES;
            cbf_pqc_warrant_t forged = warrants[leaf];
            uint32_t byte_off = (probe * 8u + (chain_i & 7u)) % CBF_PQC_HASH_LEN;
            forged.sig.wots_sig[chain_i][byte_off] ^= (uint8_t)(1u << ((chain_i + probe) & 7u));

            st = cbf_pqc_verify_warrant(&vctx, &forged, valid_now_ns);
            total_attacks++;
            cat_wots_attacks++;
            if (st != CBF_PQC_OK) {
                total_rejected++;
                cat_wots_rejected++;
                if (vctx.last_used_leaf_idx != -1) state_untouched_ok = 0;
            } else {
                accepted_forgeries++;
            }
        }
    }

    /* Cat 3: 128 single-bit flips across every byte of the H=4 Merkle auth path (4 * 32 B) */
    for (uint32_t lvl = 0u; lvl < CBF_PQC_TREE_HEIGHT; ++lvl) {
        for (uint32_t byte_i = 0u; byte_i < CBF_PQC_HASH_LEN; ++byte_i) {
            cbf_pqc_verifier_ctx_t vctx;
            cbf_pqc_verifier_init(&vctx, &pubkey);
            uint32_t leaf = (lvl * 4u + byte_i) % CBF_PQC_MAX_LEAVES;
            cbf_pqc_warrant_t forged = warrants[leaf];
            forged.sig.auth_path[lvl][byte_i] ^= (uint8_t)(1u << (byte_i & 7u));

            st = cbf_pqc_verify_warrant(&vctx, &forged, valid_now_ns);
            total_attacks++;
            cat_auth_attacks++;
            if (st != CBF_PQC_OK) {
                total_rejected++;
                cat_auth_rejected++;
                if (vctx.last_used_leaf_idx != -1) state_untouched_ok = 0;
            } else {
                accepted_forgeries++;
            }
        }
    }

    /* Cat 4: 32 single-bit flips across every byte of rand_c[32] */
    for (uint32_t byte_i = 0u; byte_i < CBF_PQC_HASH_LEN; ++byte_i) {
        cbf_pqc_verifier_ctx_t vctx;
        cbf_pqc_verifier_init(&vctx, &pubkey);
        uint32_t leaf = byte_i % CBF_PQC_MAX_LEAVES;
        cbf_pqc_warrant_t forged = warrants[leaf];
        forged.sig.rand_c[byte_i] ^= (uint8_t)(1u << (byte_i & 7u));

        st = cbf_pqc_verify_warrant(&vctx, &forged, valid_now_ns);
        total_attacks++;
        cat_randc_attacks++;
        if (st != CBF_PQC_OK) {
            total_rejected++;
            cat_randc_rejected++;
            if (vctx.last_used_leaf_idx != -1) state_untouched_ok = 0;
        } else {
            accepted_forgeries++;
        }
    }

    /* Cat 5: 32 single-bit flips across every byte of the robot's 32-byte Merkle root key */
    for (uint32_t byte_i = 0u; byte_i < CBF_PQC_HASH_LEN; ++byte_i) {
        cbf_pqc_pubkey_t bad_pk = pubkey;
        bad_pk.root_pk[byte_i] ^= (uint8_t)(1u << (byte_i & 7u));
        cbf_pqc_verifier_ctx_t vctx;
        cbf_pqc_verifier_init(&vctx, &bad_pk);

        st = cbf_pqc_verify_warrant(&vctx, &warrants[byte_i % CBF_PQC_MAX_LEAVES], valid_now_ns);
        total_attacks++;
        cat_rootpk_attacks++;
        if (st != CBF_PQC_OK) {
            total_rejected++;
            cat_rootpk_rejected++;
            if (vctx.last_used_leaf_idx != -1) state_untouched_ok = 0;
        } else {
            accepted_forgeries++;
        }
    }

    /* Cat 6: 32 leaf_idx forgery, out-of-range leaf_idx, and non-zero reserved field attacks */
    /* 6a: 16 cross-leaf index substitutions */
    for (uint32_t q = 0u; q < CBF_PQC_MAX_LEAVES; ++q) {
        cbf_pqc_verifier_ctx_t vctx;
        cbf_pqc_verifier_init(&vctx, &pubkey);
        cbf_pqc_warrant_t forged = warrants[q];
        forged.sig.leaf_idx = (q + 1u) % CBF_PQC_MAX_LEAVES;

        st = cbf_pqc_verify_warrant(&vctx, &forged, valid_now_ns);
        total_attacks++;
        cat_leafidx_attacks++;
        if (st != CBF_PQC_OK) {
            total_rejected++;
            cat_leafidx_rejected++;
            if (vctx.last_used_leaf_idx != -1) state_untouched_ok = 0;
        } else {
            accepted_forgeries++;
        }
    }
    /* 6b: 8 out-of-range leaf indices (>= 16) */
    {
        static const uint32_t bad_indices[8] = {
            16u, 17u, 31u, 32u, 64u, 255u, 0x7FFFFFFFu, 0xFFFFFFFFu
        };
        for (uint32_t k = 0u; k < 8u; ++k) {
            cbf_pqc_verifier_ctx_t vctx;
            cbf_pqc_verifier_init(&vctx, &pubkey);
            cbf_pqc_warrant_t forged = warrants[0];
            forged.sig.leaf_idx = bad_indices[k];

            st = cbf_pqc_verify_warrant(&vctx, &forged, valid_now_ns);
            total_attacks++;
            cat_leafidx_attacks++;
            if (st == CBF_PQC_ERR_LEAF_OUT_OF_RANGE) {
                total_rejected++;
                cat_leafidx_rejected++;
                if (vctx.last_used_leaf_idx != -1) state_untouched_ok = 0;
            } else {
                accepted_forgeries++;
            }
        }
    }
    /* 6c: 8 non-zero reserved field injections */
    for (uint32_t k = 0u; k < 8u; ++k) {
        cbf_pqc_verifier_ctx_t vctx;
        cbf_pqc_verifier_init(&vctx, &pubkey);
        cbf_pqc_warrant_t forged = warrants[k];
        forged.sig.reserved = (1u << (k * 4u));

        st = cbf_pqc_verify_warrant(&vctx, &forged, valid_now_ns);
        total_attacks++;
        cat_leafidx_attacks++;
        if (st == CBF_PQC_ERR_RESERVED_NONZERO) {
            total_rejected++;
            cat_leafidx_rejected++;
            if (vctx.last_used_leaf_idx != -1) state_untouched_ok = 0;
        } else {
            accepted_forgeries++;
        }
    }

    /* Cat 7: 16 strict monotonic replay attacks (exact replay + out-of-order rollback) */
    {
        cbf_pqc_verifier_ctx_t vctx;
        cbf_pqc_verifier_init(&vctx, &pubkey);
        for (uint32_t q = 0u; q < CBF_PQC_MAX_LEAVES; ++q) {
            /* First accept leaf q legitimately */
            cbf_pqc_status_t ok_st = cbf_pqc_verify_warrant(&vctx, &warrants[q], valid_now_ns);
            if (ok_st != CBF_PQC_OK) {
                fprintf(stderr, "FATAL: replay setup failed on leaf %u\n", q);
                return 1;
            }
            /* Immediately replay leaf q (or an earlier leaf q/2) -> must reject with LEAF_REPLAY */
            uint32_t replay_q = (q & 1u) ? (q / 2u) : q;
            st = cbf_pqc_verify_warrant(&vctx, &warrants[replay_q], valid_now_ns);
            total_attacks++;
            cat_replay_attacks++;
            if (st == CBF_PQC_ERR_LEAF_REPLAY && vctx.last_used_leaf_idx == (int32_t)q) {
                total_rejected++;
                cat_replay_rejected++;
            } else {
                accepted_forgeries++;
            }
        }
    }

    /* Cat 8: 4 metadata / expiry / key_id mismatch attacks */
    {
        /* 8a: Expired warrant */
        cbf_pqc_verifier_ctx_t vctx;
        cbf_pqc_verifier_init(&vctx, &pubkey);
        st = cbf_pqc_verify_warrant(&vctx, &warrants[0], warrants[0].warrant.expires_ns + 1ULL);
        total_attacks++;
        cat_meta_attacks++;
        if (st == CBF_PQC_ERR_WARRANT_EXPIRED) { total_rejected++; cat_meta_rejected++; }
        else { accepted_forgeries++; }

        /* 8b: Pre-issued (future) warrant */
        cbf_pqc_verifier_init(&vctx, &pubkey);
        st = cbf_pqc_verify_warrant(&vctx, &warrants[0], warrants[0].warrant.issued_ns - 1ULL);
        total_attacks++;
        cat_meta_attacks++;
        if (st == CBF_PQC_ERR_WARRANT_EXPIRED) { total_rejected++; cat_meta_rejected++; }
        else { accepted_forgeries++; }

        /* 8c: Wrong LMS key_id I */
        cbf_pqc_pubkey_t bad_id_pk = pubkey;
        bad_id_pk.key_id[0] ^= 0x01u;
        cbf_pqc_verifier_init(&vctx, &bad_id_pk);
        st = cbf_pqc_verify_warrant(&vctx, &warrants[0], valid_now_ns);
        total_attacks++;
        cat_meta_attacks++;
        if (st == CBF_PQC_ERR_BAD_SIGNATURE) { total_rejected++; cat_meta_rejected++; }
        else { accepted_forgeries++; }

        /* 8d: Cross-warrant signature transplant (warrant[1] with sig[0]) */
        cbf_pqc_verifier_init(&vctx, &pubkey);
        cbf_pqc_warrant_t transplanted = warrants[1];
        transplanted.sig = warrants[0].sig;
        st = cbf_pqc_verify_warrant(&vctx, &transplanted, valid_now_ns);
        total_attacks++;
        cat_meta_attacks++;
        if (st == CBF_PQC_ERR_BAD_SIGNATURE) { total_rejected++; cat_meta_rejected++; }
        else { accepted_forgeries++; }
    }

    uint64_t atk_t1 = monotonic_ns();
    double attack_suite_ms = (double)(atk_t1 - atk_t0) / 1e6;
    double rejection_rate_pct = (total_attacks > 0u)
        ? (100.0 * (double)total_rejected / (double)total_attacks)
        : 0.0;

    int all_passed = (kat_ok == 1) &&
                     (valid_leaves_verified == CBF_PQC_MAX_LEAVES) &&
                     (key_exhaustion_enforced == 1) &&
                     (accepted_forgeries == 0u) &&
                     (total_rejected == total_attacks) &&
                     (state_untouched_ok == 1);

    /* Detect platform string */
    char platform_str[128];
#ifdef __QNX__
    {
        struct utsname u;
        if (uname(&u) == 0) {
            snprintf(platform_str, sizeof(platform_str), "%.40s %.40s %.40s", u.sysname, u.release, u.machine);
        } else {
            snprintf(platform_str, sizeof(platform_str), "QNX 8.0.0 %s", detect_arch());
        }
    }
#else
    snprintf(platform_str, sizeof(platform_str), "Host %s", detect_arch());
#endif

    printf("QNX-Shield PQC LMS-SHA256/WOTS+ Verifier Benchmark\n");
    printf("  Platform            : %s (%s)\n", platform_str, detect_arch());
    printf("  Scheme              : NIST SP 800-208 / RFC 8554 LMS-SHA256 + WOTS+ (w=16, p=67, H=4)\n");
    printf("  Merkle Root PK      : %s\n", root_hex);
    printf("  SHA-256 KATs        : %s\n", kat_ok ? "PASS" : "FAIL");
    printf("  Keygen (16 leaves)  : %.3f ms\n", keygen_ms);
    printf("  Sign avg            : %.3f us\n", sign_avg_us);
    printf("  Verify (n=%u)       : p50=%.3f us, p95=%.3f us, p99=%.3f us, max=%.3f us\n",
           BENCH_SAMPLES, verify_p50_us, verify_p95_us, verify_p99_us, verify_max_us);
    printf("  Verify rdcycle      : p50=%" PRIu64 ", p95=%" PRIu64 ", p99=%" PRIu64 ", max=%" PRIu64 " (%s)\n",
           cyc_p50, cyc_p95, cyc_p99, cyc_max, detect_rdcycle_source());
    printf("  Valid leaves        : %u/%u (17th exhausted=%s)\n",
           valid_leaves_verified, CBF_PQC_MAX_LEAVES, key_exhaustion_enforced ? "PASS" : "FAIL");
    printf("  Forgery/Replay Suite: %u/%u rejected (%.2f%%, accepted_forgeries=%u) in %.2f ms\n",
           total_rejected, total_attacks, rejection_rate_pct, accepted_forgeries, attack_suite_ms);
    printf("  Overall Verdict     : %s\n", all_passed ? "PASS" : "FAIL");

    if (json_path) {
        FILE *fp = fopen(json_path, "w");
        if (!fp) {
            perror("fopen --json");
            return 1;
        }
        fprintf(fp, "{\n");
        fprintf(fp, "  \"schema_version\": \"1.0\",\n");
        fprintf(fp, "  \"component\": \"qnx_shield_pqc_lms_wots_warrant_verifier\",\n");
        fprintf(fp, "  \"standard\": \"NIST SP 800-208 / RFC 8554 LMS-SHA256 / WOTS+ (w=16, n=32B, p=67, H=4)\",\n");
        fprintf(fp, "  \"platform\": \"%s\",\n", platform_str);
        fprintf(fp, "  \"arch\": \"%s\",\n", detect_arch());
        fprintf(fp, "  \"rdcycle_source\": \"%s\",\n", detect_rdcycle_source());
        fprintf(fp, "  \"rdcycle_freq_hz\": %" PRIu64 ",\n", cbf_rdcycle_freq_hz());
        fprintf(fp, "  \"all_invariants_passed\": %s,\n", all_passed ? "true" : "false");
        fprintf(fp, "  \"sha256_fips180_4_kat_passed\": %s,\n", kat_ok ? "true" : "false");
        fprintf(fp, "  \"parameters\": {\n");
        fprintf(fp, "    \"hash_primitive\": \"FIPS 180-4 SHA-256\",\n");
        fprintf(fp, "    \"hash_bytes\": %u,\n", CBF_PQC_HASH_LEN);
        fprintf(fp, "    \"winternitz_base_w\": %u,\n", CBF_PQC_W_BASE);
        fprintf(fp, "    \"winternitz_bits\": %u,\n", CBF_PQC_W_BITS);
        fprintf(fp, "    \"message_chains\": %u,\n", CBF_PQC_MSG_CHAINS);
        fprintf(fp, "    \"checksum_chains\": %u,\n", CBF_PQC_CSUM_CHAINS);
        fprintf(fp, "    \"total_wots_chains\": %u,\n", CBF_PQC_TOTAL_CHAINS);
        fprintf(fp, "    \"merkle_height\": %u,\n", CBF_PQC_TREE_HEIGHT);
        fprintf(fp, "    \"max_leaves\": %u,\n", CBF_PQC_MAX_LEAVES);
        fprintf(fp, "    \"signature_bytes\": %zu,\n", sizeof(cbf_pqc_sig_t));
        fprintf(fp, "    \"pqc_warrant_bytes\": %zu,\n", sizeof(cbf_pqc_warrant_t));
        fprintf(fp, "    \"robot_pubkey_bytes\": %zu,\n", sizeof(cbf_pqc_pubkey_t));
        fprintf(fp, "    \"robot_private_key_bytes\": 0,\n");
        fprintf(fp, "    \"merkle_root_pubkey_sha256\": \"%s\"\n", root_hex);
        fprintf(fp, "  },\n");
        fprintf(fp, "  \"lifecycle_proof\": {\n");
        fprintf(fp, "    \"keygen_ms\": %.3f,\n", keygen_ms);
        fprintf(fp, "    \"sign_avg_us\": %.3f,\n", sign_avg_us);
        fprintf(fp, "    \"valid_leaves_verified\": %u,\n", valid_leaves_verified);
        fprintf(fp, "    \"valid_leaves_total\": %u,\n", CBF_PQC_MAX_LEAVES);
        fprintf(fp, "    \"key_exhaustion_17th_leaf_rejected\": %s,\n", key_exhaustion_enforced ? "true" : "false");
        fprintf(fp, "    \"rejected_attack_leaves_state_untouched\": %s\n", state_untouched_ok ? "true" : "false");
        fprintf(fp, "  },\n");
        fprintf(fp, "  \"verify_latency\": {\n");
        fprintf(fp, "    \"samples\": %u,\n", BENCH_SAMPLES);
        fprintf(fp, "    \"us\": {\n");
        fprintf(fp, "      \"p50\": %.3f,\n", verify_p50_us);
        fprintf(fp, "      \"p95\": %.3f,\n", verify_p95_us);
        fprintf(fp, "      \"p99\": %.3f,\n", verify_p99_us);
        fprintf(fp, "      \"max\": %.3f\n", verify_max_us);
        fprintf(fp, "    },\n");
        fprintf(fp, "    \"rdcycle_ticks\": {\n");
        fprintf(fp, "      \"p50\": %" PRIu64 ",\n", cyc_p50);
        fprintf(fp, "      \"p95\": %" PRIu64 ",\n", cyc_p95);
        fprintf(fp, "      \"p99\": %" PRIu64 ",\n", cyc_p99);
        fprintf(fp, "      \"max\": %" PRIu64 "\n", cyc_max);
        fprintf(fp, "    }\n");
        fprintf(fp, "  },\n");
        fprintf(fp, "  \"forgery_and_replay_suite\": {\n");
        fprintf(fp, "    \"total_attacks\": %u,\n", total_attacks);
        fprintf(fp, "    \"total_rejected\": %u,\n", total_rejected);
        fprintf(fp, "    \"accepted_forgeries\": %u,\n", accepted_forgeries);
        fprintf(fp, "    \"rejection_rate_pct\": %.2f,\n", rejection_rate_pct);
        fprintf(fp, "    \"suite_wall_ms\": %.3f,\n", attack_suite_ms);
        fprintf(fp, "    \"categories\": {\n");
        fprintf(fp, "      \"warrant_payload_bitflips\": {\"attacks\": %u, \"rejected\": %u},\n", cat_payload_attacks, cat_payload_rejected);
        fprintf(fp, "      \"wots_chain_bitflips\": {\"attacks\": %u, \"rejected\": %u},\n", cat_wots_attacks, cat_wots_rejected);
        fprintf(fp, "      \"merkle_auth_path_bitflips\": {\"attacks\": %u, \"rejected\": %u},\n", cat_auth_attacks, cat_auth_rejected);
        fprintf(fp, "      \"randomizer_c_bitflips\": {\"attacks\": %u, \"rejected\": %u},\n", cat_randc_attacks, cat_randc_rejected);
        fprintf(fp, "      \"merkle_root_pk_bitflips\": {\"attacks\": %u, \"rejected\": %u},\n", cat_rootpk_attacks, cat_rootpk_rejected);
        fprintf(fp, "      \"leaf_idx_and_reserved_tamper\": {\"attacks\": %u, \"rejected\": %u},\n", cat_leafidx_attacks, cat_leafidx_rejected);
        fprintf(fp, "      \"monotonic_leaf_replay\": {\"attacks\": %u, \"rejected\": %u},\n", cat_replay_attacks, cat_replay_rejected);
        fprintf(fp, "      \"metadata_expiry_and_transplant\": {\"attacks\": %u, \"rejected\": %u}\n", cat_meta_attacks, cat_meta_rejected);
        fprintf(fp, "    }\n");
        fprintf(fp, "  }\n");
        fprintf(fp, "}\n");
        fclose(fp);
    }

    return all_passed ? 0 : 1;
}
