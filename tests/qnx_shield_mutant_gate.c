/*
 * qnx_shield_mutant_gate.c — ISO 26262 ASIL D / DO-178C Mutation-Testing Anti-Vacuity Harness
 *
 * Exercises 16 safety-critical invariants across cbf_qp_core.c and cbf_blackbox.c.
 * Every check must PASS on the unmutated baseline build and FAIL (exit non-zero or
 * trigger AddressSanitizer/UndefinedBehaviorSanitizer) when its corresponding
 * adversarial fault mutation (M01..M16) is injected.
 */
#include "cbf_qp_core.h"
#include "cbf_blackbox.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, tag, msg)                                                     \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "[FAIL] %s: %s (line %d)\n", (tag), (msg), __LINE__); \
            g_failures++;                                                         \
            return;                                                               \
        }                                                                         \
    } while (0)

static shield_warrant_128b_t make_valid_warrant(
    uint64_t key_lo,
    uint64_t key_hi,
    uint64_t nonce,
    uint64_t expires_ns,
    double max_speed,
    double max_accel,
    double margin,
    double gamma
) {
    shield_warrant_128b_t w;
    memset(&w, 0, sizeof(w));
    w.requested_mode  = (uint16_t)SHIELD_MODE_HUMAN_COLLAB;
    w.issuer_pid      = 42u;
    w.issued_ns       = 1000ULL;
    w.expires_ns      = expires_ns;
    w.nonce           = nonce;
    w.max_speed_mps   = max_speed;
    w.max_accel_mps2  = max_accel;
    w.safety_margin_m = margin;
    w.cbf_gamma       = gamma;
    memcpy(w.policy_label, "ASIL_D_VERIFY", 13);
    cbf_warrant_sign(&w, key_lo, key_hi);
    return w;
}

/* T01: Dykstra halfspace projection direction & closed-loop obstacle avoidance (kills M01) */
static void test_t01_dykstra_projection(void) {
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, 0x1122334455667788ULL, 0x99aabbccddeeff00ULL);

    /* Stationary robot inside safety margin (d = -0.15 m, v = 0):
     * HOCBF halfspace requires -ax >= -k2 * (-0.15) = +0.75 -> ax_safe <= -0.75.
     * Because v == 0, velocity-damping fallback cannot mask an inverted Dykstra projection. */
    shield_filter_io_t io_stat;
    memset(&io_stat, 0, sizeof(io_stat));
    io_stat.state.x            = 0.0;
    io_stat.state.y            = 0.0;
    io_stat.state.vx           = 0.0;
    io_stat.state.vy           = 0.0;
    io_stat.cmd.ax             = 2.0;
    io_stat.cmd.ay             = 0.0;
    io_stat.cmd.timestamp_ns   = 500000ULL;
    io_stat.cmd.seq            = 1u;
    io_stat.n_obstacles        = 1u;
    io_stat.obstacles[0].x     = 0.70;
    io_stat.obstacles[0].y     = 0.0;
    io_stat.obstacles[0].radius = 0.25;

    shield_cmd_reply_t rep_stat;
    cbf_shield_filter(&ctx, &io_stat, 501000ULL, &rep_stat);
    CHECK(isfinite(rep_stat.ax_safe) && isfinite(rep_stat.ay_safe), "T01", "non-finite stationary output");
    CHECK(rep_stat.ax_safe <= -0.70, "T01", "Dykstra halfspace projection pushed in wrong direction");

    shield_filter_io_t io;
    memset(&io, 0, sizeof(io));
    io.state.x            = 0.0;
    io.state.y            = 0.0;
    io.state.vx           = 1.2;
    io.state.vy           = 0.0;
    io.cmd.ax             = 5.0; /* adversarial push into obstacle */
    io.cmd.ay             = 0.0;
    io.cmd.timestamp_ns   = 1000000ULL;
    io.cmd.seq            = 2u;
    io.n_obstacles        = 1u;
    io.obstacles[0].x     = 1.1;
    io.obstacles[0].y     = 0.0;
    io.obstacles[0].radius = 0.25;

    shield_cmd_reply_t rep;
    cbf_shield_filter(&ctx, &io, 1001000ULL, &rep);

    CHECK(isfinite(rep.ax_safe) && isfinite(rep.ay_safe), "T01", "non-finite safe output");
    CHECK(rep.clamped == 1u, "T01", "adversarial command toward obstacle must be clamped");
    CHECK(rep.ax_safe < -1.0, "T01", "Dykstra projection must brake away from obstacle");

    /* Closed-loop 150-step forward integration (dt = 0.01 s) must maintain physical clearance */
    double x = 0.0, vx = 1.2;
    const double dt = 0.01;
    const double min_phys_dist = io.obstacles[0].radius + ctx.robot_radius;
    for (int step = 0; step < 150; ++step) {
        io.state.x          = x;
        io.state.vx         = vx;
        io.cmd.timestamp_ns = 1000000ULL + (uint64_t)(step + 3) * 10000000ULL;
        io.cmd.seq          = (uint32_t)(step + 3);
        cbf_shield_filter(&ctx, &io, io.cmd.timestamp_ns + 50000ULL, &rep);
        vx += rep.ax_safe * dt;
        x  += vx * dt;
        double clear = fabs(io.obstacles[0].x - x) - min_phys_dist;
        CHECK(clear > 0.0, "T01", "closed-loop robot penetrated obstacle boundary");
    }
}

/* T02: Directional kinetic-energy braking authority a_brake (kills M02) */
static void test_t02_directional_ke_braking(void) {
    const uint64_t klo = 0x1020304050607080ULL;
    const uint64_t khi = 0x8070605040302010ULL;
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, klo, khi);

    /* Configure mild HOCBF gains so directional-KE halfspace is strictly active and unsaturated */
    shield_warrant_128b_t w = make_valid_warrant(klo, khi, 1ULL, 0ULL, 3.0, 6.0, 0.20, 0.6);
    CHECK(cbf_warrant_apply(&ctx, &w, 5000ULL) == 0, "T02", "valid setup warrant rejected");

    shield_filter_io_t io;
    memset(&io, 0, sizeof(io));
    /* Obstacle at x = 1.25, radius = 0.25 -> safe_r = 0.25 + 0.25 + 0.20 = 0.70, d = 0.55 */
    io.state.x            = 0.0;
    io.state.y            = 0.0;
    io.state.vx           = 2.0;
    io.state.vy           = 0.0;
    io.cmd.ax             = 4.0;
    io.cmd.ay             = 0.0;
    io.cmd.timestamp_ns   = 1000000ULL;
    io.n_obstacles        = 1u;
    io.obstacles[0].x     = 1.25;
    io.obstacles[0].y     = 0.0;
    io.obstacles[0].radius = 0.25;

    shield_cmd_reply_t rep;
    cbf_shield_filter(&ctx, &io, 1001000ULL, &rep);

    /* Baseline a_brake = 0.85*6.0 = 5.1 -> rhs_ke ~= 3.084 -> ax_safe <= -2.90 */
    CHECK(rep.ax_safe <= -2.90, "T02", "directional-KE braking authority weakened below threshold");
}

/* T03: Speed-ceiling halfspace barrier (kills M03) */
static void test_t03_speed_ceiling(void) {
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, 1ULL, 2ULL);

    shield_filter_io_t io;
    memset(&io, 0, sizeof(io));
    io.state.x          = 0.0;
    io.state.y          = 0.0;
    io.state.vx         = 2.0; /* exceeds default max_speed_mps = 1.6 */
    io.state.vy         = 0.0;
    io.cmd.ax           = 5.0;
    io.cmd.ay           = 0.0;
    io.cmd.timestamp_ns = 1000000ULL;
    io.n_obstacles      = 0u;

    shield_cmd_reply_t rep;
    cbf_shield_filter(&ctx, &io, 1001000ULL, &rep);

    /* -ax >= -6.0 * (1.6 - 2.0) = +2.4 => ax_safe <= -2.4 */
    CHECK(rep.ax_safe <= -2.35, "T03", "speed-ceiling halfspace did not decelerate overspeed robot");
}

/* T04: Euclidean actuator ball clip ||u||_2 <= a_max (kills M04) */
static void test_t04_actuator_ball_clip(void) {
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, 1ULL, 2ULL);

    shield_filter_io_t io;
    memset(&io, 0, sizeof(io));
    io.cmd.ax           = 20.0;
    io.cmd.ay           = 20.0;
    io.cmd.timestamp_ns = 1000000ULL;

    shield_cmd_reply_t rep;
    cbf_shield_filter(&ctx, &io, 1001000ULL, &rep);

    double norm = hypot(rep.ax_safe, rep.ay_safe);
    CHECK(norm <= ctx.max_accel_mps2 + 1e-6, "T04", "actuator L2 ball bound exceeded");
    CHECK(norm >= ctx.max_accel_mps2 - 1e-3, "T04", "saturated command should lie on ball boundary");
}

/* T05: 128-byte warrant reserved[8] strict zero-tail check (kills M05) */
static void test_t05_warrant_reserved_zero(void) {
    const uint64_t klo = 0xaaaa1111bbbb2222ULL;
    const uint64_t khi = 0xcccc3333dddd4444ULL;
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, klo, khi);

    shield_warrant_128b_t w = make_valid_warrant(klo, khi, 1ULL, 10000ULL, 1.5, 6.0, 0.35, 2.0);
    w.reserved[7] = 0x01u;
    int rc = cbf_warrant_apply(&ctx, &w, 2000ULL);
    CHECK(rc == -8, "T05", "non-zero reserved[8] tail was not rejected with -8");
}

/* T06: 128-byte warrant MAC authentication (kills M06) */
static void test_t06_warrant_mac(void) {
    const uint64_t klo = 0xdeadbeefcafebabeULL;
    const uint64_t khi = 0x0123456789abcdefULL;
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, klo, khi);

    shield_warrant_128b_t w = make_valid_warrant(klo, khi, 1ULL, 10000ULL, 1.5, 6.0, 0.35, 2.0);
    w.mac_lo ^= 0x0000000000000001ULL;
    int rc = cbf_warrant_apply(&ctx, &w, 2000ULL);
    CHECK(rc == -6, "T06", "corrupted warrant MAC was not rejected with -6");
}

/* T07: Warrant anti-replay nonce monotonicity (kills M07) */
static void test_t07_warrant_nonce_monotonic(void) {
    const uint64_t klo = 0x1111222233334444ULL;
    const uint64_t khi = 0x5555666677778888ULL;
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, klo, khi);

    shield_warrant_128b_t w = make_valid_warrant(klo, khi, 10ULL, 10000ULL, 1.5, 6.0, 0.35, 2.0);
    CHECK(cbf_warrant_apply(&ctx, &w, 2000ULL) == 0, "T07", "initial valid warrant failed");

    int replay_rc = cbf_warrant_apply(&ctx, &w, 2500ULL);
    CHECK(replay_rc == -4, "T07", "replayed warrant nonce was not rejected with -4");

    shield_warrant_128b_t w_old = make_valid_warrant(klo, khi, 9ULL, 10000ULL, 1.5, 6.0, 0.35, 2.0);
    int old_rc = cbf_warrant_apply(&ctx, &w_old, 2600ULL);
    CHECK(old_rc == -4, "T07", "regressed warrant nonce was not rejected with -4");
}

/* T08: Warrant expiry timestamp enforcement (kills M08) */
static void test_t08_warrant_expiry(void) {
    const uint64_t klo = 0xabcdef0123456789ULL;
    const uint64_t khi = 0x9876543210fedcbaULL;
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, klo, khi);

    shield_warrant_128b_t w = make_valid_warrant(klo, khi, 1ULL, 5000ULL, 1.5, 6.0, 0.35, 2.0);
    int rc = cbf_warrant_apply(&ctx, &w, 5001ULL);
    CHECK(rc == -5, "T08", "expired warrant was not rejected with -5");
}

/* T09: Non-finite robot state NaN fail-closed guard (kills M09) */
static void test_t09_nan_state_guard(void) {
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, 1ULL, 2ULL);

    shield_filter_io_t io;
    memset(&io, 0, sizeof(io));
    io.state.x          = NAN;
    io.state.y          = 0.0;
    io.state.vx         = 0.5;
    io.state.vy         = 0.0;
    io.cmd.ax           = 2.0;
    io.cmd.ay           = 0.0;
    io.cmd.timestamp_ns = 1000000ULL;

    shield_cmd_reply_t rep;
    cbf_shield_filter(&ctx, &io, 1001000ULL, &rep);

    CHECK(rep.watchdog_active == 1u, "T09", "NaN state did not trip fail-closed watchdog");
    CHECK(rep.clamped == 1u, "T09", "NaN state did not mark reply clamped");
    CHECK(isfinite(rep.ax_safe) && rep.ax_safe == 0.0, "T09", "NaN state ax_safe must be 0.0");
    CHECK(isfinite(rep.ay_safe) && rep.ay_safe == 0.0, "T09", "NaN state ay_safe must be 0.0");
}

/* T10: Monotonic clock rollback watchdog detection (kills M10) */
static void test_t10_clock_rollback_watchdog(void) {
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, 1ULL, 2ULL);

    shield_filter_io_t io;
    memset(&io, 0, sizeof(io));
    io.state.vx         = 1.0;
    io.cmd.ax           = 1.0;
    io.cmd.timestamp_ns = 50000000ULL;

    shield_cmd_reply_t rep;
    cbf_shield_filter(&ctx, &io, 50001000ULL, &rep);
    CHECK(rep.watchdog_active == 0u, "T10", "nominal first frame falsely tripped watchdog");

    /* Roll timestamp backward by 5 ms while staying within 25 ms timeout of now_ns */
    io.cmd.timestamp_ns = 45000000ULL;
    cbf_shield_filter(&ctx, &io, 50002000ULL, &rep);
    CHECK(rep.watchdog_active == 1u, "T10", "clock rollback did not trip watchdog");
    CHECK(rep.ax_safe < -1.0, "T10", "clock rollback watchdog must brake moving robot");
}

/* T11: n_obstacles > SHIELD_MAX_OBSTACLES upper-bound clamp (kills M11) */
static void test_t11_num_obstacles_clamp(void) {
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, 1ULL, 2ULL);

    shield_filter_io_t io;
    memset(&io, 0, sizeof(io));
    io.state.vx            = 1.0;
    io.cmd.ax              = 4.0;
    io.cmd.timestamp_ns    = 1000000ULL;
    io.n_obstacles         = SHIELD_MAX_OBSTACLES + 16u;
    io.obstacles[0].x      = 1.0;
    io.obstacles[0].y      = 0.0;
    io.obstacles[0].radius = 0.25;
    for (int i = 1; i < SHIELD_MAX_OBSTACLES; ++i) {
        io.obstacles[i].x      = 3.0;
        io.obstacles[i].y      = 2.0;
        io.obstacles[i].radius = 0.1;
    }

    shield_cmd_reply_t rep;
    cbf_shield_filter(&ctx, &io, 1001000ULL, &rep);

    CHECK(isfinite(rep.ax_safe) && isfinite(rep.ay_safe), "T11", "clamped obstacle list yielded non-finite output");
    CHECK(rep.ax_safe < -0.5, "T11", "obstacle[0] must still enforce braking when n_obstacles is clamped");
}

/* T12: Constant-time cbf_ct_memeq16 upper-half sensitivity (kills M12) */
static void test_t12_ct_memeq16_upper_half(void) {
    uint8_t a[16], b[16];
    for (int i = 0; i < 16; ++i) {
        a[i] = (uint8_t)(0x10 + i);
        b[i] = a[i];
    }
    CHECK(cbf_ct_memeq16(a, b) == 1, "T12", "identical 16-byte buffers failed equality");
    b[15] ^= 0x01u;
    CHECK(cbf_ct_memeq16(a, b) == 0, "T12", "1-bit diff in high 8 bytes of cbf_ct_memeq16 was ignored");

    /* Also verify through warrant mac_hi forgery */
    const uint64_t klo = 0x123456789abcdef0ULL;
    const uint64_t khi = 0x0fedcba987654321ULL;
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, klo, khi);
    shield_warrant_128b_t w = make_valid_warrant(klo, khi, 1ULL, 10000ULL, 1.5, 6.0, 0.35, 2.0);
    w.mac_hi ^= 0x8000000000000000ULL;
    CHECK(cbf_warrant_apply(&ctx, &w, 2000ULL) == -6, "T12", "mac_hi bit-flip was not rejected");
}

/* T13: Black-box SHA-256 prev_hash chain linkage on append (kills M13) */
static void test_t13_blackbox_prev_hash_linkage(void) {
    cbf_bb_ctx_t bb;
    cbf_bb_init(&bb, 0u, 0);

    cbf_bb_record_t recs[5];
    for (int i = 0; i < 5; ++i) {
        int rc = cbf_bb_append_record(
            &bb, 1000ULL * (uint64_t)(i + 1), CBF_BB_EVT_NORMAL, 0u,
            1.0f, 0.0f, 0.5f, 0.0f, 0.42, (uint64_t)i, &recs[i]
        );
        CHECK(rc == CBF_BB_OK, "T13", "append_record failed");
    }

    CHECK(memcmp(recs[1].prev_hash, recs[0].record_hash, CBF_BB_HASH_SIZE) == 0,
          "T13", "record[1].prev_hash does not match record[0].record_hash");

    cbf_bb_verify_result_t res;
    int vrc = cbf_bb_verify_chain(recs, 5u, &res);
    CHECK(vrc == CBF_BB_OK && res.records_verified == 5u, "T13", "valid chain failed verification");
}

/* T14: Black-box verifier prev_hash splice detection (kills M14) */
static void test_t14_blackbox_verify_prev_hash(void) {
    cbf_bb_ctx_t bb;
    cbf_bb_init(&bb, 0u, 0);

    cbf_bb_record_t recs[5];
    for (int i = 0; i < 5; ++i) {
        CHECK(cbf_bb_append_record(
            &bb, 2000ULL * (uint64_t)(i + 1), CBF_BB_EVT_CLAMP, 1u,
            3.0f, 0.0f, -1.0f, 0.0f, 0.15, (uint64_t)i, &recs[i]
        ) == CBF_BB_OK, "T14", "append_record failed");
    }

    /* Corrupt prev_hash of record 2 AND recompute record 2's self-hash so only prev_hash check catches it */
    recs[2].prev_hash[0] ^= 0xffu;
    cbf_bb_compute_record_hash(&recs[2], recs[2].record_hash);

    cbf_bb_verify_result_t res;
    int vrc = cbf_bb_verify_chain(recs, 5u, &res);
    CHECK(vrc == CBF_BB_ERR_PREV_HASH_MISMATCH, "T14", "spliced prev_hash was not rejected");
    CHECK(res.first_corrupt_index == 2u, "T14", "wrong first_corrupt_index on prev_hash splice");
}

/* T15: Black-box verifier payload bit-flip detection (kills M15) */
static void test_t15_blackbox_verify_record_hash(void) {
    cbf_bb_ctx_t bb;
    cbf_bb_init(&bb, 0u, 0);

    cbf_bb_record_t recs[5];
    for (int i = 0; i < 5; ++i) {
        CHECK(cbf_bb_append_record(
            &bb, 3000ULL * (uint64_t)(i + 1), CBF_BB_EVT_WARRANT_REJECT, 2u,
            0.0f, 0.0f, 0.0f, 0.0f, 0.50, 100ULL + (uint64_t)i, &recs[i]
        ) == CBF_BB_OK, "T15", "append_record failed");
    }

    /* Flip 1 bit in payload without recomputing record_hash */
    recs[3].aux_data ^= 0x01ULL;

    cbf_bb_verify_result_t res;
    int vrc = cbf_bb_verify_chain(recs, 5u, &res);
    CHECK(vrc == CBF_BB_ERR_HASH_MISMATCH, "T15", "payload bit-flip was not rejected");
    CHECK(res.first_corrupt_index == 3u, "T15", "wrong first_corrupt_index on payload tamper");
}

/* T16: Constant-time cbf_bb_ct_memeq32 upper-half sensitivity (kills M16) */
static void test_t16_blackbox_ct_memeq32_tail(void) {
    uint8_t h1[CBF_BB_HASH_SIZE], h2[CBF_BB_HASH_SIZE];
    for (size_t i = 0; i < CBF_BB_HASH_SIZE; ++i) {
        h1[i] = (uint8_t)(i * 7u + 3u);
        h2[i] = h1[i];
    }
    CHECK(cbf_bb_ct_memeq32(h1, h2) == 1, "T16", "identical 32-byte digests failed equality");
    h2[31] ^= 0x01u;
    CHECK(cbf_bb_ct_memeq32(h1, h2) == 0, "T16", "1-bit diff in byte 31 of cbf_bb_ct_memeq32 was ignored");

    cbf_bb_ctx_t bb;
    cbf_bb_init(&bb, 0u, 0);
    cbf_bb_record_t recs[3];
    for (int i = 0; i < 3; ++i) {
        CHECK(cbf_bb_append_record(
            &bb, 4000ULL * (uint64_t)(i + 1), CBF_BB_EVT_NORMAL, 0u,
            0.0f, 0.0f, 0.0f, 0.0f, 1.0, 0ULL, &recs[i]
        ) == CBF_BB_OK, "T16", "append_record failed");
    }
    recs[2].record_hash[31] ^= 0x80u;
    cbf_bb_verify_result_t res;
    int vrc = cbf_bb_verify_chain(recs, 3u, &res);
    CHECK(vrc == CBF_BB_ERR_HASH_MISMATCH, "T16", "tail byte corruption in record_hash was not detected");
}

int main(void) {
    test_t01_dykstra_projection();
    test_t02_directional_ke_braking();
    test_t03_speed_ceiling();
    test_t04_actuator_ball_clip();
    test_t05_warrant_reserved_zero();
    test_t06_warrant_mac();
    test_t07_warrant_nonce_monotonic();
    test_t08_warrant_expiry();
    test_t09_nan_state_guard();
    test_t10_clock_rollback_watchdog();
    test_t11_num_obstacles_clamp();
    test_t12_ct_memeq16_upper_half();
    test_t13_blackbox_prev_hash_linkage();
    test_t14_blackbox_verify_prev_hash();
    test_t15_blackbox_verify_record_hash();
    test_t16_blackbox_ct_memeq32_tail();

    if (g_failures == 0) {
        printf("MUTANT_GATE_PASS: 16/16 invariant checks passed\n");
        return 0;
    }
    fprintf(stderr, "MUTANT_GATE_FAIL: %d invariant check(s) failed\n", g_failures);
    return 1;
}
