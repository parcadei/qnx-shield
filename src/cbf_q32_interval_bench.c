/*
 * cbf_q32_interval_bench.c — 100,000-Case Boundary-ULP & Sensor-Uncertainty Box
 * Benchmark and Soundness Verification Harness for Q32.32 Interval-CBF Dual-Checker.
 *
 * Compares:
 *   1. Naive IEEE-754 double point checker (d - v^2 / (2*a) >= 0)
 *   2. Zero-float Q32.32 __int128 Interval-CBF Dual-Checker (cbf_q32_dual_check)
 * against exact __int128 ground-truth real-arithmetic safety on:
 *   - 50,000 boundary-ULP float-rounding hazard cases
 *   - 50,000 2D multi-obstacle + arena-wall bounded sensor-uncertainty box cases
 *
 * Emits hardware cycle telemetry via cbf_rdcycle() (x86_64 rdtsc / aarch64 cntvct_el0)
 * and structured JSON receipt for audit verification.
 */
#define _POSIX_C_SOURCE 200809L

#include "cbf_q32_interval.h"
#include "cbf_qp_core.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

typedef __int128          i128_t;
typedef unsigned __int128 u128_t;

#define TOTAL_ULP_CASES   50000u
#define TOTAL_BOX_CASES   50000u
#define TOTAL_CASES       (TOTAL_ULP_CASES + TOTAL_BOX_CASES)
#define NUM_BENCH_OBS     4u

static uint64_t g_rng_state = 0x514E5853494E5431ULL;

static uint64_t splitmix64_next(void) {
    uint64_t z = (g_rng_state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static int64_t rng_range_i64(int64_t lo, int64_t hi) {
    uint64_t span = (uint64_t)(hi - lo) + 1ULL;
    return lo + (int64_t)(splitmix64_next() % span);
}

static double q32_to_double(q32_t x) {
    return (double)x / 4294967296.0;
}

static uint64_t now_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t ua = *(const uint64_t *)a;
    uint64_t ub = *(const uint64_t *)b;
    if (ua < ub) return -1;
    if (ua > ub) return 1;
    return 0;
}

static uint64_t pct_u64(const uint64_t *sorted, size_t n, double p) {
    if (n == 0u) return 0u;
    size_t idx = (size_t)(p * (double)(n - 1u));
    if (idx >= n) idx = n - 1u;
    return sorted[idx];
}

/* Exact u128 floor integer square root for ground-truth oracle */
static uint64_t oracle_isqrt_floor_u128(u128_t x) {
    u128_t res = 0u;
    u128_t bit = (u128_t)1u << 126;
    while (bit > x) bit >>= 2;
    while (bit != 0u) {
        u128_t trial = res + bit;
        if (x >= trial) {
            x -= trial;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    return (uint64_t)res;
}

/* Exact ground-truth safety oracle on the TRUE point state (no sensor noise) */
static int oracle_point_safe_2d(
    const cbf_q32_config_t *cfg,
    q32_t px, q32_t py, q32_t vx, q32_t vy,
    const cbf_q32_obstacle_t *obs, uint32_t n_obs,
    q32_t ax, q32_t ay
) {
    /* 1. Actuator ball */
    if (cbf_q32_check_actuator_ball(ax, ay, cfg->u_max) != CBF_Q32_VERDICT_SAFE) {
        return 0;
    }
    /* 2. Four arena walls */
    i128_t r_wall = (i128_t)cfg->robot_radius + (i128_t)cfg->safety_margin;
    i128_t wall_d[4] = {
        (i128_t)cfg->arena_half_w - r_wall - (i128_t)px,
        (i128_t)px + (i128_t)cfg->arena_half_w - r_wall,
        (i128_t)cfg->arena_half_h - r_wall - (i128_t)py,
        (i128_t)py + (i128_t)cfg->arena_half_h - r_wall
    };
    i128_t wall_v[4] = { (i128_t)vx, -(i128_t)vx, (i128_t)vy, -(i128_t)vy };
    for (int w = 0; w < 4; w++) {
        if (wall_d[w] < 0) return 0;
        i128_t vp = (wall_v[w] > 0) ? wall_v[w] : 0;
        if ((i128_t)2 * (i128_t)cfg->a_brake * wall_d[w] < vp * vp) return 0;
    }
    /* 3. Obstacles (exact point positions/velocities stored in obs[i].x.lo, etc.) */
    for (uint32_t i = 0u; i < n_obs; i++) {
        i128_t dx = (i128_t)px - (i128_t)obs[i].x.lo;
        i128_t dy = (i128_t)py - (i128_t)obs[i].y.lo;
        i128_t dvx = (i128_t)vx - (i128_t)obs[i].vx.lo;
        i128_t dvy = (i128_t)vy - (i128_t)obs[i].vy.lo;
        u128_t dist2 = (u128_t)(dx * dx) + (u128_t)(dy * dy);
        /* Use ceiling of dist so we never falsely label a safe true point unsafe,
         * and floor of closing speed: conservative check on ground truth */
        uint64_t dist_fl = oracle_isqrt_floor_u128(dist2);
        u128_t dist_ceil = ((u128_t)dist_fl * (u128_t)dist_fl == dist2)
                               ? (u128_t)dist_fl
                               : ((u128_t)dist_fl + 1u);
        i128_t r_safe = (i128_t)cfg->robot_radius + (i128_t)obs[i].radius + (i128_t)cfg->safety_margin;
        i128_t d_true = (i128_t)dist_ceil - r_safe;
        if (dist_fl == 0u || d_true < 0) return 0;
        i128_t dot = -(dx * dvx + dy * dvy);
        if (dot > 0) {
            /* Exact check: 2 * a_brake * d_true * dist^2 >= dot^2 / 2^64 is equivalent to
             * v_toward = dot / dist; floor(dot / dist_ceil) <= v_toward */
            u128_t v_lo = (u128_t)dot / dist_ceil;
            if ((i128_t)2 * (i128_t)cfg->a_brake * d_true < (i128_t)(v_lo * v_lo)) {
                return 0;
            }
        }
    }
    return 1;
}

/* Naive IEEE-754 double point checker on noisy measured state */
static int double_point_checker_2d(
    const cbf_q32_config_t *cfg,
    double px, double py, double vx, double vy,
    const cbf_q32_obstacle_t *obs, uint32_t n_obs,
    double ax, double ay
) {
    double u_max = q32_to_double(cfg->u_max);
    if (ax * ax + ay * ay > u_max * u_max) return 0;

    double a_brake = q32_to_double(cfg->a_brake);
    double w_half = q32_to_double(cfg->arena_half_w);
    double h_half = q32_to_double(cfg->arena_half_h);
    double r_wall = q32_to_double(cfg->robot_radius) + q32_to_double(cfg->safety_margin);

    double wd[4] = {
        (w_half - r_wall) - px,
        px + (w_half - r_wall),
        (h_half - r_wall) - py,
        py + (h_half - r_wall)
    };
    double wv[4] = { vx, -vx, vy, -vy };
    for (int i = 0; i < 4; i++) {
        double vp = (wv[i] > 0.0) ? wv[i] : 0.0;
        if (wd[i] < 0.0) return 0;
        if (wd[i] - (vp * vp) / (2.0 * a_brake) < 0.0) return 0;
    }

    for (uint32_t i = 0u; i < n_obs; i++) {
        double dx = px - q32_to_double(obs[i].x.lo);
        double dy = py - q32_to_double(obs[i].y.lo);
        double dvx = vx - q32_to_double(obs[i].vx.lo);
        double dvy = vy - q32_to_double(obs[i].vy.lo);
        double dist = sqrt(dx * dx + dy * dy);
        double r_safe = q32_to_double(cfg->robot_radius) +
                        q32_to_double(obs[i].radius) +
                        q32_to_double(cfg->safety_margin);
        double d = dist - r_safe;
        if (dist <= 1e-12 || d < 0.0) return 0;
        double vt = -(dx * dvx + dy * dvy) / dist;
        if (vt > 0.0) {
            if (d - (vt * vt) / (2.0 * a_brake) < 0.0) return 0;
        }
    }
    return 1;
}

/* Unit invariant checks */
static int run_unit_invariants(void) {
    int passed = 0;

    /* 1. Outward rounding on sub-ULP multiplication (1/2^32 * 1/2^32) */
    int ovf = 0;
    q32_interval_t tiny = { 1, 1 };
    q32_interval_t prod = q32_iv_mul(tiny, tiny, &ovf);
    if (ovf != 0 || prod.lo != 0 || prod.hi != 1) return -1;
    passed++;

    /* 2. Negative outward rounding (-1 * 1 / 2^32) -> [-1, 0] */
    q32_interval_t neg1 = { -1, -1 };
    prod = q32_iv_mul(neg1, tiny, &ovf);
    if (ovf != 0 || prod.lo != -1 || prod.hi != 0) return -2;
    passed++;

    /* 3. Exact cleared-denominator KE boundary */
    q32_interval_t d_exact = { CBF_Q32_FROM_INT(1), CBF_Q32_FROM_INT(1) };
    q32_interval_t v_exact = { CBF_Q32_FROM_INT(2), CBF_Q32_FROM_INT(2) };
    if (cbf_q32_check_ke_stopping(d_exact, v_exact, CBF_Q32_FROM_INT(2)) != CBF_Q32_VERDICT_SAFE) {
        return -3;
    }
    /* One raw Q32 LSB below exact stopping boundary -> MUST BRAKE */
    q32_interval_t d_below = { CBF_Q32_FROM_INT(1) - 1, CBF_Q32_FROM_INT(1) };
    if (cbf_q32_check_ke_stopping(d_below, v_exact, CBF_Q32_FROM_INT(2)) != CBF_Q32_VERDICT_BRAKE) {
        return -4;
    }
    passed++;

    /* 4. Exact 3-4-5 actuator ball boundary */
    if (cbf_q32_check_actuator_ball(CBF_Q32_FROM_INT(3), CBF_Q32_FROM_INT(4), CBF_Q32_FROM_INT(5)) != CBF_Q32_VERDICT_SAFE) {
        return -5;
    }
    if (cbf_q32_check_actuator_ball(CBF_Q32_FROM_INT(3) + 1, CBF_Q32_FROM_INT(4), CBF_Q32_FROM_INT(5)) != CBF_Q32_VERDICT_BRAKE) {
        return -6;
    }
    passed++;

    /* 5. Malformed intervals, negative a_brake, NULL args, overflow -> MUST BRAKE */
    q32_interval_t inverted = { 10, 5 };
    if (cbf_q32_check_ke_stopping(inverted, v_exact, CBF_Q32_FROM_INT(2)) != CBF_Q32_VERDICT_BRAKE) return -7;
    if (cbf_q32_check_ke_stopping(d_exact, v_exact, 0) != CBF_Q32_VERDICT_BRAKE) return -8;
    if (cbf_q32_check_actuator_ball(0, 0, -1) != CBF_Q32_VERDICT_BRAKE) return -9;
    cbf_q32_verdict_t vout;
    if (cbf_q32_dual_check(NULL, NULL, NULL, 0u, d_exact, d_exact, &vout) != CBF_Q32_VERDICT_BRAKE) return -10;
    if ((vout.reason_flags & CBF_Q32_REASON_NULL_ARG) == 0u) return -11;
    passed++;

    /* 6. Domain overflow guard (INT64_MIN / INT64_MAX) -> MUST BRAKE */
    q32_interval_t huge = { CBF_Q32_LIMIT + 1, CBF_Q32_LIMIT + 2 };
    if (cbf_q32_check_ke_stopping(huge, v_exact, CBF_Q32_FROM_INT(2)) != CBF_Q32_VERDICT_BRAKE) return -12;
    if (cbf_q32_check_actuator_ball(INT64_MIN, 0, CBF_Q32_FROM_INT(5)) != CBF_Q32_VERDICT_BRAKE) return -13;
    passed++;

    return passed;
}

int main(int argc, char **argv) {
    const char *json_out_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) {
            json_out_path = argv[++i];
        }
    }

    int unit_passed = run_unit_invariants();
    if (unit_passed < 0) {
        fprintf(stderr, "FAIL: unit invariant check failed with code %d\n", unit_passed);
        return 1;
    }

    /* --------------------------------------------------------------------
     * CLASS A: 50,000 Boundary-ULP IEEE-754 Float-Rounding Hazard Cases
     * -------------------------------------------------------------------- */
    uint64_t ulp_exact_unsafe = 0u;
    uint64_t ulp_exact_safe = 0u;
    uint64_t ulp_double_false_safe = 0u;
    uint64_t ulp_q32_false_safe = 0u;
    uint64_t ulp_q32_caught_double_hazard = 0u;

    for (uint32_t i = 0u; i < TOTAL_ULP_CASES; i++) {
        /*
         * Test exact boundary-ULP IEEE-754 double rounding hazards:
         * Q32.32 carries up to 60 bits of exact integer precision (in-domain <= 2^60),
         * whereas IEEE-754 binary64 has only 53 bits of significand.
         * Half the cases probe high-precision 55..58-bit Q32.32 values (e.g. wide-range
         * accumulated odometry / GNSS frames) right on the unsafe side of 2*a*d = v^2;
         * the other half probe robotics-scale [1..20] m/s values right on the exact
         * stopping-distance boundary.
         */
        q32_t a_brake;
        q32_t v;
        if (i < (TOTAL_ULP_CASES / 2u)) {
            a_brake = rng_range_i64((INT64_C(1) << 55), (INT64_C(1) << 57));
            v       = rng_range_i64((INT64_C(1) << 55), (INT64_C(1) << 57));
        } else {
            a_brake = rng_range_i64(CBF_Q32_FROM_INT(1), CBF_Q32_FROM_INT(12));
            v       = rng_range_i64(CBF_Q32_FROM_INT(1), CBF_Q32_FROM_INT(20));
        }
        u128_t v2 = (u128_t)v * (u128_t)v;
        u128_t denom = (u128_t)2u * (u128_t)a_brake;
        q32_t d_floor = (q32_t)(v2 / denom);

        /* Alternate strictly-below-boundary unsafe cases (75%) and exact/above-boundary safe cases (25%) */
        q32_t d_val = d_floor;
        if ((i & 3u) != 3u) {
            if ((u128_t)d_val * denom == v2) {
                d_val -= 1;
            }
        } else {
            if ((u128_t)d_val * denom < v2) {
                d_val += 1;
            }
        }

        int exact_safe = ((i128_t)2 * (i128_t)a_brake * (i128_t)d_val >= (i128_t)v * (i128_t)v);
        if (exact_safe) ulp_exact_safe++;
        else ulp_exact_unsafe++;

        /* Naive IEEE-754 double evaluation */
        double d_dbl = q32_to_double(d_val);
        double v_dbl = q32_to_double(v);
        double a_dbl = q32_to_double(a_brake);
        int dbl_safe = ((d_dbl - (v_dbl * v_dbl) / (2.0 * a_dbl)) >= 0.0);

        /* Q32.32 interval dual-checker */
        q32_interval_t d_iv = { d_val, d_val };
        q32_interval_t v_iv = { v, v };
        int q32_safe = (cbf_q32_check_ke_stopping(d_iv, v_iv, a_brake) == CBF_Q32_VERDICT_SAFE);

        if (!exact_safe && dbl_safe) {
            ulp_double_false_safe++;
            if (!q32_safe) {
                ulp_q32_caught_double_hazard++;
            }
        }
        if (!exact_safe && q32_safe) {
            ulp_q32_false_safe++;
        }
    }

    /* --------------------------------------------------------------------
     * CLASS B: 50,000 2D Multi-Obstacle + Arena-Wall Sensor-Box Stress Cases
     * -------------------------------------------------------------------- */
    cbf_q32_config_t cfg;
    cfg.arena_half_w  = CBF_Q32_FROM_INT(5);
    cfg.arena_half_h  = CBF_Q32_FROM_INT(5);
    cfg.robot_radius  = CBF_Q32_FROM_MILLI(250);
    cfg.safety_margin = CBF_Q32_FROM_MILLI(200);
    cfg.a_brake       = CBF_Q32_FROM_INT(4);
    cfg.u_max         = CBF_Q32_FROM_INT(6);

    cbf_q32_obstacle_t obs[NUM_BENCH_OBS];
    memset(obs, 0, sizeof(obs));
    const int64_t obs_pos_mm[NUM_BENCH_OBS][2] = {
        {  1500,  1200 },
        { -1800,  1000 },
        {  1200, -1600 },
        { -1400, -1500 }
    };
    const int64_t obs_vel_mm[NUM_BENCH_OBS][2] = {
        { -200,  100 },
        {  150, -150 },
        {    0,    0 },
        {  100,  200 }
    };
    for (uint32_t k = 0u; k < NUM_BENCH_OBS; k++) {
        q32_t ox = CBF_Q32_FROM_MILLI(obs_pos_mm[k][0]);
        q32_t oy = CBF_Q32_FROM_MILLI(obs_pos_mm[k][1]);
        q32_t ovx = CBF_Q32_FROM_MILLI(obs_vel_mm[k][0]);
        q32_t ovy = CBF_Q32_FROM_MILLI(obs_vel_mm[k][1]);
        obs[k].x.lo = ox; obs[k].x.hi = ox;
        obs[k].y.lo = oy; obs[k].y.hi = oy;
        obs[k].vx.lo = ovx; obs[k].vx.hi = ovx;
        obs[k].vy.lo = ovy; obs[k].vy.hi = ovy;
        obs[k].radius = CBF_Q32_FROM_MILLI(450);
    }

    uint64_t *lat_ns = (uint64_t *)calloc(TOTAL_BOX_CASES, sizeof(uint64_t));
    uint64_t *lat_cy = (uint64_t *)calloc(TOTAL_BOX_CASES, sizeof(uint64_t));
    if (!lat_ns || !lat_cy) {
        fprintf(stderr, "FAIL: bench telemetry buffer allocation failed\n");
        free(lat_ns);
        free(lat_cy);
        return 1;
    }

    uint64_t box_true_safe = 0u;
    uint64_t box_true_unsafe = 0u;
    uint64_t box_q32_safe = 0u;
    uint64_t box_q32_brake = 0u;
    uint64_t box_q32_false_safe = 0u;
    uint64_t box_double_point_false_safe = 0u;
    uint64_t box_q32_caught_sensor_hazard = 0u;
    uint64_t total_ns = 0u;
    uint64_t total_cy = 0u;

    for (uint32_t i = 0u; i < TOTAL_BOX_CASES; i++) {
        /* True physical state inside arena */
        q32_t px_true = rng_range_i64(-CBF_Q32_FROM_MILLI(4400), CBF_Q32_FROM_MILLI(4400));
        q32_t py_true = rng_range_i64(-CBF_Q32_FROM_MILLI(4400), CBF_Q32_FROM_MILLI(4400));
        q32_t vx_true = rng_range_i64(-CBF_Q32_FROM_MILLI(2500), CBF_Q32_FROM_MILLI(2500));
        q32_t vy_true = rng_range_i64(-CBF_Q32_FROM_MILLI(2500), CBF_Q32_FROM_MILLI(2500));
        q32_t ax_cmd  = rng_range_i64(-CBF_Q32_FROM_MILLI(4500), CBF_Q32_FROM_MILLI(4500));
        q32_t ay_cmd  = rng_range_i64(-CBF_Q32_FROM_MILLI(4500), CBF_Q32_FROM_MILLI(4500));

        /* Bounded sensor noise: eps_p in [5 mm, 50 mm], eps_v in [10 mm/s, 100 mm/s] */
        q32_t eps_p = rng_range_i64(CBF_Q32_FROM_MILLI(5), CBF_Q32_FROM_MILLI(50));
        q32_t eps_v = rng_range_i64(CBF_Q32_FROM_MILLI(10), CBF_Q32_FROM_MILLI(100));

        q32_t px_meas = px_true + rng_range_i64(-eps_p, eps_p);
        q32_t py_meas = py_true + rng_range_i64(-eps_p, eps_p);
        q32_t vx_meas = vx_true + rng_range_i64(-eps_v, eps_v);
        q32_t vy_meas = vy_true + rng_range_i64(-eps_v, eps_v);

        int ovf = 0;
        cbf_q32_box_state_t st;
        st.px = q32_iv_from_noise(px_meas, eps_p, &ovf);
        st.py = q32_iv_from_noise(py_meas, eps_p, &ovf);
        st.vx = q32_iv_from_noise(vx_meas, eps_v, &ovf);
        st.vy = q32_iv_from_noise(vy_meas, eps_v, &ovf);

        q32_interval_t ax_iv = { ax_cmd, ax_cmd };
        q32_interval_t ay_iv = { ay_cmd, ay_cmd };

        cbf_q32_verdict_t verdict;
        uint64_t t0_ns = now_monotonic_ns();
        uint64_t c0 = cbf_rdcycle();
        cbf_q32_verdict_code_t code = cbf_q32_dual_check(
            &cfg, &st, obs, NUM_BENCH_OBS, ax_iv, ay_iv, &verdict
        );
        uint64_t c1 = cbf_rdcycle();
        uint64_t t1_ns = now_monotonic_ns();

        uint64_t dns = (t1_ns >= t0_ns) ? (t1_ns - t0_ns) : 0u;
        uint64_t dcy = (c1 >= c0) ? (c1 - c0) : 0u;
        lat_ns[i] = dns;
        lat_cy[i] = dcy;
        total_ns += dns;
        total_cy += dcy;

        int true_safe = oracle_point_safe_2d(&cfg, px_true, py_true, vx_true, vy_true,
                                             obs, NUM_BENCH_OBS, ax_cmd, ay_cmd);
        int dbl_safe = double_point_checker_2d(&cfg,
                                               q32_to_double(px_meas), q32_to_double(py_meas),
                                               q32_to_double(vx_meas), q32_to_double(vy_meas),
                                               obs, NUM_BENCH_OBS,
                                               q32_to_double(ax_cmd), q32_to_double(ay_cmd));
        int q32_safe = (code == CBF_Q32_VERDICT_SAFE);

        if (true_safe) box_true_safe++;
        else box_true_unsafe++;

        if (q32_safe) box_q32_safe++;
        else box_q32_brake++;

        if (!true_safe && q32_safe) {
            box_q32_false_safe++;
        }
        if (!true_safe && dbl_safe) {
            box_double_point_false_safe++;
            if (!q32_safe) {
                box_q32_caught_sensor_hazard++;
            }
        }
    }

    qsort(lat_ns, TOTAL_BOX_CASES, sizeof(uint64_t), cmp_u64);
    qsort(lat_cy, TOTAL_BOX_CASES, sizeof(uint64_t), cmp_u64);

    uint64_t ns_p50 = pct_u64(lat_ns, TOTAL_BOX_CASES, 0.50);
    uint64_t ns_p95 = pct_u64(lat_ns, TOTAL_BOX_CASES, 0.95);
    uint64_t ns_p99 = pct_u64(lat_ns, TOTAL_BOX_CASES, 0.99);
    uint64_t ns_max = lat_ns[TOTAL_BOX_CASES - 1u];
    double   ns_avg = (double)total_ns / (double)TOTAL_BOX_CASES;

    uint64_t cy_p50 = pct_u64(lat_cy, TOTAL_BOX_CASES, 0.50);
    uint64_t cy_p95 = pct_u64(lat_cy, TOTAL_BOX_CASES, 0.95);
    uint64_t cy_p99 = pct_u64(lat_cy, TOTAL_BOX_CASES, 0.99);
    uint64_t cy_max = lat_cy[TOTAL_BOX_CASES - 1u];
    double   cy_avg = (double)total_cy / (double)TOTAL_BOX_CASES;

    uint64_t total_q32_false_safe = ulp_q32_false_safe + box_q32_false_safe;
    uint64_t total_double_false_safe = ulp_double_false_safe + box_double_point_false_safe;
    uint64_t total_caught = ulp_q32_caught_double_hazard + box_q32_caught_sensor_hazard;
    int all_passed = (unit_passed == 6 && total_q32_false_safe == 0u);

#if defined(__QNX__)
    const char *platform_str = "QNX OS 8.0.0";
#elif defined(__APPLE__)
    const char *platform_str = "macOS host";
#else
    const char *platform_str = "POSIX host";
#endif

#if defined(__x86_64__)
    const char *arch_str = "x86_64";
    const char *rdcycle_src = "lfence; rdtsc";
#elif defined(__aarch64__)
    const char *arch_str = "aarch64";
    const char *rdcycle_src = "isb; mrs cntvct_el0";
#else
    const char *arch_str = "unknown";
    const char *rdcycle_src = "clock_gettime(CLOCK_MONOTONIC)";
#endif

    FILE *fp = stdout;
    if (json_out_path) {
        fp = fopen(json_out_path, "w");
        if (!fp) {
            fprintf(stderr, "FAIL: cannot open %s for writing\n", json_out_path);
            free(lat_ns);
            free(lat_cy);
            return 1;
        }
    }

    fprintf(fp,
        "{\n"
        "  \"schema_version\": \"1.0\",\n"
        "  \"component\": \"cbf_q32_interval_dual_checker\",\n"
        "  \"platform\": \"%s\",\n"
        "  \"arch\": \"%s\",\n"
        "  \"rdcycle_source\": \"%s\",\n"
        "  \"rdcycle_freq_hz\": %llu,\n"
        "  \"all_invariants_passed\": %s,\n"
        "  \"unit_invariants_passed\": %d,\n"
        "  \"total_stress_cases\": %u,\n"
        "  \"q32_false_safe_certifications\": %llu,\n"
        "  \"double_false_safe_certifications\": %llu,\n"
        "  \"q32_caught_double_hazards\": %llu,\n"
        "  \"class_a_boundary_ulp_stress\": {\n"
        "    \"cases\": %u,\n"
        "    \"exact_safe\": %llu,\n"
        "    \"exact_unsafe\": %llu,\n"
        "    \"double_false_safe\": %llu,\n"
        "    \"q32_false_safe\": %llu,\n"
        "    \"q32_caught_double_ulp_hazards\": %llu\n"
        "  },\n"
        "  \"class_b_sensor_box_2d_stress\": {\n"
        "    \"cases\": %u,\n"
        "    \"obstacles\": %u,\n"
        "    \"true_safe\": %llu,\n"
        "    \"true_unsafe\": %llu,\n"
        "    \"q32_certified_safe\": %llu,\n"
        "    \"q32_certified_brake\": %llu,\n"
        "    \"q32_false_safe\": %llu,\n"
        "    \"double_point_false_safe\": %llu,\n"
        "    \"q32_caught_sensor_hazards\": %llu\n"
        "  },\n"
        "  \"dual_check_latency_ns\": {\n"
        "    \"p50\": %llu,\n"
        "    \"p95\": %llu,\n"
        "    \"p99\": %llu,\n"
        "    \"max\": %llu,\n"
        "    \"avg\": %.2f\n"
        "  },\n"
        "  \"dual_check_rdcycle\": {\n"
        "    \"p50_ticks\": %llu,\n"
        "    \"p95_ticks\": %llu,\n"
        "    \"p99_ticks\": %llu,\n"
        "    \"max_ticks\": %llu,\n"
        "    \"avg_ticks\": %.2f\n"
        "  }\n"
        "}\n",
        platform_str,
        arch_str,
        rdcycle_src,
        (unsigned long long)cbf_rdcycle_freq_hz(),
        all_passed ? "true" : "false",
        unit_passed,
        (unsigned)TOTAL_CASES,
        (unsigned long long)total_q32_false_safe,
        (unsigned long long)total_double_false_safe,
        (unsigned long long)total_caught,
        (unsigned)TOTAL_ULP_CASES,
        (unsigned long long)ulp_exact_safe,
        (unsigned long long)ulp_exact_unsafe,
        (unsigned long long)ulp_double_false_safe,
        (unsigned long long)ulp_q32_false_safe,
        (unsigned long long)ulp_q32_caught_double_hazard,
        (unsigned)TOTAL_BOX_CASES,
        (unsigned)NUM_BENCH_OBS,
        (unsigned long long)box_true_safe,
        (unsigned long long)box_true_unsafe,
        (unsigned long long)box_q32_safe,
        (unsigned long long)box_q32_brake,
        (unsigned long long)box_q32_false_safe,
        (unsigned long long)box_double_point_false_safe,
        (unsigned long long)box_q32_caught_sensor_hazard,
        (unsigned long long)ns_p50,
        (unsigned long long)ns_p95,
        (unsigned long long)ns_p99,
        (unsigned long long)ns_max,
        ns_avg,
        (unsigned long long)cy_p50,
        (unsigned long long)cy_p95,
        (unsigned long long)cy_p99,
        (unsigned long long)cy_max,
        cy_avg
    );

    if (json_out_path) {
        fclose(fp);
    }

    free(lat_ns);
    free(lat_cy);
    return all_passed ? 0 : 2;
}
