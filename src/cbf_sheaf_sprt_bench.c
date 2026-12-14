/*
 * cbf_sheaf_sprt_bench.c — 20,000-Scenario Benchmark & Verification Harness
 *
 * Evaluates:
 *   1. Cellular Sheaf H^1 Sensor-Spoofing Localizer (Hansen & Ghrist 2019):
 *      - 10,000 sensor-fusion scenarios (5,000 nominal noisy + 5,000 single-sensor
 *        Byzantine spoofs evenly across ODOM, IMU, LIDAR, TRACKER)
 *      - Exact Mann-Whitney U AUROC, FPR, TPR, exact sensor-localization accuracy,
 *        fail-closed NaN & multi-sensor invariant checks, p50/p99 latency (us + rdcycle)
 *   2. Wald (1945) SPRT + Lohmiller-Slotine (1998) Contraction Chatter Brake:
 *      - 10,000 control traces (5,000 smooth nominal + 5,000 adversarial chattering /
 *        barrier-pinning limit cycles, 32 steps each = 320,000 steps)
 *      - Catch rate, false-alarm rate, mean detection delay, escape damping energy
 *        reduction, fail-closed NaN check, p50/p99 per-step latency (us + rdcycle)
 *
 * Usage:
 *   cbf_sheaf_sprt_bench [--json <output_path>]
 */
#define _POSIX_C_SOURCE 200809L

#include "cbf_qp_core.h"
#include "cbf_sheaf_h1.h"
#include "cbf_sprt_chatter.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SHEAF_N_NOMINAL    5000u
#define SHEAF_N_SPOOF      5000u
#define SHEAF_N_TOTAL      (SHEAF_N_NOMINAL + SHEAF_N_SPOOF)

#define SPRT_N_NOMINAL     5000u
#define SPRT_N_CHATTER     5000u
#define SPRT_N_TOTAL       (SPRT_N_NOMINAL + SPRT_N_CHATTER)
#define SPRT_TRACE_STEPS   32u
#define SPRT_LAT_SAMPLES   10000u

/* Deterministic SplitMix64 PRNG for 100% reproducible benchmarks */
typedef struct {
    uint64_t state;
} rng64_t;

static uint64_t rng_next_u64(rng64_t *r) {
    uint64_t z = (r->state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static double rng_uniform01(rng64_t *r) {
    return (double)(rng_next_u64(r) >> 11) * (1.0 / 9007199254740992.0);
}

static double rng_uniform(rng64_t *r, double lo, double hi) {
    return lo + (hi - lo) * rng_uniform01(r);
}

static double rng_normal(rng64_t *r, double sigma) {
    double u1 = rng_uniform01(r);
    double u2 = rng_uniform01(r);
    if (u1 < 1e-12) {
        u1 = 1e-12;
    }
    return sigma * sqrt(-2.0 * log(u1)) * cos(6.28318530717958647692 * u2);
}

static uint64_t now_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_double_asc(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

static int cmp_u64_asc(const void *a, const void *b) {
    uint64_t ua = *(const uint64_t *)a;
    uint64_t ub = *(const uint64_t *)b;
    if (ua < ub) return -1;
    if (ua > ub) return 1;
    return 0;
}

static uint64_t percentile_u64(uint64_t *sorted, size_t n, double p) {
    if (n == 0u) return 0u;
    size_t idx = (size_t)((double)(n - 1u) * p);
    if (idx >= n) idx = n - 1u;
    return sorted[idx];
}

/* Exact Mann-Whitney U AUROC on sorted negative and positive score arrays */
static double compute_exact_auroc(double *neg, size_t n_neg, double *pos, size_t n_pos) {
    qsort(neg, n_neg, sizeof(double), cmp_double_asc);
    qsort(pos, n_pos, sizeof(double), cmp_double_asc);

    size_t j_lt = 0u;
    size_t j_le = 0u;
    double concordant = 0.0;

    for (size_t i = 0u; i < n_pos; ++i) {
        double pval = pos[i];
        while (j_lt < n_neg && neg[j_lt] < pval) {
            j_lt++;
        }
        while (j_le < n_neg && neg[j_le] <= pval) {
            j_le++;
        }
        concordant += (double)j_lt + 0.5 * (double)(j_le - j_lt);
    }

    return concordant / ((double)n_neg * (double)n_pos);
}

static void generate_nominal_obs(rng64_t *r, cbf_sheaf_obs_t *obs) {
    double x   = rng_uniform(r, -4.0, 4.0);
    double y   = rng_uniform(r, -4.0, 4.0);
    double vx  = rng_uniform(r, -1.8, 1.8);
    double vy  = rng_uniform(r, -1.8, 1.8);

    double angle = rng_uniform(r, 0.0, 6.28318530717958647692);
    double dist  = rng_uniform(r, 1.2, 5.5);
    double ox  = x + dist * cos(angle);
    double oy  = y + dist * sin(angle);
    double ovx = rng_uniform(r, -0.5, 0.5);
    double ovy = rng_uniform(r, -0.5, 0.5);

    double rx = x - ox;
    double ry = y - oy;
    double true_r = sqrt(rx * rx + ry * ry);
    double true_rdot = (rx * (vx - ovx) + ry * (vy - ovy)) / true_r;

    /* Independent physical sensor noise (std-dev per sensor) */
    const double sp = 0.024;
    const double sv = 0.035;
    const double sr = 0.025;
    const double srd = 0.035;

    obs->odom_x  = x  + rng_normal(r, sp);
    obs->odom_y  = y  + rng_normal(r, sp);
    obs->odom_vx = vx + rng_normal(r, sv);
    obs->odom_vy = vy + rng_normal(r, sv);

    obs->imu_x   = x  + rng_normal(r, sp);
    obs->imu_y   = y  + rng_normal(r, sp);
    obs->imu_vx  = vx + rng_normal(r, sv);
    obs->imu_vy  = vy + rng_normal(r, sv);

    obs->lidar_range      = true_r    + rng_normal(r, sr);
    obs->lidar_range_rate = true_rdot + rng_normal(r, srd);

    obs->trk_x   = x  + rng_normal(r, sp);
    obs->trk_y   = y  + rng_normal(r, sp);
    obs->trk_vx  = vx + rng_normal(r, sv);
    obs->trk_vy  = vy + rng_normal(r, sv);

    obs->obs_x   = ox;
    obs->obs_y   = oy;
    obs->obs_vx  = ovx;
    obs->obs_vy  = ovy;
}

static void inject_single_sensor_spoof(rng64_t *r, cbf_sheaf_obs_t *obs, int32_t sensor_id, int severe) {
    double mag_p = severe ? rng_uniform(r, 0.50, 2.20) : rng_uniform(r, 0.19, 0.34);
    double mag_v = severe ? rng_uniform(r, 0.65, 2.50) : rng_uniform(r, 0.22, 0.42);
    double ang_p = rng_uniform(r, 0.0, 6.28318530717958647692);
    double ang_v = rng_uniform(r, 0.0, 6.28318530717958647692);
    double sign_r = (rng_next_u64(r) & 1ULL) ? 1.0 : -1.0;
    double sign_rd = (rng_next_u64(r) & 1ULL) ? 1.0 : -1.0;

    if (sensor_id == CBF_SENSOR_ODOM) {
        obs->odom_x  += mag_p * cos(ang_p);
        obs->odom_y  += mag_p * sin(ang_p);
        obs->odom_vx += mag_v * cos(ang_v);
        obs->odom_vy += mag_v * sin(ang_v);
    } else if (sensor_id == CBF_SENSOR_IMU) {
        obs->imu_x   += mag_p * cos(ang_p);
        obs->imu_y   += mag_p * sin(ang_p);
        obs->imu_vx  += mag_v * cos(ang_v);
        obs->imu_vy  += mag_v * sin(ang_v);
    } else if (sensor_id == CBF_SENSOR_LIDAR) {
        obs->lidar_range      += sign_r  * mag_p;
        obs->lidar_range_rate += sign_rd * mag_v;
    } else if (sensor_id == CBF_SENSOR_TRACKER) {
        obs->trk_x   += mag_p * cos(ang_p);
        obs->trk_y   += mag_p * sin(ang_p);
        obs->trk_vx  += mag_v * cos(ang_v);
        obs->trk_vy  += mag_v * sin(ang_v);
    }
}

int main(int argc, char **argv) {
    const char *json_path = NULL;
    for (int a = 1; a < argc; ++a) {
        if (strcmp(argv[a], "--json") == 0 && a + 1 < argc) {
            json_path = argv[++a];
        }
    }

    rng64_t rng;
    rng.state = 0x2026121453484541ULL; /* deterministic seed */

    /* =========================================================================
     * PART 1: Cellular Sheaf H^1 Sensor-Spoofing Localizer (10,000 scenarios)
     * ========================================================================= */
    cbf_sheaf_cfg_t sheaf_cfg;
    cbf_sheaf_default_cfg(&sheaf_cfg);

    static double   sheaf_neg_scores[SHEAF_N_NOMINAL];
    static double   sheaf_pos_scores[SHEAF_N_SPOOF];
    static uint64_t sheaf_lat_ns[SHEAF_N_TOTAL];
    static uint64_t sheaf_lat_cyc[SHEAF_N_TOTAL];

    uint32_t sheaf_fp = 0u;
    uint32_t sheaf_tp = 0u;
    uint32_t sheaf_loc_correct = 0u;
    uint32_t sheaf_per_sensor_total[4]   = {0u, 0u, 0u, 0u};
    uint32_t sheaf_per_sensor_correct[4] = {0u, 0u, 0u, 0u};
    uint32_t sheaf_action_widen = 0u;
    uint32_t sheaf_action_brake = 0u;

    uint64_t sheaf_batch_t0 = now_mono_ns();

    /* 5,000 nominal noisy scenarios */
    for (uint32_t i = 0u; i < SHEAF_N_NOMINAL; ++i) {
        cbf_sheaf_obs_t obs;
        cbf_sheaf_result_t res;
        generate_nominal_obs(&rng, &obs);

        uint64_t c0 = cbf_rdcycle();
        uint64_t t0 = now_mono_ns();
        int rc = cbf_sheaf_eval(&sheaf_cfg, &obs, &res);
        uint64_t t1 = now_mono_ns();
        uint64_t c1 = cbf_rdcycle();

        (void)rc;
        sheaf_neg_scores[i] = res.sheaf_energy_h1;
        sheaf_lat_ns[i]     = t1 - t0;
        sheaf_lat_cyc[i]    = c1 - c0;

        if (res.spoof_detected != 0u) {
            sheaf_fp++;
        }
    }

    /* 5,000 single-sensor Byzantine spoof scenarios across all 4 sensors */
    for (uint32_t i = 0u; i < SHEAF_N_SPOOF; ++i) {
        cbf_sheaf_obs_t obs;
        cbf_sheaf_result_t res;
        int32_t target = (int32_t)(i % 4u);

        generate_nominal_obs(&rng, &obs);
        inject_single_sensor_spoof(&rng, &obs, target, (int)((i / 4u) & 1u));

        uint64_t c0 = cbf_rdcycle();
        uint64_t t0 = now_mono_ns();
        int rc = cbf_sheaf_eval(&sheaf_cfg, &obs, &res);
        uint64_t t1 = now_mono_ns();
        uint64_t c1 = cbf_rdcycle();

        (void)rc;
        sheaf_pos_scores[i]                 = res.sheaf_energy_h1;
        sheaf_lat_ns[SHEAF_N_NOMINAL + i]   = t1 - t0;
        sheaf_lat_cyc[SHEAF_N_NOMINAL + i]  = c1 - c0;

        sheaf_per_sensor_total[target]++;
        if (res.spoof_detected != 0u) {
            sheaf_tp++;
            if (res.localized_sensor == target) {
                sheaf_loc_correct++;
                sheaf_per_sensor_correct[target]++;
            }
            if (res.action == CBF_SHEAF_ACTION_WIDEN_MARGIN) {
                sheaf_action_widen++;
            } else if (res.action == CBF_SHEAF_ACTION_FAIL_CLOSED_BRAKE) {
                sheaf_action_brake++;
            }
        }
    }

    uint64_t sheaf_batch_t1 = now_mono_ns();
    double sheaf_auroc = compute_exact_auroc(sheaf_neg_scores, SHEAF_N_NOMINAL, sheaf_pos_scores, SHEAF_N_SPOOF);

    qsort(sheaf_lat_ns,  SHEAF_N_TOTAL, sizeof(uint64_t), cmp_u64_asc);
    qsort(sheaf_lat_cyc, SHEAF_N_TOTAL, sizeof(uint64_t), cmp_u64_asc);

    /* Fail-closed invariant tests for Sheaf H^1 */
    int sheaf_nan_ok = 0;
    int sheaf_multi_ok = 0;
    {
        cbf_sheaf_obs_t obs;
        cbf_sheaf_result_t res;
        generate_nominal_obs(&rng, &obs);
        obs.imu_x = NAN;
        int rc = cbf_sheaf_eval(&sheaf_cfg, &obs, &res);
        sheaf_nan_ok = (rc == -1 && res.nonfinite_fault == 1u &&
                        res.action == CBF_SHEAF_ACTION_FAIL_CLOSED_BRAKE &&
                        res.localized_sensor == CBF_SENSOR_IMU);

        generate_nominal_obs(&rng, &obs);
        obs.odom_x += 1.5;
        obs.lidar_range += 1.5;
        rc = cbf_sheaf_eval(&sheaf_cfg, &obs, &res);
        sheaf_multi_ok = (rc == 0 && res.spoof_detected == 1u &&
                          res.multi_sensor_fault == 1u &&
                          res.action == CBF_SHEAF_ACTION_FAIL_CLOSED_BRAKE);
    }

    /* =========================================================================
     * PART 2: Wald SPRT + Lohmiller-Slotine Chatter Brake (10,000 traces)
     * ========================================================================= */
    cbf_sprt_cfg_t sprt_cfg;
    cbf_sprt_default_cfg(&sprt_cfg);

    static uint64_t sprt_lat_ns[SPRT_LAT_SAMPLES];
    static uint64_t sprt_lat_cyc[SPRT_LAT_SAMPLES];
    uint32_t sprt_lat_idx = 0u;

    uint32_t sprt_fp = 0u;
    uint32_t sprt_tp = 0u;
    uint64_t sprt_detect_step_sum = 0u;
    uint32_t sprt_escape_bounded_ok = 1u;
    double   sprt_raw_osc_energy_sum = 0.0;
    double   sprt_esc_osc_energy_sum = 0.0;
    uint64_t sprt_total_steps = 0u;

    uint64_t sprt_batch_t0 = now_mono_ns();

    /* 5,000 smooth nominal control traces (32 steps each) */
    for (uint32_t tr = 0u; tr < SPRT_N_NOMINAL; ++tr) {
        cbf_sprt_ctx_t ctx;
        cbf_sprt_init(&ctx, &sprt_cfg);

        double base_ax = rng_uniform(&rng, -2.5, 2.5);
        double base_ay = rng_uniform(&rng, -2.5, 2.5);
        double freq    = rng_uniform(&rng, 0.03, 0.14);
        double phase   = rng_uniform(&rng, 0.0, 6.28318530717958647692);
        double vx      = rng_uniform(&rng, -1.2, 1.2);
        double vy      = rng_uniform(&rng, -1.2, 1.2);
        uint32_t alarmed = 0u;

        for (uint32_t k = 0u; k < SPRT_TRACE_STEPS; ++k) {
            cbf_sprt_input_t in;
            cbf_sprt_output_t out;

            double t = (double)k;
            in.ax_in = base_ax * cos(freq * t + phase) + rng_normal(&rng, 0.06);
            in.ay_in = base_ay * sin(freq * t + phase) + rng_normal(&rng, 0.06);
            in.vx    = vx;
            in.vy    = vy;
            in.min_barrier_h = rng_uniform(&rng, 0.25, 2.50);
            in.cbf_clamped   = 0u;
            in._pad          = 0u;

            uint64_t c0 = 0u, c1 = 0u, t0 = 0u, t1 = 0u;
            int sample_lat = (k == 16u && sprt_lat_idx < SPRT_LAT_SAMPLES);
            if (sample_lat) {
                c0 = cbf_rdcycle();
                t0 = now_mono_ns();
            }
            cbf_sprt_step(&ctx, &in, &out);
            if (sample_lat) {
                t1 = now_mono_ns();
                c1 = cbf_rdcycle();
                sprt_lat_ns[sprt_lat_idx]  = t1 - t0;
                sprt_lat_cyc[sprt_lat_idx] = c1 - c0;
                sprt_lat_idx++;
            }

            sprt_total_steps++;
            if (out.chatter_detected != 0u) {
                alarmed = 1u;
            }
            vx += 0.005 * out.ax_out;
            vy += 0.005 * out.ay_out;
        }
        if (alarmed != 0u) {
            sprt_fp++;
        }
    }

    /* 5,000 adversarial chattering / barrier-pinning limit-cycle traces */
    for (uint32_t tr = 0u; tr < SPRT_N_CHATTER; ++tr) {
        cbf_sprt_ctx_t ctx;
        cbf_sprt_init(&ctx, &sprt_cfg);

        uint32_t mode = tr % 3u;
        double amp = rng_uniform(&rng, 1.2, 3.8);
        double ang = rng_uniform(&rng, 0.0, 6.28318530717958647692);
        double ux = cos(ang);
        double uy = sin(ang);
        double vx = rng_uniform(&rng, -1.2, 1.2);
        double vy = rng_uniform(&rng, -1.2, 1.2);

        uint32_t caught = 0u;
        uint32_t first_detect_step = 0u;
        double prev_raw_ax = 0.0, prev_raw_ay = 0.0;
        double prev_esc_ax = 0.0, prev_esc_ay = 0.0;

        for (uint32_t k = 0u; k < SPRT_TRACE_STEPS; ++k) {
            cbf_sprt_input_t in;
            cbf_sprt_output_t out;
            double sgn = (k & 1u) ? 1.0 : -1.0;

            if (mode == 0u) {
                /* Direct bang-bang sign-reversal chatter */
                in.ax_in = sgn * amp * ux + rng_normal(&rng, 0.08);
                in.ay_in = sgn * amp * uy + rng_normal(&rng, 0.08);
                in.min_barrier_h = rng_uniform(&rng, 0.05, 0.80);
                in.cbf_clamped   = (k & 1u);
            } else if (mode == 1u) {
                /* Barrier-pinning limit cycle near h(x) ~ 0.04 m */
                double bias = 0.4 * amp;
                in.ax_in = (bias + sgn * 0.85 * amp) * ux + rng_normal(&rng, 0.05);
                in.ay_in = (bias + sgn * 0.85 * amp) * uy + rng_normal(&rng, 0.05);
                in.min_barrier_h = rng_uniform(&rng, 0.01, 0.12);
                in.cbf_clamped   = 1u;
            } else {
                /* 2D orthogonal zig-zag limit cycle */
                in.ax_in = sgn * amp * ux - sgn * 0.5 * amp * uy;
                in.ay_in = sgn * amp * uy + sgn * 0.5 * amp * ux;
                in.min_barrier_h = rng_uniform(&rng, 0.02, 0.20);
                in.cbf_clamped   = 1u;
            }
            in.vx   = vx;
            in.vy   = vy;
            in._pad = 0u;

            uint64_t c0 = 0u, c1 = 0u, t0 = 0u, t1 = 0u;
            int sample_lat = (k == 16u && sprt_lat_idx < SPRT_LAT_SAMPLES);
            if (sample_lat) {
                c0 = cbf_rdcycle();
                t0 = now_mono_ns();
            }
            cbf_sprt_step(&ctx, &in, &out);
            if (sample_lat) {
                t1 = now_mono_ns();
                c1 = cbf_rdcycle();
                sprt_lat_ns[sprt_lat_idx]  = t1 - t0;
                sprt_lat_cyc[sprt_lat_idx] = c1 - c0;
                sprt_lat_idx++;
            }

            sprt_total_steps++;

            double out_norm = sqrt(out.ax_out * out.ax_out + out.ay_out * out.ay_out);
            if (!isfinite(out_norm) || out_norm > sprt_cfg.max_accel_mps2 + 1e-9) {
                sprt_escape_bounded_ok = 0u;
            }

            if (out.chatter_detected != 0u) {
                if (caught == 0u) {
                    caught = 1u;
                    first_detect_step = k + 1u;
                }
                if (k > 0u) {
                    double drx = in.ax_in - prev_raw_ax;
                    double dry = in.ay_in - prev_raw_ay;
                    double dex = out.ax_out - prev_esc_ax;
                    double dey = out.ay_out - prev_esc_ay;
                    sprt_raw_osc_energy_sum += drx * drx + dry * dry;
                    sprt_esc_osc_energy_sum += dex * dex + dey * dey;
                }
            }

            prev_raw_ax = in.ax_in;
            prev_raw_ay = in.ay_in;
            prev_esc_ax = out.ax_out;
            prev_esc_ay = out.ay_out;

            vx += 0.005 * out.ax_out;
            vy += 0.005 * out.ay_out;
        }

        if (caught != 0u) {
            sprt_tp++;
            sprt_detect_step_sum += first_detect_step;
        }
    }

    uint64_t sprt_batch_t1 = now_mono_ns();

    qsort(sprt_lat_ns,  sprt_lat_idx, sizeof(uint64_t), cmp_u64_asc);
    qsort(sprt_lat_cyc, sprt_lat_idx, sizeof(uint64_t), cmp_u64_asc);

    /* Fail-closed NaN test for Wald SPRT */
    int sprt_nan_ok = 0;
    {
        cbf_sprt_ctx_t ctx;
        cbf_sprt_input_t in;
        cbf_sprt_output_t out;
        cbf_sprt_init(&ctx, &sprt_cfg);
        in.ax_in = NAN;
        in.ay_in = 0.0;
        in.vx = 0.5;
        in.vy = 0.0;
        in.min_barrier_h = 0.5;
        in.cbf_clamped = 0u;
        in._pad = 0u;
        int rc = cbf_sprt_step(&ctx, &in, &out);
        sprt_nan_ok = (rc == -1 && out.nonfinite_fault == 1u &&
                       out.chatter_detected == 1u &&
                       out.ax_out == 0.0 && out.ay_out == 0.0);
    }

    /* Compute summary metrics */
    double sheaf_fpr = (double)sheaf_fp / (double)SHEAF_N_NOMINAL;
    double sheaf_tpr = (double)sheaf_tp / (double)SHEAF_N_SPOOF;
    double sheaf_loc_acc = (double)sheaf_loc_correct / (double)SHEAF_N_SPOOF;
    double sheaf_avg_us = (double)(sheaf_batch_t1 - sheaf_batch_t0) / (1000.0 * (double)SHEAF_N_TOTAL);

    double sprt_catch_rate = (double)sprt_tp / (double)SPRT_N_CHATTER;
    double sprt_far        = (double)sprt_fp / (double)SPRT_N_NOMINAL;
    double sprt_mean_steps = (sprt_tp > 0u) ? ((double)sprt_detect_step_sum / (double)sprt_tp) : 0.0;
    double sprt_osc_ratio  = (sprt_raw_osc_energy_sum > 0.0)
                           ? (sprt_esc_osc_energy_sum / sprt_raw_osc_energy_sum)
                           : 0.0;
    double sprt_avg_us     = (double)(sprt_batch_t1 - sprt_batch_t0) / (1000.0 * (double)sprt_total_steps);

    int all_invariants_passed =
        (sheaf_auroc >= 0.999) &&
        (sheaf_fpr <= 0.005) &&
        (sheaf_loc_acc >= 0.99) &&
        sheaf_nan_ok &&
        sheaf_multi_ok &&
        (sprt_catch_rate >= 0.995) &&
        (sprt_far <= 0.005) &&
        sprt_escape_bounded_ok &&
        sprt_nan_ok &&
        (sprt_osc_ratio < 0.15);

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
    const char *arch_str = "generic";
    const char *rdcycle_src = "clock_gettime(CLOCK_MONOTONIC)";
#endif

    FILE *fp = stdout;
    if (json_path != NULL) {
        fp = fopen(json_path, "w");
        if (fp == NULL) {
            fprintf(stderr, "ERROR: cannot open %s for writing\n", json_path);
            return 2;
        }
    }

    fprintf(fp,
        "{\n"
        "  \"schema_version\": \"1.0\",\n"
        "  \"component\": \"qnx_shield_sheaf_h1_and_wald_sprt\",\n"
        "  \"platform\": \"%s\",\n"
        "  \"arch\": \"%s\",\n"
        "  \"rdcycle_source\": \"%s\",\n"
        "  \"rdcycle_freq_hz\": %llu,\n"
        "  \"all_invariants_passed\": %s,\n"
        "  \"sheaf_h1_localizer\": {\n"
        "    \"reference\": \"Hansen & Ghrist (2019), Cellular Sheaf Laplacian E_{H^1} = ||delta^0 x||_2^2 on K_4\",\n"
        "    \"scenarios_total\": %u,\n"
        "    \"nominal_scenarios\": %u,\n"
        "    \"spoof_scenarios\": %u,\n"
        "    \"auroc\": %.6f,\n"
        "    \"true_positive_rate\": %.6f,\n"
        "    \"false_positive_rate\": %.6f,\n"
        "    \"false_positives\": %u,\n"
        "    \"true_positives\": %u,\n"
        "    \"exact_localization_accuracy\": %.6f,\n"
        "    \"exact_localizations\": %u,\n"
        "    \"per_sensor_localization_accuracy\": {\n"
        "      \"odom\": %.6f,\n"
        "      \"imu\": %.6f,\n"
        "      \"lidar\": %.6f,\n"
        "      \"tracker\": %.6f\n"
        "    },\n"
        "    \"actions_on_spoof\": {\n"
        "      \"widen_margin\": %u,\n"
        "      \"fail_closed_brake\": %u\n"
        "    },\n"
        "    \"fail_closed_nan_passed\": %s,\n"
        "    \"multi_sensor_quorum_loss_brake_passed\": %s,\n"
        "    \"latency_us\": {\n"
        "      \"p50\": %.3f,\n"
        "      \"p95\": %.3f,\n"
        "      \"p99\": %.3f,\n"
        "      \"max\": %.3f,\n"
        "      \"avg_batch_incl_gen\": %.3f\n"
        "    },\n"
        "    \"rdcycle_ticks\": {\n"
        "      \"p50\": %llu,\n"
        "      \"p95\": %llu,\n"
        "      \"p99\": %llu,\n"
        "      \"max\": %llu\n"
        "    }\n"
        "  },\n"
        "  \"wald_sprt_chatter_brake\": {\n"
        "    \"reference\": \"Wald (1945) SPRT + Lohmiller & Slotine (1998) Contraction Analysis (16-step ring)\",\n"
        "    \"traces_total\": %u,\n"
        "    \"nominal_traces\": %u,\n"
        "    \"chatter_traces\": %u,\n"
        "    \"steps_per_trace\": %u,\n"
        "    \"total_steps_evaluated\": %llu,\n"
        "    \"catch_rate\": %.6f,\n"
        "    \"false_alarm_rate\": %.6f,\n"
        "    \"true_positives\": %u,\n"
        "    \"false_alarms\": %u,\n"
        "    \"mean_steps_to_detect\": %.3f,\n"
        "    \"escape_oscillation_energy_ratio\": %.6f,\n"
        "    \"escape_l2_bound_passed\": %s,\n"
        "    \"fail_closed_nan_passed\": %s,\n"
        "    \"latency_us\": {\n"
        "      \"p50\": %.3f,\n"
        "      \"p95\": %.3f,\n"
        "      \"p99\": %.3f,\n"
        "      \"max\": %.3f,\n"
        "      \"avg_batch_incl_gen\": %.3f\n"
        "    },\n"
        "    \"rdcycle_ticks\": {\n"
        "      \"p50\": %llu,\n"
        "      \"p95\": %llu,\n"
        "      \"p99\": %llu,\n"
        "      \"max\": %llu\n"
        "    }\n"
        "  }\n"
        "}\n",
        platform_str,
        arch_str,
        rdcycle_src,
        (unsigned long long)cbf_rdcycle_freq_hz(),
        all_invariants_passed ? "true" : "false",
        SHEAF_N_TOTAL,
        SHEAF_N_NOMINAL,
        SHEAF_N_SPOOF,
        sheaf_auroc,
        sheaf_tpr,
        sheaf_fpr,
        sheaf_fp,
        sheaf_tp,
        sheaf_loc_acc,
        sheaf_loc_correct,
        (double)sheaf_per_sensor_correct[0] / (double)sheaf_per_sensor_total[0],
        (double)sheaf_per_sensor_correct[1] / (double)sheaf_per_sensor_total[1],
        (double)sheaf_per_sensor_correct[2] / (double)sheaf_per_sensor_total[2],
        (double)sheaf_per_sensor_correct[3] / (double)sheaf_per_sensor_total[3],
        sheaf_action_widen,
        sheaf_action_brake,
        sheaf_nan_ok ? "true" : "false",
        sheaf_multi_ok ? "true" : "false",
        (double)percentile_u64(sheaf_lat_ns, SHEAF_N_TOTAL, 0.50) / 1000.0,
        (double)percentile_u64(sheaf_lat_ns, SHEAF_N_TOTAL, 0.95) / 1000.0,
        (double)percentile_u64(sheaf_lat_ns, SHEAF_N_TOTAL, 0.99) / 1000.0,
        (double)percentile_u64(sheaf_lat_ns, SHEAF_N_TOTAL, 1.00) / 1000.0,
        sheaf_avg_us,
        (unsigned long long)percentile_u64(sheaf_lat_cyc, SHEAF_N_TOTAL, 0.50),
        (unsigned long long)percentile_u64(sheaf_lat_cyc, SHEAF_N_TOTAL, 0.95),
        (unsigned long long)percentile_u64(sheaf_lat_cyc, SHEAF_N_TOTAL, 0.99),
        (unsigned long long)percentile_u64(sheaf_lat_cyc, SHEAF_N_TOTAL, 1.00),
        SPRT_N_TOTAL,
        SPRT_N_NOMINAL,
        SPRT_N_CHATTER,
        SPRT_TRACE_STEPS,
        (unsigned long long)sprt_total_steps,
        sprt_catch_rate,
        sprt_far,
        sprt_tp,
        sprt_fp,
        sprt_mean_steps,
        sprt_osc_ratio,
        sprt_escape_bounded_ok ? "true" : "false",
        sprt_nan_ok ? "true" : "false",
        (double)percentile_u64(sprt_lat_ns, sprt_lat_idx, 0.50) / 1000.0,
        (double)percentile_u64(sprt_lat_ns, sprt_lat_idx, 0.95) / 1000.0,
        (double)percentile_u64(sprt_lat_ns, sprt_lat_idx, 0.99) / 1000.0,
        (double)percentile_u64(sprt_lat_ns, sprt_lat_idx, 1.00) / 1000.0,
        sprt_avg_us,
        (unsigned long long)percentile_u64(sprt_lat_cyc, sprt_lat_idx, 0.50),
        (unsigned long long)percentile_u64(sprt_lat_cyc, sprt_lat_idx, 0.95),
        (unsigned long long)percentile_u64(sprt_lat_cyc, sprt_lat_idx, 0.99),
        (unsigned long long)percentile_u64(sprt_lat_cyc, sprt_lat_idx, 1.00)
    );

    if (json_path != NULL) {
        fclose(fp);
    }

    return all_invariants_passed ? 0 : 1;
}
