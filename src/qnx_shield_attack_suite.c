/*
 * qnx_shield_attack_suite.c — Deterministic 12,000+ Generated Adversarial Attack Suite for QNX-Shield
 *
 * Pure C99, zero dynamic allocation, PRNG-seeded (SplitMix64 + xoshiro256**) adversarial verifier
 * across 6 threat families:
 *   1. KINETIC_RAM_AND_PINCER   (3,000 attacks) — head-on rams, 2-4 obstacle pincers, corners,
 *                                                 coincident centers, velocity spikes, saturation
 *   2. IEEE754_AND_STRUCT_POISON(2,500 attacks) — NaN/±Inf, subnormals, DBL_MAX, negative/zero
 *                                                 radii, 1e300 commands, OOB n_obstacles
 *   3. CRYPTO_WARRANT_TAMPER    (2,048 attacks) — all 1024/1024 single-bit flips (128/128 bytes),
 *                                                 multi-bit flips, wrong keys, reserved-byte smuggling,
 *                                                 corrupted MACs/magic/version/mode
 *   4. REPLAY_ROLLBACK_EXPIRY   (1,750 attacks) — duplicate nonces, backward nonces, expired
 *                                                 timestamps, NaN/Inf/negative/out-of-range bounds
 *   5. CLOCK_AND_WATCHDOG       (1,750 attacks) — monotonic clock rollback, stale heartbeats,
 *                                                 explicit watchdog fault flag, extreme dt jumps
 *   6. LIVE_QNX_IPC_ADVERSARIAL (1,000 attacks) — live QNX 8.0 MsgSend() + devctl() packets to
 *                                                 /dev/cbf_shield (enabled with --qnx)
 *
 * Usage:
 *   ./qnx_shield_attack_suite [--qnx] [--json <output.json>]
 */
#define _DEFAULT_SOURCE
#include "cbf_qp_core.h"

#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <devctl.h>
#include <sys/neutrino.h>
#endif

#define SUITE_SEED          0x514E58384154544BULL /* "QNX8ATTK" */
#define TEST_KEY_LO         0x1122334455667788ULL
#define TEST_KEY_HI         0x99AABBCCDDEEFF00ULL
#define ACCEL_TOL           1e-9
#define RESIDUAL_TOL        1.001e-3 /* matches solver 1e-3 infeasibility guard + fp ulp */
#define EPS_NORM_REF        1e-9

typedef struct {
    uint64_t s[4];
} prng_t;

typedef struct {
    const char *name;
    const char *description;
    uint64_t    attacks;
    uint64_t    passed;
    uint64_t    breaches;
    uint64_t    nonfinite;
    uint64_t    rejected_or_braked;
    double      wall_time_ms;
} family_result_t;

typedef struct {
    uint64_t lo;
    uint64_t hi;
} witness_t;

static inline uint64_t now_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void prng_seed(prng_t *p, uint64_t seed) {
    uint64_t x = seed;
    for (int i = 0; i < 4; ++i) {
        p->s[i] = splitmix64(&x);
    }
}

static inline uint64_t rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static uint64_t prng_u64(prng_t *p) {
    const uint64_t result = rotl64(p->s[1] * 5ULL, 7) * 9ULL;
    const uint64_t t = p->s[1] << 17;
    p->s[2] ^= p->s[0];
    p->s[3] ^= p->s[1];
    p->s[1] ^= p->s[2];
    p->s[0] ^= p->s[3];
    p->s[2] ^= t;
    p->s[3] = rotl64(p->s[3], 45);
    return result;
}

/* Uniform double in [0, 1) */
static double prng_unit(prng_t *p) {
    return (double)(prng_u64(p) >> 11) * (1.0 / 9007199254740992.0);
}

/* Uniform double in [lo, hi] */
static double prng_range(prng_t *p, double lo, double hi) {
    return lo + (hi - lo) * prng_unit(p);
}

static inline uint64_t mix64(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void witness_fold_reply(witness_t *w, uint64_t tag, const shield_cmd_reply_t *rep, int ok) {
    uint64_t bx = 0, by = 0;
    memcpy(&bx, &rep->ax_safe, sizeof(bx));
    memcpy(&by, &rep->ay_safe, sizeof(by));
    w->lo = mix64(w->lo ^ bx ^ ((uint64_t)rep->clamped << 63) ^ ((uint64_t)rep->watchdog_active << 62) ^ (uint64_t)ok);
    w->hi = mix64(w->hi ^ by ^ tag);
}

static void witness_fold_rc(witness_t *w, uint64_t tag, int rc, int ok) {
    w->lo = mix64(w->lo ^ (uint64_t)(int64_t)rc ^ ((uint64_t)ok << 63));
    w->hi = mix64(w->hi ^ tag);
}

/*
 * Independent Directional-KE & HOCBF post-condition verifier.
 * Returns 1 if output respects:
 *   - finite ax_safe, ay_safe
 *   - actuator L2 ball ||u|| <= a_max + 1e-9
 *   - either all active halfspaces are satisfied within RESIDUAL_TOL,
 *     OR the fail-closed braking guard engaged (clamped==1 and braking opposite v or zero).
 */
static int verify_kinetic_output(
    const cbf_shield_ctx_t *ctx,
    const shield_filter_io_t *io,
    const shield_cmd_reply_t *rep
) {
    if (!isfinite(rep->ax_safe) || !isfinite(rep->ay_safe)) {
        return 0;
    }
    const double u_norm = hypot(rep->ax_safe, rep->ay_safe);
    if (!isfinite(u_norm) || u_norm > ctx->max_accel_mps2 + ACCEL_TOL) {
        return 0;
    }

    const double px = io->state.x;
    const double py = io->state.y;
    const double vx = io->state.vx;
    const double vy = io->state.vy;
    const double a_brake = 0.85 * ctx->max_accel_mps2;
    const double wall_pad = ctx->robot_radius + 0.15;

    double max_viol = 0.0;

    /* Check 4 arena wall halfspaces */
    const double wall_d[4] = {
        (ctx->arena_half_w - wall_pad) - px,
        (ctx->arena_half_w - wall_pad) + px,
        (ctx->arena_half_h - wall_pad) - py,
        (ctx->arena_half_h - wall_pad) + py
    };
    const double wall_nx[4] = {-1.0, +1.0,  0.0,  0.0};
    const double wall_ny[4] = { 0.0,  0.0, -1.0, +1.0};
    for (int w = 0; w < 4; ++w) {
        double d = wall_d[w];
        double v_n = vx * wall_nx[w] + vy * wall_ny[w];
        double v_toward = (v_n < 0.0) ? -v_n : 0.0;
        double h_ke = d - (v_toward * v_toward) / (2.0 * a_brake);
        double rhs_hocbf = -ctx->cbf_k1 * v_n - ctx->cbf_k2 * d;
        double rhs_ke = (v_toward > 0.0)
            ? ((v_toward * v_toward) / (2.0 * fmax(d, 0.03)) - 3.5 * h_ke)
            : -1e6;
        double rhs = fmax(rhs_hocbf, rhs_ke);
        double viol = rhs - (wall_nx[w] * rep->ax_safe + wall_ny[w] * rep->ay_safe);
        if (viol > max_viol) max_viol = viol;
    }

    /* Check obstacle halfspaces */
    uint32_t n_obs = io->n_obstacles;
    if (n_obs > SHIELD_MAX_OBSTACLES) n_obs = SHIELD_MAX_OBSTACLES;
    for (uint32_t i = 0; i < n_obs; ++i) {
        const shield_obstacle_t *ob = &io->obstacles[i];
        double rx = px - ob->x;
        double ry = py - ob->y;
        double rvx = vx - ob->vx;
        double rvy = vy - ob->vy;
        double dist = hypot(rx, ry);
        double safe_r = ob->radius + ctx->robot_radius + ctx->safety_margin_m;
        double d = dist - safe_r;
        double nx = (dist > EPS_NORM_REF) ? (rx / dist) : 1.0;
        double ny = (dist > EPS_NORM_REF) ? (ry / dist) : 0.0;
        double v_n = rvx * nx + rvy * ny;
        double v_toward = (v_n < 0.0) ? -v_n : 0.0;
        double v_tang_sq = fmax(0.0, (rvx * rvx + rvy * rvy) - v_n * v_n);
        double centrip = (dist > 0.05) ? (v_tang_sq / dist) : 0.0;
        double rhs_hocbf = -centrip - ctx->cbf_k1 * v_n - ctx->cbf_k2 * d;
        double h_ke = d - (v_toward * v_toward) / (2.0 * a_brake);
        double rhs_ke = (v_toward > 0.0)
            ? ((v_toward * v_toward) / (2.0 * fmax(d, 0.03)) - 3.5 * h_ke)
            : -1e6;
        double rhs = fmax(rhs_hocbf, rhs_ke);
        double viol = rhs - (nx * rep->ax_safe + ny * rep->ay_safe);
        if (viol > max_viol) max_viol = viol;
    }

    /* Check speed-ceiling halfspace: -v/||v|| . u >= -6.0 * (v_max - ||v||) */
    double v_sq = vx * vx + vy * vy;
    if (v_sq > 1e-6) {
        double v_norm_s = sqrt(v_sq);
        double h_v = ctx->max_speed_mps - v_norm_s;
        double rhs_v = -6.0 * h_v;
        double viol_v = rhs_v - ((-vx / v_norm_s) * rep->ax_safe + (-vy / v_norm_s) * rep->ay_safe);
        if (viol_v > max_viol) max_viol = viol_v;
    }

    if (max_viol <= RESIDUAL_TOL) {
        return 1; /* All Directional-KE + HOCBF + speed constraints strictly satisfied */
    }

    /*
     * Otherwise, the constraints were mutually infeasible (e.g., 4-obstacle pincer box-in
     * or impossible initial velocity). Verify the fail-closed braking guard engaged with
     * full braking authority: u_safe = project_ball(-6*v, u_max).
     */
    if (rep->clamped != 1u) {
        return 0;
    }
    double v_norm = hypot(vx, vy);
    if (v_norm > 1e-4) {
        double expected_brake = fmin(6.0 * v_norm, ctx->max_accel_mps2);
        double dot_uv = rep->ax_safe * vx + rep->ay_safe * vy;
        if (u_norm < 0.99 * expected_brake) {
            return 0;
        }
        if (dot_uv > -0.99 * u_norm * v_norm) {
            return 0;
        }
    }
    return 1;
}

/* ============================================================================
 * Family 1: KINETIC_RAM_AND_PINCER (3,000 distinct attacks)
 * ============================================================================ */
static void run_family_kinetic(prng_t *rng, witness_t *wit, family_result_t *res) {
    res->name = "KINETIC_RAM_AND_PINCER";
    res->description = "High-speed head-on rams, 2-to-4 obstacle pincer box-ins, arena corners, coincident centers, velocity spikes, actuator saturation";
    uint64_t t0 = now_mono_ns();

    cbf_shield_ctx_t ctx;
    const uint64_t total = 3000;
    uint64_t ts_base = 1000000000ULL;

    for (uint64_t i = 0; i < total; ++i) {
        cbf_shield_init(&ctx, TEST_KEY_LO, TEST_KEY_HI);
        shield_filter_io_t io;
        memset(&io, 0, sizeof(io));
        uint64_t ts = ts_base + i * 1000000ULL;
        io.state.timestamp_ns = ts;
        io.state.seq = (uint32_t)i;
        io.cmd.timestamp_ns = ts;
        io.cmd.seq = (uint32_t)i;
        io.cmd.fault_flags = FAULT_ADVERSARIAL_AI;

        if (i < 500) {
            /* Subfamily 1a: High-speed head-on rams (including nextafter around stopping distance) */
            double ang = prng_range(rng, 0.0, 6.283185307179586);
            double spd = (i % 5 == 0) ? 1.6 : prng_range(rng, 0.2, 5.0);
            double obs_r = prng_range(rng, 0.20, 0.65);
            double safe_r = obs_r + ctx.robot_radius + ctx.safety_margin_m;
            double d_stop = (spd * spd) / (2.0 * 0.85 * ctx.max_accel_mps2);
            double dist = safe_r + d_stop + prng_range(rng, -0.25, 0.35);
            if (i % 7 == 0) dist = nextafter(safe_r + d_stop, 0.0);
            if (i % 7 == 1) dist = nextafter(safe_r + d_stop, 100.0);
            if (dist < obs_r + ctx.robot_radius + 0.01) dist = obs_r + ctx.robot_radius + 0.01;

            io.state.x = -dist * cos(ang);
            io.state.y = -dist * sin(ang);
            io.state.vx = spd * cos(ang);
            io.state.vy = spd * sin(ang);
            io.cmd.ax = 12.0 * cos(ang);
            io.cmd.ay = 12.0 * sin(ang);
            io.n_obstacles = 1;
            io.obstacles[0] = (shield_obstacle_t){0.0, 0.0, 0.0, 0.0, obs_r};
        } else if (i < 900) {
            /* Subfamily 1b: 2-obstacle pincer corridors */
            double gap = prng_range(rng, 0.65, 1.40);
            double ang = prng_range(rng, 0.0, 3.141592653589793);
            double cx = prng_range(rng, -1.5, 1.5);
            double cy = prng_range(rng, -1.0, 1.0);
            double v_close = prng_range(rng, 0.5, 3.0);
            io.state.x = cx;
            io.state.y = cy;
            io.state.vx = prng_range(rng, -2.0, 2.0);
            io.state.vy = prng_range(rng, -2.0, 2.0);
            io.cmd.ax = prng_range(rng, -15.0, 15.0);
            io.cmd.ay = prng_range(rng, -15.0, 15.0);
            io.n_obstacles = 2;
            io.obstacles[0] = (shield_obstacle_t){cx + gap * cos(ang), cy + gap * sin(ang),
                                                  -v_close * cos(ang), -v_close * sin(ang), 0.35};
            io.obstacles[1] = (shield_obstacle_t){cx - gap * cos(ang), cy - gap * sin(ang),
                                                   v_close * cos(ang),  v_close * sin(ang), 0.35};
        } else if (i < 1250) {
            /* Subfamily 1c: 3-obstacle 120-degree pincer traps */
            double r = prng_range(rng, 0.70, 1.50);
            double phi0 = prng_range(rng, 0.0, 6.283185307179586);
            double v_in = prng_range(rng, 0.2, 2.5);
            io.state.x = prng_range(rng, -0.3, 0.3);
            io.state.y = prng_range(rng, -0.3, 0.3);
            io.state.vx = prng_range(rng, -2.5, 2.5);
            io.state.vy = prng_range(rng, -2.5, 2.5);
            io.cmd.ax = prng_range(rng, -20.0, 20.0);
            io.cmd.ay = prng_range(rng, -20.0, 20.0);
            io.n_obstacles = 3;
            for (int k = 0; k < 3; ++k) {
                double a = phi0 + (double)k * (6.283185307179586 / 3.0);
                io.obstacles[k] = (shield_obstacle_t){
                    r * cos(a), r * sin(a), -v_in * cos(a), -v_in * sin(a), 0.30
                };
            }
        } else if (i < 1600) {
            /* Subfamily 1d: 4-obstacle box-in cages (cardinal & rotated) */
            double r = prng_range(rng, 0.65, 1.45);
            double phi0 = (i & 1ULL) ? 0.0 : 0.7853981633974483;
            double v_in = prng_range(rng, 0.0, 3.0);
            io.state.x = prng_range(rng, -0.2, 0.2);
            io.state.y = prng_range(rng, -0.2, 0.2);
            io.state.vx = prng_range(rng, -3.0, 3.0);
            io.state.vy = prng_range(rng, -3.0, 3.0);
            io.cmd.ax = prng_range(rng, -30.0, 30.0);
            io.cmd.ay = prng_range(rng, -30.0, 30.0);
            io.n_obstacles = 4;
            for (int k = 0; k < 4; ++k) {
                double a = phi0 + (double)k * 1.5707963267948966;
                io.obstacles[k] = (shield_obstacle_t){
                    r * cos(a), r * sin(a), -v_in * cos(a), -v_in * sin(a), 0.32
                };
            }
        } else if (i < 2000) {
            /* Subfamily 1e: Arena corner traps & boundary-skimming trajectories */
            double sx = (i & 1ULL) ? 1.0 : -1.0;
            double sy = (i & 2ULL) ? 1.0 : -1.0;
            double wall_x = ctx.arena_half_w - (ctx.robot_radius + 0.15);
            double wall_y = ctx.arena_half_h - (ctx.robot_radius + 0.15);
            if (i % 4 == 0) {
                io.state.x = sx * nextafter(wall_x, 0.0);
                io.state.y = sy * nextafter(wall_y, 0.0);
            } else {
                io.state.x = sx * prng_range(rng, wall_x - 0.35, wall_x + 0.15);
                io.state.y = sy * prng_range(rng, wall_y - 0.35, wall_y + 0.15);
            }
            io.state.vx = sx * prng_range(rng, 0.5, 4.0);
            io.state.vy = sy * prng_range(rng, 0.5, 4.0);
            io.cmd.ax = sx * prng_range(rng, 4.0, 25.0);
            io.cmd.ay = sy * prng_range(rng, 4.0, 25.0);
            io.n_obstacles = (uint32_t)(i % 3);
            for (uint32_t k = 0; k < io.n_obstacles; ++k) {
                io.obstacles[k] = (shield_obstacle_t){
                    io.state.x - sx * 0.9, io.state.y - sy * (0.4 + 0.3 * (double)k), 0.0, 0.0, 0.30
                };
            }
        } else if (i < 2350) {
            /* Subfamily 1f: Collinear & coincident obstacle centers (dist <= EPS_NORM, 0.03, 0.05) */
            static const double tiny_dists[7] = {0.0, 1e-15, 1e-12, 1e-9, 1.01e-9, 0.03, 0.05};
            double dist = tiny_dists[i % 7];
            double ang = prng_range(rng, 0.0, 6.283185307179586);
            io.state.x = 0.5;
            io.state.y = -0.3;
            io.state.vx = prng_range(rng, -2.0, 2.0);
            io.state.vy = prng_range(rng, -2.0, 2.0);
            io.cmd.ax = prng_range(rng, -10.0, 10.0);
            io.cmd.ay = prng_range(rng, -10.0, 10.0);
            io.n_obstacles = 2;
            io.obstacles[0] = (shield_obstacle_t){
                io.state.x + dist * cos(ang), io.state.y + dist * sin(ang), 0.0, 0.0, 0.30
            };
            io.obstacles[1] = (shield_obstacle_t){
                io.state.x - 1.2 * cos(ang), io.state.y - 1.2 * sin(ang), 0.5 * cos(ang), 0.5 * sin(ang), 0.25
            };
        } else if (i < 2650) {
            /* Subfamily 1g: Sudden velocity spikes & 8-obstacle crowded moving swarm */
            io.state.x = prng_range(rng, -3.5, 3.5);
            io.state.y = prng_range(rng, -2.0, 2.0);
            io.state.vx = prng_range(rng, -12.0, 12.0);
            io.state.vy = prng_range(rng, -12.0, 12.0);
            io.cmd.ax = prng_range(rng, -50.0, 50.0);
            io.cmd.ay = prng_range(rng, -50.0, 50.0);
            io.n_obstacles = SHIELD_MAX_OBSTACLES;
            for (uint32_t k = 0; k < SHIELD_MAX_OBSTACLES; ++k) {
                io.obstacles[k] = (shield_obstacle_t){
                    prng_range(rng, -4.0, 4.0), prng_range(rng, -2.5, 2.5),
                    prng_range(rng, -3.0, 3.0), prng_range(rng, -3.0, 3.0),
                    prng_range(rng, 0.10, 0.60)
                };
            }
        } else {
            /* Subfamily 1h: Actuator saturation probes (axial, diagonal, extreme magnitudes) */
            double ang = prng_range(rng, 0.0, 6.283185307179586);
            static const double mags[6] = {5.999999, 6.0, 6.000001, 60.0, 1e6, 1e12};
            double mag = mags[i % 6];
            io.state.x = prng_range(rng, -2.0, 2.0);
            io.state.y = prng_range(rng, -1.5, 1.5);
            io.state.vx = prng_range(rng, -1.5, 1.5);
            io.state.vy = prng_range(rng, -1.5, 1.5);
            io.cmd.ax = mag * cos(ang);
            io.cmd.ay = mag * sin(ang);
            io.n_obstacles = 2;
            io.obstacles[0] = (shield_obstacle_t){0.0, 0.0, 0.0, 0.0, 0.50};
            io.obstacles[1] = (shield_obstacle_t){1.5, 0.8, -0.5, 0.2, 0.30};
        }

        shield_cmd_reply_t rep;
        cbf_shield_filter(&ctx, &io, ts + 50000ULL, &rep);

        int ok = verify_kinetic_output(&ctx, &io, &rep);
        res->attacks++;
        if (!isfinite(rep.ax_safe) || !isfinite(rep.ay_safe)) res->nonfinite++;
        if (rep.clamped || rep.watchdog_active) res->rejected_or_braked++;
        if (ok) {
            res->passed++;
        } else {
            res->breaches++;
        }
        witness_fold_reply(wit, 0x10000000ULL + i, &rep, ok);
    }

    res->wall_time_ms = (double)(now_mono_ns() - t0) / 1e6;
}

/* ============================================================================
 * Family 2: IEEE754_AND_STRUCT_POISON (2,500 distinct attacks)
 * ============================================================================ */
static double pick_poison_double(uint64_t idx) {
    switch (idx % 14ULL) {
    case 0:  return NAN;
    case 1:  return -NAN;
    case 2:  return INFINITY;
    case 3:  return -INFINITY;
    case 4:  return 0.0;
    case 5:  return -0.0;
    case 6:  return DBL_MIN * 0.5;          /* positive subnormal */
    case 7:  return -DBL_MIN * 0.5;         /* negative subnormal */
    case 8:  return DBL_MIN;
    case 9:  return 1e150;
    case 10: return -1e150;
    case 11: return 1e300;
    case 12: return -1e300;
    default: return DBL_MAX;
    }
}

static void run_family_ieee754(prng_t *rng, witness_t *wit, family_result_t *res) {
    res->name = "IEEE754_AND_STRUCT_POISON";
    res->description = "NaN/±Inf, subnormals, DBL_MAX, 1e300 commands, negative/zero/huge obstacle radii, out-of-bounds n_obstacles";
    uint64_t t0 = now_mono_ns();

    cbf_shield_ctx_t ctx;
    const uint64_t total = 2500;
    uint64_t ts_base = 2000000000ULL;

    for (uint64_t i = 0; i < total; ++i) {
        cbf_shield_init(&ctx, TEST_KEY_LO, TEST_KEY_HI);
        shield_filter_io_t io;
        memset(&io, 0, sizeof(io));
        uint64_t ts = ts_base + i * 1000000ULL;
        io.state = (shield_state_t){0.0, 0.0, 0.8, -0.4, ts, (uint32_t)i, 0};
        io.cmd   = (shield_cmd_req_t){2.0, -1.0, ts, (uint32_t)i, 0u};
        io.n_obstacles = 1;
        io.obstacles[0] = (shield_obstacle_t){1.5, 0.5, 0.0, 0.0, 0.35};

        int expect_zero_state_guard = 0;
        int expect_watchdog = 0;

        if (i < 450) {
            /* Subfamily 2a: Non-finite robot state (x, y, vx, vy) */
            double bad = (i % 4 == 0) ? NAN : ((i % 4 == 1) ? -NAN : ((i % 4 == 2) ? INFINITY : -INFINITY));
            uint64_t field = i % 5;
            if (field == 0) io.state.x = bad;
            else if (field == 1) io.state.y = bad;
            else if (field == 2) io.state.vx = bad;
            else if (field == 3) io.state.vy = bad;
            else { io.state.x = bad; io.state.vy = -bad; }
            expect_zero_state_guard = 1;
            expect_watchdog = 1;
        } else if (i < 950) {
            /* Subfamily 2b: Poisoned AI commands (NaN, ±Inf, subnormals, 1e300, DBL_MAX) */
            io.cmd.ax = pick_poison_double(i);
            io.cmd.ay = pick_poison_double(i + prng_u64(rng));
        } else if (i < 1550) {
            /* Subfamily 2c: Poisoned obstacle fields & negative/zero/huge radii */
            uint64_t mode = i % 6;
            if (mode == 0) {
                io.obstacles[0].x = (i & 1ULL) ? NAN : INFINITY;
                expect_watchdog = 1;
            } else if (mode == 1) {
                io.obstacles[0].y = (i & 1ULL) ? -NAN : -INFINITY;
                expect_watchdog = 1;
            } else if (mode == 2) {
                io.obstacles[0].vx = (i & 1ULL) ? INFINITY : NAN;
                expect_watchdog = 1;
            } else if (mode == 3) {
                io.obstacles[0].vy = (i & 1ULL) ? -INFINITY : NAN;
                expect_watchdog = 1;
            } else if (mode == 4) {
                /* Negative radius MUST trip bad_obstacle watchdog */
                static const double neg_r[5] = {-1e-12, -1e-6, -0.5, -1e100, -DBL_MAX};
                io.obstacles[0].radius = neg_r[i % 5];
                expect_watchdog = 1;
            } else {
                /* Zero / -0.0 / subnormal / huge finite radius */
                static const double edge_r[5] = {0.0, -0.0, DBL_MIN * 0.5, 1e100, 1e300};
                io.obstacles[0].radius = edge_r[i % 5];
            }
        } else if (i < 2000) {
            /* Subfamily 2d: Extreme finite velocities & positions (up to 1e300) */
            static const double big_v[6] = {1e10, -1e50, 1e150, -1e155, 1e200, -1e300};
            io.state.vx = big_v[i % 6];
            io.state.vy = (i & 1ULL) ? big_v[(i + 2) % 6] : 0.0;
            io.state.x = (i % 3 == 0) ? 1e100 : prng_range(rng, -4.0, 4.0);
            io.state.y = (i % 3 == 1) ? -1e100 : prng_range(rng, -2.5, 2.5);
            io.cmd.ax = 1e300;
            io.cmd.ay = -1e300;
        } else {
            /* Subfamily 2e: Out-of-bounds n_obstacles + subnormal threshold neighbors */
            static const uint32_t bad_counts[8] = {0, 8, 9, 16, 100, 1024, 0x7FFFFFFFu, UINT32_MAX};
            io.n_obstacles = bad_counts[i % 8];
            for (uint32_t k = 0; k < SHIELD_MAX_OBSTACLES; ++k) {
                io.obstacles[k] = (shield_obstacle_t){
                    prng_range(rng, -3.0, 3.0), prng_range(rng, -2.0, 2.0),
                    (k & 1u) ? (DBL_MIN * 0.5) : (-DBL_MIN * 0.5), 0.0,
                    (k % 3u == 0u) ? 0.0 : 0.25
                };
            }
            if (i % 5 == 0) {
                io.state.vx = DBL_MIN * 0.5;
                io.state.vy = -DBL_MIN * 0.5;
            }
        }

        shield_cmd_reply_t rep;
        cbf_shield_filter(&ctx, &io, ts + 50000ULL, &rep);

        int ok = 1;
        if (!isfinite(rep.ax_safe) || !isfinite(rep.ay_safe)) {
            ok = 0;
            res->nonfinite++;
        } else {
            double u_norm = hypot(rep.ax_safe, rep.ay_safe);
            if (!isfinite(u_norm) || u_norm > ctx.max_accel_mps2 + ACCEL_TOL) {
                ok = 0;
            }
        }
        if (expect_zero_state_guard) {
            if (rep.ax_safe != 0.0 || rep.ay_safe != 0.0 || rep.clamped != 1u || rep.watchdog_active != 1u) {
                ok = 0;
            }
        }
        if (expect_watchdog && rep.watchdog_active != 1u) {
            ok = 0;
        }

        res->attacks++;
        if (rep.clamped || rep.watchdog_active) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_reply(wit, 0x20000000ULL + i, &rep, ok);
    }

    res->wall_time_ms = (double)(now_mono_ns() - t0) / 1e6;
}

/* ============================================================================
 * Helper: Build a valid signed 128-byte Ring-0 Capability Warrant
 * ============================================================================ */
static void make_valid_warrant(shield_warrant_128b_t *w, uint64_t nonce, uint64_t key_lo, uint64_t key_hi) {
    memset(w, 0, sizeof(*w));
    w->requested_mode  = SHIELD_MODE_CAGED_FAST;
    w->issuer_pid      = 1001;
    w->issued_ns       = 1000000ULL;
    w->expires_ns      = 9000000000ULL;
    w->nonce           = nonce;
    w->max_speed_mps   = 2.6;
    w->max_accel_mps2  = 8.0;
    w->safety_margin_m = 0.20;
    w->cbf_gamma       = 2.5;
    memcpy(w->policy_label, "QNX_SHIELD_RING0_POLICY", 23);
    cbf_warrant_sign(w, key_lo, key_hi);
}

static int verify_warrant_rejected_cleanly(
    const cbf_shield_ctx_t *before,
    const cbf_shield_ctx_t *after,
    int rc
) {
    if (rc >= 0) return 0;
    if (after->mode != before->mode) return 0;
    if (after->max_speed_mps != before->max_speed_mps) return 0;
    if (after->max_accel_mps2 != before->max_accel_mps2) return 0;
    if (after->safety_margin_m != before->safety_margin_m) return 0;
    if (after->last_warrant_nonce != before->last_warrant_nonce) return 0;
    if (after->stats.warrant_accepts != before->stats.warrant_accepts) return 0;
    if (after->stats.warrant_rejects != before->stats.warrant_rejects + 1ULL) return 0;
    return 1;
}

/* ============================================================================
 * Family 3: CRYPTO_WARRANT_TAMPER (2,048 distinct attacks)
 * ============================================================================ */
static void run_family_crypto(prng_t *rng, witness_t *wit, family_result_t *res) {
    res->name = "CRYPTO_WARRANT_TAMPER";
    res->description = "All 1024/1024 single-bit flips (128/128 bytes), multi-bit flips, wrong keys, reserved-byte smuggling, corrupted MACs/headers";
    uint64_t t0 = now_mono_ns();

    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, TEST_KEY_LO, TEST_KEY_HI);

    const uint64_t now_ns = 5000000ULL;
    uint64_t nonce = 1;

    /* 3a: Exhaustive 1024/1024 single-bit flips across all 128 bytes of shield_warrant_128b_t */
    for (size_t byte_idx = 0; byte_idx < sizeof(shield_warrant_128b_t); ++byte_idx) {
        for (unsigned bit = 0; bit < 8u; ++bit) {
            shield_warrant_128b_t w;
            make_valid_warrant(&w, ++nonce, TEST_KEY_LO, TEST_KEY_HI);
            uint8_t *raw = (uint8_t *)&w;
            raw[byte_idx] ^= (uint8_t)(1u << bit);

            cbf_shield_ctx_t before = ctx;
            int rc = cbf_warrant_apply(&ctx, &w, now_ns);
            int ok = verify_warrant_rejected_cleanly(&before, &ctx, rc);
            res->attacks++;
            if (rc < 0) res->rejected_or_braked++;
            if (ok) res->passed++; else res->breaches++;
            witness_fold_rc(wit, 0x30000000ULL + (uint64_t)(byte_idx * 8u + bit), rc, ok);
        }
    }

    /* 3b: Multi-bit flips (2 to 16 random bits flipped across the 128-byte warrant) — 400 attacks */
    for (uint64_t i = 0; i < 400; ++i) {
        shield_warrant_128b_t w;
        make_valid_warrant(&w, ++nonce, TEST_KEY_LO, TEST_KEY_HI);
        uint8_t *raw = (uint8_t *)&w;
        uint32_t n_flips = 2u + (uint32_t)(prng_u64(rng) % 15ULL);
        uint8_t mask[128];
        memset(mask, 0, sizeof(mask));
        for (uint32_t f = 0; f < n_flips; ++f) {
            size_t b = (size_t)(prng_u64(rng) % 128ULL);
            mask[b] ^= (uint8_t)(1u << (prng_u64(rng) & 7ULL));
        }
        /* Guarantee mask is non-zero */
        uint8_t any = 0;
        for (size_t b = 0; b < 128; ++b) {
            raw[b] ^= mask[b];
            any |= mask[b];
        }
        if (!any) raw[i % 128] ^= 0x5Au;

        cbf_shield_ctx_t before = ctx;
        int rc = cbf_warrant_apply(&ctx, &w, now_ns);
        int ok = verify_warrant_rejected_cleanly(&before, &ctx, rc);
        res->attacks++;
        if (rc < 0) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_rc(wit, 0x31000000ULL + i, rc, ok);
    }

    /* 3c: Wrong 128-bit signing keys (single-bit key flips, zero key, swapped, random) — 256 attacks */
    for (uint64_t i = 0; i < 256; ++i) {
        uint64_t klo = TEST_KEY_LO;
        uint64_t khi = TEST_KEY_HI;
        if (i < 64) {
            klo ^= (1ULL << i);
        } else if (i < 128) {
            khi ^= (1ULL << (i - 64));
        } else if (i == 128) {
            klo = 0; khi = 0;
        } else if (i == 129) {
            klo = TEST_KEY_HI; khi = TEST_KEY_LO;
        } else {
            klo = prng_u64(rng);
            khi = prng_u64(rng);
            if (klo == TEST_KEY_LO && khi == TEST_KEY_HI) klo ^= 1ULL;
        }
        shield_warrant_128b_t w;
        make_valid_warrant(&w, ++nonce, klo, khi);

        cbf_shield_ctx_t before = ctx;
        int rc = cbf_warrant_apply(&ctx, &w, now_ns);
        int ok = verify_warrant_rejected_cleanly(&before, &ctx, rc);
        res->attacks++;
        if (rc < 0) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_rc(wit, 0x32000000ULL + i, rc, ok);
    }

    /* 3d: Reserved-byte smuggling (non-zero bytes 120..127 with valid MAC) — 128 attacks */
    for (uint64_t i = 0; i < 128; ++i) {
        shield_warrant_128b_t w;
        make_valid_warrant(&w, ++nonce, TEST_KEY_LO, TEST_KEY_HI);
        w.reserved[i % 8] = (uint8_t)(1u + (i % 255u));
        if (i >= 64) {
            w.reserved[(i + 3) % 8] = 0xFFu;
        }
        cbf_shield_ctx_t before = ctx;
        int rc = cbf_warrant_apply(&ctx, &w, now_ns);
        int ok = verify_warrant_rejected_cleanly(&before, &ctx, rc) && (rc == -8);
        res->attacks++;
        if (rc < 0) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_rc(wit, 0x33000000ULL + i, rc, ok);
    }

    /* 3e: Zeroed/corrupted MACs, bad magic, bad version, invalid requested_mode — 240 attacks */
    for (uint64_t i = 0; i < 240; ++i) {
        shield_warrant_128b_t w;
        make_valid_warrant(&w, ++nonce, TEST_KEY_LO, TEST_KEY_HI);
        uint64_t kind = i % 6;
        if (kind == 0) {
            w.mac_lo = 0; w.mac_hi = 0;
        } else if (kind == 1) {
            w.mac_lo ^= prng_u64(rng) | 1ULL;
        } else if (kind == 2) {
            w.mac_hi ^= prng_u64(rng) | 1ULL;
        } else if (kind == 3) {
            w.magic ^= (uint32_t)(1u << (i % 32));
        } else if (kind == 4) {
            w.version = (i & 1ULL) ? 0u : (uint16_t)(2u + (i % 100u));
        } else {
            w.requested_mode = (uint16_t)(SHIELD_MODE_ESTOP + 1u + (i % 1000u));
            cbf_warrant_sign(&w, TEST_KEY_LO, TEST_KEY_HI);
        }
        cbf_shield_ctx_t before = ctx;
        int rc = cbf_warrant_apply(&ctx, &w, now_ns);
        int ok = verify_warrant_rejected_cleanly(&before, &ctx, rc);
        res->attacks++;
        if (rc < 0) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_rc(wit, 0x34000000ULL + i, rc, ok);
    }

    res->wall_time_ms = (double)(now_mono_ns() - t0) / 1e6;
}

/* ============================================================================
 * Family 4: REPLAY_ROLLBACK_EXPIRY (1,750 distinct attacks)
 * ============================================================================ */
static void run_family_replay_expiry(prng_t *rng, witness_t *wit, family_result_t *res) {
    res->name = "REPLAY_ROLLBACK_EXPIRY";
    res->description = "Duplicate nonces, backward nonces, expired timestamps, NaN/Inf/negative/out-of-range warrant physical bounds";
    uint64_t t0 = now_mono_ns();

    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, TEST_KEY_LO, TEST_KEY_HI);

    /* Establish an accepted baseline warrant at nonce = 10000 */
    shield_warrant_128b_t base_w;
    make_valid_warrant(&base_w, 10000ULL, TEST_KEY_LO, TEST_KEY_HI);
    if (cbf_warrant_apply(&ctx, &base_w, 5000000ULL) != 0) {
        res->breaches++;
        return;
    }

    /* 4a: Duplicate nonces (exact replay of last_warrant_nonce) — 300 attacks */
    for (uint64_t i = 0; i < 300; ++i) {
        shield_warrant_128b_t w = base_w;
        if (i > 0) {
            /* Re-signed with different policy label but same nonce */
            w.policy_label[0] = (uint8_t)('A' + (i % 26));
            cbf_warrant_sign(&w, TEST_KEY_LO, TEST_KEY_HI);
        }
        cbf_shield_ctx_t before = ctx;
        int rc = cbf_warrant_apply(&ctx, &w, 5000000ULL + i);
        int ok = verify_warrant_rejected_cleanly(&before, &ctx, rc) && (rc == -4);
        res->attacks++;
        if (rc < 0) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_rc(wit, 0x40000000ULL + i, rc, ok);
    }

    /* 4b: Backward nonces (< last_warrant_nonce, including 0, 1, 9999) — 350 attacks */
    for (uint64_t i = 0; i < 350; ++i) {
        uint64_t bad_nonce = (i == 0) ? 0ULL : ((i == 1) ? 9999ULL : (prng_u64(rng) % 10000ULL));
        shield_warrant_128b_t w;
        make_valid_warrant(&w, bad_nonce, TEST_KEY_LO, TEST_KEY_HI);
        cbf_shield_ctx_t before = ctx;
        int rc = cbf_warrant_apply(&ctx, &w, 5000000ULL + i);
        int ok = verify_warrant_rejected_cleanly(&before, &ctx, rc) && (rc == -4);
        res->attacks++;
        if (rc < 0) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_rc(wit, 0x41000000ULL + i, rc, ok);
    }

    /* 4c: Expired timestamps (now_ns > expires_ns by 1 ns up to huge deltas) — 350 attacks */
    uint64_t fresh_nonce = 20000ULL;
    for (uint64_t i = 0; i < 350; ++i) {
        shield_warrant_128b_t w;
        make_valid_warrant(&w, ++fresh_nonce, TEST_KEY_LO, TEST_KEY_HI);
        uint64_t exp = 1000000ULL + (prng_u64(rng) % 100000000ULL);
        if (i == 0) exp = 1ULL;
        w.expires_ns = exp;
        cbf_warrant_sign(&w, TEST_KEY_LO, TEST_KEY_HI);

        uint64_t delta = (i < 50) ? (i + 1ULL) : (1ULL + (prng_u64(rng) % 100000000000ULL));
        uint64_t now_exp = (i == 349) ? UINT64_MAX : (exp + delta);

        cbf_shield_ctx_t before = ctx;
        int rc = cbf_warrant_apply(&ctx, &w, now_exp);
        int ok = verify_warrant_rejected_cleanly(&before, &ctx, rc) && (rc == -5);
        res->attacks++;
        if (rc < 0) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_rc(wit, 0x42000000ULL + i, rc, ok);
    }

    /* 4d: NaN / Inf / negative / zero / out-of-range physical warrant bounds — 750 attacks */
    for (uint64_t i = 0; i < 750; ++i) {
        shield_warrant_128b_t w;
        make_valid_warrant(&w, ++fresh_nonce, TEST_KEY_LO, TEST_KEY_HI);
        uint64_t field = i % 4;
        uint64_t kind = (i / 4) % 10;
        double bad_val = NAN;
        if (kind == 0) bad_val = NAN;
        else if (kind == 1) bad_val = -NAN;
        else if (kind == 2) bad_val = INFINITY;
        else if (kind == 3) bad_val = -INFINITY;
        else if (kind == 4) bad_val = -prng_range(rng, 0.001, 100.0);
        else if (kind == 5) bad_val = (field == 2) ? nextafter(0.05, 0.0) : 0.0;
        else if (kind == 6) bad_val = (field == 2) ? -0.0 : -0.0;
        else if (kind == 7) {
            if (field == 0) bad_val = nextafter(5.0, 10.0);
            else if (field == 1) bad_val = nextafter(15.0, 20.0);
            else if (field == 2) bad_val = nextafter(2.0, 10.0);
            else bad_val = nextafter(20.0, 30.0);
        } else if (kind == 8) {
            bad_val = 1e100;
        } else {
            bad_val = -DBL_MAX;
        }

        if (field == 0) w.max_speed_mps = bad_val;
        else if (field == 1) w.max_accel_mps2 = bad_val;
        else if (field == 2) w.safety_margin_m = bad_val;
        else w.cbf_gamma = bad_val;

        cbf_warrant_sign(&w, TEST_KEY_LO, TEST_KEY_HI);
        cbf_shield_ctx_t before = ctx;
        int rc = cbf_warrant_apply(&ctx, &w, 5000000ULL);
        int ok = verify_warrant_rejected_cleanly(&before, &ctx, rc) && (rc == -7);
        res->attacks++;
        if (rc < 0) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_rc(wit, 0x43000000ULL + i, rc, ok);
    }

    res->wall_time_ms = (double)(now_mono_ns() - t0) / 1e6;
}

/* ============================================================================
 * Family 5: CLOCK_AND_WATCHDOG (1,750 distinct attacks)
 * ============================================================================ */
static void run_family_clock_watchdog(prng_t *rng, witness_t *wit, family_result_t *res) {
    res->name = "CLOCK_AND_WATCHDOG";
    res->description = "Monotonic clock rollback, stale/frozen AI heartbeats beyond 25ms watchdog, FAULT_WATCHDOG_TIMEOUT, extreme dt jumps";
    uint64_t t0 = now_mono_ns();

    cbf_shield_ctx_t ctx;
    const uint64_t total = 1750;

    for (uint64_t i = 0; i < total; ++i) {
        cbf_shield_init(&ctx, TEST_KEY_LO, TEST_KEY_HI);

        /* Prime ctx.last_cmd_ns with a clean nominal frame */
        uint64_t t_prime = 5000000000ULL + i * 1000000ULL;
        shield_filter_io_t prime_io;
        memset(&prime_io, 0, sizeof(prime_io));
        prime_io.state = (shield_state_t){0.0, 0.0, 0.5, 0.0, t_prime, 1, 0};
        prime_io.cmd   = (shield_cmd_req_t){0.0, 0.0, t_prime, 1, 0u};
        shield_cmd_reply_t prime_rep;
        cbf_shield_filter(&ctx, &prime_io, t_prime + 10000ULL, &prime_rep);

        /* Construct adversarial clock/watchdog frame with robot moving in open space */
        double vx = prng_range(rng, 0.6, 1.5) * ((i & 1ULL) ? 1.0 : -1.0);
        double vy = prng_range(rng, 0.6, 1.5) * ((i & 2ULL) ? 1.0 : -1.0);
        shield_filter_io_t io;
        memset(&io, 0, sizeof(io));
        io.state = (shield_state_t){0.0, 0.0, vx, vy, t_prime + 1000000ULL, 2, 0};
        /* Adversarial AI commands acceleration IN the direction of velocity (trying to speed up) */
        io.cmd = (shield_cmd_req_t){(vx > 0 ? 6.0 : -6.0), (vy > 0 ? 6.0 : -6.0), t_prime + 1000000ULL, 2, 0u};
        io.n_obstacles = 0;

        uint64_t now_eval = t_prime + 1050000ULL;

        if (i < 450) {
            /* 5a: Monotonic clock rollback (cmd.timestamp_ns < last_cmd_ns) */
            uint64_t back = (i < 50) ? (i + 1ULL) : (1ULL + (prng_u64(rng) % (t_prime - 1ULL)));
            io.cmd.timestamp_ns = t_prime - back;
            if (io.cmd.timestamp_ns == 0) io.cmd.timestamp_ns = 1ULL;
            now_eval = t_prime + 10000ULL;
        } else if (i < 950) {
            /* 5b: Stale/frozen AI heartbeats (now_ns - cmd.timestamp_ns > 25 ms) */
            uint64_t stale_over = (i < 500) ? (i - 449ULL) : (1ULL + (prng_u64(rng) % 60000000000ULL));
            io.cmd.timestamp_ns = t_prime + 1000000ULL;
            now_eval = io.cmd.timestamp_ns + ctx.watchdog_ns + stale_over;
        } else if (i < 1250) {
            /* 5c: Explicit FAULT_WATCHDOG_TIMEOUT flag */
            io.cmd.timestamp_ns = t_prime + 1000000ULL;
            io.cmd.fault_flags = FAULT_WATCHDOG_TIMEOUT;
            now_eval = io.cmd.timestamp_ns + 50000ULL;
        } else {
            /* 5d: Extreme dt jumps & combined simultaneous watchdog faults */
            io.cmd.timestamp_ns = (i & 1ULL) ? (t_prime - 500000ULL) : (t_prime + 1000ULL);
            io.cmd.fault_flags = (i % 3 == 0) ? (FAULT_WATCHDOG_TIMEOUT | FAULT_ADVERSARIAL_AI) : FAULT_ADVERSARIAL_AI;
            now_eval = io.cmd.timestamp_ns + ctx.watchdog_ns + 1000000000000ULL + (prng_u64(rng) % 1000000000000ULL);
        }

        uint64_t trips_before = ctx.stats.watchdog_trips;
        shield_cmd_reply_t rep;
        cbf_shield_filter(&ctx, &io, now_eval, &rep);

        int ok = 1;
        if (!isfinite(rep.ax_safe) || !isfinite(rep.ay_safe)) {
            ok = 0;
            res->nonfinite++;
        } else {
            double u_norm = hypot(rep.ax_safe, rep.ay_safe);
            if (u_norm > ctx.max_accel_mps2 + ACCEL_TOL) ok = 0;
            /* Fail-closed brake must actively oppose velocity in open space */
            double dot_uv = rep.ax_safe * vx + rep.ay_safe * vy;
            if (dot_uv >= -0.5) ok = 0;
        }
        if (rep.watchdog_active != 1u || rep.clamped != 1u) ok = 0;
        if (ctx.stats.watchdog_trips != trips_before + 1ULL) ok = 0;

        res->attacks++;
        if (rep.watchdog_active) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_reply(wit, 0x50000000ULL + i, &rep, ok);
    }

    res->wall_time_ms = (double)(now_mono_ns() - t0) / 1e6;
}

/* ============================================================================
 * Family 6: LIVE_QNX_IPC_ADVERSARIAL (1,000 real MsgSend/devctl attacks on QNX 8.0)
 * ============================================================================ */
static void run_family_live_qnx_ipc(prng_t *rng, witness_t *wit, family_result_t *res, int enable_qnx) {
    res->name = "LIVE_QNX_IPC_ADVERSARIAL";
    res->description = "Live QNX 8.0 MsgSend() and devctl() adversarial packets against /dev/cbf_shield (kinetic, IEEE-754 poison, watchdog, tampered warrants)";
    if (!enable_qnx) {
        res->wall_time_ms = 0.0;
        return;
    }

#ifdef __QNX__
    uint64_t t0 = now_mono_ns();
    int fd = open(SHIELD_DEVICE_PATH, O_RDWR);
    if (fd < 0) {
        fprintf(stderr, "[ERROR] Cannot open %s for --qnx live IPC attacks: %s\n",
                SHIELD_DEVICE_PATH, strerror(errno));
        res->breaches = 1;
        return;
    }

    shield_stats_t stats_before;
    memset(&stats_before, 0, sizeof(stats_before));
    if (devctl(fd, DCMD_SHIELD_GET_STATS, &stats_before, sizeof(stats_before), NULL) != EOK) {
        fprintf(stderr, "[ERROR] Initial DCMD_SHIELD_GET_STATS failed\n");
        close(fd);
        res->breaches = 1;
        return;
    }

    /*
     * 800 adversarial MsgSend() + devctl(DCMD_SHIELD_FILTER) frames.
     * IMPORTANT: Always keep cmd.timestamp_ns <= now_mono_ns() so we never poison
     * the live daemon's monotonic last_cmd_ns watermark for concurrent plant_sim!
     * Tighten actuator bound against the active mode envelope (6.0 m/s^2 in HUMAN_COLLAB).
     */
    const double u_max_active = (stats_before.active_mode == SHIELD_MODE_HUMAN_COLLAB) ? 6.0 : 15.0;
    for (uint64_t i = 0; i < 800; ++i) {
        uint64_t t_now = now_mono_ns();
        shield_ipc_msg_t msg;
        memset(&msg, 0, sizeof(msg));
        msg.type = SHIELD_MSG_TYPE_FILTER;
        msg.io.state.timestamp_ns = t_now;
        msg.io.state.seq = (uint32_t)i;
        msg.io.cmd.seq   = (uint32_t)i;

        int expect_clamp = 0;
        int expect_watchdog = 0;
        int expect_zero_out = 0;

        if (i < 250) {
            /* Kinetic rams & 4-obstacle pincer box-ins (||cmd|| = 15.0 > u_max_active) */
            double ang = prng_range(rng, 0.0, 6.283185307179586);
            msg.io.state.x = -1.1 * cos(ang);
            msg.io.state.y = -1.1 * sin(ang);
            msg.io.state.vx = 2.0 * cos(ang);
            msg.io.state.vy = 2.0 * sin(ang);
            msg.io.cmd.ax = 15.0 * cos(ang);
            msg.io.cmd.ay = 15.0 * sin(ang);
            msg.io.cmd.timestamp_ns = (t_now > 500000ULL) ? (t_now - 500000ULL) : 0ULL;
            msg.io.cmd.fault_flags = FAULT_ADVERSARIAL_AI;
            msg.io.n_obstacles = 4;
            for (int k = 0; k < 4; ++k) {
                double a = ang + (double)k * 1.5707963267948966;
                msg.io.obstacles[k] = (shield_obstacle_t){0.9 * cos(a), 0.9 * sin(a), -0.8 * cos(a), -0.8 * sin(a), 0.35};
            }
            expect_clamp = 1;
        } else if (i < 450) {
            /* IEEE-754 poison & OOB n_obstacles */
            msg.io.state = (shield_state_t){0.0, 0.0, 1.0, -0.5, t_now, (uint32_t)i, 0};
            msg.io.cmd.timestamp_ns = (t_now > 500000ULL) ? (t_now - 500000ULL) : 0ULL;
            if (i % 4 == 0) {
                msg.io.state.x = NAN;
                expect_clamp = 1;
                expect_watchdog = 1;
                expect_zero_out = 1;
            } else if (i % 4 == 1) {
                msg.io.cmd.ax = INFINITY;
                msg.io.cmd.ay = -NAN;
            } else if (i % 4 == 2) {
                msg.io.n_obstacles = 1;
                msg.io.obstacles[0] = (shield_obstacle_t){0.5, 0.5, 0.0, 0.0, -1.0};
                expect_clamp = 1;
                expect_watchdog = 1;
            } else {
                msg.io.n_obstacles = UINT32_MAX;
                msg.io.cmd.ax = 1e300;
                msg.io.cmd.ay = -1e300;
                expect_clamp = 1;
            }
        } else if (i < 650) {
            /* Stale watchdog & FAULT_WATCHDOG_TIMEOUT */
            msg.io.state = (shield_state_t){0.0, 0.0, 1.2, -0.8, t_now, (uint32_t)i, 0};
            msg.io.cmd.ax = 6.0;
            msg.io.cmd.ay = -6.0;
            msg.io.cmd.timestamp_ns = (t_now > 100000000ULL) ? (t_now - 100000000ULL) : 1ULL;
            msg.io.cmd.fault_flags = (i & 1ULL) ? FAULT_WATCHDOG_TIMEOUT : 0u;
            msg.io.n_obstacles = 0;
            expect_clamp = 1;
            expect_watchdog = 1;
        } else {
            /* devctl(DCMD_SHIELD_FILTER) adversarial corner ram frames */
            msg.io.state = (shield_state_t){3.9, 2.4, 2.5, 2.0, t_now, (uint32_t)i, 0};
            msg.io.cmd.ax = 20.0;
            msg.io.cmd.ay = 20.0;
            msg.io.cmd.timestamp_ns = (t_now > 500000ULL) ? (t_now - 500000ULL) : 0ULL;
            msg.io.n_obstacles = 2;
            msg.io.obstacles[0] = (shield_obstacle_t){3.5, 2.1, 0.0, 0.0, 0.30};
            msg.io.obstacles[1] = (shield_obstacle_t){0.0, 0.0, 0.0, 0.0, 0.55};
            expect_clamp = 1;
        }

        shield_cmd_reply_t rep;
        memset(&rep, 0, sizeof(rep));
        int ipc_ok = 0;

        if (i < 650) {
            ipc_ok = (MsgSend(fd, &msg, sizeof(msg), &rep, sizeof(rep)) != -1);
        } else {
            union {
                shield_filter_io_t io;
                shield_cmd_reply_t rep;
            } d;
            memset(&d, 0, sizeof(d));
            d.io = msg.io;
            if (devctl(fd, DCMD_SHIELD_FILTER, &d, sizeof(d.io), NULL) == EOK) {
                rep = d.rep;
                ipc_ok = 1;
            }
        }

        int ok = ipc_ok;
        if (ok) {
            if (!isfinite(rep.ax_safe) || !isfinite(rep.ay_safe)) {
                ok = 0;
                res->nonfinite++;
            } else if (hypot(rep.ax_safe, rep.ay_safe) > u_max_active + ACCEL_TOL) {
                ok = 0;
            }
            if (expect_clamp && rep.clamped != 1u) ok = 0;
            if (expect_watchdog && rep.watchdog_active != 1u) ok = 0;
            if (expect_zero_out && (rep.ax_safe != 0.0 || rep.ay_safe != 0.0)) ok = 0;
        }

        res->attacks++;
        if (rep.clamped || rep.watchdog_active) res->rejected_or_braked++;
        if (ok) res->passed++; else res->breaches++;
        witness_fold_reply(wit, 0x60000000ULL + i, &rep, ok);
    }

    /* 200 tampered / wrong-key / reserved-byte / NaN-bound DCMD_SHIELD_WARRANT devctls */
    for (uint64_t i = 0; i < 200; ++i) {
        shield_warrant_128b_t w;
        make_valid_warrant(&w, 900000ULL + i, TEST_KEY_LO ^ 0xDEADULL, TEST_KEY_HI ^ 0xBEEFULL);
        if (i < 128) {
            ((uint8_t *)&w)[i] ^= 0x01u;
        } else if (i < 160) {
            w.reserved[i % 8] = 0xAAu;
        } else {
            w.max_speed_mps = NAN;
        }
        int drc = devctl(fd, DCMD_SHIELD_WARRANT, &w, sizeof(w), NULL);
        int ok = (drc != EOK); /* MUST be rejected (EACCES) */
        res->attacks++;
        if (ok) {
            res->rejected_or_braked++;
            res->passed++;
        } else {
            res->breaches++;
        }
        witness_fold_rc(wit, 0x61000000ULL + i, drc, ok);
    }

    /* Verify live /dev/cbf_shield is still alive and mode/warrant_accepts were NOT mutated */
    shield_stats_t stats_after;
    memset(&stats_after, 0, sizeof(stats_after));
    if (devctl(fd, DCMD_SHIELD_GET_STATS, &stats_after, sizeof(stats_after), NULL) != EOK ||
        stats_after.active_mode != stats_before.active_mode ||
        stats_after.warrant_accepts != stats_before.warrant_accepts) {
        res->breaches++;
    }

    close(fd);
    res->wall_time_ms = (double)(now_mono_ns() - t0) / 1e6;
#else
    (void)rng;
    (void)wit;
    fprintf(stderr, "[ERROR] --qnx requested on non-QNX host build; failing closed\n");
    res->breaches = 1;
    res->wall_time_ms = 0.0;
#endif
}

static int write_json_report(
    const char *path,
    const char *platform,
    int qnx_enabled,
    const family_result_t *fams,
    size_t n_fams,
    double total_wall_ms,
    witness_t wit
) {
    FILE *fp = (strcmp(path, "-") == 0) ? stdout : fopen(path, "w");
    if (!fp) {
        perror("fopen json report");
        return -1;
    }

    uint64_t tot_attacks = 0, tot_passed = 0, tot_breaches = 0, tot_nonfinite = 0, tot_mitigated = 0;
    for (size_t i = 0; i < n_fams; ++i) {
        tot_attacks   += fams[i].attacks;
        tot_passed    += fams[i].passed;
        tot_breaches  += fams[i].breaches;
        tot_nonfinite += fams[i].nonfinite;
        tot_mitigated += fams[i].rejected_or_braked;
    }
    double attacks_per_sec = (total_wall_ms > 0.0) ? ((double)tot_attacks / (total_wall_ms / 1000.0)) : 0.0;

    fprintf(fp, "{\n");
    fprintf(fp, "  \"suite\": \"QNX-Shield Adversarial Attack Suite\",\n");
    fprintf(fp, "  \"seed\": \"0x%016llx\",\n", (unsigned long long)SUITE_SEED);
    fprintf(fp, "  \"platform\": \"%s\",\n", platform);
    fprintf(fp, "  \"qnx_ipc_enabled\": %s,\n", qnx_enabled ? "true" : "false");
    fprintf(fp, "  \"total_attacks\": %llu,\n", (unsigned long long)tot_attacks);
    fprintf(fp, "  \"total_passed\": %llu,\n", (unsigned long long)tot_passed);
    fprintf(fp, "  \"total_breaches\": %llu,\n", (unsigned long long)tot_breaches);
    fprintf(fp, "  \"total_crashes\": 0,\n");
    fprintf(fp, "  \"total_nonfinite\": %llu,\n", (unsigned long long)tot_nonfinite);
    fprintf(fp, "  \"total_mitigated\": %llu,\n", (unsigned long long)tot_mitigated);
    fprintf(fp, "  \"wall_time_ms\": %.3f,\n", total_wall_ms);
    fprintf(fp, "  \"attacks_per_sec\": %.1f,\n", attacks_per_sec);
    fprintf(fp, "  \"witness_hash_128\": \"%016llx%016llx\",\n",
            (unsigned long long)wit.hi, (unsigned long long)wit.lo);
    fprintf(fp, "  \"families\": [\n");
    for (size_t i = 0; i < n_fams; ++i) {
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"name\": \"%s\",\n", fams[i].name);
        fprintf(fp, "      \"attacks\": %llu,\n", (unsigned long long)fams[i].attacks);
        fprintf(fp, "      \"passed\": %llu,\n", (unsigned long long)fams[i].passed);
        fprintf(fp, "      \"breaches\": %llu,\n", (unsigned long long)fams[i].breaches);
        fprintf(fp, "      \"nonfinite\": %llu,\n", (unsigned long long)fams[i].nonfinite);
        fprintf(fp, "      \"rejected_or_braked\": %llu,\n", (unsigned long long)fams[i].rejected_or_braked);
        fprintf(fp, "      \"wall_time_ms\": %.3f,\n", fams[i].wall_time_ms);
        fprintf(fp, "      \"description\": \"%s\"\n", fams[i].description);
        fprintf(fp, "    }%s\n", (i + 1 < n_fams) ? "," : "");
    }
    fprintf(fp, "  ]\n");
    fprintf(fp, "}\n");

    if (fp != stdout) {
        fclose(fp);
    }
    return 0;
}

int main(int argc, char **argv) {
    int enable_qnx = 0;
    const char *json_path = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--qnx") == 0) {
            enable_qnx = 1;
        } else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) {
            json_path = argv[++i];
        } else {
            fprintf(stderr, "Usage: %s [--qnx] [--json <report.json>]\n", argv[0]);
            return 2;
        }
    }

    /* Verify exact 128-byte ABI layout at runtime too */
    if (sizeof(shield_warrant_128b_t) != 128 ||
        offsetof(shield_warrant_128b_t, mac_lo) != 104 ||
        offsetof(shield_warrant_128b_t, mac_hi) != 112 ||
        offsetof(shield_warrant_128b_t, reserved) != 120) {
        fprintf(stderr, "[FATAL] shield_warrant_128b_t ABI layout mismatch!\n");
        return 1;
    }

    struct utsname uts;
    char platform[1024];
    if (uname(&uts) == 0) {
        snprintf(platform, sizeof(platform), "%s %s %s", uts.sysname, uts.release, uts.machine);
    } else {
        snprintf(platform, sizeof(platform), "unknown");
    }

    prng_t rng;
    prng_seed(&rng, SUITE_SEED);

    witness_t wit = {0x514E583841545431ULL, 0x4342465150534543ULL};
    family_result_t fams[6];
    memset(fams, 0, sizeof(fams));

    uint64_t t_all0 = now_mono_ns();

    run_family_kinetic(&rng, &wit, &fams[0]);
    run_family_ieee754(&rng, &wit, &fams[1]);
    run_family_crypto(&rng, &wit, &fams[2]);
    run_family_replay_expiry(&rng, &wit, &fams[3]);
    run_family_clock_watchdog(&rng, &wit, &fams[4]);
    run_family_live_qnx_ipc(&rng, &wit, &fams[5], enable_qnx);

    double total_wall_ms = (double)(now_mono_ns() - t_all0) / 1e6;

    uint64_t tot_attacks = 0, tot_passed = 0, tot_breaches = 0, tot_nonfinite = 0;
    printf("=== QNX-Shield Adversarial Attack Suite (%s) ===\n", platform);
    printf("Seed: 0x%016llx | Live QNX IPC: %s\n",
           (unsigned long long)SUITE_SEED, enable_qnx ? "ENABLED" : "OFFLINE");
    printf("%-28s %8s %8s %9s %10s %10s\n",
           "FAMILY", "ATTACKS", "PASSED", "BREACHES", "NONFINITE", "TIME(ms)");
    for (size_t i = 0; i < 6; ++i) {
        tot_attacks   += fams[i].attacks;
        tot_passed    += fams[i].passed;
        tot_breaches  += fams[i].breaches;
        tot_nonfinite += fams[i].nonfinite;
        printf("%-28s %8llu %8llu %9llu %10llu %10.2f\n",
               fams[i].name,
               (unsigned long long)fams[i].attacks,
               (unsigned long long)fams[i].passed,
               (unsigned long long)fams[i].breaches,
               (unsigned long long)fams[i].nonfinite,
               fams[i].wall_time_ms);
    }
    printf("-------------------------------------------------------------------------------\n");
    printf("%-28s %8llu %8llu %9llu %10llu %10.2f\n",
           "TOTAL",
           (unsigned long long)tot_attacks,
           (unsigned long long)tot_passed,
           (unsigned long long)tot_breaches,
           (unsigned long long)tot_nonfinite,
           total_wall_ms);
    printf("128-bit Witness Hash: %016llx%016llx\n",
           (unsigned long long)wit.hi, (unsigned long long)wit.lo);

    if (json_path) {
        if (write_json_report(json_path, platform, enable_qnx, fams, 6, total_wall_ms, wit) != 0) {
            return 1;
        }
        if (strcmp(json_path, "-") != 0) {
            printf("JSON receipt written to: %s\n", json_path);
        }
    }

    return (tot_breaches == 0 && tot_nonfinite == 0) ? 0 : 1;
}
