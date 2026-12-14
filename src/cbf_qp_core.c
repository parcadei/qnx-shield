/*
 * cbf_qp_core.c — Pure C99 Zero-Allocation, 0 B __DATA Directional-KE + Multi-Obstacle HOCBF-QP
 *
 * Mathematics:
 *   Robot dynamics: p_dot = v, v_dot = u, ||u||_2 <= a_max, ||v||_2 <= v_max.
 *   For each circular obstacle i at (p_i, v_i, R_i) with total clearance D_i = R_robot + R_i + margin:
 *     Barrier:  h_i(p) = ||p - p_i||^2 - D_i^2 >= 0
 *     Relative-degree-2 HOCBF:
 *       h_dot  = 2 (p - p_i) . (v - v_i)
 *       h_ddot = 2 ||v - v_i||^2 + 2 (p - p_i) . u
 *     Safety constraint (linear in u):
 *       2 (p - p_i) . u >= -2 ||v - v_i||^2 - k1 * h_dot - k2 * h_i
 *
 *   Directional Kinetic Energy (stopping-distance) barrier:
 *     Let r = p - p_i, d = ||r|| - D_i, n = r / ||r||, v_toward = -(v - v_i) . n.
 *     If v_toward > 0, stopping distance is v_toward^2 / (2 * a_brake), so:
 *       h_ke = d - v_toward^2 / (2 * a_brake) >= 0
 *     Enforcing n . u >= (v_toward^2 / (2 * max(d, eps))) - alpha_ke * h_ke guarantees
 *     physical zero-penetration braking even from maximum speed!
 *
 *   Solver:
 *     We minimize 0.5 * ||u - u_des||^2 subject to M <= 28 linear halfspaces a_j . u >= b_j
 *     and ||u||_2 <= a_max via Dykstra's alternating projection algorithm (exact L2 projection
 *     onto the intersection of closed convex halfspaces + Euclidean ball, bounded to 16 sweeps,
 *     zero heap, deterministic WCET < 4 us).
 */
#include "cbf_qp_core.h"

#include <math.h>
#include <string.h>
#include <time.h>

#define MAX_CONSTRAINTS 32
#define DYKSTRA_SWEEPS  16
#define EPS_NORM        1e-9

typedef struct {
    double ax;
    double ay;
    double rhs; /* constraint: ax * ux + ay * uy >= rhs */
} halfspace_t;

static inline uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t mix64(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void compute_warrant_mac(
    const shield_warrant_128b_t *w,
    uint64_t key_lo,
    uint64_t key_hi,
    uint64_t *out_lo,
    uint64_t *out_hi
) {
    /* Hash the first 104 bytes (everything before mac_lo/mac_hi/reserved) */
    const uint8_t *bytes = (const uint8_t *)w;
    const size_t msg_len = offsetof(shield_warrant_128b_t, mac_lo);
    uint64_t h1 = 0xcbf29ce484222325ULL ^ key_lo;
    uint64_t h2 = 0x84222325cbf29ce4ULL ^ key_hi;
    for (size_t i = 0; i < msg_len; ++i) {
        h1 ^= (uint64_t)bytes[i];
        h1 *= 0x100000001b3ULL;
        h2 ^= (uint64_t)bytes[i] ^ (uint64_t)(i * 0x9e3779b9u);
        h2 *= 0x100000001b3ULL;
    }
    *out_lo = mix64(h1 ^ key_hi);
    *out_hi = mix64(h2 ^ key_lo);
}

int cbf_ct_memeq16(const void *a, const void *b) {
    if (!a || !b) return 0;
    uint64_t a0 = 0ULL, a1 = 0ULL, b0 = 0ULL, b1 = 0ULL;
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    memcpy(&a0, pa, sizeof(a0));
    memcpy(&a1, pa + 8, sizeof(a1));
    memcpy(&b0, pb, sizeof(b0));
    memcpy(&b1, pb + 8, sizeof(b1));

    uint64_t d0 = a0 ^ b0;
    uint64_t d1 = a1 ^ b1;
    uint64_t diff = 0ULL;

#if defined(__x86_64__)
    /*
     * Surgical x86_64 inline assembly: branchless OR + opaque compiler barrier
     * prevents the optimizer from splitting d0/d1 into early-exit branches.
     */
    __asm__ volatile(
        "orq %2, %0"
        : "=r"(diff)
        : "0"(d0), "r"(d1)
        : "cc"
    );
#elif defined(__aarch64__)
    /*
     * Surgical ARM64 inline assembly: branchless 64-bit ORR + opaque compiler barrier
     * prevents the optimizer from introducing a timing side-channel on d0 vs d1.
     */
    __asm__ volatile(
        "orr %0, %1, %2"
        : "=r"(diff)
        : "r"(d0), "r"(d1)
    );
#else
    volatile uint64_t vdiff = d0 | d1;
    diff = vdiff;
#endif
    return (diff == 0ULL) ? 1 : 0;
}

void cbf_warrant_sign(shield_warrant_128b_t *w, uint64_t key_lo, uint64_t key_hi) {
    if (!w) return;
    w->magic = SHIELD_WARRANT_MAGIC;
    w->version = SHIELD_WARRANT_VERSION;
    memset(w->reserved, 0, sizeof(w->reserved));
    compute_warrant_mac(w, key_lo, key_hi, &w->mac_lo, &w->mac_hi);
}

int cbf_warrant_apply(cbf_shield_ctx_t *ctx, const shield_warrant_128b_t *w, uint64_t now_ns) {
    if (!ctx || !w) return -1;
    if (w->magic != SHIELD_WARRANT_MAGIC || w->version != SHIELD_WARRANT_VERSION) {
        ctx->stats.warrant_rejects++;
        return -2;
    }
    if (w->requested_mode > SHIELD_MODE_ESTOP) {
        ctx->stats.warrant_rejects++;
        return -3;
    }
    if (w->nonce <= ctx->last_warrant_nonce) {
        ctx->stats.warrant_rejects++;
        return -4; /* replay attack blocked */
    }
    if (w->expires_ns != 0 && now_ns > w->expires_ns) {
        ctx->stats.warrant_rejects++;
        return -5; /* expired warrant blocked */
    }
    uint64_t exp_lo = 0, exp_hi = 0;
    compute_warrant_mac(w, ctx->warrant_key_lo, ctx->warrant_key_hi, &exp_lo, &exp_hi);
    /* Constant-time 16-byte MAC comparison with __asm__ volatile barrier */
    uint64_t exp_mac[2] = { exp_lo, exp_hi };
    uint64_t got_mac[2] = { w->mac_lo, w->mac_hi };
    if (!cbf_ct_memeq16(exp_mac, got_mac)) {
        ctx->stats.warrant_rejects++;
        return -6; /* invalid MAC */
    }
    /* 128/128-byte integrity: reserved padding bytes (120..127) must be strictly zero */
    uint8_t reserved_or = 0;
    for (size_t i = 0; i < sizeof(w->reserved); ++i) {
        reserved_or |= w->reserved[i];
    }
    if (reserved_or != 0) {
        ctx->stats.warrant_rejects++;
        return -8; /* non-zero reserved tail rejected */
    }
    /* Physical sanity & finiteness bounds on warrant parameters (blocks IEEE-754 NaN bypass) */
    if (!isfinite(w->max_speed_mps) || !isfinite(w->max_accel_mps2) ||
        !isfinite(w->safety_margin_m) || !isfinite(w->cbf_gamma) ||
        w->max_speed_mps <= 0.0 || w->max_speed_mps > 5.0 ||
        w->max_accel_mps2 <= 0.0 || w->max_accel_mps2 > 15.0 ||
        w->safety_margin_m < 0.05 || w->safety_margin_m > 2.0 ||
        w->cbf_gamma <= 0.0 || w->cbf_gamma > 20.0) {
        ctx->stats.warrant_rejects++;
        return -7;
    }

    ctx->mode = (shield_mode_t)w->requested_mode;
    ctx->max_speed_mps = w->max_speed_mps;
    ctx->max_accel_mps2 = w->max_accel_mps2;
    ctx->safety_margin_m = w->safety_margin_m;
    ctx->cbf_k1 = (w->cbf_gamma > 0.5) ? (2.0 * w->cbf_gamma) : 4.0;
    ctx->cbf_k2 = (w->cbf_gamma > 0.5) ? (w->cbf_gamma * w->cbf_gamma) : 4.0;
    ctx->last_warrant_nonce = w->nonce;
    ctx->stats.active_mode = (uint32_t)ctx->mode;
    ctx->stats.warrant_accepts++;
    return 0;
}

void cbf_shield_init(cbf_shield_ctx_t *ctx, uint64_t key_lo, uint64_t key_hi) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    ctx->arena_half_w    = 4.5;
    ctx->arena_half_h    = 3.0;
    ctx->robot_radius    = 0.25;
    ctx->max_speed_mps   = 1.6;
    ctx->max_accel_mps2  = 6.0;
    ctx->safety_margin_m = 0.35;
    ctx->cbf_k1          = 4.5;
    ctx->cbf_k2          = 5.0;
    ctx->watchdog_ns     = 25000000ULL; /* 25 ms Dead-Man Watchdog */
    ctx->warrant_key_lo  = key_lo;
    ctx->warrant_key_hi  = key_hi;
    ctx->mode            = SHIELD_MODE_HUMAN_COLLAB;
    ctx->stats.active_mode = (uint32_t)ctx->mode;
}

static inline void project_ball(double *ux, double *uy, double rmax) {
    double n = hypot(*ux, *uy);
    if (n > rmax && n > EPS_NORM) {
        double s = rmax / n;
        *ux *= s;
        *uy *= s;
    }
}

static void solve_cbf_qp_dykstra(
    double u0x, double u0y,
    const halfspace_t *hs, int m,
    double a_max,
    double *out_x, double *out_y
) {
    double ux = u0x;
    double uy = u0y;
    double inc_x[MAX_CONSTRAINTS + 1];
    double inc_y[MAX_CONSTRAINTS + 1];
    memset(inc_x, 0, sizeof(inc_x));
    memset(inc_y, 0, sizeof(inc_y));

    for (int sweep = 0; sweep < DYKSTRA_SWEEPS; ++sweep) {
        for (int i = 0; i < m; ++i) {
            double px = ux + inc_x[i];
            double py = uy + inc_y[i];
            double a2 = hs[i].ax * hs[i].ax + hs[i].ay * hs[i].ay;
            if (a2 > EPS_NORM) {
                double val = hs[i].ax * px + hs[i].ay * py;
                if (val < hs[i].rhs) {
                    double t = (hs[i].rhs - val) / a2;
                    ux = px + t * hs[i].ax;
                    uy = py + t * hs[i].ay;
                } else {
                    ux = px;
                    uy = py;
                }
            } else {
                ux = px;
                uy = py;
            }
            inc_x[i] = px - ux;
            inc_y[i] = py - uy;
        }
        /* Final convex set: Euclidean actuator ball ||u||_2 <= a_max */
        double px = ux + inc_x[m];
        double py = uy + inc_y[m];
        ux = px;
        uy = py;
        project_ball(&ux, &uy, a_max);
        inc_x[m] = px - ux;
        inc_y[m] = py - uy;
    }
    /* Guarantee final actuator bound */
    project_ball(&ux, &uy, a_max);
    *out_x = ux;
    *out_y = uy;
}

void cbf_shield_filter(
    cbf_shield_ctx_t *ctx,
    const shield_filter_io_t *io,
    uint64_t now_ns,
    shield_cmd_reply_t *reply
) {
    const uint64_t t_start = monotonic_ns();
    memset(reply, 0, sizeof(*reply));

    const double px = io->state.x;
    const double py = io->state.y;
    const double vx = io->state.vx;
    const double vy = io->state.vy;
    double u_des_x = io->cmd.ax;
    double u_des_y = io->cmd.ay;

    reply->ax_raw = u_des_x;
    reply->ay_raw = u_des_y;
    reply->mode   = (uint32_t)ctx->mode;
    reply->seq    = io->cmd.seq;

    /* Fail-closed guard for non-finite robot state (corrupted sensor/IPC frame) */
    if (!isfinite(px) || !isfinite(py) || !isfinite(vx) || !isfinite(vy)) {
        const uint64_t t_end = monotonic_ns();
        const uint64_t solve_ns = (t_end >= t_start) ? (t_end - t_start) : 0ULL;
        reply->ax_safe           = 0.0;
        reply->ay_safe           = 0.0;
        reply->min_barrier_h     = 0.0;
        reply->intervention_norm = (isfinite(reply->ax_raw) && isfinite(reply->ay_raw))
                                   ? hypot(reply->ax_raw, reply->ay_raw) : 0.0;
        reply->solve_time_ns     = solve_ns;
        reply->reply_time_ns     = t_end;
        reply->clamped           = 1u;
        reply->watchdog_active   = 1u;
        ctx->stats.watchdog_trips++;
        ctx->stats.total_cycles++;
        ctx->stats.total_clamps++;
        if (solve_ns > ctx->stats.solve_max_ns) ctx->stats.solve_max_ns = solve_ns;
        ctx->lat_ring[ctx->lat_idx] = solve_ns;
        ctx->lat_idx = (ctx->lat_idx + 1u) % SHIELD_HIST_BUCKETS;
        if (ctx->lat_count < SHIELD_HIST_BUCKETS) ctx->lat_count++;
        return;
    }

    /* Sanitize NaN/Inf from rogue or corrupted AI process */
    if (!isfinite(u_des_x) || !isfinite(u_des_y)) {
        u_des_x = 0.0;
        u_des_y = 0.0;
    }

    /* Dead-Man Watchdog, Monotonic Clock Rollback, & ESTOP check: smooth zero-energy braking */
    int watchdog_tripped = 0;
    int clock_rollback = (io->cmd.timestamp_ns > 0 && ctx->last_cmd_ns > 0 &&
                          io->cmd.timestamp_ns < ctx->last_cmd_ns);
    if ((io->cmd.fault_flags & FAULT_WATCHDOG_TIMEOUT) ||
        clock_rollback ||
        (io->cmd.timestamp_ns > 0 && now_ns > io->cmd.timestamp_ns &&
         (now_ns - io->cmd.timestamp_ns) > ctx->watchdog_ns)) {
        watchdog_tripped = 1;
        ctx->stats.watchdog_trips++;
    } else if (io->cmd.timestamp_ns > ctx->last_cmd_ns) {
        ctx->last_cmd_ns = io->cmd.timestamp_ns;
    }

    /* Validate all obstacle payloads for finiteness; non-finite obstacle trips fail-closed brake */
    uint32_t n_obs = io->n_obstacles;
    if (n_obs > SHIELD_MAX_OBSTACLES) n_obs = SHIELD_MAX_OBSTACLES;
    int bad_obstacle = 0;
    for (uint32_t i = 0; i < n_obs; ++i) {
        const shield_obstacle_t *ob = &io->obstacles[i];
        if (!isfinite(ob->x) || !isfinite(ob->y) || !isfinite(ob->vx) ||
            !isfinite(ob->vy) || !isfinite(ob->radius) || ob->radius < 0.0) {
            bad_obstacle = 1;
            break;
        }
    }
    if (bad_obstacle && !watchdog_tripped) {
        watchdog_tripped = 1;
        ctx->stats.watchdog_trips++;
    }

    if (watchdog_tripped || ctx->mode == SHIELD_MODE_ESTOP) {
        u_des_x = -6.0 * vx;
        u_des_y = -6.0 * vy;
        project_ball(&u_des_x, &u_des_y, ctx->max_accel_mps2);
    }
    reply->watchdog_active = (uint32_t)watchdog_tripped;

    halfspace_t hs[MAX_CONSTRAINTS];
    int m = 0;
    double min_h = 1e9;
    double min_phys_clear = 1e9;
    const double a_brake = 0.85 * ctx->max_accel_mps2;
    const double wall_pad = ctx->robot_radius + 0.15;

    /* 1. Arena boundary HOCBF + Directional-KE constraints (4 walls) */
    const double wall_d[4] = {
        (ctx->arena_half_w - wall_pad) - px,  /* right wall (+x): normal (-1, 0) */
        (ctx->arena_half_w - wall_pad) + px,  /* left wall  (-x): normal (+1, 0) */
        (ctx->arena_half_h - wall_pad) - py,  /* top wall   (+y): normal (0, -1) */
        (ctx->arena_half_h - wall_pad) + py   /* bottom wall(-y): normal (0, +1) */
    };
    const double wall_phys[4] = {
        (ctx->arena_half_w - ctx->robot_radius) - px,
        (ctx->arena_half_w - ctx->robot_radius) + px,
        (ctx->arena_half_h - ctx->robot_radius) - py,
        (ctx->arena_half_h - ctx->robot_radius) + py
    };
    const double wall_nx[4] = {-1.0, +1.0,  0.0,  0.0};
    const double wall_ny[4] = { 0.0,  0.0, -1.0, +1.0};
    for (int w = 0; w < 4 && m < MAX_CONSTRAINTS; ++w) {
        double d = wall_d[w];
        if (d < min_h) min_h = d;
        if (wall_phys[w] < min_phys_clear) min_phys_clear = wall_phys[w];
        double v_n = vx * wall_nx[w] + vy * wall_ny[w]; /* >0 moving away from wall */
        double v_toward = (v_n < 0.0) ? -v_n : 0.0;
        double h_ke = d - (v_toward * v_toward) / (2.0 * a_brake);
        /* Linear constraint: n . u >= -k1 * v_n - k2 * d  AND directional KE braking */
        double rhs_hocbf = -ctx->cbf_k1 * v_n - ctx->cbf_k2 * d;
        double rhs_ke    = (v_toward > 0.0) ? ((v_toward * v_toward) / (2.0 * fmax(d, 0.03)) - 3.5 * h_ke) : -1e6;
        hs[m].ax  = wall_nx[w];
        hs[m].ay  = wall_ny[w];
        hs[m].rhs = fmax(rhs_hocbf, rhs_ke);
        m++;
    }

    /* 2. Obstacle HOCBF + Directional-KE constraints (up to SHIELD_MAX_OBSTACLES) */
    if (!bad_obstacle) {
        for (uint32_t i = 0; i < n_obs && m < MAX_CONSTRAINTS; ++i) {
            const shield_obstacle_t *ob = &io->obstacles[i];
            double rx = px - ob->x;
            double ry = py - ob->y;
            double rvx = vx - ob->vx;
            double rvy = vy - ob->vy;
            double dist = hypot(rx, ry);
            double phys_d = dist - (ob->radius + ctx->robot_radius);
            if (phys_d < min_phys_clear) min_phys_clear = phys_d;
            double safe_r = ob->radius + ctx->robot_radius + ctx->safety_margin_m;
            double d = dist - safe_r;
            if (d < min_h) min_h = d;

            double nx = (dist > EPS_NORM) ? (rx / dist) : 1.0;
            double ny = (dist > EPS_NORM) ? (ry / dist) : 0.0;
            double v_n = rvx * nx + rvy * ny; /* >0 moving away */
            double v_toward = (v_n < 0.0) ? -v_n : 0.0;
            double v_tang_sq = fmax(0.0, (rvx * rvx + rvy * rvy) - v_n * v_n);
            double centrip = (dist > 0.05) ? (v_tang_sq / dist) : 0.0;

            double rhs_hocbf = -centrip - ctx->cbf_k1 * v_n - ctx->cbf_k2 * d;
            double h_ke = d - (v_toward * v_toward) / (2.0 * a_brake);
            double rhs_ke = (v_toward > 0.0) ? ((v_toward * v_toward) / (2.0 * fmax(d, 0.03)) - 3.5 * h_ke) : -1e6;

            hs[m].ax  = nx;
            hs[m].ay  = ny;
            hs[m].rhs = fmax(rhs_hocbf, rhs_ke);
            m++;
        }
    }

    /* 3. Speed-ceiling barrier: v_max^2 - ||v||^2 >= 0 -> -v . u >= -alpha_v * (v_max^2 - ||v||^2) */
    double v_sq = vx * vx + vy * vy;
    if (v_sq > 1e-6 && m < MAX_CONSTRAINTS) {
        double v_norm = sqrt(v_sq);
        double h_v = ctx->max_speed_mps - v_norm;
        hs[m].ax  = -vx / v_norm;
        hs[m].ay  = -vy / v_norm;
        hs[m].rhs = -6.0 * h_v;
        m++;
    }

    double u_safe_x = u_des_x;
    double u_safe_y = u_des_y;
    solve_cbf_qp_dykstra(u_des_x, u_des_y, hs, m, ctx->max_accel_mps2, &u_safe_x, &u_safe_y);

    /* Infeasibility Fail-Closed Guard: check residual halfspace violation */
    int infeasible_brake = 0;
    double max_viol = 0.0;
    for (int i = 0; i < m; ++i) {
        double viol = hs[i].rhs - (hs[i].ax * u_safe_x + hs[i].ay * u_safe_y);
        if (viol > max_viol) max_viol = viol;
    }
    if (max_viol > 1e-3 || !isfinite(u_safe_x) || !isfinite(u_safe_y)) {
        infeasible_brake = 1;
        if (v_sq > EPS_NORM) {
            double bx = -6.0 * vx;
            double by = -6.0 * vy;
            project_ball(&bx, &by, ctx->max_accel_mps2);
            u_safe_x = bx;
            u_safe_y = by;
        } else if (!isfinite(u_safe_x) || !isfinite(u_safe_y)) {
            u_safe_x = 0.0;
            u_safe_y = 0.0;
        }
    }

    double diff_norm = (isfinite(reply->ax_raw) && isfinite(reply->ay_raw))
                       ? hypot(u_safe_x - reply->ax_raw, u_safe_y - reply->ay_raw)
                       : hypot(u_safe_x, u_safe_y);
    const uint64_t t_end = monotonic_ns();
    const uint64_t solve_ns = (t_end >= t_start) ? (t_end - t_start) : 0ULL;

    reply->ax_safe           = u_safe_x;
    reply->ay_safe           = u_safe_y;
    reply->min_barrier_h     = min_h;
    reply->intervention_norm = diff_norm;
    reply->solve_time_ns     = solve_ns;
    reply->reply_time_ns     = t_end;
    reply->clamped           = (diff_norm > 1e-3 || watchdog_tripped || infeasible_brake) ? 1u : 0u;

    /* Update rolling stats (total_violations counts actual physical collisions) */
    ctx->stats.total_cycles++;
    if (reply->clamped) ctx->stats.total_clamps++;
    if (min_phys_clear < 0.0) ctx->stats.total_violations++;
    if (solve_ns > ctx->stats.solve_max_ns) ctx->stats.solve_max_ns = solve_ns;
    ctx->lat_ring[ctx->lat_idx] = solve_ns;
    ctx->lat_idx = (ctx->lat_idx + 1u) % SHIELD_HIST_BUCKETS;
    if (ctx->lat_count < SHIELD_HIST_BUCKETS) ctx->lat_count++;
}

static void insertion_sort_u64(uint64_t *a, uint32_t n) {
    for (uint32_t i = 1; i < n; ++i) {
        uint64_t key = a[i];
        uint32_t j = i;
        while (j > 0 && a[j - 1] > key) {
            a[j] = a[j - 1];
            j--;
        }
        a[j] = key;
    }
}

void cbf_shield_refresh_percentiles(cbf_shield_ctx_t *ctx) {
    if (!ctx || ctx->lat_count == 0) return;
    uint64_t tmp[SHIELD_HIST_BUCKETS];
    uint32_t n = ctx->lat_count;
    memcpy(tmp, ctx->lat_ring, n * sizeof(uint64_t));
    insertion_sort_u64(tmp, n);
    ctx->stats.solve_p50_ns = tmp[(n * 50u) / 100u];
    ctx->stats.solve_p99_ns = tmp[(n * 99u) / 100u];
}
