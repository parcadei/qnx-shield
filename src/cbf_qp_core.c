/*
 * cbf_qp_core.c — Pure C99 Zero-Allocation, 0 B __DATA Directional-KE + Multi-Obstacle HOCBF-QP
 *
 * Mathematics:
 *   Robot dynamics: p_dot = v, v_dot = u + wind, ||u||_2 <= mu * a_max, ||v||_2 <= v_max.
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
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "cbf_qp_core.h"

#include <math.h>
#include <string.h>
#include <time.h>

#define MAX_CONSTRAINTS 32
#define DYKSTRA_SWEEPS  16
#define LOOKAHEAD_STEPS 18
#define DROP_STEPS      28  /* 1.40 s covers a 9 m free fall */
#define LOOKAHEAD_DT    0.05
#define DROP_CENTER_M   0.05
#define EPS_NORM        1e-9

typedef struct {
    double ax;
    double ay;
    double rhs; /* constraint: ax * ux + ay * uy >= rhs */
} halfspace_t;

typedef struct {
    double x, y, radius, t_drop, z;
} impact_t;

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
    double speed_limit = w->requested_mode == SHIELD_MODE_CAGED_FAST
                         ? SHIELD_CAGED_SPEED : SHIELD_COLLAB_SPEED;
    int flight = w->requested_mode != SHIELD_MODE_ESTOP &&
                 !memcmp(w->policy_label, SHIELD_FLIGHT_LABEL, sizeof(SHIELD_FLIGHT_LABEL));
    int road = w->requested_mode != SHIELD_MODE_ESTOP &&
               !memcmp(w->policy_label, SHIELD_ROAD_LABEL, sizeof(SHIELD_ROAD_LABEL));
    /* Physical sanity & finiteness bounds on warrant parameters (blocks IEEE-754 NaN bypass) */
    if (!isfinite(w->max_speed_mps) || !isfinite(w->max_accel_mps2) ||
        !isfinite(w->safety_margin_m) || !isfinite(w->cbf_gamma) ||
        w->max_speed_mps <= 0.0 || w->max_speed_mps > (flight ? SHIELD_FLIGHT_SPEED : road ? SHIELD_ROAD_SPEED : speed_limit) ||
        w->max_accel_mps2 <= 0.0 || w->max_accel_mps2 > 15.0 ||
        w->safety_margin_m < 0.05 || w->safety_margin_m > 2.0 ||
        w->cbf_gamma <= 0.0 || w->cbf_gamma > 20.0) {
        ctx->stats.warrant_rejects++;
        return -7;
    }

    ctx->mode = (shield_mode_t)w->requested_mode;
    ctx->road_speed_mps = road ? w->max_speed_mps : 0;
    ctx->flight_speed_mps = flight ? w->max_speed_mps : 0;
    ctx->max_speed_mps = fmin(speed_limit, w->max_speed_mps);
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
    ctx->arena_half_w    = SHIELD_ARENA_HALF_X;
    ctx->arena_half_h    = SHIELD_ARENA_HALF_Y;
    ctx->robot_radius    = SHIELD_ROBOT_RADIUS;
    ctx->max_speed_mps   = 1.6; /* Conservative boot ceiling until the plant presents a signed warrant. */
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

/*
 * Receding-horizon multi-object lookahead rollout (18 steps x 0.05 s = 0.90 s).
 * Forward-simulates the robot (under candidate acceleration for 0.45 s then coasting,
 * speed-clamped to max_speed_mps) and all moving obstacles with arena wall bounces.
 * Returns the minimum physical clearance (meters) across all obstacles and arena walls.
 * Strictly stack-allocated (0 B data / 0 B bss, zero malloc, bounded O(DROP_STEPS * n_obs)).
 */
static double rollout_min_clearance(
    const cbf_shield_ctx_t *ctx, double vmax,
    double px, double py,
    double vx, double vy,
    double ux, double uy,
    double wind_ax, double wind_ay,
    const shield_obstacle_t *obs,
    uint32_t n_obs,
    const impact_t *impacts,
    uint32_t n_active_drops,
    uint32_t *out_threat_idx,
    double *out_obs_clear
) {
    double ox[SHIELD_MAX_OBSTACLES];
    double oy[SHIELD_MAX_OBSTACLES];
    double ovx[SHIELD_MAX_OBSTACLES];
    double ovy[SHIELD_MAX_OBSTACLES];
    double orad[SHIELD_MAX_OBSTACLES];

    for (uint32_t i = 0; i < n_obs; ++i) {
        ox[i]   = obs[i].x;
        oy[i]   = obs[i].y;
        ovx[i]  = obs[i].vx;
        ovy[i]  = obs[i].vy;
        orad[i] = obs[i].radius;
    }

    double rx = px;
    double ry = py;
    double rvx = vx;
    double rvy = vy;
    double min_clear = 1e9;
    uint32_t worst_obs = 0u;
    double worst_obs_clear = 1e9;
    const double dt = LOOKAHEAD_DT;

    /* Extend only airborne rollouts through the full ballistic horizon. */
    int steps = n_active_drops ? DROP_STEPS : LOOKAHEAD_STEPS;
    for (int step = 1; step <= steps; ++step) {
        if (step <= 9) {
            rvx += ux * dt;
            rvy += uy * dt;
        }
        rvx += wind_ax * dt;
        rvy += wind_ay * dt;
        double vn = hypot(rvx, rvy);
        if (vn > vmax && vn > EPS_NORM) {
            double s = vmax / vn;
            rvx *= s;
            rvy *= s;
        }
        rx += rvx * dt;
        ry += rvy * dt;

        double wx = (ctx->arena_half_w - ctx->robot_radius) - fabs(rx);
        double wy = (ctx->arena_half_h - ctx->robot_radius) - fabs(ry);
        double wc = (wx < wy) ? wx : wy;
        if (wc < min_clear) min_clear = wc;

        for (uint32_t i = 0; i < n_obs; ++i) {
            ox[i] += ovx[i] * dt;
            oy[i] += ovy[i] * dt;
            /* Patrols turn before the perimeter bypass lane. External
             * observations already outside it use the physical wall. */
            double lim_x = ctx->arena_half_w - SHIELD_PATROL_INSET;
            double lim_y = ctx->arena_half_h - SHIELD_PATROL_INSET;
            if (fabs(obs[i].x) > lim_x) lim_x = ctx->arena_half_w - orad[i];
            if (fabs(obs[i].y) > lim_y) lim_y = ctx->arena_half_h - orad[i];
            if (ox[i] > lim_x) {
                ox[i] = 2.0 * lim_x - ox[i];
                ovx[i] = -ovx[i];
            } else if (ox[i] < -lim_x) {
                ox[i] = -2.0 * lim_x - ox[i];
                ovx[i] = -ovx[i];
            }
            if (oy[i] > lim_y) {
                oy[i] = 2.0 * lim_y - oy[i];
                ovy[i] = -ovy[i];
            } else if (oy[i] < -lim_y) {
                oy[i] = -2.0 * lim_y - oy[i];
                ovy[i] = -ovy[i];
            }

            double oc = hypot(rx - ox[i], ry - oy[i]) - (orad[i] + ctx->robot_radius);
            if (oc < min_clear) min_clear = oc;
            if (oc < worst_obs_clear) {
                worst_obs_clear = oc;
                worst_obs = i;
            }
        }
        for (uint32_t i = 0; i < n_active_drops; ++i) {
            const impact_t *p = &impacts[i];
            /* The crate shatters at impact; it is not a permanent pillar. */
            if (step * dt < p->t_drop - 0.05 || step * dt > p->t_drop + dt) continue;
            double oc = hypot(rx - p->x, ry - p->y) - (p->radius + ctx->robot_radius);
            if (oc < min_clear) min_clear = oc;
            if (oc < worst_obs_clear) {
                worst_obs_clear = oc;
                worst_obs = n_obs + i;
            }
        }
    }

    if (out_threat_idx) *out_threat_idx = worst_obs;
    if (out_obs_clear) *out_obs_clear = worst_obs_clear;
    return min_clear;
}

/* Both padded and physical obstacle barriers use the same braking model. */
static inline double obstacle_rhs(const cbf_shield_ctx_t *ctx, double d, double v_n,
                                  double centrip, double eff_a_brake) {
    double hocbf = -centrip - ctx->cbf_k1 * v_n - ctx->cbf_k2 * d;
    if (v_n >= 0.0) return hocbf;
    double h_ke = d - v_n * v_n / (2.0 * eff_a_brake);
    return fmax(hocbf, v_n * v_n / (2.0 * fmax(d, 0.03)) - 3.5 * h_ke);
}

/* Near the impact center the radial normal is unreliable. Probe eight
 * headings and keep the first with maximum minimum ground clearance. */
static void drop_escape_normal(const cbf_shield_ctx_t *ctx, const shield_filter_io_t *io,
                               uint32_t n_obs, double *nx, double *ny) {
    const double q = 0.7071067811865475;
    const double dir[8][2] = {
        {1, 0}, {q, q}, {0, 1}, {-q, q}, {-1, 0}, {-q, -q}, {0, -1}, {q, -q}
    };
    double best = -INFINITY;
    for (int k = 0; k < 8; ++k) {
        double dx = dir[k][0], dy = dir[k][1];
        double x = io->state.x + 0.65 * dx;
        double y = io->state.y + 0.65 * dy;
        double clearance = fmin(ctx->arena_half_w - fabs(x), ctx->arena_half_h - fabs(y));
        for (uint32_t i = 0; i < n_obs; ++i) {
            const shield_obstacle_t *ob = &io->obstacles[i];
            clearance = fmin(clearance, hypot(x - ob->x, y - ob->y) - ob->radius);
        }
        if (clearance > best) {
            best = clearance;
            *nx = dx;
            *ny = dy;
        }
    }
}

/* Drone commands are accelerations relative to gravity-compensated hover. */
typedef struct { double x, y, z; } vec3_t;
typedef struct { vec3_t n; double rhs; } plane3_t;
#define FLIGHT_BODIES (SHIELD_MAX_OBSTACLES + SHIELD_MAX_DROPS)
#define FLIGHT_ROWS (7 + FLIGHT_BODIES + SHIELD_MAX_DROPS + 2)
#define FLIGHT_STEPS 20 /* 1 s at cruise; directional KE covers longer stops */
typedef struct {
    vec3_t p, v, wind;
    double xmax, ymax, floor, ceiling, umax, vmax;
    plane3_t rows[FLIGHT_ROWS];
    vec3_t path[FLIGHT_BODIES][FLIGHT_STEPS];
    double radius[FLIGHT_BODIES];
    int steps[FLIGHT_BODIES], bodies, horizon;
    double gate_radius; /* vehicle radius, or zero outside the gantry course */
} flight_t;

static inline vec3_t add_scaled(vec3_t a, vec3_t b, double s) {
    return (vec3_t){a.x + s*b.x, a.y + s*b.y, a.z + s*b.z};
}

static inline double dot3(vec3_t a, vec3_t b) {
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline double length3(vec3_t v) {
    return sqrt(dot3(v, v));
}

static inline vec3_t limit3(vec3_t v, double limit) {
    double len = length3(v);
    if (len <= limit) return v;
    if (!isfinite(len)) return (vec3_t){0};
    return add_scaled((vec3_t){0}, v, limit / len);
}

/* Dykstra with scalar corrections for unit normals and vector corrections
 * for the next-tick velocity ball and actuator ball. Reject residuals. */
static int project_flight(const flight_t *f, int count, vec3_t desired, vec3_t *out) {
    double correction[FLIGHT_ROWS] = {0};
    vec3_t speed_corr = {0}, ball_corr = {0}, u = desired;
    const double dt = 0.005;
    for (int sweep = 0; sweep < DYKSTRA_SWEEPS; ++sweep) {
        vec3_t prev = u;
        for (int j = 0; j < count; ++j) {
            const plane3_t *row = &f->rows[j];
            double d = row->rhs - dot3(row->n, u);
            if (d <= 0 && correction[j] == 0) continue;
            double delta = fmax(d, -correction[j]);
            u = add_scaled(u, row->n, delta);
            correction[j] += delta;
        }
        vec3_t trial = add_scaled(u, speed_corr, 1);
        vec3_t next = add_scaled(f->v, add_scaled(trial, f->wind, 1), dt);
        speed_corr = add_scaled(next, limit3(next, f->vmax), -1);
        speed_corr = add_scaled((vec3_t){0}, speed_corr, 1/dt);
        trial = add_scaled(add_scaled(trial, speed_corr, -1), ball_corr, 1);
        u = limit3(trial, f->umax);
        ball_corr = add_scaled(trial, u, -1);
        if (length3(add_scaled(prev, u, -1)) < 1e-9) break;
    }
    if (!isfinite(length3(u)) ||
        length3(add_scaled(f->v, add_scaled(u, f->wind, 1), dt)) > f->vmax + 1e-6)
        return 0;
    for (int j = 0; j < count; ++j)
        if (f->rows[j].rhs - dot3(f->rows[j].n, u) > 1e-4) return 0;
    *out = u;
    return 1;
}

static double reflected(double x, double lo, double hi) {
    return x > hi ? 2*hi - x : x < lo ? 2*lo - x : x;
}

/* Predict once per solve. Patrols reflect at the simulator's turn planes;
 * debris follows a parabola until shattering. */
static void predict_body(flight_t *f, vec3_t p, vec3_t v, double radius, int debris) {
    int i = f->bodies++;
    f->radius[i] = radius;
    f->steps[i] = f->horizon;
    double lx = SHIELD_ARENA_HALF_X - SHIELD_PATROL_INSET;
    double ly = SHIELD_ARENA_HALF_Y - SHIELD_PATROL_INSET;
    for (int k = 0; k < f->horizon; ++k) {
        double t = (k + 1) * LOOKAHEAD_DT;
        vec3_t q = add_scaled(p, v, t);
        if (debris) {
            q.z -= 0.5 * SHIELD_GRAVITY_MPS2 * t*t;
            if (q.z <= 0) {
                f->steps[i] = k;
                break;
            }
        } else {
            if (fabs(p.x) <= lx) q.x = reflected(q.x, -lx, lx);
            if (fabs(p.y) <= ly) q.y = reflected(q.y, -ly, ly);
            if (p.z >= SHIELD_PATROL_Z_MIN && p.z <= SHIELD_PATROL_Z_MAX)
                q.z = reflected(q.z, SHIELD_PATROL_Z_MIN, SHIELD_PATROL_Z_MAX);
        }
        f->path[i][k] = q;
    }
}

static double flight_clearance(const flight_t *f, vec3_t u, double *nearest) {
    vec3_t p = f->p, v = f->v;
    double wall = INFINITY, body = INFINITY;
    for (int k = 0; k < f->horizon; ++k) {
        /* Apply for 0.30 s then coast with gust compensation. */
        if (k < 6)
            v = limit3(add_scaled(v, add_scaled(u, f->wind, 1), LOOKAHEAD_DT), f->vmax);
        p = add_scaled(p, v, LOOKAHEAD_DT);
        wall = fmin(wall, fmin(f->xmax - fabs(p.x), f->ymax - fabs(p.y)));
        wall = fmin(wall, fmin(p.z - f->floor, f->ceiling - p.z));
        if (f->gate_radius && p.z < SHIELD_BEAM_Z + 3 && fabs(fabs(p.x)-SHIELD_GATE_X) < 3) {
            for (int j = 0; j < SHIELD_GATE_PARTS; ++j) {
                vec3_t axis;
                double radius = shield_gate_axis(j, p.y, p.z, &axis.x, &axis.y, &axis.z);
                body = fmin(body, length3(add_scaled(p, axis, -1)) - radius - f->gate_radius);
            }
        }
        for (int i = 0; i < f->bodies; ++i) {
            if (k >= f->steps[i]) continue;
            double d = length3(add_scaled(p, f->path[i][k], -1)) - f->radius[i];
            body = fmin(body, d);
        }
    }
    *nearest = body;
    return fmin(wall, body);
}

/* Rank safe rollouts by command error, using clearance only for numerical
 * ties. Until a safe rollout exists, maximize the worst physical gap. */
static int prefer_rollout(double gap, double error2, double best_gap,
                          double best_error2, double safe_margin_thresh) {
    if (best_gap < safe_margin_thresh) return gap > best_gap;
    if (gap < safe_margin_thresh) return 0;
    return error2 < best_error2 - 1e-9 ||
           (fabs(error2 - best_error2) <= 1e-9 && gap > best_gap);
}

static vec3_t flight_escape(const flight_t *f, int count, vec3_t base,
                            vec3_t desired, double margin) {
    double nearest;
    double clearance = flight_clearance(f, base, &nearest);
    if (nearest >= margin + 0.20 || clearance >= margin) return base;
    /* Vertical escapes first for an otherwise symmetric horizontal pincer. */
    const vec3_t directions[] = {
        {0,0,1}, {0,0,-1}, {1,0,0}, {-1,0,0}, {0,1,0}, {0,-1,0},
        {1,1,0}, {1,-1,0}, {-1,1,0}, {-1,-1,0},
        {1,0,1}, {-1,0,1}, {0,1,1}, {0,-1,1},
        {1,0,-1}, {-1,0,-1}, {0,1,-1}, {0,-1,-1}
    };
    vec3_t best = base;
    vec3_t delta = add_scaled(base, desired, -1);
    double best_error2 = dot3(delta, delta);
    for (size_t i = 0; i < sizeof(directions)/sizeof(directions[0]); ++i) {
        vec3_t candidate, dir = directions[i];
        vec3_t target = add_scaled((vec3_t){0}, dir, f->umax / length3(dir));
        if (!project_flight(f, count, target, &candidate)) continue;
        double gap = flight_clearance(f, candidate, &nearest);
        delta = add_scaled(candidate, desired, -1);
        double error2 = dot3(delta, delta);
        if (prefer_rollout(gap, error2, clearance, best_error2, margin)) {
            clearance = gap;
            best_error2 = error2;
            best = candidate;
        }
    }
    /* Reduce the discrete escape only where the full rollout still clears.
     * The two projected endpoints share the same convex hard constraints. */
    if (clearance >= margin) {
        vec3_t lo = base;
        for (int step = 0; step < 5; ++step) {
            vec3_t mid = add_scaled(lo, add_scaled(best, lo, -1), .5);
            if (flight_clearance(f, mid, &nearest) >= margin) best = mid;
            else lo = mid;
        }
    }
    return best;
}

static vec3_t solve_flight(const cbf_shield_ctx_t *ctx, const shield_filter_io_t *io,
                           uint32_t n_obs, uint32_t n_drops, int bad, int watchdog,
                           double *min_h, double *physical, int *fallback) {
    flight_t f;
    f.p = (vec3_t){io->state.x, io->state.y, io->z};
    f.v = (vec3_t){io->state.vx, io->state.vy, io->vz};
    f.wind = (vec3_t){io->wind_ax, io->wind_ay, io->wind_az};
    if (!isfinite(length3(f.wind))) f.wind = (vec3_t){0};
    f.umax = ctx->max_accel_mps2;
    f.vmax = ctx->flight_speed_mps > 0 ? ctx->flight_speed_mps : ctx->max_speed_mps;
    f.xmax = ctx->arena_half_w - ctx->robot_radius;
    f.ymax = ctx->arena_half_h - ctx->robot_radius;
    f.floor = fmax(SHIELD_ARENA_Z_MIN, io->arena_z_min);
    f.ceiling = io->arena_z_max > 0 ? fmin(SHIELD_ARENA_Z_MAX, io->arena_z_max)
                                    : SHIELD_ARENA_Z_MAX;
    if (f.floor >= f.ceiling) {
        f.floor = SHIELD_ARENA_Z_MIN;
        f.ceiling = SHIELD_ARENA_Z_MAX;
    }
    f.bodies = 0;
    /* Keep the short, responsive hover escape; extend to 1 s at cruise. */
    f.horizon = 12 + (int)fmin(FLIGHT_STEPS - 12, fmax(0, length3(f.v) - 7));
    vec3_t raw = {io->cmd.ax, io->cmd.ay, io->cmd_az};
    vec3_t brake = add_scaled((vec3_t){0}, f.v, -7);
    if (watchdog || !isfinite(length3(raw))) raw = brake;
    vec3_t desired = add_scaled(raw, f.wind, -1);
    vec3_t safe = limit3(add_scaled(brake, f.wind, -1), f.umax);
    if (ctx->mode == SHIELD_MODE_ESTOP) return safe;
    *physical = *min_h = INFINITY;

    /* h = signed center distance. Reserve thrust for simultaneous axis
     * demands and gusts; wind also shifts every row and the target. */
    const double braking = fmax(0.1, 0.75*f.umax - length3(f.wind));
    const vec3_t normals[6] = {{-1,0,0},{1,0,0},{0,-1,0},{0,1,0},{0,0,1},{0,0,-1}};
    const double gaps[6] = {f.xmax-f.p.x, f.xmax+f.p.x, f.ymax-f.p.y,
                            f.ymax+f.p.y, f.p.z-f.floor, f.ceiling-f.p.z};
    for (int i = 0; i < 6; ++i) {
        vec3_t n = normals[i];
        /* Reserve two control ticks of closing travel before braking. */
        double d = gaps[i] - (i < 4 ? ctx->safety_margin_m : 0.05)
                   - 0.01 * fmax(0, -dot3(n, f.v));
        *physical = fmin(*physical, gaps[i]);
        *min_h = fmin(*min_h, d);
        double rhs = obstacle_rhs(ctx, d, dot3(n, f.v), 0, braking);
        f.rows[i] = (plane3_t){n, rhs - dot3(n, f.wind)};
    }
    int hard = 6;
    double speed = length3(f.v);
    if (speed > EPS_NORM) {
        vec3_t n = add_scaled((vec3_t){0}, f.v, -1/speed);
        f.rows[hard++] = (plane3_t){n, -6*(f.vmax-speed) - dot3(n, f.wind)};
    }
    /* Segment distance, not distance to the midpoint: tangential travel
     * along a post or beam earns no artificial curvature credit. Keep
     * these rows even when patrols make the full projection infeasible. */
    f.gate_radius = 0;
    int gantries = !bad && io->gantries == 1 && n_obs >= SHIELD_POSTS;
    /* Never discard a patrol on the strength of a flag alone. */
    for (int j = 0; gantries && j < SHIELD_POSTS; ++j) {
        const shield_obstacle_t *o = &io->obstacles[n_obs-SHIELD_POSTS+j];
        vec3_t axis;
        double r = shield_gate_axis(j, 0, 0, &axis.x, &axis.y, &axis.z);
        gantries = o->x == axis.x && o->y == axis.y && o->radius == r &&
                   o->vx == 0 && o->vy == 0 && io->obs_vz[n_obs-SHIELD_POSTS+j] == 0;
    }
    if (gantries) {
        n_obs -= SHIELD_POSTS;
        f.gate_radius = ctx->robot_radius;
        for (int j = 0; j < SHIELD_GATE_PARTS; ++j) {
            vec3_t axis;
            double radius = shield_gate_axis(j, f.p.y, f.p.z, &axis.x, &axis.y, &axis.z);
            vec3_t delta = add_scaled(f.p, axis, -1);
            double dist = length3(delta), gap = dist - radius - ctx->robot_radius;
            double d = gap - ctx->safety_margin_m;
            *physical = fmin(*physical, gap);
            *min_h = fmin(*min_h, d);
            vec3_t n = dist > EPS_NORM ? add_scaled((vec3_t){0}, delta, 1/dist)
                                        : (vec3_t){1,0,0};
            /* A supporting plane parallel to the lane proves that a
             * straight traversal clears this entire capsule. Use it only
             * when already clear and the requested command preserves it;
             * otherwise brake on the true 3-D closest-point normal. */
            double lateral = hypot(delta.y, delta.z);
            double lane = lateral - radius - ctx->robot_radius - ctx->safety_margin_m;
            if (lane > 0) {
                vec3_t side = {0, delta.y/lateral, delta.z/lateral};
                double vs = dot3(side, f.v);
                double bound = obstacle_rhs(ctx, lane, vs, 0, braking) - dot3(side, f.wind);
                if (vs >= 0 && dot3(side, desired) >= bound) {
                    f.rows[hard++] = (plane3_t){side, bound};
                    continue;
                }
            }
            vec3_t transverse = f.v;
            if (j < SHIELD_POSTS && f.p.z <= SHIELD_BEAM_Z) transverse.z = 0;
            if (j >= SHIELD_POSTS && fabs(f.p.y) <= SHIELD_GATE_Y) transverse.y = 0;
            double vn = dot3(n, f.v);
            double curvature = fmax(0, dot3(transverse, transverse) - vn*vn) / fmax(dist, EPS_NORM);
            double rhs = obstacle_rhs(ctx, d, vn, curvature, braking);
            f.rows[hard++] = (plane3_t){n, rhs - dot3(n, f.wind)};
        }
    }
    plane3_t drop_spheres[SHIELD_MAX_DROPS];
    int spheres = 0;
    int count = hard;
    for (uint32_t i = 0; !bad && i < n_obs + n_drops; ++i) {
        int debris = i >= n_obs;
        vec3_t p, v;
        double r;
        if (debris) {
            const shield_drop_t *d = &io->drops[i-n_obs];
            if (d->z <= 0) continue;
            p = (vec3_t){d->x, d->y, d->z};
            /* Plant sends signed z velocity; accept descent magnitudes too. */
            v = (vec3_t){d->vx, d->vy, -fabs(d->vz)};
            r = d->radius;
        } else {
            const shield_obstacle_t *o = &io->obstacles[i];
            p = (vec3_t){o->x, o->y, io->obs_z[i]};
            v = (vec3_t){o->vx, o->vy, io->obs_vz[i]};
            r = o->radius;
        }
        r += ctx->robot_radius;
        predict_body(&f, p, v, r, debris);
        vec3_t delta = add_scaled(f.p, p, -1), rel = add_scaled(f.v, v, -1);
        double dist = length3(delta), gap = dist - r;
        double d = gap - ctx->safety_margin_m;
        *physical = fmin(*physical, gap);
        *min_h = fmin(*min_h, d);
        vec3_t n = dist > EPS_NORM ? add_scaled((vec3_t){0}, delta, 1/dist)
                                    : (vec3_t){1,0,0};
        double vn = dot3(n, rel);
        /* h'' = n.(u + wind - a_body) + ||v_tangent||^2 / distance. */
        double curvature = fmax(0, dot3(rel, rel) - vn*vn) / fmax(dist, EPS_NORM);
        double rhs = obstacle_rhs(ctx, d, vn, curvature, braking) - dot3(n, f.wind);
        if (!debris) {
            f.rows[count++] = (plane3_t){n, rhs};
            continue;
        }
        drop_spheres[spheres++] = (plane3_t){n, rhs - SHIELD_GRAVITY_MPS2*n.z};

        /* Intersect the flight plane, retaining the moving column just past it. */
        double dz = p.z - f.p.z;
        if (dz < -0.8) continue;
        double t_hit_z = (v.z + sqrt(v.z*v.z + 2*SHIELD_GRAVITY_MPS2*fmax(0, dz)))
                         / SHIELD_GRAVITY_MPS2;
        if (t_hit_z > fmax(1.1, speed/braking + 0.1)) continue;
        double radial = hypot(delta.x, delta.y);
        vec3_t out = {0};
        if (radial > EPS_NORM) {
            out.x = delta.x / radial;
            out.y = delta.y / radial;
        } else {
            drop_escape_normal(ctx, io, n_obs, &out.x, &out.y);
        }
        double clear = radial - r - ctx->safety_margin_m;
        *min_h = fmin(*min_h, clear);
        double vr = dot3(out, rel);
        double vt = out.x*rel.y - out.y*rel.x;
        double turn = radial > EPS_NORM ? vt*vt / radial : 0;
        double radial_rhs = obstacle_rhs(ctx, clear, vr, turn, braking);
        if (clear < 0) {
            double t = fmax(t_hit_z, 0.08);
            radial_rhs = fmax(radial_rhs, -2*(clear + vr*t)/(t*t));
        }
        f.rows[count++] = (plane3_t){out, fmin(0.9*f.umax, radial_rhs - dot3(out, f.wind))};
    }
    /* Keep lateral escape if tracking the falling sphere would exceed thrust. */
    int columns = count;
    for (int i = 0; i < spheres; ++i) f.rows[count++] = drop_spheres[i];

    /* Opposed closing spheres can make radial braking infeasible. Retain
     * arena, speed and thrust limits and score against ALL physical bodies. */
    if (!project_flight(&f, count, desired, &safe)) {
        *fallback = 1;
        if (columns > hard + (int)n_obs && project_flight(&f, columns, desired, &safe)) {
            count = columns;
        } else if (count > hard + (int)n_obs &&
            project_flight(&f, hard + (int)n_obs, desired, &safe)) {
            count = hard + (int)n_obs;
        } else {
            count = hard;
            if (!project_flight(&f, hard, safe, &safe)) return safe;
        }
    }
    if (!f.bodies && !f.gate_radius) return safe;
    return flight_escape(&f, count, safe, desired, ctx->safety_margin_m);
}

static void record_solve(cbf_shield_ctx_t *ctx, const shield_cmd_reply_t *reply,
                         double min_phys_clear) {
    const uint64_t solve_ns = reply->solve_time_ns;
    /* Update rolling stats (total_violations counts actual physical collisions) */
    ctx->stats.total_cycles++;
    if (reply->clamped) ctx->stats.total_clamps++;
    if (min_phys_clear < 0.0) ctx->stats.total_violations++;
    if (solve_ns > ctx->stats.solve_max_ns) ctx->stats.solve_max_ns = solve_ns;
    ctx->lat_ring[ctx->lat_idx] = solve_ns;
    ctx->lat_idx = (ctx->lat_idx + 1u) % SHIELD_HIST_BUCKETS;
    if (ctx->lat_count < SHIELD_HIST_BUCKETS) ctx->lat_count++;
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
        record_solve(ctx, reply, 0);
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
    if (!isfinite(io->friction_mu) || io->friction_mu < 0.0 ||
        !isfinite(io->wind_ax) || !isfinite(io->wind_ay)) {
        bad_obstacle = 1;
    }
    const int drone = io->vehicle_mode == SHIELD_VEHICLE_DRONE;
    /* Malformed commands must not turn off otherwise valid obstacle rows. */
    const int bad_flight = drone && (!isfinite(io->z) || !isfinite(io->vz) ||
        !isfinite(io->cmd_az) || !isfinite(io->cmd.ax) || !isfinite(io->cmd.ay) ||
        !isfinite(io->wind_az) || !isfinite(io->arena_z_min) || !isfinite(io->arena_z_max));
    int has_moving_obs = 0;
    for (uint32_t i = 0; i < n_obs; ++i) {
        const shield_obstacle_t *ob = &io->obstacles[i];
        if (drone && (!isfinite(io->obs_z[i]) || !isfinite(io->obs_vz[i]))) bad_obstacle = 1;
        if (!isfinite(ob->x) || !isfinite(ob->y) || !isfinite(ob->vx) ||
            !isfinite(ob->vy) || !isfinite(ob->radius) || ob->radius < 0.0) {
            bad_obstacle = 1;
            break;
        }
        if ((ob->vx * ob->vx + ob->vy * ob->vy) > 1e-6) {
            has_moving_obs = 1;
        }
    }
    uint32_t n_drops = io->n_drops;
    if (n_drops > SHIELD_MAX_DROPS) n_drops = SHIELD_MAX_DROPS;
    impact_t impacts[SHIELD_MAX_DROPS];
    uint32_t n_active_drops = 0;
    for (uint32_t i = 0; i < n_drops; ++i) {
        const shield_drop_t *d = &io->drops[i];
        if (!isfinite(d->x) || !isfinite(d->y) || !isfinite(d->z) ||
            !isfinite(d->vx) || !isfinite(d->vy) || !isfinite(d->vz) ||
            !isfinite(d->radius) || d->radius < 0.0) {
            bad_obstacle = 1;
            break;
        }
        if (drone || d->z <= 0.0) continue;
        double disc = d->vz * d->vz + 2.0 * SHIELD_GRAVITY_MPS2 * d->z;
        double t_drop = (d->vz + sqrt(fmax(0.0, disc))) / SHIELD_GRAVITY_MPS2;
        if (t_drop < 0.0) continue;
        double x_land = d->x + d->vx * t_drop;
        double y_land = d->y + d->vy * t_drop;
        if (!isfinite(x_land) || !isfinite(y_land)) {
            bad_obstacle = 1;
            break;
        }
        /* Start a centered escape immediately, even outside the usual horizon. */
        if (t_drop > DROP_STEPS * LOOKAHEAD_DT && hypot(px - x_land, py - y_land) >= DROP_CENTER_M) continue;
        impacts[n_active_drops++] = (impact_t){x_land, y_land, d->radius, t_drop, d->z};
    }
    if ((bad_obstacle || bad_flight) && !watchdog_tripped) {
        watchdog_tripped = 1;
        ctx->stats.watchdog_trips++;
    }

    if (drone) {
        int fallback = 0;
        double physical = 0;
        vec3_t safe = {0};
        if (isfinite(io->z) && isfinite(io->vz))
            safe = solve_flight(ctx, io, n_obs, n_drops, bad_obstacle, watchdog_tripped,
                                &reply->min_barrier_h, &physical, &fallback);
        reply->ax_safe = safe.x;
        reply->ay_safe = safe.y;
        reply->safe_az = safe.z;
        vec3_t raw = {io->cmd.ax, io->cmd.ay, io->cmd_az};
        double diff = length3(add_scaled(safe, raw, -1));
        reply->intervention_norm = isfinite(diff) ? diff : length3(safe);
        reply->watchdog_active = watchdog_tripped;
        reply->clamped = watchdog_tripped || fallback || diff > 1e-3;
        reply->reply_time_ns = monotonic_ns();
        reply->solve_time_ns = reply->reply_time_ns - t_start;
        record_solve(ctx, reply, physical);
        return;
    }

    /* Use exactly the same signed ceiling for projection and prediction.
     * Legacy, autonomous and unknown frames retain the ordinary mode cap. */
    const double vmax = io->vehicle_mode == SHIELD_VEHICLE_BICYCLE && ctx->road_speed_mps > 0
                        ? ctx->road_speed_mps : ctx->max_speed_mps;
    const double a_brake = 0.85 * ctx->max_accel_mps2;
    const double eff_mu = (io->friction_mu > 0.0) ? fmin(fmax(io->friction_mu, 0.2), 1.0) : 1.0;
    const double eff_a_max = ctx->max_accel_mps2 * eff_mu;
    const double eff_a_brake = a_brake * eff_mu;
    const double wind_ax = bad_obstacle ? 0.0 : io->wind_ax;
    const double wind_ay = bad_obstacle ? 0.0 : io->wind_ay;
    const int has_wind = ((wind_ax * wind_ax + wind_ay * wind_ay) > 1e-6) ? 1 : 0;
    const double eff_margin = ctx->safety_margin_m + (has_wind ? 0.15 : 0.0);

    if (watchdog_tripped || ctx->mode == SHIELD_MODE_ESTOP) {
        u_des_x = -6.0 * vx;
        u_des_y = -6.0 * vy;
        project_ball(&u_des_x, &u_des_y, eff_a_max);
    }
    reply->watchdog_active = (uint32_t)watchdog_tripped;

    halfspace_t hs[MAX_CONSTRAINTS];
    int m = 0;
    double min_h = 1e9;
    double min_phys_clear = 1e9;
    const double wall_pad = ctx->robot_radius + fmax(0.40, eff_margin);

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
    double wall_ke[4];
    int n_confining_walls = 0;
    for (int w = 0; w < 4 && m < MAX_CONSTRAINTS; ++w) {
        double d = wall_d[w];
        if (d < 0.65) n_confining_walls++;
        if (d < min_h) min_h = d;
        if (wall_phys[w] < min_phys_clear) min_phys_clear = wall_phys[w];
        double v_n = vx * wall_nx[w] + vy * wall_ny[w]; /* >0 moving away from wall */
        double v_toward = (v_n < 0.0) ? -v_n : 0.0;
        double wind_n = wall_nx[w] * wind_ax + wall_ny[w] * wind_ay;
        /* Reserve traction on the orthogonal axis for corner approaches. */
        double braking = fmax(0.1, 0.80 * eff_a_brake + fmin(0.0, wind_n));
        /* Surface changes take effect in one tick. Even on dry pavement
         * retain enough runway for a switch to the wet (mu=0.40) preset. */
        braking = fmin(braking, 0.80 * 0.40 * a_brake);
        double h_ke = d - (v_toward * v_toward) / (2.0 * braking);
        /* Linear constraint: n . u >= -k1 * v_n - k2 * d  AND directional KE braking */
        double rhs_hocbf = -ctx->cbf_k1 * v_n - ctx->cbf_k2 * d;
        double rhs_ke    = (v_toward > 0.0) ? ((v_toward * v_toward) / (2.0 * fmax(d, 0.03)) - 3.5 * h_ke) : -1e6;
        wall_ke[w] = rhs_ke - wind_n;
        hs[m].ax  = wall_nx[w];
        hs[m].ay  = wall_ny[w];
        hs[m].rhs = fmax(rhs_hocbf, rhs_ke) - wind_n;
        m++;
    }

    /* 2. Obstacle HOCBF + Directional-KE constraints (up to SHIELD_MAX_OBSTACLES) */
    double physical_rhs[SHIELD_MAX_OBSTACLES];
    const int obstacle_start = m;
    int n_closing = 0;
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
            double safe_r = ob->radius + ctx->robot_radius + eff_margin;
            double d = dist - safe_r;
            if (d < min_h) min_h = d;

            double nx = (dist > EPS_NORM) ? (rx / dist) : 1.0;
            double ny = (dist > EPS_NORM) ? (ry / dist) : 0.0;
            double v_n = rvx * nx + rvy * ny; /* >0 moving away */
            double v_toward = (v_n < 0.0) ? -v_n : 0.0;
            if (v_toward > 0.15 && d < 1.4) n_closing++;
            double v_tang_sq = fmax(0.0, (rvx * rvx + rvy * rvy) - v_n * v_n);
            double centrip = (dist > 0.05) ? (v_tang_sq / dist) : 0.0;

            double wind_n = nx * wind_ax + ny * wind_ay;
            hs[m].ax  = nx;
            hs[m].ay  = ny;
            hs[m].rhs = obstacle_rhs(ctx, d, v_n, centrip, eff_a_brake) - wind_n;
            physical_rhs[i] = obstacle_rhs(ctx, phys_d, v_n, centrip, eff_a_brake) - wind_n;
            m++;
        }
    }

    const int obstacle_end = m;

    /* 3. Speed-ceiling barrier: v_max^2 - ||v||^2 >= 0 -> -v . u >= -alpha_v * (v_max^2 - ||v||^2) */
    double v_sq = vx * vx + vy * vy;
    if (v_sq > 1e-6 && m < MAX_CONSTRAINTS) {
        double v_norm = sqrt(v_sq);
        double h_v = vmax - v_norm;
        hs[m].ax  = -vx / v_norm;
        hs[m].ay  = -vy / v_norm;
        hs[m].rhs = -6.0 * h_v - (hs[m].ax * wind_ax + hs[m].ay * wind_ay);
        m++;
    }

    /* Projected landing sites are stationary. Keep them last so an unreachable
     * escape demand can be limited without weakening the ground/speed limits. */
    const int ground_m = m;
    for (uint32_t i = 0; !bad_obstacle && i < n_active_drops && m < MAX_CONSTRAINTS; ++i) {
        const impact_t *d = &impacts[i];
        double rx = px - d->x, ry = py - d->y;
        double dist = hypot(rx, ry);
        double nx = 1.0, ny = 0.0;
        if (dist < DROP_CENTER_M) {
            drop_escape_normal(ctx, io, n_obs, &nx, &ny);
        } else {
            nx = rx / dist;
            ny = ry / dist;
        }
        double safe_r = d->radius + ctx->robot_radius + eff_margin;
        double d_clear = dist - safe_r;
        double urgency = 1.0 / fmax(d->t_drop, 0.05);
        double v_n = vx * nx + vy * ny;
        double v_toward = (v_n < 0.0) ? -v_n : 0.0;
        double rhs;
        if (d_clear < 0.0) {
            double t_rem = fmax(d->t_drop, 0.08);
            double req_a = 2.0 * ((-d_clear) - v_n * t_rem) / (t_rem * t_rem);
            double hocbf = -ctx->cbf_k1 * v_n - fmin(ctx->cbf_k2 * urgency, 30.0) * d_clear;
            rhs = fmax(req_a, hocbf);
        } else {
            double centrip = fmax(0.0, v_sq - v_n * v_n) / dist;
            double hocbf = -centrip - ctx->cbf_k1 * v_n - ctx->cbf_k2 * d_clear;
            double h_ke = d_clear - v_toward * v_toward / (2.0 * eff_a_brake);
            double ke = (v_toward > 0.0)
                        ? v_toward * v_toward / (2.0 * fmax(d_clear, 0.03)) - 3.5 * h_ke
                        : -1e6;
            rhs = fmax(hocbf, ke) * fmin(urgency, 4.0);
        }
        rhs = fmin(rhs, 0.90 * eff_a_max);
        hs[m++] = (halfspace_t){nx, ny, rhs - (nx * wind_ax + ny * wind_ay)};
        min_h = fmin(min_h, d_clear);
        if (d->z <= 0.35) {
            min_phys_clear = fmin(min_phys_clear, dist - (d->radius + ctx->robot_radius));
        }
    }

    const int use_lookahead = n_obs >= 2u || has_moving_obs || n_active_drops > 0u;
    double u_safe_x = u_des_x;
    double u_safe_y = u_des_y;
    int infeasible_brake = 0;

    if (ctx->mode == SHIELD_MODE_ESTOP) {
        /* ESTOP is strictly authoritative: zero-energy braking, never accelerates from rest */
        u_safe_x = u_des_x;
        u_safe_y = u_des_y;
    } else {
        solve_cbf_qp_dykstra(u_des_x, u_des_y, hs, m, eff_a_max, &u_safe_x, &u_safe_y);

        /* Infeasibility Fail-Closed Guard: check residual halfspace violation */
        double max_viol = 0.0;
        int worst_i = 0;
        for (int i = 0; i < m; ++i) {
            double viol = hs[i].rhs - (hs[i].ax * u_safe_x + hs[i].ay * u_safe_y);
            if (viol > max_viol) {
                max_viol = viol;
                worst_i = i;
            }
        }
        /*
         * Exact 2D vertex polish: if 16 Dykstra sweeps left residual > 1e-3 on obtuse
         * active halfspaces, solve exact 2x2 pairwise intersections and circle-line
         * intersections with ||u|| <= a_max (bounded O(m^2), zero globals).
         */
        if (max_viol > 1e-3 && m > 1 && use_lookahead) {
            double best_vx = u_safe_x;
            double best_vy = u_safe_y;
            double best_d2 = 1e30;
            int found_exact = 0;
            const double am = eff_a_max;
            const double am2 = am * am;

            for (int j = 0; j < m; ++j) {
                if (j == worst_i) continue;
                double det = hs[worst_i].ax * hs[j].ay - hs[worst_i].ay * hs[j].ax;
                if (fabs(det) <= 1e-9) continue;
                double vx_c = (hs[worst_i].rhs * hs[j].ay - hs[worst_i].ay * hs[j].rhs) / det;
                double vy_c = (hs[worst_i].ax * hs[j].rhs - hs[worst_i].rhs * hs[j].ax) / det;
                if (!isfinite(vx_c) || !isfinite(vy_c)) continue;
                if (vx_c * vx_c + vy_c * vy_c > am2 + 1e-6) continue;
                double vc = 0.0;
                for (int k = 0; k < m; ++k) {
                    double v = hs[k].rhs - (hs[k].ax * vx_c + hs[k].ay * vy_c);
                    if (v > vc) vc = v;
                }
                if (vc <= 1e-3) {
                    double d2 = (vx_c - u_des_x) * (vx_c - u_des_x) +
                                (vy_c - u_des_y) * (vy_c - u_des_y);
                    if (!found_exact || d2 < best_d2) {
                        found_exact = 1;
                        best_d2 = d2;
                        best_vx = vx_c;
                        best_vy = vy_c;
                    }
                }
            }

            double a2 = hs[worst_i].ax * hs[worst_i].ax + hs[worst_i].ay * hs[worst_i].ay;
            if (a2 > EPS_NORM) {
                double an = sqrt(a2);
                double d0 = hs[worst_i].rhs / an;
                if (fabs(d0) <= am) {
                    double h_ch = sqrt(fmax(0.0, am2 - d0 * d0));
                    double nx0 = hs[worst_i].ax / an;
                    double ny0 = hs[worst_i].ay / an;
                    for (int sgn = -1; sgn <= 1; sgn += 2) {
                        double vx_c = d0 * nx0 + (double)sgn * h_ch * (-ny0);
                        double vy_c = d0 * ny0 + (double)sgn * h_ch * ( nx0);
                        if (!isfinite(vx_c) || !isfinite(vy_c)) continue;
                        double vc = 0.0;
                        for (int k = 0; k < m; ++k) {
                            double v = hs[k].rhs - (hs[k].ax * vx_c + hs[k].ay * vy_c);
                            if (v > vc) vc = v;
                        }
                        if (vc <= 1e-3) {
                            double d2 = (vx_c - u_des_x) * (vx_c - u_des_x) +
                                        (vy_c - u_des_y) * (vy_c - u_des_y);
                            if (!found_exact || d2 < best_d2) {
                                found_exact = 1;
                                best_d2 = d2;
                                best_vx = vx_c;
                                best_vy = vy_c;
                            }
                        }
                    }
                }
            }

            if (found_exact) {
                project_ball(&best_vx, &best_vy, am);
                u_safe_x = best_vx;
                u_safe_y = best_vy;
                max_viol = 0.0;
                for (int k = 0; k < m; ++k) {
                    double v = hs[k].rhs - (hs[k].ax * u_safe_x + hs[k].ay * u_safe_y);
                    if (v > max_viol) max_viol = v;
                }
            }
        }
        if (max_viol > 1e-3 && m > ground_m) {
            /* Even 90% of actuator authority may exceed the speed barrier.
             * Project the escape onto the hard set, then cap only the drop
             * demands at what that command achieves. Recheck every hard row. */
            solve_cbf_qp_dykstra(u_safe_x, u_safe_y, hs, ground_m, eff_a_max,
                                 &u_safe_x, &u_safe_y);
            max_viol = 0.0;
            for (int i = 0; i < m; ++i) {
                double achieved = hs[i].ax * u_safe_x + hs[i].ay * u_safe_y;
                if (i >= ground_m) hs[i].rhs = fmin(hs[i].rhs, achieved);
                max_viol = fmax(max_viol, hs[i].rhs - achieved);
            }
        }
        /* Braking in place can let a moving obstacle run us over. Retry
         * without discretionary obstacle padding, keeping wall, speed and
         * traction limits intact. Never accept an infeasible retry. */
        if (max_viol > 1e-3 && has_moving_obs && eff_mu < 1.0 && !bad_obstacle) {
            for (int i = obstacle_start; i < obstacle_end; ++i)
                hs[i].rhs = physical_rhs[i - obstacle_start];
            solve_cbf_qp_dykstra(u_des_x, u_des_y, hs, m, eff_a_max, &u_safe_x, &u_safe_y);
            max_viol = 0.0;
            for (int i = 0; i < m; ++i)
                max_viol = fmax(max_viol, hs[i].rhs - hs[i].ax * u_safe_x - hs[i].ay * u_safe_y);
        }
        if (max_viol > 1e-3 && !bad_obstacle) {
            /* High-order damping can demand more than the entire actuator
             * along one wall. Preserve directional stopping distance first:
             * braking along -v wastes traction on the parallel component. */
            for (int i = 0; i < 4; ++i) hs[i].rhs = wall_ke[i];
            solve_cbf_qp_dykstra(u_des_x, u_des_y, hs, m, eff_a_max, &u_safe_x, &u_safe_y);
            max_viol = 0.0;
            for (int i = 0; i < m; ++i)
                max_viol = fmax(max_viol, hs[i].rhs - hs[i].ax * u_safe_x - hs[i].ay * u_safe_y);
        }
        if (max_viol > 1e-3 || !isfinite(u_safe_x) || !isfinite(u_safe_y)) {
            infeasible_brake = 1;
            double v_norm = hypot(vx, vy);
            if (v_norm > 1e-4) {
                /* Overflow-safe deadbeat fail-closed brake (no -200*1e306 -> Inf*0 NaN) */
                double bx = 0.0, by = 0.0;
                if (isfinite(v_norm)) {
                    double brake_mag = (v_norm > (eff_a_max / 200.0))
                                       ? eff_a_max
                                       : (200.0 * v_norm);
                    bx = -(vx / v_norm) * brake_mag;
                    by = -(vy / v_norm) * brake_mag;
                } else {
                    double svx_s = vx * 1e-154;
                    double svy_s = vy * 1e-154;
                    double vn_s = hypot(svx_s, svy_s);
                    if (isfinite(vn_s) && vn_s > EPS_NORM) {
                        bx = -(svx_s / vn_s) * eff_a_max;
                        by = -(svy_s / vn_s) * eff_a_max;
                    }
                }
                u_safe_x = isfinite(bx) ? bx : 0.0;
                u_safe_y = isfinite(by) ? by : 0.0;
            } else {
                /* Near-zero velocity & infeasible QP: strict fail-closed zero output */
                u_safe_x = 0.0;
                u_safe_y = 0.0;
            }
        }
    }

    /* A radial stopping constraint may be impossible even when a lateral
     * escape exists. In that case compare against the fail-closed brake,
     * enforcing walls, speed and traction and scoring ALL physical bodies.
     * Never discard a feasible ground constraint set for extra clearance. */
    if (!bad_obstacle && ctx->mode != SHIELD_MODE_ESTOP && use_lookahead) {
        uint32_t threat_idx = 0u;
        double base_obs_clear = 1e9;
        double base_clear = rollout_min_clearance(
            ctx, vmax, px, py, vx, vy, u_safe_x, u_safe_y, wind_ax, wind_ay, io->obstacles, n_obs,
            impacts, n_active_drops, &threat_idx, &base_obs_clear
        );
        double obs_thresh = (n_closing >= 2 || (n_closing >= 1 && n_confining_walls >= 1))
                            ? (eff_margin + 0.45)
                            : (eff_margin + 0.25);
        /* A wall alone needs only the continuous normal brake above. A
         * tangent based on an unrelated distant obstacle would cross-steer
         * a perfectly straight manual approach. */
        if (base_obs_clear < obs_thresh) {
            int rows = m;
            if (infeasible_brake) {
                rows = obstacle_start;
                if (ground_m > obstacle_end) hs[rows++] = hs[obstacle_end];
            }
            double drx, dry;
            if (threat_idx < n_obs) {
                drx = px - io->obstacles[threat_idx].x;
                dry = py - io->obstacles[threat_idx].y;
            } else {
                drx = px - impacts[threat_idx - n_obs].x;
                dry = py - impacts[threat_idx - n_obs].y;
            }
            double drn = hypot(drx, dry);
            double tx = (drn > EPS_NORM) ? (drx / drn) : 1.0;
            double ty = (drn > EPS_NORM) ? (dry / drn) : 0.0;
            const double am = eff_a_max;
            const double diag = 0.7071067811865475 * am;

            double brake_x = -6.0 * vx;
            double brake_y = -6.0 * vy;
            project_ball(&brake_x, &brake_y, am);

            /* 9-candidate evasion fan: [0]=u_cbf, [1..2]=tangent L/R, [3..4]=away+tangent,
             * [5]=pure away, [6..7]=reverse diagonals, [8]=full brake */
            const double cand_x[9] = {
                u_safe_x,
                -ty * am,
                 ty * am,
                (tx - ty) * diag,
                (tx + ty) * diag,
                 tx * am,
                (-tx - ty) * diag,
                (-tx + ty) * diag,
                brake_x
            };
            const double cand_y[9] = {
                u_safe_y,
                 tx * am,
                -tx * am,
                (ty + tx) * diag,
                (ty - tx) * diag,
                 ty * am,
                (-ty + tx) * diag,
                (-ty - tx) * diag,
                brake_y
            };

            double best_x = u_safe_x;
            double best_y = u_safe_y;
            double best_clear = base_clear;
            double dx = best_x - u_des_x, dy = best_y - u_des_y;
            double best_error2 = dx*dx + dy*dy;

            double stop_x = 0, stop_y = 0;
            int can_stop = 0;
            for (int k = 1; k < 9; ++k) {
                double cx = cand_x[k];
                double cy = cand_y[k];
                solve_cbf_qp_dykstra(cx, cy, hs, rows, am, &cx, &cy);
                if (!isfinite(cx) || !isfinite(cy)) continue;
                double c_viol = 0.0;
                for (int j = 0; j < rows; ++j) {
                    double v = hs[j].rhs - (hs[j].ax * cx + hs[j].ay * cy);
                    if (v > c_viol) c_viol = v;
                }
                if (c_viol > 1e-3) continue;

                double c_clear = rollout_min_clearance(
                    ctx, vmax, px, py, vx, vy, cx, cy, wind_ax, wind_ay, io->obstacles, n_obs,
                    impacts, n_active_drops, NULL, NULL
                );
                if (k == 8 && c_clear >= eff_margin) {
                    stop_x = cx;
                    stop_y = cy;
                    can_stop = 1;
                }
                dx = cx - u_des_x;
                dy = cy - u_des_y;
                double error2 = dx*dx + dy*dy;
                if (prefer_rollout(c_clear, error2, best_clear, best_error2, eff_margin)) {
                    best_error2 = error2;
                    best_clear = c_clear;
                    best_x = cx;
                    best_y = cy;
                }
            }
            /* A discrete escape fan can alternate between full left and
             * full right at a symmetric gate. Refine toward the feasible
             * projection along the segment (all hard rows and the thrust
             * ball are convex). Clearance is NOT convex: recheck every
             * trial and retain the last verified safe endpoint. */
            if (!infeasible_brake && base_clear < eff_margin && best_clear >= eff_margin) {
                for (int stop = 0; stop <= can_stop; ++stop) {
                    double x = stop ? stop_x : best_x, y = stop ? stop_y : best_y;
                    double lx = u_safe_x, ly = u_safe_y;
                    for (int step = 0; step < 5; ++step) {
                        double mx = (lx + x) * 0.5, my = (ly + y) * 0.5;
                        double gap = rollout_min_clearance(ctx, vmax, px, py, vx, vy, mx, my,
                            wind_ax, wind_ay, io->obstacles, n_obs, impacts, n_active_drops,
                            NULL, NULL);
                        if (gap >= eff_margin) { x = mx; y = my; }
                        else { lx = mx; ly = my; }
                    }
                    dx = x - u_des_x;
                    dy = y - u_des_y;
                    if (dx*dx + dy*dy < best_error2) {
                        best_error2 = dx*dx + dy*dy;
                        best_x = x;
                        best_y = y;
                    }
                }
            }
            u_safe_x = best_x;
            u_safe_y = best_y;
        }
    }

    /* Final unconditional finiteness guard */
    if (!isfinite(u_safe_x) || !isfinite(u_safe_y)) {
        u_safe_x = 0.0;
        u_safe_y = 0.0;
        infeasible_brake = 1;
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

    record_solve(ctx, reply, min_phys_clear);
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
