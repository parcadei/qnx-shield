/*
 * cbf_q32_interval.c — Zero-Float Q32.32 Fixed-Point + Interval-Arithmetic CBF Dual-Checker
 *
 * Pure integer C99 + GCC/Clang __int128 extension.
 * ZERO float/double types, ZERO FP instructions, 0 B .data, 0 B .bss, 0 malloc, 0 recursion.
 *
 * Compile-verified with:
 *   - QNX aarch64le: qcc -Vgcc_ntoaarch64le -mgeneral-regs-only -O2 -Wall -Wextra -Werror
 *   - QNX x86_64:    qcc -Vgcc_ntox86_64 -mno-sse -mno-mmx -mno-x87 -O2 -Wall -Wextra -Werror
 */
#include "cbf_q32_interval.h"

typedef __int128          i128_t;
typedef unsigned __int128 u128_t;

/* Exact domain check without calling abs(INT64_MIN) */
int q32_in_domain(q32_t x) {
    return (x >= -CBF_Q32_LIMIT) && (x <= CBF_Q32_LIMIT);
}

int q32_iv_is_valid(q32_interval_t iv) {
    return (iv.lo <= iv.hi) && q32_in_domain(iv.lo) && q32_in_domain(iv.hi);
}

static int q32_narrow_domain(i128_t x, q32_t *out) {
    if (x < -(i128_t)CBF_Q32_LIMIT || x > (i128_t)CBF_Q32_LIMIT) {
        return 0;
    }
    *out = (q32_t)x;
    return 1;
}

/*
 * Exact directed-rounding shift of signed __int128 by 32 bits (divide by 2^32).
 * Avoids implementation-defined right-shift of negative signed integers.
 */
static i128_t q32_i128_floor_shr32(i128_t x) {
    const u128_t rem_mask = ((u128_t)1u << CBF_Q32_SHIFT) - 1u;
    if (x >= 0) {
        return (i128_t)((u128_t)x >> CBF_Q32_SHIFT);
    }
    /* Safe unsigned magnitude even for INT128_MIN */
    u128_t mag = (u128_t)(-(x + 1)) + 1u;
    u128_t q = mag >> CBF_Q32_SHIFT;
    if ((mag & rem_mask) != 0u) {
        q += 1u;
    }
    return -(i128_t)q;
}

static i128_t q32_i128_ceil_shr32(i128_t x) {
    const u128_t rem_mask = ((u128_t)1u << CBF_Q32_SHIFT) - 1u;
    if (x >= 0) {
        u128_t u = (u128_t)x;
        u128_t q = u >> CBF_Q32_SHIFT;
        if ((u & rem_mask) != 0u) {
            q += 1u;
        }
        return (i128_t)q;
    }
    u128_t mag = (u128_t)(-(x + 1)) + 1u;
    return -(i128_t)(mag >> CBF_Q32_SHIFT);
}

/* Overflow-free unsigned 128-bit ceiling division (precondition: d != 0) */
static u128_t q32_ceil_div_u128(u128_t n, u128_t d) {
    return (n / d) + ((n % d) != 0u ? 1u : 0u);
}

/*
 * Exact bit-by-bit restoring integer square root for u128_t.
 * Deterministic bounded loop (<= 64 iterations), zero FP, zero recursion.
 * Postcondition: r^2 <= x < (r + 1)^2.
 */
static uint64_t q32_isqrt_floor_u128(u128_t x) {
    u128_t res = 0u;
    u128_t bit = (u128_t)1u << 126;
    while (bit > x) {
        bit >>= 2;
    }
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

static u128_t q32_isqrt_ceil_u128(u128_t x) {
    uint64_t r = q32_isqrt_floor_u128(x);
    u128_t r128 = (u128_t)r;
    return (r128 * r128 == x) ? r128 : (r128 + 1u);
}

/* Exact u128 square of a signed q32_t (widens before multiplying) */
static u128_t q32_sq_u128(q32_t x) {
    u128_t mag = (x >= 0) ? (u128_t)x : ((u128_t)(-(x + 1)) + 1u);
    return mag * mag;
}

/* Exact min(x^2 : x in [iv.lo, iv.hi]) in Q64.64 u128 */
static u128_t q32_iv_min_sq_u128(q32_interval_t iv) {
    if (iv.lo <= 0 && iv.hi >= 0) {
        return 0u;
    }
    u128_t a = q32_sq_u128(iv.lo);
    u128_t b = q32_sq_u128(iv.hi);
    return (a < b) ? a : b;
}

/* Exact max(x^2 : x in [iv.lo, iv.hi]) in Q64.64 u128 */
static u128_t q32_iv_max_sq_u128(q32_interval_t iv) {
    u128_t a = q32_sq_u128(iv.lo);
    u128_t b = q32_sq_u128(iv.hi);
    return (a > b) ? a : b;
}

/* Exact raw product interval [pmin, pmax] in Q64.64 i128 */
static void q32_iv_mul_raw(q32_interval_t a, q32_interval_t b, i128_t *pmin, i128_t *pmax) {
    i128_t p0 = (i128_t)a.lo * (i128_t)b.lo;
    i128_t p1 = (i128_t)a.lo * (i128_t)b.hi;
    i128_t p2 = (i128_t)a.hi * (i128_t)b.lo;
    i128_t p3 = (i128_t)a.hi * (i128_t)b.hi;
    i128_t lo = p0;
    i128_t hi = p0;
    if (p1 < lo) lo = p1;
    if (p1 > hi) hi = p1;
    if (p2 < lo) lo = p2;
    if (p2 > hi) hi = p2;
    if (p3 < lo) lo = p3;
    if (p3 > hi) hi = p3;
    *pmin = lo;
    *pmax = hi;
}

q32_interval_t q32_iv_from_noise(q32_t meas, q32_t eps, int *overflow) {
    q32_interval_t bad = { 1, 0 };
    if (!q32_in_domain(meas) || eps < 0 || !q32_in_domain(eps)) {
        if (overflow) *overflow = 1;
        return bad;
    }
    i128_t lo128 = (i128_t)meas - (i128_t)eps;
    i128_t hi128 = (i128_t)meas + (i128_t)eps;
    q32_interval_t res;
    if (!q32_narrow_domain(lo128, &res.lo) || !q32_narrow_domain(hi128, &res.hi)) {
        if (overflow) *overflow = 1;
        return bad;
    }
    return res;
}

q32_interval_t q32_iv_add(q32_interval_t a, q32_interval_t b, int *overflow) {
    q32_interval_t bad = { 1, 0 };
    if (!q32_iv_is_valid(a) || !q32_iv_is_valid(b)) {
        if (overflow) *overflow = 1;
        return bad;
    }
    i128_t lo128 = (i128_t)a.lo + (i128_t)b.lo;
    i128_t hi128 = (i128_t)a.hi + (i128_t)b.hi;
    q32_interval_t res;
    if (!q32_narrow_domain(lo128, &res.lo) || !q32_narrow_domain(hi128, &res.hi)) {
        if (overflow) *overflow = 1;
        return bad;
    }
    return res;
}

q32_interval_t q32_iv_sub(q32_interval_t a, q32_interval_t b, int *overflow) {
    q32_interval_t bad = { 1, 0 };
    if (!q32_iv_is_valid(a) || !q32_iv_is_valid(b)) {
        if (overflow) *overflow = 1;
        return bad;
    }
    i128_t lo128 = (i128_t)a.lo - (i128_t)b.hi;
    i128_t hi128 = (i128_t)a.hi - (i128_t)b.lo;
    q32_interval_t res;
    if (!q32_narrow_domain(lo128, &res.lo) || !q32_narrow_domain(hi128, &res.hi)) {
        if (overflow) *overflow = 1;
        return bad;
    }
    return res;
}

q32_interval_t q32_iv_mul(q32_interval_t a, q32_interval_t b, int *overflow) {
    q32_interval_t bad = { 1, 0 };
    if (!q32_iv_is_valid(a) || !q32_iv_is_valid(b)) {
        if (overflow) *overflow = 1;
        return bad;
    }
    i128_t pmin = 0, pmax = 0;
    q32_iv_mul_raw(a, b, &pmin, &pmax);
    i128_t lo128 = q32_i128_floor_shr32(pmin);
    i128_t hi128 = q32_i128_ceil_shr32(pmax);
    q32_interval_t res;
    if (!q32_narrow_domain(lo128, &res.lo) || !q32_narrow_domain(hi128, &res.hi)) {
        if (overflow) *overflow = 1;
        return bad;
    }
    return res;
}

q32_interval_t q32_iv_sq(q32_interval_t a, int *overflow) {
    q32_interval_t bad = { 1, 0 };
    if (!q32_iv_is_valid(a)) {
        if (overflow) *overflow = 1;
        return bad;
    }
    u128_t sq_lo = q32_iv_min_sq_u128(a);
    u128_t sq_hi = q32_iv_max_sq_u128(a);
    i128_t lo128 = q32_i128_floor_shr32((i128_t)sq_lo);
    i128_t hi128 = q32_i128_ceil_shr32((i128_t)sq_hi);
    q32_interval_t res;
    if (!q32_narrow_domain(lo128, &res.lo) || !q32_narrow_domain(hi128, &res.hi)) {
        if (overflow) *overflow = 1;
        return bad;
    }
    return res;
}

cbf_q32_verdict_code_t cbf_q32_check_ke_stopping(
    q32_interval_t d_iv,
    q32_interval_t v_toward_iv,
    q32_t a_brake
) {
    if (!q32_iv_is_valid(d_iv) || !q32_iv_is_valid(v_toward_iv)) {
        return CBF_Q32_VERDICT_BRAKE;
    }
    if (a_brake <= 0 || !q32_in_domain(a_brake)) {
        return CBF_Q32_VERDICT_BRAKE;
    }
    if (d_iv.lo < 0) {
        return CBF_Q32_VERDICT_BRAKE;
    }
    q32_t v_pos_hi = (v_toward_iv.hi > 0) ? v_toward_iv.hi : 0;
    /* Exact cleared-denominator check in __int128:
     * 2 * a_brake * d_lo >= v_pos_hi^2 (max LHS <= 2^121, max RHS <= 2^120) */
    i128_t lhs = (i128_t)2 * (i128_t)a_brake * (i128_t)d_iv.lo;
    i128_t rhs = (i128_t)v_pos_hi * (i128_t)v_pos_hi;
    return (lhs >= rhs) ? CBF_Q32_VERDICT_SAFE : CBF_Q32_VERDICT_BRAKE;
}

cbf_q32_verdict_code_t cbf_q32_check_actuator_ball(
    q32_t ax,
    q32_t ay,
    q32_t u_max
) {
    if (!q32_in_domain(ax) || !q32_in_domain(ay) || u_max < 0 || !q32_in_domain(u_max)) {
        return CBF_Q32_VERDICT_BRAKE;
    }
    u128_t lhs = q32_sq_u128(ax) + q32_sq_u128(ay);
    u128_t rhs = q32_sq_u128(u_max);
    return (lhs <= rhs) ? CBF_Q32_VERDICT_SAFE : CBF_Q32_VERDICT_BRAKE;
}

cbf_q32_verdict_code_t cbf_q32_check_actuator_ball_iv(
    q32_interval_t ax_iv,
    q32_interval_t ay_iv,
    q32_t u_max
) {
    if (!q32_iv_is_valid(ax_iv) || !q32_iv_is_valid(ay_iv) ||
        u_max < 0 || !q32_in_domain(u_max)) {
        return CBF_Q32_VERDICT_BRAKE;
    }
    u128_t lhs = q32_iv_max_sq_u128(ax_iv) + q32_iv_max_sq_u128(ay_iv);
    u128_t rhs = q32_sq_u128(u_max);
    return (lhs <= rhs) ? CBF_Q32_VERDICT_SAFE : CBF_Q32_VERDICT_BRAKE;
}

/* Helper: evaluate one 1D wall constraint (d_lo, v_toward_hi) */
static void cbf_q32_eval_wall(
    i128_t d_lo128,
    i128_t v_hi128,
    q32_t a_brake,
    uint32_t wall_id,
    cbf_q32_verdict_t *out
) {
    out->checked_constraints += 1u;
    q32_t d_lo = 0;
    q32_t v_hi = 0;
    if (!q32_narrow_domain(d_lo128, &d_lo) || !q32_narrow_domain(v_hi128, &v_hi)) {
        out->reason_flags |= CBF_Q32_REASON_DOMAIN_OVERFLOW;
        out->verdict = CBF_Q32_VERDICT_BRAKE;
        return;
    }
    q32_t v_pos_hi = (v_hi > 0) ? v_hi : 0;
    if (d_lo < out->min_clearance_lo) {
        out->min_clearance_lo = d_lo;
        out->worst_constraint_id = wall_id;
    }
    if (v_pos_hi > out->max_v_toward_hi) {
        out->max_v_toward_hi = v_pos_hi;
    }
    if (d_lo < 0) {
        out->reason_flags |= CBF_Q32_REASON_WALL_CLEARANCE;
        out->verdict = CBF_Q32_VERDICT_BRAKE;
        return;
    }
    i128_t lhs = (i128_t)2 * (i128_t)a_brake * (i128_t)d_lo;
    i128_t rhs = (i128_t)v_pos_hi * (i128_t)v_pos_hi;
    if (lhs < rhs) {
        out->reason_flags |= CBF_Q32_REASON_WALL_KE_STOPPING;
        out->verdict = CBF_Q32_VERDICT_BRAKE;
    }
}

cbf_q32_verdict_code_t cbf_q32_dual_check(
    const cbf_q32_config_t *cfg,
    const cbf_q32_box_state_t *state,
    const cbf_q32_obstacle_t *obstacles,
    uint32_t n_obstacles,
    q32_interval_t cmd_ax_iv,
    q32_interval_t cmd_ay_iv,
    cbf_q32_verdict_t *out
) {
    cbf_q32_verdict_t local_out;
    cbf_q32_verdict_t *res = out ? out : &local_out;

    res->verdict = CBF_Q32_VERDICT_SAFE;
    res->reason_flags = CBF_Q32_REASON_NONE;
    res->min_clearance_lo = CBF_Q32_LIMIT;
    res->max_v_toward_hi = 0;
    res->worst_constraint_id = 0u;
    res->checked_constraints = 0u;

    /* 1. Null-pointer and count guards (fail-closed) */
    if (!cfg || !state || (n_obstacles > 0u && !obstacles) ||
        n_obstacles > CBF_Q32_MAX_OBSTACLES) {
        res->verdict = CBF_Q32_VERDICT_BRAKE;
        res->reason_flags |= CBF_Q32_REASON_NULL_ARG;
        return CBF_Q32_VERDICT_BRAKE;
    }

    /* 2. Configuration parameter validation */
    if (cfg->arena_half_w <= 0 || !q32_in_domain(cfg->arena_half_w) ||
        cfg->arena_half_h <= 0 || !q32_in_domain(cfg->arena_half_h) ||
        cfg->robot_radius < 0 || !q32_in_domain(cfg->robot_radius) ||
        cfg->safety_margin < 0 || !q32_in_domain(cfg->safety_margin) ||
        cfg->a_brake <= 0 || !q32_in_domain(cfg->a_brake) ||
        cfg->u_max < 0 || !q32_in_domain(cfg->u_max)) {
        res->verdict = CBF_Q32_VERDICT_BRAKE;
        res->reason_flags |= CBF_Q32_REASON_INVALID_PARAM;
        return CBF_Q32_VERDICT_BRAKE;
    }

    /* 3. State & command box validation */
    if (!q32_iv_is_valid(state->px) || !q32_iv_is_valid(state->py) ||
        !q32_iv_is_valid(state->vx) || !q32_iv_is_valid(state->vy) ||
        !q32_iv_is_valid(cmd_ax_iv) || !q32_iv_is_valid(cmd_ay_iv)) {
        res->verdict = CBF_Q32_VERDICT_BRAKE;
        res->reason_flags |= CBF_Q32_REASON_MALFORMED_INTERVAL;
        return CBF_Q32_VERDICT_BRAKE;
    }

    /* 4. Exact cleared-denominator 2D actuator L2 ball check */
    if (cbf_q32_check_actuator_ball_iv(cmd_ax_iv, cmd_ay_iv, cfg->u_max) != CBF_Q32_VERDICT_SAFE) {
        res->verdict = CBF_Q32_VERDICT_BRAKE;
        res->reason_flags |= CBF_Q32_REASON_ACTUATOR_BALL;
    }

    /* 5. Four arena wall Directional-KE checks (E, W, N, S) */
    i128_t r_wall = (i128_t)cfg->robot_radius + (i128_t)cfg->safety_margin;
    /* East wall (+W): d_lo = (W - r_wall) - px.hi, v_toward_hi = vx.hi */
    cbf_q32_eval_wall((i128_t)cfg->arena_half_w - r_wall - (i128_t)state->px.hi,
                      (i128_t)state->vx.hi, cfg->a_brake, 0u, res);
    /* West wall (-W): d_lo = px.lo - (-W + r_wall), v_toward_hi = -vx.lo */
    cbf_q32_eval_wall((i128_t)state->px.lo + (i128_t)cfg->arena_half_w - r_wall,
                      -(i128_t)state->vx.lo, cfg->a_brake, 1u, res);
    /* North wall (+H): d_lo = (H - r_wall) - py.hi, v_toward_hi = vy.hi */
    cbf_q32_eval_wall((i128_t)cfg->arena_half_h - r_wall - (i128_t)state->py.hi,
                      (i128_t)state->vy.hi, cfg->a_brake, 2u, res);
    /* South wall (-H): d_lo = py.lo - (-H + r_wall), v_toward_hi = -vy.lo */
    cbf_q32_eval_wall((i128_t)state->py.lo + (i128_t)cfg->arena_half_h - r_wall,
                      -(i128_t)state->vy.lo, cfg->a_brake, 3u, res);

    /* 6. Circular obstacle Directional-KE checks over bounded uncertainty boxes */
    for (uint32_t i = 0u; i < n_obstacles; i++) {
        const cbf_q32_obstacle_t *obs = &obstacles[i];
        res->checked_constraints += 1u;

        if (!q32_iv_is_valid(obs->x) || !q32_iv_is_valid(obs->y) ||
            !q32_iv_is_valid(obs->vx) || !q32_iv_is_valid(obs->vy) ||
            obs->radius < 0 || !q32_in_domain(obs->radius)) {
            res->verdict = CBF_Q32_VERDICT_BRAKE;
            res->reason_flags |= CBF_Q32_REASON_MALFORMED_INTERVAL;
            continue;
        }

        int ovf = 0;
        q32_interval_t dx = q32_iv_sub(state->px, obs->x, &ovf);
        q32_interval_t dy = q32_iv_sub(state->py, obs->y, &ovf);
        q32_interval_t dvx = q32_iv_sub(state->vx, obs->vx, &ovf);
        q32_interval_t dvy = q32_iv_sub(state->vy, obs->vy, &ovf);
        if (ovf) {
            res->verdict = CBF_Q32_VERDICT_BRAKE;
            res->reason_flags |= CBF_Q32_REASON_DOMAIN_OVERFLOW;
            continue;
        }

        /* Exact lower bound on ||p - p_obs||^2 in Q64.64 u128 */
        u128_t dist2_lo = q32_iv_min_sq_u128(dx) + q32_iv_min_sq_u128(dy);
        uint64_t dist_lo_u64 = q32_isqrt_floor_u128(dist2_lo);

        i128_t r_safe = (i128_t)cfg->robot_radius + (i128_t)obs->radius + (i128_t)cfg->safety_margin;
        i128_t d_lo128 = (i128_t)dist_lo_u64 - r_safe;
        q32_t d_lo = 0;
        if (!q32_narrow_domain(d_lo128, &d_lo)) {
            res->verdict = CBF_Q32_VERDICT_BRAKE;
            res->reason_flags |= CBF_Q32_REASON_DOMAIN_OVERFLOW;
            continue;
        }

        if (d_lo < res->min_clearance_lo) {
            res->min_clearance_lo = d_lo;
            res->worst_constraint_id = 4u + i;
        }

        /* If clearance lower bound <= 0 or dist_lo == 0, fail closed immediately */
        if (dist_lo_u64 == 0u || d_lo < 0) {
            res->verdict = CBF_Q32_VERDICT_BRAKE;
            res->reason_flags |= CBF_Q32_REASON_OBSTACLE_CLEARANCE;
            continue;
        }

        /*
         * Sound upper bound on closing speed c = max(0, -(dx*dvx + dy*dvy) / ||d||):
         *   1. dot_hi = max(-(dx*dvx + dy*dvy)) = -min(dx*dvx) - min(dy*dvy) in Q64.64
         *   2. By Cauchy-Schwarz: c <= ||dv|| <= isqrt_ceil(max_sq(dvx) + max_sq(dvy))
         *   3. When dot_hi > 0 and dist_lo > 0: c <= min(ceil(dot_hi / dist_lo), v_speed_hi)
         */
        i128_t px_min = 0, px_max = 0, py_min = 0, py_max = 0;
        q32_iv_mul_raw(dx, dvx, &px_min, &px_max);
        q32_iv_mul_raw(dy, dvy, &py_min, &py_max);
        (void)px_max;
        (void)py_max;
        i128_t dot_hi = -(px_min + py_min);

        u128_t v2_hi = q32_iv_max_sq_u128(dvx) + q32_iv_max_sq_u128(dvy);
        u128_t v_speed_hi = q32_isqrt_ceil_u128(v2_hi);

        u128_t v_upper = 0u;
        if (dot_hi > 0) {
            u128_t ratio = q32_ceil_div_u128((u128_t)dot_hi, (u128_t)dist_lo_u64);
            v_upper = (ratio < v_speed_hi) ? ratio : v_speed_hi;
        }

        if (v_upper > (u128_t)CBF_Q32_LIMIT) {
            res->verdict = CBF_Q32_VERDICT_BRAKE;
            res->reason_flags |= CBF_Q32_REASON_DOMAIN_OVERFLOW;
            continue;
        }

        q32_t v_toward_hi = (q32_t)v_upper;
        if (v_toward_hi > res->max_v_toward_hi) {
            res->max_v_toward_hi = v_toward_hi;
        }

        /* Exact cleared-denominator Directional-KE check in __int128 */
        i128_t lhs = (i128_t)2 * (i128_t)cfg->a_brake * (i128_t)d_lo;
        i128_t rhs = (i128_t)v_toward_hi * (i128_t)v_toward_hi;
        if (lhs < rhs) {
            res->verdict = CBF_Q32_VERDICT_BRAKE;
            res->reason_flags |= CBF_Q32_REASON_OBSTACLE_KE_STOPPING;
        }
    }

    return res->verdict;
}
