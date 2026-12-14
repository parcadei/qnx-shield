/*
 * cbf_q32_interval.h — Zero-Float Q32.32 Fixed-Point + Interval-Arithmetic CBF Dual-Checker
 *
 * Textbook references:
 *   - Interval arithmetic with outward directed rounding (Moore, Kearfott, Cloud 2009)
 *   - Interval Control Barrier Functions under bounded state uncertainty
 *     (Zhang, Walters, Xu, ACC 2021)
 *
 * Design invariants:
 *   - 100% pure integer C99 (int64_t Q32.32 + __int128 intermediates)
 *   - ZERO float/double types or FPU/SSE/NEON-FP instructions
 *   - 0 B mutable global .data, 0 B .bss, 0 dynamic memory allocations
 *   - Deterministic bounded loop counts, zero recursion, fail-closed on any
 *     malformed interval, invalid parameter, or arithmetic domain overflow
 *   - Exact cleared-denominator integer inequalities matching proofs/CBFIntervalSoundness.lean
 */
#ifndef QNX_SHIELD_CBF_Q32_INTERVAL_H
#define QNX_SHIELD_CBF_Q32_INTERVAL_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Signed Q32.32 fixed-point scalar: real_value = raw / 2^32 */
typedef int64_t q32_t;

#define CBF_Q32_SHIFT         32
#define CBF_Q32_ONE           (INT64_C(1) << CBF_Q32_SHIFT)
#define CBF_Q32_LIMIT         (INT64_C(1) << 60) /* |real| <= 2^28: guarantees overflow-free __int128 squares */
#define CBF_Q32_MAX_OBSTACLES 8u

/* Construct a Q32.32 value from exact integer numerator/denominator (rounded to nearest-zero) */
#define CBF_Q32_FROM_INT(n)   ((q32_t)((int64_t)(n) * CBF_Q32_ONE))
#define CBF_Q32_FROM_MILLI(m) ((q32_t)(((int64_t)(m) * CBF_Q32_ONE) / 1000))

/* Closed Q32.32 interval [lo, hi] representing an uncertain real quantity */
typedef struct {
    q32_t lo;
    q32_t hi;
} q32_interval_t;

/* Dual-checker fail-closed verdict codes */
typedef enum {
    CBF_Q32_VERDICT_SAFE  = 0,
    CBF_Q32_VERDICT_BRAKE = 1
} cbf_q32_verdict_code_t;

/* Bitmask of reasons for a BRAKE verdict (0 when SAFE) */
typedef enum {
    CBF_Q32_REASON_NONE                 = 0u,
    CBF_Q32_REASON_NULL_ARG             = 1u << 0,
    CBF_Q32_REASON_MALFORMED_INTERVAL   = 1u << 1,
    CBF_Q32_REASON_INVALID_PARAM        = 1u << 2,
    CBF_Q32_REASON_DOMAIN_OVERFLOW      = 1u << 3,
    CBF_Q32_REASON_ACTUATOR_BALL        = 1u << 4,
    CBF_Q32_REASON_WALL_CLEARANCE       = 1u << 5,
    CBF_Q32_REASON_WALL_KE_STOPPING     = 1u << 6,
    CBF_Q32_REASON_OBSTACLE_CLEARANCE   = 1u << 7,
    CBF_Q32_REASON_OBSTACLE_KE_STOPPING = 1u << 8
} cbf_q32_reason_flags_t;

/* 2D robot state uncertainty box [p_lo, p_hi] x [v_lo, v_hi] in Q32.32 */
typedef struct {
    q32_interval_t px;
    q32_interval_t py;
    q32_interval_t vx;
    q32_interval_t vy;
} cbf_q32_box_state_t;

/* 2D circular obstacle with optional position/velocity uncertainty in Q32.32 */
typedef struct {
    q32_interval_t x;
    q32_interval_t y;
    q32_interval_t vx;
    q32_interval_t vy;
    q32_t          radius; /* >= 0 */
} cbf_q32_obstacle_t;

/* Safety envelope configuration in Q32.32 */
typedef struct {
    q32_t arena_half_w;   /* > 0 */
    q32_t arena_half_h;   /* > 0 */
    q32_t robot_radius;   /* >= 0 */
    q32_t safety_margin;  /* >= 0 */
    q32_t a_brake;        /* > 0: guaranteed braking deceleration */
    q32_t u_max;          /* >= 0: actuator L2 norm ceiling */
} cbf_q32_config_t;

/* Detailed dual-checker verdict output (caller-owned, zero globals) */
typedef struct {
    cbf_q32_verdict_code_t verdict;
    uint32_t               reason_flags;
    q32_t                  min_clearance_lo;   /* worst-case lower bound on d across all walls/obstacles */
    q32_t                  max_v_toward_hi;    /* worst-case upper bound on closing speed */
    uint32_t               worst_constraint_id;/* 0..3 = walls (E,W,N,S), 4+ = obstacle index */
    uint32_t               checked_constraints;
} cbf_q32_verdict_t;

/* Outward-rounded Q32.32 interval arithmetic primitives */
int q32_in_domain(q32_t x);
int q32_iv_is_valid(q32_interval_t iv);
q32_interval_t q32_iv_from_noise(q32_t meas, q32_t eps, int *overflow);
q32_interval_t q32_iv_add(q32_interval_t a, q32_interval_t b, int *overflow);
q32_interval_t q32_iv_sub(q32_interval_t a, q32_interval_t b, int *overflow);
q32_interval_t q32_iv_mul(q32_interval_t a, q32_interval_t b, int *overflow);
q32_interval_t q32_iv_sq(q32_interval_t a, int *overflow);

/*
 * Exact cleared-denominator 1D/radial Directional-KE stopping-distance check:
 *   Returns CBF_Q32_VERDICT_SAFE iff intervals are well-formed & in-domain,
 *   a_brake > 0, d_iv.lo >= 0, and 2 * a_brake * d_iv.lo >= max(0, v_toward_iv.hi)^2
 *   in exact __int128 arithmetic.
 */
cbf_q32_verdict_code_t cbf_q32_check_ke_stopping(
    q32_interval_t d_iv,
    q32_interval_t v_toward_iv,
    q32_t a_brake
);

/*
 * Exact cleared-denominator 2D actuator L2 ball check:
 *   Returns CBF_Q32_VERDICT_SAFE iff ax^2 + ay^2 <= u_max^2 in exact __int128.
 */
cbf_q32_verdict_code_t cbf_q32_check_actuator_ball(
    q32_t ax,
    q32_t ay,
    q32_t u_max
);

/*
 * Interval variant of the 2D actuator L2 ball check:
 *   Returns CBF_Q32_VERDICT_SAFE iff max(ax_lo^2, ax_hi^2) + max(ay_lo^2, ay_hi^2) <= u_max^2.
 */
cbf_q32_verdict_code_t cbf_q32_check_actuator_ball_iv(
    q32_interval_t ax_iv,
    q32_interval_t ay_iv,
    q32_t u_max
);

/*
 * Full 2D Interval-CBF Dual-Checker:
 *   Checks actuator L2 ball, all 4 arena walls, and all circular obstacles over
 *   the bounded sensor uncertainty box `state`. Returns CBF_Q32_VERDICT_SAFE
 *   only when EVERY constraint is certified in exact __int128 arithmetic; fails
 *   closed to CBF_Q32_VERDICT_BRAKE on any violation, malformed box, or overflow.
 */
cbf_q32_verdict_code_t cbf_q32_dual_check(
    const cbf_q32_config_t *cfg,
    const cbf_q32_box_state_t *state,
    const cbf_q32_obstacle_t *obstacles,
    uint32_t n_obstacles,
    q32_interval_t cmd_ax_iv,
    q32_interval_t cmd_ay_iv,
    cbf_q32_verdict_t *out
);

#ifdef __cplusplus
}
#endif

#endif /* QNX_SHIELD_CBF_Q32_INTERVAL_H */
