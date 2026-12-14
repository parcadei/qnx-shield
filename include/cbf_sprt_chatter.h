/*
 * cbf_sprt_chatter.h — Wald SPRT + Lohmiller-Slotine Contraction Chatter Brake
 *
 * Implements two classical published safety-monitoring methods over a caller-owned
 * 16-step ring buffer:
 *   1. Wald (1945) Sequential Probability Ratio Test (SPRT) on command sign-reversals
 *      and barrier-pinning oscillations (with Page's reflecting barrier at 0 for
 *      continuous online change detection).
 *   2. Lohmiller & Slotine (1998) contraction-rate monitoring on consecutive command
 *      deltas ||delta_u_k||_2 / ||delta_u_{k-1}||_2 to distinguish non-contracting
 *      limit cycles from exponentially settling transients.
 *
 * When chattering or a barrier-pinning limit cycle is detected, emits a smooth
 * damped escape command combining ring-buffer low-pass filtering with viscous
 * velocity damping -k_d * v, clamped to the actuator L2 ball.
 *
 * Design invariants:
 *   - 0 B mutable global .data / .bss (all state lives in caller-owned cbf_sprt_ctx_t)
 *   - Zero dynamic allocation (no malloc/calloc/realloc/free)
 *   - Deterministic O(16) bounded per-step execution time
 *   - Fail-closed on non-finite inputs
 */
#ifndef QNX_SHIELD_CBF_SPRT_CHATTER_H
#define QNX_SHIELD_CBF_SPRT_CHATTER_H

#include <stdint.h>

#define CBF_SPRT_RING_LEN 16u

typedef struct {
    /* Wald (1945) SPRT Bernoulli hypothesis parameters */
    double p0_nominal;             /* P(oscillation event | H_0 nominal)     */
    double p1_chatter;             /* P(oscillation event | H_1 chattering)  */
    double alpha_false_alarm;      /* Type-I error target alpha              */
    double beta_missed_detect;     /* Type-II error target beta              */

    /* Precomputed exact Wald thresholds & LLR increments */
    double sprt_upper_A;           /* ln((1 - beta) / alpha)                 */
    double sprt_lower_B;           /* ln(beta / (1 - alpha))                 */
    double llr_inc_event;          /* ln(p1 / p0)                            */
    double llr_inc_quiet;          /* ln((1 - p1) / (1 - p0))                */

    /* Oscillation & barrier-pinning thresholds */
    double min_cmd_norm;           /* ignore reversals below this |u| (m/s^2)*/
    double min_delta_norm;         /* ignore deltas below this |du| (m/s^2)  */
    double barrier_pin_h_thresh;   /* barrier h(x) threshold for pinning (m) */

    /* Lohmiller-Slotine (1998) contraction monitor threshold */
    double contraction_ratio_min;  /* geometric mean ||du_k||/||du_{k-1}||   */

    /* Smooth damped escape command parameters */
    double escape_cmd_blend;       /* attenuation on ring-mean command [0,1] */
    double escape_damping_kd;      /* viscous velocity brake gain (1/s)      */
    double max_accel_mps2;         /* actuator L2 ceiling (m/s^2)            */
} cbf_sprt_cfg_t;

typedef struct {
    double   ax;
    double   ay;
    double   delta_norm;
    double   log_ratio;
    uint32_t event_flag;
    uint32_t ratio_valid;
} cbf_sprt_slot_t;

/* Caller-owned 16-step ring buffer & online SPRT state (0 globals) */
typedef struct {
    cbf_sprt_cfg_t  cfg;
    cbf_sprt_slot_t ring[CBF_SPRT_RING_LEN];
    uint32_t        head;
    uint32_t        count;
    double          prev_ax;
    double          prev_ay;
    double          prev_dux;
    double          prev_duy;
    double          prev_du_norm;
    double          llr_online;
    uint32_t        chatter_latched;
    uint32_t        _pad;
} cbf_sprt_ctx_t;

/* Per-step input to the chatter monitor */
typedef struct {
    double   ax_in;          /* proposed/filtered acceleration x (m/s^2) */
    double   ay_in;          /* proposed/filtered acceleration y (m/s^2) */
    double   vx;             /* current robot velocity x (m/s)           */
    double   vy;             /* current robot velocity y (m/s)           */
    double   min_barrier_h;  /* current minimum CBF value h(x) (m)       */
    uint32_t cbf_clamped;    /* 1 if CBF-QP clamped this step            */
    uint32_t _pad;
} cbf_sprt_input_t;

/* Per-step output from the chatter monitor */
typedef struct {
    double   ax_out;              /* pass-through or smooth damped escape x  */
    double   ay_out;              /* pass-through or smooth damped escape y  */
    double   sprt_llr;            /* current online Wald SPRT LLR            */
    double   sprt_window_llr;     /* 16-step windowed Wald SPRT LLR          */
    double   contraction_ratio;   /* Lohmiller-Slotine geometric mean ratio  */
    double   contraction_rate;    /* log(contraction_ratio); <0 = contracting*/
    uint32_t ring_reversals;      /* oscillation events in 16-step window    */
    uint32_t step_event;          /* 1 if this step was a reversal/pin event */
    uint32_t chatter_detected;    /* 1 if chattering/limit-cycle active      */
    uint32_t nonfinite_fault;     /* 1 if any input was NaN/Inf              */
} cbf_sprt_output_t;

/* Populate default physically calibrated Wald SPRT + contraction parameters. */
void cbf_sprt_default_cfg(cbf_sprt_cfg_t *cfg);

/* Initialize or reset caller-owned 16-step ring buffer context (0 globals). */
int cbf_sprt_init(cbf_sprt_ctx_t *ctx, const cbf_sprt_cfg_t *cfg);

/*
 * Advance the 16-step Wald SPRT + Lohmiller-Slotine contraction monitor by one step.
 * Emits either pass-through command (clamped to max_accel) or smooth damped escape.
 * Returns 0 on finite step, -1 on null pointer or non-finite input fault.
 */
int cbf_sprt_step(
    cbf_sprt_ctx_t         *ctx,
    const cbf_sprt_input_t *in,
    cbf_sprt_output_t      *out
);

#endif /* QNX_SHIELD_CBF_SPRT_CHATTER_H */
