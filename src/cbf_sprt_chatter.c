/*
 * cbf_sprt_chatter.c — Wald SPRT + Lohmiller-Slotine Contraction Chatter Brake
 *
 * Pure C99, 0 B mutable .data / .bss, zero heap allocations.
 * Mathematical basis:
 *   - Wald (1945), Sequential Probability Ratio Test (SPRT)
 *   - Lohmiller & Slotine (1998), Contraction Analysis for Non-linear Systems
 */
#include "cbf_sprt_chatter.h"

#include <math.h>
#include <stddef.h>

static void sprt_clamp_l2(double *ax, double *ay, double max_norm) {
    double norm = hypot(*ax, *ay);
    if (!isfinite(norm)) {
        *ax = 0.0;
        *ay = 0.0;
        return;
    }
    if (norm > max_norm && norm > 0.0) {
        double scale = max_norm / norm;
        *ax *= scale;
        *ay *= scale;
    }
}

void cbf_sprt_default_cfg(cbf_sprt_cfg_t *cfg) {
    if (cfg == NULL) {
        return;
    }
    cfg->p0_nominal         = 0.05;
    cfg->p1_chatter         = 0.65;
    cfg->alpha_false_alarm  = 0.001;
    cfg->beta_missed_detect = 0.001;

    cfg->sprt_upper_A  = log((1.0 - cfg->beta_missed_detect) / cfg->alpha_false_alarm);
    cfg->sprt_lower_B  = log(cfg->beta_missed_detect / (1.0 - cfg->alpha_false_alarm));
    cfg->llr_inc_event = log(cfg->p1_chatter / cfg->p0_nominal);
    cfg->llr_inc_quiet = log((1.0 - cfg->p1_chatter) / (1.0 - cfg->p0_nominal));

    cfg->min_cmd_norm          = 0.35;
    cfg->min_delta_norm        = 0.45;
    cfg->barrier_pin_h_thresh  = 0.15;
    cfg->contraction_ratio_min = 0.80;

    cfg->escape_cmd_blend      = 0.20;
    cfg->escape_damping_kd     = 1.80;
    cfg->max_accel_mps2        = 4.00;
}

int cbf_sprt_init(cbf_sprt_ctx_t *ctx, const cbf_sprt_cfg_t *cfg) {
    uint32_t i;

    if (ctx == NULL) {
        return -1;
    }

    if (cfg == NULL) {
        cbf_sprt_default_cfg(&ctx->cfg);
    } else {
        ctx->cfg = *cfg;
        /* Recompute exact Wald thresholds & validate all config bounds */
        if (!isfinite(ctx->cfg.p0_nominal) || ctx->cfg.p0_nominal <= 0.0 || ctx->cfg.p0_nominal >= 1.0 ||
            !isfinite(ctx->cfg.p1_chatter) || ctx->cfg.p1_chatter <= 0.0 || ctx->cfg.p1_chatter >= 1.0 ||
            ctx->cfg.p1_chatter <= ctx->cfg.p0_nominal ||
            !isfinite(ctx->cfg.alpha_false_alarm) || ctx->cfg.alpha_false_alarm <= 0.0 || ctx->cfg.alpha_false_alarm >= 0.5 ||
            !isfinite(ctx->cfg.beta_missed_detect) || ctx->cfg.beta_missed_detect <= 0.0 || ctx->cfg.beta_missed_detect >= 0.5 ||
            !isfinite(ctx->cfg.min_cmd_norm) || ctx->cfg.min_cmd_norm < 0.0 ||
            !isfinite(ctx->cfg.min_delta_norm) || ctx->cfg.min_delta_norm < 0.0 ||
            !isfinite(ctx->cfg.barrier_pin_h_thresh) || ctx->cfg.barrier_pin_h_thresh < 0.0 ||
            !isfinite(ctx->cfg.contraction_ratio_min) || ctx->cfg.contraction_ratio_min <= 0.0 ||
            !isfinite(ctx->cfg.escape_cmd_blend) || ctx->cfg.escape_cmd_blend < 0.0 || ctx->cfg.escape_cmd_blend > 1.0 ||
            !isfinite(ctx->cfg.escape_damping_kd) || ctx->cfg.escape_damping_kd < 0.0 ||
            !isfinite(ctx->cfg.max_accel_mps2) || ctx->cfg.max_accel_mps2 <= 0.0) {
            return -1;
        }
        ctx->cfg.sprt_upper_A  = log((1.0 - ctx->cfg.beta_missed_detect) / ctx->cfg.alpha_false_alarm);
        ctx->cfg.sprt_lower_B  = log(ctx->cfg.beta_missed_detect / (1.0 - ctx->cfg.alpha_false_alarm));
        ctx->cfg.llr_inc_event = log(ctx->cfg.p1_chatter / ctx->cfg.p0_nominal);
        ctx->cfg.llr_inc_quiet = log((1.0 - ctx->cfg.p1_chatter) / (1.0 - ctx->cfg.p0_nominal));
    }

    for (i = 0u; i < CBF_SPRT_RING_LEN; ++i) {
        ctx->ring[i].ax          = 0.0;
        ctx->ring[i].ay          = 0.0;
        ctx->ring[i].delta_norm  = 0.0;
        ctx->ring[i].log_ratio   = 0.0;
        ctx->ring[i].event_flag  = 0u;
        ctx->ring[i].ratio_valid = 0u;
    }

    ctx->head            = 0u;
    ctx->count           = 0u;
    ctx->prev_ax         = 0.0;
    ctx->prev_ay         = 0.0;
    ctx->prev_dux        = 0.0;
    ctx->prev_duy        = 0.0;
    ctx->prev_du_norm    = 0.0;
    ctx->llr_online      = 0.0;
    ctx->chatter_latched = 0u;
    ctx->_pad            = 0u;

    return 0;
}

int cbf_sprt_step(
    cbf_sprt_ctx_t         *ctx,
    const cbf_sprt_input_t *in,
    cbf_sprt_output_t      *out
) {
    uint32_t i;

    if (out == NULL) {
        return -1;
    }

    out->ax_out            = 0.0;
    out->ay_out            = 0.0;
    out->sprt_llr          = 0.0;
    out->sprt_window_llr   = 0.0;
    out->contraction_ratio = 0.0;
    out->contraction_rate  = 0.0;
    out->ring_reversals    = 0u;
    out->step_event        = 0u;
    out->chatter_detected  = 0u;
    out->nonfinite_fault   = 0u;

    if (ctx == NULL || in == NULL) {
        out->nonfinite_fault  = 1u;
        out->chatter_detected = 1u;
        return -1;
    }

    /* Fail-closed on any non-finite input */
    if (!isfinite(in->ax_in) || !isfinite(in->ay_in) ||
        !isfinite(in->vx)    || !isfinite(in->vy) ||
        !isfinite(in->min_barrier_h)) {
        out->nonfinite_fault  = 1u;
        out->chatter_detected = 1u;
        out->ax_out           = 0.0;
        out->ay_out           = 0.0;
        return -1;
    }

    const cbf_sprt_cfg_t *cfg = &ctx->cfg;
    double ax = in->ax_in;
    double ay = in->ay_in;
    double u_norm = hypot(ax, ay);

    double dux = 0.0;
    double duy = 0.0;
    double du_norm = 0.0;
    uint32_t event = 0u;
    uint32_t ratio_valid = 0u;
    double log_ratio = 0.0;

    if (ctx->count >= 1u) {
        dux = ax - ctx->prev_ax;
        duy = ay - ctx->prev_ay;
        du_norm = hypot(dux, duy);

        double prev_u_norm = hypot(ctx->prev_ax, ctx->prev_ay);
        double u_dot = ax * ctx->prev_ax + ay * ctx->prev_ay;

        /* 1a. Direct command sign-reversal above minimum magnitude */
        if (u_norm >= cfg->min_cmd_norm && prev_u_norm >= cfg->min_cmd_norm) {
            if (u_dot < -0.25 * u_norm * prev_u_norm) {
                event = 1u;
            }
        }

        /* 1b. Consecutive delta zig-zag reversal & Lohmiller-Slotine contraction ratio */
        if (ctx->count >= 2u) {
            double du_dot = dux * ctx->prev_dux + duy * ctx->prev_duy;
            if (du_norm >= cfg->min_delta_norm && ctx->prev_du_norm >= cfg->min_delta_norm) {
                if (du_dot < -0.20 * du_norm * ctx->prev_du_norm) {
                    event = 1u;
                }
                /* Barrier-pinning oscillation near h(x) <= barrier_pin_h_thresh */
                if ((in->min_barrier_h <= cfg->barrier_pin_h_thresh || in->cbf_clamped != 0u) &&
                    du_dot < 0.0) {
                    event = 1u;
                }
            }

            if (ctx->prev_du_norm >= cfg->min_delta_norm) {
                double r = du_norm / ctx->prev_du_norm;
                /* Clamp ratio to [1e-3, 1e3] so log is strictly bounded and finite */
                if (r < 1e-3) {
                    r = 1e-3;
                } else if (r > 1e3) {
                    r = 1e3;
                }
                log_ratio = log(r);
                ratio_valid = 1u;
            }
        }
    }

    /* 2. Push into caller-owned 16-step ring buffer */
    uint32_t slot_idx = ctx->head;
    ctx->ring[slot_idx].ax          = ax;
    ctx->ring[slot_idx].ay          = ay;
    ctx->ring[slot_idx].delta_norm  = du_norm;
    ctx->ring[slot_idx].log_ratio   = log_ratio;
    ctx->ring[slot_idx].event_flag  = event;
    ctx->ring[slot_idx].ratio_valid = ratio_valid;

    ctx->head = (ctx->head + 1u) % CBF_SPRT_RING_LEN;
    if (ctx->count < CBF_SPRT_RING_LEN) {
        ctx->count++;
    }

    /* Update previous command & delta */
    ctx->prev_ax      = ax;
    ctx->prev_ay      = ay;
    ctx->prev_dux     = dux;
    ctx->prev_duy     = duy;
    ctx->prev_du_norm = du_norm;

    /* 3. Update online Wald (1945) SPRT LLR with Page reflecting barrier at 0 */
    double delta_llr = (event != 0u) ? cfg->llr_inc_event : cfg->llr_inc_quiet;
    ctx->llr_online += delta_llr;
    if (ctx->llr_online < 0.0) {
        ctx->llr_online = 0.0;
    }
    double llr_cap = 2.5 * cfg->sprt_upper_A;
    if (ctx->llr_online > llr_cap) {
        ctx->llr_online = llr_cap;
    }

    /* 4. Aggregate 16-step ring buffer: windowed LLR, Lohmiller-Slotine ratio, low-pass mean */
    double win_llr = 0.0;
    double sum_log_r = 0.0;
    uint32_t n_ratios = 0u;
    uint32_t n_events = 0u;
    double sum_ax = 0.0;
    double sum_ay = 0.0;

    uint32_t n_filled = ctx->count;
    for (i = 0u; i < n_filled; ++i) {
        const cbf_sprt_slot_t *s = &ctx->ring[i];
        sum_ax += s->ax;
        sum_ay += s->ay;
        if (s->event_flag != 0u) {
            n_events++;
            win_llr += cfg->llr_inc_event;
        } else {
            win_llr += cfg->llr_inc_quiet;
        }
        if (s->ratio_valid != 0u) {
            sum_log_r += s->log_ratio;
            n_ratios++;
        }
    }

    double mean_log_r = (n_ratios > 0u) ? (sum_log_r / (double)n_ratios) : -1.0;
    double geom_ratio = (n_ratios > 0u) ? exp(mean_log_r) : 0.0;

    /*
     * 5. Combined Wald SPRT + Lohmiller-Slotine contraction decision with hysteresis:
     *    - Trigger when Wald SPRT crosses upper boundary A AND contraction monitor
     *      shows non-contracting oscillation (geom_ratio >= contraction_ratio_min).
     *    - Release latch once online LLR decays below 0.25 * A.
     */
    if (ctx->llr_online >= cfg->sprt_upper_A && geom_ratio >= cfg->contraction_ratio_min) {
        ctx->chatter_latched = 1u;
    } else if (ctx->chatter_latched != 0u && ctx->llr_online <= 0.25 * cfg->sprt_upper_A) {
        ctx->chatter_latched = 0u;
    }

    /* 6. Output command: pass-through or smooth damped escape */
    double out_ax = ax;
    double out_ay = ay;

    if (ctx->chatter_latched != 0u) {
        double inv_n = (n_filled > 0u) ? (1.0 / (double)n_filled) : 1.0;
        double mean_ax = sum_ax * inv_n;
        double mean_ay = sum_ay * inv_n;

        /* Cancel high-frequency +- chatter via ring mean + apply viscous brake -k_d * v */
        out_ax = cfg->escape_cmd_blend * mean_ax - cfg->escape_damping_kd * in->vx;
        out_ay = cfg->escape_cmd_blend * mean_ay - cfg->escape_damping_kd * in->vy;
    }

    sprt_clamp_l2(&out_ax, &out_ay, cfg->max_accel_mps2);

    if (!isfinite(out_ax) || !isfinite(out_ay)) {
        out->ax_out          = 0.0;
        out->ay_out          = 0.0;
        out->chatter_detected = 1u;
        out->nonfinite_fault  = 1u;
        return -1;
    }

    out->ax_out            = out_ax;
    out->ay_out            = out_ay;
    out->sprt_llr          = ctx->llr_online;
    out->sprt_window_llr   = win_llr;
    out->contraction_ratio = geom_ratio;
    out->contraction_rate  = mean_log_r;
    out->ring_reversals    = n_events;
    out->step_event        = event;
    out->chatter_detected  = ctx->chatter_latched;
    out->nonfinite_fault   = 0u;

    return 0;
}
