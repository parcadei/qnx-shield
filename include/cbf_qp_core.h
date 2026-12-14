/*
 * cbf_qp_core.h — Bare-Metal C99 Directional-KE + Multi-Obstacle CBF-QP Safety Filter
 *
 * Design invariants (BT-118 / BT-132):
 *   - 0 B mutable global __DATA (all state lives in caller-owned cbf_shield_ctx_t)
 *   - Zero dynamic allocation (no malloc/calloc/free in any code path)
 *   - Deterministic bounded iteration count (<= 16 Dykstra-KKT halfspace passes -> < 4 us p99)
 *   - Formal Control Barrier Function invariance: h(x) >= 0 implies robot never penetrates
 *     any static/moving obstacle or arena boundary under bounded acceleration.
 */
#ifndef QNX_SHIELD_CBF_QP_CORE_H
#define QNX_SHIELD_CBF_QP_CORE_H

#include "shield_protocol.h"

#define SHIELD_HIST_BUCKETS 1024

typedef struct {
    double arena_half_w;      /* arena x in [-arena_half_w, +arena_half_w] */
    double arena_half_h;      /* arena y in [-arena_half_h, +arena_half_h] */
    double robot_radius;      /* physical robot radius (m)                 */
    double max_speed_mps;     /* hard velocity ceiling (m/s)               */
    double max_accel_mps2;    /* hard actuator acceleration ceiling (m/s^2)*/
    double safety_margin_m;   /* extra radial safety margin (m)            */
    double cbf_k1;            /* relative-degree-2 CBF damping gain k1     */
    double cbf_k2;            /* relative-degree-2 CBF stiffness gain k2   */
    uint64_t watchdog_ns;     /* Dead-Man Watchdog timeout (default 25 ms) */
    uint64_t warrant_key_lo;  /* 128-bit secret key for Ring-0 Warrants    */
    uint64_t warrant_key_hi;
    uint64_t last_warrant_nonce;
    uint64_t last_cmd_ns;
    shield_mode_t mode;

    /* Lock-free rolling telemetry stats (caller-owned, 0 globals) */
    shield_stats_t stats;
    uint64_t lat_ring[SHIELD_HIST_BUCKETS];
    uint32_t lat_idx;
    uint32_t lat_count;
} cbf_shield_ctx_t;

/* Initialize context with HUMAN_COLLAB defaults (0 globals, deterministic). */
void cbf_shield_init(cbf_shield_ctx_t *ctx, uint64_t key_lo, uint64_t key_hi);

/* Sign a 128-byte Ring-0 Capability Warrant with the shared 128-bit key. */
void cbf_warrant_sign(shield_warrant_128b_t *w, uint64_t key_lo, uint64_t key_hi);

/* Verify & apply a 128-byte Ring-0 Capability Warrant. Returns 0 on accept, <0 on reject. */
int cbf_warrant_apply(cbf_shield_ctx_t *ctx, const shield_warrant_128b_t *w, uint64_t now_ns);

/*
 * Core safety filter: projects untrusted AI command (ax, ay) onto the exact feasible
 * intersection of:
 *   1. All obstacle High-Order Control Barrier Function (HOCBF) halfspaces
 *   2. All 4 arena boundary HOCBF halfspaces
 *   3. Directional Kinetic Energy (braking-distance) safety constraints
 *   4. Hard speed & actuator acceleration box/L2 bounds
 *   5. Dead-Man Watchdog zero-energy braking if (now_ns - cmd.timestamp_ns > watchdog_ns)
 */
void cbf_shield_filter(
    cbf_shield_ctx_t *ctx,
    const shield_filter_io_t *io,
    uint64_t now_ns,
    shield_cmd_reply_t *reply
);

/* Compute rolling p50/p99/max latency stats into ctx->stats. */
void cbf_shield_refresh_percentiles(cbf_shield_ctx_t *ctx);

#endif /* QNX_SHIELD_CBF_QP_CORE_H */
