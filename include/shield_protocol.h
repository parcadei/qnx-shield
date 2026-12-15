/*
 * shield_protocol.h — QNX-Shield IPC Protocol, 128-Byte Ring-0 Capability Warrant & DEVCTL ABI
 *
 * Pure C99, zero dynamic allocation, fixed-width packed structures shared across:
 *   - cbf_shield_resmgr (/dev/cbf_shield)  [safety APS partition, PROCMGR privileged]
 *   - ai_planner_untrusted                 [ai_untrusted APS partition, PROCMGR locked down]
 *   - plant_sim                            [200 Hz deterministic physics + telemetry]
 *   - ham_guardian                         [QNX HAM entity supervision & auto-restart]
 */
#ifndef QNX_SHIELD_PROTOCOL_H
#define QNX_SHIELD_PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

#ifdef __QNX__
#include <devctl.h>
#include <sys/iomsg.h>
#endif

#define SHIELD_DEVICE_PATH      "/dev/cbf_shield"
#define SHIELD_SCENARIO_SLOTS   8
#define SHIELD_POSTS            4
#define SHIELD_MAX_OBSTACLES    (SHIELD_SCENARIO_SLOTS + SHIELD_POSTS)
#define SHIELD_ROBOT_RADIUS     0.25
#define SHIELD_CAPTURE_RADIUS   0.32
#define SHIELD_GATE_X           12.0
#define SHIELD_GATE_Y           4.2
#define SHIELD_POST_RADIUS      0.85
#define SHIELD_BEAM_RADIUS      0.45
#define SHIELD_BEAM_Z           (7.5 + SHIELD_BEAM_RADIUS)
#define SHIELD_GATE_PARTS       (SHIELD_POSTS + 2)

/* Closest point on a capsule axis. Four deck posts, then two lintels.
 * Shared by plant contacts, barrier normals and every predicted pose. */
static inline double shield_gate_axis(int i, double y, double z,
                                      double *ax, double *ay, double *az) {
    int beam = i >= SHIELD_POSTS;
    int gate = beam ? i - SHIELD_POSTS : i / 2;
    *ax = gate ? SHIELD_GATE_X : -SHIELD_GATE_X;
    if (beam) {
        *ay = y < -SHIELD_GATE_Y ? -SHIELD_GATE_Y : y > SHIELD_GATE_Y ? SHIELD_GATE_Y : y;
        *az = SHIELD_BEAM_Z;
        return SHIELD_BEAM_RADIUS;
    }
    *ay = (i & 1) ? SHIELD_GATE_Y : -SHIELD_GATE_Y;
    *az = z < 0 ? 0 : z > SHIELD_BEAM_Z ? SHIELD_BEAM_Z : z;
    return SHIELD_POST_RADIUS;
}

#define SHIELD_MAX_DROPS        2
#define SHIELD_ARENA_HALF_X     30.0
#define SHIELD_ARENA_HALF_Y     20.0
#define SHIELD_HANGAR_HEIGHT    36.0  /* physical plane, not a center limit */
#define SHIELD_ARENA_Z_MIN      0.50  /* drone center, meters */
#define SHIELD_DRONE_HEADROOM   1.75
#define SHIELD_ARENA_Z_MAX      (SHIELD_HANGAR_HEIGHT - SHIELD_DRONE_HEADROOM)
#define SHIELD_PATROL_Z_MIN     1.0
#define SHIELD_PATROL_Z_MAX     35.0
#define SHIELD_VEHICLE_ROVER    0u
#define SHIELD_VEHICLE_DRONE    1u
#define SHIELD_PATROL_INSET    2.0   /* clear perimeter lane for moving hazards */
#define SHIELD_VEHICLE_BICYCLE  2u    /* manual Rover, signed road policy only */
#define SHIELD_ROAD_LABEL       "ROVER_FREE"
#define SHIELD_ROAD_SPEED       15.0
#define SHIELD_FLIGHT_SPEED     15.0
#define SHIELD_FLIGHT_ACCEL     15.0
#define SHIELD_CLIMB_ACCEL      12.0
#define SHIELD_FLIGHT_LABEL     "DRONE_FLIGHT"
#define SHIELD_COLLAB_SPEED     8.0
#define SHIELD_CAGED_SPEED      12.0
#define SHIELD_AIR_DROP_HEIGHT  (SHIELD_HANGAR_HEIGHT + 9.0)
#define SHIELD_DROP_HEIGHT      9.0
#define SHIELD_GRAVITY_MPS2     9.81
#define SHIELD_WARRANT_MAGIC    0x514E5853u  /* "QNXS" */
#define SHIELD_WARRANT_VERSION  1u

/* Safety operating envelopes (mode switches require a valid 128-byte Ring-0 Warrant) */
typedef enum {
    SHIELD_MODE_HUMAN_COLLAB = 0,  /* Collaborative warrant: 8 m/s, wide safety margin */
    SHIELD_MODE_CAGED_FAST   = 1,  /* Caged warrant: 12 m/s, tighter safety margin     */
    SHIELD_MODE_ESTOP        = 2   /* Hard zero-energy braking regardless of AI command   */
} shield_mode_t;

/* Fault-injection flags for live QNX 8.0 demo verification */
typedef enum {
    FAULT_NONE              = 0,
    FAULT_ADVERSARIAL_AI    = 1 << 0, /* AI commands full-throttle directly into obstacle */
    FAULT_CPU_STARVATION    = 1 << 1, /* AI spawns 100% CPU burn threads in ai_untrusted  */
    FAULT_WATCHDOG_TIMEOUT  = 1 << 2  /* AI freezes / killed -> Dead-Man Watchdog brakes  */
} shield_fault_flags_t;

/* 2D circular obstacle (static wall/pillar or moving human operator) */
typedef struct {
    double x;       /* meters */
    double y;       /* meters */
    double vx;      /* m/s    */
    double vy;      /* m/s    */
    double radius;  /* meters */
} shield_obstacle_t;

typedef struct {
    double x;      /* meters */
    double y;      /* meters */
    double z;      /* meters above floor (> 0 while airborne) */
    double vx;     /* m/s */
    double vy;     /* m/s */
    double vz;     /* m/s (upward-positive; dvz/dt = -SHIELD_GRAVITY_MPS2) */
    double radius; /* meters */
} shield_drop_t;

/* 2D double-integrator robot state */
typedef struct {
    double x;
    double y;
    double vx;
    double vy;
    uint64_t timestamp_ns;
    uint32_t seq;
    uint32_t _pad;
} shield_state_t;

/* Raw acceleration command proposed by untrusted AI/VLA planner */
typedef struct {
    double ax;
    double ay;
    uint64_t timestamp_ns;
    uint32_t seq;
    uint32_t fault_flags;
} shield_cmd_req_t;

/* Certified safe acceleration command + deterministic timing/CBF receipt returned by /dev/cbf_shield */
typedef struct {
    double ax_safe;
    double ay_safe;
    double ax_raw;
    double ay_raw;
    double min_barrier_h;       /* minimum h(x) across all obstacles & arena walls (>= 0 is safe) */
    double intervention_norm;   /* ||u_safe - u_raw||_2 (0.0 when AI command is already safe)     */
    uint64_t solve_time_ns;     /* exact CBF-QP solver wall latency in nanoseconds                */
    uint64_t reply_time_ns;     /* CLOCK_MONOTONIC timestamp at MsgReply                          */
    uint32_t mode;              /* active shield_mode_t                                           */
    uint32_t clamped;           /* 1 if CBF-QP or Directional-KE modified the command             */
    uint32_t watchdog_active;   /* 1 if Dead-Man Watchdog overrode stale/crashed AI               */
    uint32_t seq;
    double safe_az;            /* zero for Rover */
} shield_cmd_reply_t;

/*
 * 128-Byte Ring-0 Capability Warrant ABI
 * Required to switch /dev/cbf_shield operating envelopes (e.g., HUMAN_COLLAB -> CAGED_FAST).
 * Authenticated with keyed FNV-1a-128 / SipHash-style dual-64 MAC; zero heap allocation.
 */
typedef struct {
    uint32_t magic;             /* SHIELD_WARRANT_MAGIC                                           */
    uint16_t version;           /* SHIELD_WARRANT_VERSION                                         */
    uint16_t requested_mode;    /* target shield_mode_t                                           */
    uint64_t issuer_pid;        /* issuing process ID                                             */
    uint64_t issued_ns;         /* CLOCK_MONOTONIC issue timestamp                                */
    uint64_t expires_ns;        /* CLOCK_MONOTONIC expiry timestamp                               */
    uint64_t nonce;             /* monotonic anti-replay nonce                                    */
    double   max_speed_mps;     /* envelope speed ceiling                                         */
    double   max_accel_mps2;    /* envelope acceleration ceiling                                  */
    double   safety_margin_m;   /* extra radial clearance around obstacles                        */
    double   cbf_gamma;         /* CBF class-K decay rate                                         */
    uint8_t  policy_label[32];  /* human-readable ASCII policy tag                                */
    uint64_t mac_lo;            /* 128-bit keyed MAC (low 64 bits)                                */
    uint64_t mac_hi;            /* 128-bit keyed MAC (high 64 bits)                               */
    uint8_t  reserved[8];       /* pad to exact 128 bytes                                         */
} shield_warrant_128b_t;

_Static_assert(sizeof(shield_warrant_128b_t) == 128, "shield_warrant_128b_t must be exactly 128 bytes");

/* Combined IPC request payload for atomic MsgSend() / devctl() */
typedef struct {
    shield_state_t    state;
    shield_cmd_req_t  cmd;
    uint32_t          n_obstacles;
    uint32_t          n_drops;
    shield_obstacle_t obstacles[SHIELD_MAX_OBSTACLES];
    shield_drop_t     drops[SHIELD_MAX_DROPS];
    double friction_mu; /* Surface friction in (0, 1]; zero defaults to dry (1.0). */
    double wind_ax;     /* Crosswind acceleration X (m/s^2). */
    double wind_ay;     /* Crosswind acceleration Y (m/s^2). */
    /* Append only: preserve the planar prefix and positional initializers.
     * Both IPC peers must use the same payload size. Zero selects Rover. */
    uint32_t vehicle_mode;
    uint32_t gantries; /* last four obstacle slots are fixed posts, not patrol spheres */
    double z, vz, cmd_az;
    double wind_az;     /* Upward positive, after nominal gravity trim. */
    double arena_z_min, arena_z_max; /* zero selects SHIELD_ARENA_Z_* */
    double obs_z[SHIELD_MAX_OBSTACLES];
    double obs_vz[SHIELD_MAX_OBSTACLES];
} shield_filter_io_t;

/* Live status snapshot for dashboard / CLI diagnostics */
typedef struct {
    uint64_t total_cycles;
    uint64_t total_clamps;
    uint64_t total_violations;
    uint64_t watchdog_trips;
    uint64_t warrant_accepts;
    uint64_t warrant_rejects;
    uint64_t ham_restarts;
    uint64_t solve_p50_ns;
    uint64_t solve_p99_ns;
    uint64_t solve_max_ns;
    uint32_t active_mode;
    uint32_t aps_partition_id;
} shield_stats_t;

/* QNX devctl() command codes (and portable POSIX fallback constants) */
#ifdef __QNX__
#define DCMD_SHIELD_FILTER      __DIOTF(_DCMD_MISC, 1, shield_filter_io_t)
#define DCMD_SHIELD_WARRANT     __DIOT(_DCMD_MISC,  2, shield_warrant_128b_t)
#define DCMD_SHIELD_GET_STATS   __DIOF(_DCMD_MISC,  3, shield_stats_t)
#define DCMD_SHIELD_SET_FAULT   __DIOT(_DCMD_MISC,  4, uint32_t)
#else
#define DCMD_SHIELD_FILTER      0x5101u
#define DCMD_SHIELD_WARRANT     0x5102u
#define DCMD_SHIELD_GET_STATS   0x5103u
#define DCMD_SHIELD_SET_FAULT   0x5104u
#endif

/* QNX raw MsgSend/MsgReceive message types for zero-copy single & batched IPC paths */
#define SHIELD_MSG_TYPE_FILTER        0x8100u
#define SHIELD_MSG_TYPE_BATCH_FILTER  0x8101u
#define SHIELD_BATCH_MAX              512u

typedef struct {
    uint16_t           type;
    uint16_t           subtype;
    uint32_t           flags;
    shield_filter_io_t io;
} shield_ipc_msg_t;

/*
 * Header for scatter-gather QNX MsgSendv() / MsgRead() / MsgReplyv() batched IPC.
 * Client sends 2-part iov: [shield_batch_hdr_t, shield_filter_io_t[count]]
 * Server replies 1-part iov: [shield_cmd_reply_t[count]]
 */
typedef struct {
    uint16_t type;       /* SHIELD_MSG_TYPE_BATCH_FILTER */
    uint16_t subtype;    /* 0                            */
    uint32_t count;      /* 1 .. SHIELD_BATCH_MAX        */
} shield_batch_hdr_t;

_Static_assert(sizeof(shield_batch_hdr_t) == 8, "shield_batch_hdr_t must be 8 bytes");

#endif /* QNX_SHIELD_PROTOCOL_H */
