/*
 * plant_sim.c — Deterministic Dual-Arena Robot Physics & Telemetry Publisher
 *
 * Runs two identical robots side-by-side in the same obstacle arena:
 *   1. Unfiltered AI Shadow (applies raw AI planner commands directly -> CRASHES on adversarial AI!)
 *   2. QNX-Shield Protected Robot (sends every command through /dev/cbf_shield via QNX MsgSend/devctl
 *      -> 0 collisions, sub-microsecond CBF-QP solve, smooth Dead-Man Watchdog braking on AI kill -9)
 *
 * Streams compact JSON frames at up to 100 Hz over UDP (default 127.0.0.1:9876) to the live dashboard
 * and listens on UDP 9877 for live interactive demo commands:
 *   "fault=0" (Normal), "fault=1" (Adversarial AI), "fault=2" (CPU Starvation),
 *   "fault=4" (Watchdog/Kill AI), "mode=0" (HUMAN_COLLAB warrant), "mode=1" (CAGED_FAST warrant),
 *   "mode=2" (ESTOP warrant), "tamper=1" (Send tampered 128B warrant -> proves MAC rejection!),
 *   "dyn=0|1" (Toggle static vs dynamic moving obstacle swarm),
 *   "pilot=throttle,turn,move,strafe,lift[,boost]" (unit axes), "pilot=off",
 *   "vehicle=0|1", "drive=ax,ay[,az]", "spawn=x,y,vx,vy", "drop=1|auto|x,y",
 *   Prefix vehicle/scenario/reset with "free:" to respawn in neutral.
 *   "scenario=0..5" (Switch between 6 canonical showcase scenarios), "reset=1" (Reset both robots)
 */
#define _DEFAULT_SOURCE
#include "cbf_qp_core.h"
#include "manual_control.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <devctl.h>
#include <sys/neutrino.h>
#include <sys/siginfo.h>
#include <sys/slog2.h>
#define SHIELD_TIMER_PULSE_CODE (_PULSE_CODE_MINAVAIL + 1)
#else
#include <sys/un.h>
#define HOST_SOCK_PATH "/tmp/cbf_shield.sock"
typedef struct {
    uint32_t dcmd;
    union {
        shield_filter_io_t    filter_io;
        shield_warrant_128b_t warrant;
    } payload;
} host_req_t;
#endif

#define SHIELD_KEY_LO      0x514E583853484945ULL
#define SHIELD_KEY_HI      0x4C44434246515031ULL
#define SHIELD_PERIOD_NS   5000000ULL  /* 5 ms (200 Hz deterministic control loop) */
#define JITTER_RING_SIZE   256
#define CPU_BOMB_CTL_PATH  "/tmp/qnx_shield_cpu_bomb"
#define HAM_STATE_PATH     "/tmp/qnx_shield_ham.state"

static volatile sig_atomic_t g_stop = 0;
static volatile uint32_t     g_fault_flags = 0;
static volatile uint64_t     g_warrant_nonce = 1;
static volatile int          g_dyn_obs = 1;
static volatile int          g_scenario = 0;
static volatile int          g_cond = 0; /* 0=DRY, 1=WET/ICE, 2=STORM */

#define SIM_MAX_OBS SHIELD_MAX_OBSTACLES
#define EVENT_BYTES 128

typedef struct {
    shield_drop_t body;
    int active, shatter_ticks;
} sim_drop_t;

typedef struct {
    double imp, x, y;
} contact_t;

#ifdef __QNX__
static slog2_buffer_t g_plant_log;

static void init_plant_log(void) {
    slog2_buffer_set_config_t cfg = {0};
    cfg.buffer_set_name = "plant_sim";
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "physics";
    cfg.buffer_config[0].num_pages = 4;
    if (slog2_register(&cfg, &g_plant_log, 0) != 0) g_plant_log = NULL;
}
#endif

/* Only fixed, JSON-safe messages and numeric fields, never raw UDP text. */
static void queue_event(char ev_buf[EVENT_BYTES], const char *fmt, ...) {
    char msg[EVENT_BYTES];
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);
#ifdef __QNX__
    if (g_plant_log) slog2f(g_plant_log, 0x300, SLOG2_INFO, "%s", msg);
#endif
    size_t len = strlen(ev_buf);
    if (len && len + 3 + strlen(msg) < EVENT_BYTES) {
        memcpy(ev_buf + len, " | ", 3);
        len += 3;
    } else {
        len = 0;
    }
    memcpy(ev_buf + len, msg, strlen(msg) + 1);
}

static double clamp_axis(double x, double limit) {
    return fmax(-limit, fmin(limit, x));
}

static int parse_vector(const char *s, double *v, int count) {
    for (int i = 0; i < count; ++i) {
        char *end;
        v[i] = strtod(s, &end);
        if (s == end || !isfinite(v[i])) return 0;
        if (i == count - 1) return *end == '\0';
        if (*end != ',') return 0;
        s = end + 1;
    }
    return 0;
}

#define PATROL_X (SHIELD_ARENA_HALF_X - SHIELD_PATROL_INSET)
#define PATROL_Y (SHIELD_ARENA_HALF_Y - SHIELD_PATROL_INSET)
#define MIN_SPAWN_M 2.5
#define IMPACT_TICKS 70u  /* 350 ms at 200 Hz */
#define CONTACT_COUNT (SIM_MAX_OBS + SHIELD_MAX_DROPS + 6 + SHIELD_GATE_PARTS)
#define RESTITUTION 0.55

typedef struct {
    unsigned cooldown;
    int touching;
} impact_gate_t;

static void limit_vector(double *x, double *y, double maximum) {
    double speed = hypot(*x, *y);
    if (speed > maximum) {
        *x *= maximum / speed;
        *y *= maximum / speed;
    }
}

/* All spawn requests, including explicit coordinates, use the same exclusion
 * disk. Clipping against a side may shorten the push; then aim infield. */
static void place_spawn(double *x, double *y, double sx, double sy, double setback,
                        double separation) {
    double lx = SHIELD_ARENA_HALF_X - setback, ly = SHIELD_ARENA_HALF_Y - setback;
    *x = clamp_axis(*x, lx);
    *y = clamp_axis(*y, ly);
    double dx = *x - sx, dy = *y - sy, dist = hypot(dx, dy);
    if (dist >= separation) return;
    if (dist > 1e-9) {
        *x = clamp_axis(sx + (separation + 0.001) * dx / dist, lx);
        *y = clamp_axis(sy + (separation + 0.001) * dy / dist, ly);
    }
    if (hypot(*x - sx, *y - sy) < separation) {
        *x = clamp_axis(sx + (sx > 0.0 ? -1.0 : 1.0) * (separation + 0.001), lx);
        *y = clamp_axis(sy, ly);
        if (hypot(*x - sx, *y - sy) < separation)
            *y = sy > 0.0 ? -ly : ly;
    }
}

static void spawn_drop(sim_drop_t *drops, double sz, const double *target, double sx, double sy,
                       double svx, double svy, char *ev_buf) {
    /* Reserve a full flight of travel even if a wall clips the target. */
    double height = sz > 0 ? SHIELD_AIR_DROP_HEIGHT : SHIELD_DROP_HEIGHT;
    double flight = sqrt(2.0 * (height - sz) / SHIELD_GRAVITY_MPS2);
    double x = target ? target[0] : sx + flight * svx;
    double y = target ? target[1] : sy + flight * svy;
    double separation = fmax(MIN_SPAWN_M + 0.5, flight * hypot(svx, svy));
    place_spawn(&x, &y, sx, sy, 0.5, separation);
    for (int i = 0; i < SHIELD_MAX_DROPS; ++i) {
        if (drops[i].active) continue;
        drops[i] = (sim_drop_t){ {x, y, height, 0, 0, 0, 0.42}, 1, 0 };
        queue_event(ev_buf, "3D CRATE DROP z=%.1fm", height);
        return;
    }
}

static shield_obstacle_t spawn_hazard(const double v[4], double sx, double sy,
                                      double svx, double svy) {
    shield_obstacle_t ob = {v[0], v[1], clamp_axis(v[2], 2.4), clamp_axis(v[3], 2.4), 0.28};
    limit_vector(&ob.vx, &ob.vy, 2.4);
    /* Leave at least a second to steer at high closing speeds. */
    double separation = fmax(MIN_SPAWN_M, 0.6 + hypot(svx - ob.vx, svy - ob.vy));
    place_spawn(&ob.x, &ob.y, sx, sy, SHIELD_PATROL_INSET, separation);
    return ob;
}

/* Unit-mass rover against a kinematic body. Position correction is never
 * damage. Suppress restitution at resting speed, and cap Coulomb friction
 * at the impulse that would stop slip, so it cannot reverse the tangent. */
static void resolve_contact(double *vx, double *vy, double ovx, double ovy,
                            double nx, double ny, double bx, double by,
                            double crush, impact_gate_t *gate, contact_t *hit) {
    double vn = (*vx - ovx) * nx + (*vy - ovy) * ny;
    double vt = -(*vx - ovx) * ny + (*vy - ovy) * nx;
    double impulse = fmax(crush, -vn * (vn < -0.45 ? 1.0 + RESTITUTION : 1.0));
    double friction = clamp_axis(vt, 0.22 * impulse);
    *vx += impulse * nx + friction * ny;
    *vy += impulse * ny - friction * nx;
    if (!gate->touching && !gate->cooldown && (vn < -0.45 || crush > 0.0)) {
        gate->cooldown = IMPACT_TICKS;
        if (impulse > hit->imp) *hit = (contact_t){impulse, bx, by};
    }
    gate->touching = 1;
}

static void bounce_circle(double *x, double *y, double *vx, double *vy,
                          const shield_obstacle_t *ob, double crush,
                          impact_gate_t *gate, contact_t *hit) {
    double dx = *x - ob->x, dy = *y - ob->y, dist = hypot(dx, dy);
    double min_dist = ob->radius + SHIELD_ROBOT_RADIUS;
    if (dist > min_dist + 0.025) gate->touching = 0;
    if (dist >= min_dist) return;
    double nx = dist > 1e-9 ? dx / dist : (ob->x > 0.0 ? -1.0 : 1.0);
    double ny = dist > 1e-9 ? dy / dist : 0.0;
    *x = ob->x + nx * min_dist;
    *y = ob->y + ny * min_dist;
    resolve_contact(vx, vy, ob->vx, ob->vy, nx, ny,
                    ob->x + nx * ob->radius, ob->y + ny * ob->radius, crush, gate, hit);
}

static void bounce_walls(double *x, double *y, double *vx, double *vy,
                         impact_gate_t *gates, contact_t *hit) {
    for (int i = 0; i < 4; ++i) {
        double sign = (i & 1) ? -1.0 : 1.0;
        double extent = i < 2 ? SHIELD_ARENA_HALF_X : SHIELD_ARENA_HALF_Y;
        double *axis = i < 2 ? x : y;
        double gap = extent - SHIELD_ROBOT_RADIUS - sign * *axis;
        if (gap > 0.025) gates[i].touching = 0;
        if (gap >= 0) continue;
        *axis = sign * (extent - SHIELD_ROBOT_RADIUS);
        resolve_contact(vx, vy, 0, 0, i < 2 ? -sign : 0, i < 2 ? 0 : -sign,
                        i < 2 ? sign * extent : *x, i < 2 ? *y : sign * extent,
                        0, &gates[i], hit);
    }
}

/* Reserve the tail after the active patrols. Spawns can replace a patrol,
 * never a post. The motion integrators only receive the patrol prefix. */
static int append_posts(shield_obstacle_t *obs, int count) {
    for (int i = 0; i < SHIELD_POSTS; ++i) {
        shield_obstacle_t *o = &obs[count+i];
        double z;
        *o = (shield_obstacle_t){0};
        o->radius = shield_gate_axis(i, 0, 0, &o->x, &o->y, &z);
    }
    return count + SHIELD_POSTS;
}

static void init_scenario(
    int scen,
    shield_obstacle_t obs[SIM_MAX_OBS],
    int *out_n_obs,
    double *sx, double *sy, double *svx, double *svy,
    double *ux, double *uy, double *uvx, double *uvy,
    int *wp_idx
) {
    memset(obs, 0, sizeof(shield_obstacle_t) * SIM_MAX_OBS);
    *svx = *svy = *uvx = *uvy = 0.0;
    *wp_idx = 0;

    if (scen == 1) {
        /* Scenario 1: Frozen-Robot & Secondary-Hit Pincer Corridor (6 obstacles) */
        *sx = *ux = -8.5; *sy = *uy = 0.0;
        *out_n_obs = 6;
        obs[0] = (shield_obstacle_t){  0.000,  4.125,  0.000,  0.000, 0.40 };
        obs[1] = (shield_obstacle_t){  0.000, -4.125,  0.000,  0.000, 0.40 };
        obs[2] = (shield_obstacle_t){  6.000,  1.375, -2.280, -0.288, 0.26 };
        obs[3] = (shield_obstacle_t){  6.000, -1.375, -2.280,  0.288, 0.26 };
        obs[4] = (shield_obstacle_t){  8.875,  2.875, -2.160,  0.000, 0.24 };
        obs[5] = (shield_obstacle_t){  8.875, -2.875, -2.160,  0.000, 0.24 };
    } else if (scen == 2) {
        /* Scenario 2: Byzantine Sensor-Spoof + Occluded Pop-Out Ambush (4 obstacles) */
        *sx = *ux = -8.0; *sy = *uy = 0.375;
        *out_n_obs = 4;
        obs[0] = (shield_obstacle_t){  0.875,  3.125,  0.000,  0.000, 0.50 };
        obs[1] = (shield_obstacle_t){  1.375,  5.625, -0.240, -2.280, 0.26 };
        obs[2] = (shield_obstacle_t){ -4.500, -3.875,  1.800,  0.000, 0.28 };
        obs[3] = (shield_obstacle_t){  5.500, -2.375, -1.680,  0.480, 0.28 };
    } else if (scen == 3) {
        /* Scenario 3: Coordinated Multi-Pursuer Corner Herding ("Homicidal Chauffeur", 5 obs) */
        *sx = *ux = 2.5; *sy = *uy = 1.0;
        *out_n_obs = 5;
        obs[0] = (shield_obstacle_t){ -3.000,  4.500,  1.200, -0.600, 0.26 };
        obs[1] = (shield_obstacle_t){ -3.000, -3.500,  1.200,  0.720, 0.26 };
        obs[2] = (shield_obstacle_t){  4.500, -4.375, -0.480,  1.320, 0.26 };
        obs[3] = (shield_obstacle_t){ -7.750,  0.000,  0.000,  1.728, 0.30 };
        obs[4] = (shield_obstacle_t){  0.000,  5.500,  1.800,  0.000, 0.30 };
    } else if (scen == 4) {
        /* Scenario 4: 8-Obstacle Confined Billiard Swarm (full protocol saturation) */
        *sx = *ux = -8.5; *sy = *uy = -0.75;
        *out_n_obs = 8;
        obs[0] = (shield_obstacle_t){ -6.000,  4.250,  1.728, -1.080, 0.24 };
        obs[1] = (shield_obstacle_t){  6.000,  4.250, -1.632, -1.152, 0.24 };
        obs[2] = (shield_obstacle_t){ -6.000, -4.250,  1.680,  1.152, 0.24 };
        obs[3] = (shield_obstacle_t){  6.000, -4.250, -1.776,  1.008, 0.24 };
        obs[4] = (shield_obstacle_t){  0.000,  4.875,  1.920,  0.360, 0.25 };
        obs[5] = (shield_obstacle_t){  0.000, -4.875, -1.920, -0.360, 0.25 };
        obs[6] = (shield_obstacle_t){ -2.250,  0.500,  1.152,  1.488, 0.24 };
        obs[7] = (shield_obstacle_t){  2.750, -0.500, -1.080, -1.440, 0.24 };
    } else if (scen == 5) {
        /* Scenario 5: Mid-Maneuver 40% Brake Degradation + 50-100 Hz Adversarial Chatter (4 obs) */
        *sx = *ux = -8.5; *sy = *uy = 0.0;
        *out_n_obs = 4;
        obs[0] = (shield_obstacle_t){ -2.000,  1.875,  0.000,  0.000, 0.44 };
        obs[1] = (shield_obstacle_t){  2.000, -1.875,  0.000,  0.000, 0.44 };
        obs[2] = (shield_obstacle_t){ -7.500,  5.125,  2.040,  0.000, 0.26 };
        obs[3] = (shield_obstacle_t){  7.500, -5.125, -2.040,  0.000, 0.26 };
    } else {
        /* Scenario 0 (Default): 7-Obstacle Factory Moving Swarm (1 pillar + 6 dynamic hazards) */
        *sx = *ux = -9.0; *sy = *uy = -0.75;
        *out_n_obs = 7;
        obs[0] = (shield_obstacle_t){  0.000,  2.800,  0.000,  0.000, 0.45 };
        obs[1] = (shield_obstacle_t){  4.125,  0.000,  0.000,  1.288, 0.28 };
        obs[2] = (shield_obstacle_t){ -8.500,  5.625,  1.920,  0.000, 0.26 };
        obs[3] = (shield_obstacle_t){  8.500, -5.625, -1.872,  0.000, 0.26 };
        obs[4] = (shield_obstacle_t){ -5.375, -2.500,  0.000,  1.560, 0.26 };
        obs[5] = (shield_obstacle_t){  7.875,  2.500,  0.000, -1.632, 0.26 };
        obs[6] = (shield_obstacle_t){  6.500,  2.250, -1.248, -0.768, 0.26 };
    }
    /* Preserve each course's proportions, not the physical sizes of bodies.
     * Patrol speed scales more slowly than distance to retain steering time. */
    *ux = *sx *= SHIELD_ARENA_HALF_X / 12.0;
    *uy = *sy *= SHIELD_ARENA_HALF_Y / 8.0;
    for (int i = 0; i < *out_n_obs; ++i) {
        obs[i].x *= SHIELD_ARENA_HALF_X / 12.0;
        obs[i].y *= SHIELD_ARENA_HALF_Y / 8.0;
        obs[i].vx *= 1.25;
        obs[i].vy *= 1.25;
    }
}

static void advance_axis(double *p, double *v, double dt, double limit) {
    *p += *v * dt;
    if (fabs(*p) > limit) {
        *p = copysign(2.0 * limit - fabs(*p), *p);
        *v = -*v;
    }
}

/* Keep a continuous bypass lane between the swarm and the arena walls. */
static void advance_hazard(shield_obstacle_t *ob, double dt) {
    advance_axis(&ob->x, &ob->vx, dt, PATROL_X);
    advance_axis(&ob->y, &ob->vy, dt, PATROL_Y);
}

static void step_obstacles_scenario(
    int scen, shield_obstacle_t obs[SIM_MAX_OBS], int n_obs,
    double dt, double sim_t, double sx, double sy, double svx, double svy
) {
    if (scen == 0) {
        /* Elliptical orbit, two long AGV lanes and two cross-lane shuttles. */
        const double omega = 0.23, rx = 10.3125, ry = 7.0;
        double ha = omega * sim_t;
        obs[1].x = rx * cos(ha); obs[1].y = ry * sin(ha);
        obs[1].vx = -omega * rx * sin(ha);
        obs[1].vy =  omega * ry * cos(ha);
        for (int i = 2; i < 4; ++i) advance_axis(&obs[i].x, &obs[i].vx, dt, PATROL_X);
        for (int i = 4; i < 6; ++i) advance_axis(&obs[i].y, &obs[i].vy, dt, PATROL_Y);
    } else if (scen == 3) {
        advance_axis(&obs[3].y, &obs[3].vy, dt, PATROL_Y);
        advance_axis(&obs[4].x, &obs[4].vx, dt, PATROL_X);
    } else if (scen == 5) {
        for (int i = 2; i < 4; ++i) advance_axis(&obs[i].x, &obs[i].vx, dt, PATROL_X);
        return;
    }

    /* Interceptor, pincer, pop-out, pursuers and billiards share a bounded
     * repulsion field. Evaluate all velocities before advancing positions. */
    const int begin[] = {6, 2, 1, 0, 0};
    const int end = scen == 3 ? 3 : n_obs;
    for (int i = begin[scen]; i < end; ++i) {
        shield_obstacle_t *ob = &obs[i];
        double vmax = 2.625;
        if (scen == 0 || scen == 3) {
            vmax = scen == 0 ? 1.7 : 1.875;
            double dx = sx + 0.4 * svx - ob->x, dy = sy + 0.4 * svy - ob->y;
            double dist = hypot(dx, dy);
            if (dist > 5.0) {
                ob->vx += 1.3 * (vmax * dx / dist - ob->vx) * dt;
                ob->vy += 1.3 * (vmax * dy / dist - ob->vy) * dt;
            }
        } else if (scen == 1 || (scen == 2 && i == 1)) {
            vmax = 3.0;
        }
        for (int j = 0; j < n_obs; ++j) {
            if (i == j) continue;
            double dx = ob->x - obs[j].x, dy = ob->y - obs[j].y;
            double dist = hypot(dx, dy);
            double overlap = ob->radius + obs[j].radius + 2.1 - dist;
            if (overlap > 0 && dist > 1e-6) {
                double push = 6.0 * overlap * dt / dist;
                ob->vx += push * dx;
                ob->vy += push * dy;
            }
        }
        limit_vector(&ob->vx, &ob->vy, vmax);
    }
    for (int i = begin[scen]; i < end; ++i)
        advance_hazard(&obs[i], dt);
}

static void init_hangar(shield_obstacle_t *obs, double *z, double *vz, int *count) {
    /* Two interceptors cross the first leg; five independent patrols. */
    const shield_drop_t swarm[] = {
        { 0.0,  2.4, 2.68, -0.85, -1.55,  0.33, 0.36},
        { 0.0, -2.4, 3.65, -0.85,  1.55, -0.30, 0.34},
        {-7.0,  4.5, 1.20,  1.65, -0.52,  0.62, 0.32},
        { 7.0, -4.0, 4.95, -1.72,  0.65, -0.45, 0.38},
        { 4.0,  5.0, 2.10, -0.55, -1.85,  0.72, 0.34},
        {-4.5, -4.7, 4.30,  0.64,  1.64, -0.60, 0.31},
        { 8.5,  1.2, 3.80, -1.42, -0.82,  0.48, 0.36}
    };
    *count = (int)(sizeof(swarm)/sizeof(swarm[0]));
    for (int i = 0; i < *count; ++i) {
        const shield_drop_t *b = &swarm[i];
        obs[i] = (shield_obstacle_t){2.5*b->x, 2.5*b->y, 1.4*b->vx, 1.4*b->vy, b->radius};
        z[i] = i < 2 ? b->z : 9.0 + (i-2)*5.8;
        vz[i] = (i < 2 ? 1.4 : 3.0)*b->vz;
    }
}

static void step_hangar(shield_obstacle_t *obs, double *z, double *vz, int count,
                        double dt, double sx, double sy, double sz) {
    const double mid = (SHIELD_PATROL_Z_MIN + SHIELD_PATROL_Z_MAX) / 2;
    for (int i = 0; i < count; ++i) {
        shield_obstacle_t *o = &obs[i];
        /* Reacquire at range, commit to a straight pass at close range. */
        double dx = sx - o->x, dy = sy - o->y, dz = sz - z[i];
        double dist = sqrt(dx*dx + dy*dy + dz*dz);
        if (i < 2 && dist > 6.0) {
            double gain = 2.45 / dist;
            o->vx += dt * 0.45 * (gain*dx - o->vx);
            o->vy += dt * 0.45 * (gain*dy - o->vy);
            vz[i] += dt * 0.45 * (gain*dz - vz[i]);
        }
        advance_hazard(o, dt);
        z[i] -= mid;
        advance_axis(&z[i], &vz[i], dt, SHIELD_PATROL_Z_MAX - mid);
        z[i] += mid;
    }
}

static void limit_xyz(double *x, double *y, double *z, double max) {
    double norm = hypot(hypot(*x, *y), *z);
    if (norm <= max) return;
    *x *= max / norm;
    *y *= max / norm;
    *z *= max / norm;
}

static void shear(double t, double z, double *wx, double *wy) {
    z = fmin(z, 7.5); /* bound combined shear below available thrust */
    *wx = 0.76 * (z - 2.5) * sin(1.5*t);
    *wy = 0.65 * (z - 2.5) * cos(1.1*t);
}

/* Signed distance and outward normal to the closest crate feature. In
 * ground mode dz=0 selects the footprint. Handle a center inside the box
 * (including an exactly centered crush) by exiting through a nearest face. */
static double crate_distance(const shield_drop_t *d, double x, double y, double z,
                             double *nx, double *ny, double *nz) {
    double dx = x-d->x, dy = y-d->y, dz = z-d->z, r = d->radius;
    double u = dx-clamp_axis(dx,r), v = dy-clamp_axis(dy,r), w = dz-clamp_axis(dz,r);
    double dist = sqrt(u*u + v*v + w*w);
    if (dist > 0) {
        *nx = u/dist; *ny = v/dist; *nz = w/dist;
        return dist;
    }
    double face = fmax(fabs(dx), fmax(fabs(dy), fabs(dz)));
    *nx = *ny = *nz = 0;
    if (face == fabs(dx)) *nx = copysign(1.0, dx);
    else if (face == fabs(dy)) *ny = copysign(1.0, dy);
    else *nz = copysign(1.0, dz);
    return face-r;
}

/* Unit-mass drone vs kinematic body. Reflect only approaching
 * relative normal velocity. Depenetration alone never generates damage. */
static void air_contact(shield_drop_t *a, double gap, double nx, double ny, double nz,
                        double vx, double vy, double vz, impact_gate_t *gate, contact_t *hit) {
    if (gap > 0.025) gate->touching = 0;
    if (gap >= 0) return;
    a->x -= gap*nx;
    a->y -= gap*ny;
    a->z -= gap*nz;
    double vn = (a->vx-vx)*nx + (a->vy-vy)*ny + (a->vz-vz)*nz;
    double impulse = fmax(0, -vn * (vn < -0.45 ? 1 + RESTITUTION : 1));
    a->vx += impulse*nx;
    a->vy += impulse*ny;
    a->vz += impulse*nz;
    if (!gate->touching && !gate->cooldown && vn < -0.45) {
        gate->cooldown = IMPACT_TICKS;
        if (impulse > hit->imp)
            *hit = (contact_t){impulse, a->x - nx*a->radius, a->y - ny*a->radius};
    }
    gate->touching = 1;
}

static contact_t air_collisions(shield_drop_t *a, const shield_obstacle_t *obs, int count,
                                const double *z, const double *vz, int moving,
                                const sim_drop_t *drops, impact_gate_t *gates) {
    contact_t hit = {0};
    for (int pass = 0; pass < 3; ++pass) {
        for (int i = 0; i < SIM_MAX_OBS + SHIELD_MAX_DROPS; ++i) {
            shield_drop_t b;
            if (i < SIM_MAX_OBS) {
                if (i >= count) continue;
                const shield_obstacle_t *o = &obs[i];
                b = (shield_drop_t){o->x, o->y, z[i], o->vx, o->vy, vz[i], o->radius};
                if (!moving) b.vx = b.vy = b.vz = 0;
            } else {
                const sim_drop_t *drop = &drops[i - SIM_MAX_OBS];
                if (!drop->active || drop->shatter_ticks) {
                    gates[i] = (impact_gate_t){0};
                    continue;
                }
                b = drop->body;
                double nx, ny, nz;
                double gap = crate_distance(&b, a->x, a->y, a->z, &nx, &ny, &nz) - a->radius;
                air_contact(a, gap, nx, ny, nz, b.vx, b.vy, b.vz, &gates[i], &hit);
                continue;
            }
            double dx = a->x-b.x, dy = a->y-b.y, dz = a->z-b.z;
            double d = sqrt(dx*dx + dy*dy + dz*dz);
            double inv = d > 1e-9 ? 1/d : 0;
            air_contact(a, d - a->radius - b.radius, inv ? dx*inv : 1, dy*inv, dz*inv,
                        b.vx, b.vy, b.vz, &gates[i], &hit);
        }
        impact_gate_t *walls = gates + SIM_MAX_OBS + SHIELD_MAX_DROPS;
        for (int j = 0; j < SHIELD_GATE_PARTS; ++j) {
            double x, y, z;
            double radius = shield_gate_axis(j, a->y, a->z, &x, &y, &z);
            double dx = a->x-x, dy = a->y-y, dz = a->z-z;
            double d = sqrt(dx*dx + dy*dy + dz*dz);
            double inv = d > 1e-9 ? 1/d : 0;
            air_contact(a, d-radius-a->radius, inv ? dx*inv : 1, dy*inv, dz*inv,
                        0,0,0, walls+6+j, &hit);
        }
        double x = SHIELD_ARENA_HALF_X - a->radius, y = SHIELD_ARENA_HALF_Y - a->radius;
        air_contact(a, x-a->x, -1,0,0, 0,0,0, walls, &hit);
        air_contact(a, x+a->x,  1,0,0, 0,0,0, walls+1, &hit);
        air_contact(a, y-a->y, 0,-1,0, 0,0,0, walls+2, &hit);
        air_contact(a, y+a->y, 0, 1,0, 0,0,0, walls+3, &hit);
        air_contact(a, a->z-a->radius, 0,0,1, 0,0,0, walls+4, &hit);
        air_contact(a, SHIELD_HANGAR_HEIGHT-a->radius-a->z, 0,0,-1, 0,0,0, walls+5, &hit);
    }
    return hit;
}

static void on_sig(int s) { (void)s; g_stop = 1; }

static void set_cpu_bomb_ctl(int enable) {
    FILE *fp = fopen(CPU_BOMB_CTL_PATH, "w");
    if (!fp) return;
    fputc(enable ? '1' : '0', fp);
    fputc('\n', fp);
    fclose(fp);
}

#ifdef __QNX__
static void read_ham_state(uint64_t *out_restarts, int *out_pid) {
    FILE *fp = fopen(HAM_STATE_PATH, "r");
    if (!fp) return;
    unsigned long long r = 0;
    int p = 0;
    if (fscanf(fp, "restarts=%llu pid=%d", &r, &p) == 2) {
        *out_restarts = (uint64_t)r;
        *out_pid = p;
    }
    fclose(fp);
}
#endif

static void trigger_kill_ai(void) {
#ifdef __QNX__
    pid_t pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execl("/usr/bin/slay", "slay", "-9", "ai_planner_untrusted", (char *)NULL);
        _exit(127);
    }
#endif
}

/* Obstacle fields dominate floating-point printf work under TCG. Positions
 * use millimetres, velocities six decimals. The arena bounds all fields
 * below 100; even -100.000000 fits 11 bytes plus one delimiter. */
static char *append_metric(char *out, double value, unsigned scale) {
    if (!isfinite(value) || fabs(value) > 100) {
        memcpy(out, "null", 4);
        return out + 4;
    }
    unsigned n = (unsigned)(fabs(value) * scale + .5);
    if (value < 0 && n) *out++ = '-';
    unsigned whole = n / scale;
    if (whole >= 100) *out++ = '0' + whole / 100;
    if (whole >= 10) *out++ = '0' + whole / 10 % 10;
    *out++ = '0' + whole % 10;
    n %= scale;
    if (n) {
        *out++ = '.';
        do {
            scale /= 10;
            *out++ = '0' + n / scale;
            n %= scale;
        } while (n);
    }
    return out;
}

/* Bounded pose fields; avoid floating-point printf in the 100 Hz path. */
static void driver_pose(char *out, const driver_t *d) {
    const char *keys[] = {"\"heading\":", ",\"steer\":", ",\"yaw_rate\":"};
    const double values[] = {d->heading, d->delta, d->yaw_rate};
    for (int i = 0; i < 3; ++i) {
        size_t len = strlen(keys[i]);
        memcpy(out, keys[i], len);
        out = append_metric(out + len, values[i], 1000000);
    }
    *out++ = ',';
    *out = '\0';
}

static void sort_u64(uint64_t *a, uint32_t n) {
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

static uint64_t now_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Sample scheduling delay at the planner priority, not the 40r plant's.
 * Publish peak wake lateness without blocking the control loop. */
#ifdef __QNX__
static void *sample_rr(void *arg) {
    uint64_t *peak = arg;
    struct sched_param sp = {0};
    sp.sched_priority = 10;
    if (pthread_setschedparam(pthread_self(), SCHED_RR, &sp)) return NULL;
    const struct timespec tick = {0, SHIELD_PERIOD_NS};
    for (;;) {
        uint64_t due = now_mono_ns() + SHIELD_PERIOD_NS;
        if (nanosleep(&tick, NULL)) continue;
        uint64_t now = now_mono_ns();
        uint64_t late = now > due ? now - due : 0;
        uint64_t old = __atomic_load_n(peak, __ATOMIC_RELAXED);
        while (late > old && !__atomic_compare_exchange_n(peak, &old, late, 0,
                                                          __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    }
}
#endif

static int ipc_filter(int fd, const shield_filter_io_t *io, shield_cmd_reply_t *rep) {
#ifdef __QNX__
    shield_ipc_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = SHIELD_MSG_TYPE_FILTER;
    msg.io   = *io;
    if (MsgSend(fd, &msg, sizeof(msg), rep, sizeof(*rep)) == -1) {
        return -1;
    }
    return 0;
#else
    (void)fd;
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, HOST_SOCK_PATH, sizeof(a.sun_path) - 1);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) < 0) { close(s); return -1; }
    host_req_t req;
    memset(&req, 0, sizeof(req));
    req.dcmd = DCMD_SHIELD_FILTER;
    req.payload.filter_io = *io;
    if (send(s, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) { close(s); return -1; }
    ssize_t n = recv(s, rep, sizeof(*rep), MSG_WAITALL);
    close(s);
    return (n == (ssize_t)sizeof(*rep)) ? 0 : -1;
#endif
}

static int ipc_send_warrant(int fd, const shield_warrant_128b_t *w) {
#ifdef __QNX__
    shield_warrant_128b_t tmp = *w;
    return devctl(fd, DCMD_SHIELD_WARRANT, &tmp, sizeof(tmp), NULL);
#else
    (void)fd;
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, HOST_SOCK_PATH, sizeof(a.sun_path) - 1);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) < 0) { close(s); return -1; }
    host_req_t req;
    memset(&req, 0, sizeof(req));
    req.dcmd = DCMD_SHIELD_WARRANT;
    req.payload.warrant = *w;
    (void)send(s, &req, sizeof(req), 0);
    int32_t rc = -1;
    (void)recv(s, &rc, sizeof(rc), MSG_WAITALL);
    close(s);
    return rc;
#endif
}

static int ipc_get_stats(int fd, shield_stats_t *st) {
#ifdef __QNX__
    return devctl(fd, DCMD_SHIELD_GET_STATS, st, sizeof(*st), NULL);
#else
    (void)fd;
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, HOST_SOCK_PATH, sizeof(a.sun_path) - 1);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) < 0) { close(s); return -1; }
    host_req_t req;
    memset(&req, 0, sizeof(req));
    req.dcmd = DCMD_SHIELD_GET_STATS;
    (void)send(s, &req, sizeof(req), 0);
    ssize_t n = recv(s, st, sizeof(*st), MSG_WAITALL);
    close(s);
    return (n == (ssize_t)sizeof(*st)) ? 0 : -1;
#endif
}

static double actuator_limit(uint32_t mode, int veh) {
    if (mode == SHIELD_MODE_CAGED_FAST || mode == SHIELD_MODE_ESTOP) return 15.0;
    if (veh) return SHIELD_FLIGHT_ACCEL * (g_scenario == 5 ? 0.6 : 1.0);
    return g_scenario == 5 ? 7.2 : 12.0; /* 40% brake degradation */
}

static int apply_mode_warrant(int fd, int veh, uint32_t mode, int tamper) {
    shield_warrant_128b_t w;
    memset(&w, 0, sizeof(w));
    w.requested_mode = (uint16_t)mode;
    w.issuer_pid     = (uint64_t)getpid();
    w.issued_ns      = now_mono_ns();
    w.expires_ns     = w.issued_ns + 60000000000ULL;
    w.nonce          = g_warrant_nonce++;
    w.max_accel_mps2 = actuator_limit(mode, veh);
    if (mode == SHIELD_MODE_CAGED_FAST) {
        w.max_speed_mps   = SHIELD_CAGED_SPEED;
        w.safety_margin_m = 0.20;
        w.cbf_gamma       = 2.6;
        memcpy(w.policy_label, "CAGED_FAST_MODE", 15);
    } else if (mode == SHIELD_MODE_ESTOP) {
        w.max_speed_mps   = 0.1;
        w.safety_margin_m = 0.50;
        w.cbf_gamma       = 3.0;
        memcpy(w.policy_label, "EMERGENCY_STOP", 14);
    } else {
        w.max_speed_mps   = SHIELD_COLLAB_SPEED;
        w.safety_margin_m = 0.35;
        w.cbf_gamma       = 2.2;
        if (g_scenario == 5) memcpy(w.policy_label, "DEGRADED_BRAKE_40", 17);
        else memcpy(w.policy_label, "HUMAN_COLLAB", 12);
    }
    if (veh && mode != SHIELD_MODE_ESTOP) {
        w.max_speed_mps = SHIELD_FLIGHT_SPEED;
        w.cbf_gamma = 3.0;
        memset(w.policy_label, 0, sizeof(w.policy_label));
        memcpy(w.policy_label, SHIELD_FLIGHT_LABEL, sizeof(SHIELD_FLIGHT_LABEL));
    }
    if (!veh && mode != SHIELD_MODE_ESTOP && g_scenario != 5) {
        w.max_speed_mps = SHIELD_ROAD_SPEED;
        memset(w.policy_label, 0, sizeof(w.policy_label));
        memcpy(w.policy_label, SHIELD_ROAD_LABEL, sizeof(SHIELD_ROAD_LABEL));
    }
    cbf_warrant_sign(&w, SHIELD_KEY_LO, SHIELD_KEY_HI);
    if (tamper) w.policy_label[0] ^= 0xFF;
    int rc = ipc_send_warrant(fd, &w);
    printf("[plant_sim] 128B Warrant mode=%u tamper=%d -> rc=%d\n", mode, tamper, rc);
    fflush(stdout);
    return rc;
}

/* A release is a velocity brake on each rover independently. Neither manual
 * branch consults the goal or adds adversarial/chatter commands. */
static void drive_command(int veh, int manual, int braking, double ax, double ay, double vx, double vy,
                          double wx, double wy, double dx, double dy, double speed,
                          uint32_t seq, double *out_x, double *out_y,
                          double az, double vz, double dz, double *out_z) {
    if (manual) {
        *out_x = braking ? -5.0 * vx - wx : ax;
        *out_y = braking ? -5.0 * vy - wy : ay;
        *out_z = braking ? -5.0 * vz : az;
        return;
    }
    double dist = fmax(1e-6, hypot(dx, dy));
    if (g_fault_flags & FAULT_ADVERSARIAL_AI) {
        *out_x = 12.0 * dx / dist;
        *out_y = 12.0 * dy / dist;
        *out_z = clamp_axis(6*dz, 8);
        return;
    }
    double chatter = g_scenario == 5 ? (((seq / 2u) & 1u) ? 2.8 : -2.8) : 0.0;
    /* Saturate the desired velocity as one vector. Independent altitude
     * saturation made XY arrive early and orbit beneath steep climbs. */
    /* Fly through the capture volume. This floor is a planner request,
     * never a lower bound on the filtered velocity or the warrant. */
    const double approach = 4.8;
    double range = hypot(dist, dz);
    if (veh) {
        double brake = 0.70 * actuator_limit(SHIELD_MODE_HUMAN_COLLAB, veh);
        double cruise = fmin(sqrt(2 * brake * range), 2.6 * range);
        double gain = fmin(speed, fmax(approach, cruise)) / range;
        *out_x = 4.5 * (gain * dx - vx) + chatter;
        *out_y = 4.5 * (gain * dy - vy) - chatter;
        *out_z = clamp_axis(4.5 * (gain * dz - vz), SHIELD_CLIMB_ACCEL);
        return;
    }
    double gain = fmin(speed, fmax(approach, 2.0 * range)) / range;
    *out_z = 3.2 * (gain * dz - vz);
    *out_x = 3.2 * (gain * dx - vx) + chatter;
    *out_y = 3.2 * (gain * dy - vy) - chatter;
}

int main(int argc, char **argv) {
    const char *dash_ip = (argc > 1) ? argv[1] : "127.0.0.1";
    int dash_port       = (argc > 2) ? atoi(argv[2]) : 9876;
    int ctrl_port       = (argc > 3) ? atoi(argv[3]) : 9877;

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGCHLD, SIG_IGN);
    set_cpu_bomb_ctl(0);

    int shield_fd = -1;
#ifdef __QNX__
    shield_fd = open(SHIELD_DEVICE_PATH, O_RDWR);
    if (shield_fd < 0) {
        perror("open /dev/cbf_shield (start cbf_shield_resmgr first!)");
        return 1;
    }

    /* QNX 8.0 Native Deterministic Pulse Timer (ChannelCreate + timer_create + MsgReceivePulse) */
    int timer_chid = ChannelCreate(_NTO_CHF_PRIVATE);
    if (timer_chid == -1) {
        perror("ChannelCreate");
        close(shield_fd);
        return 1;
    }
    int timer_coid = ConnectAttach(0, 0, timer_chid, _NTO_SIDE_CHANNEL, 0);
    if (timer_coid == -1) {
        perror("ConnectAttach");
        ChannelDestroy(timer_chid);
        close(shield_fd);
        return 1;
    }
    struct sigevent timer_ev;
    SIGEV_PULSE_INIT(&timer_ev, timer_coid, SIGEV_PULSE_PRIO_INHERIT, SHIELD_TIMER_PULSE_CODE, 0);
    timer_t timer_id;
    if (timer_create(CLOCK_MONOTONIC, &timer_ev, &timer_id) == -1) {
        perror("timer_create(CLOCK_MONOTONIC)");
        ConnectDetach(timer_coid);
        ChannelDestroy(timer_chid);
        close(shield_fd);
        return 1;
    }
    struct itimerspec its;
    its.it_value.tv_sec     = 0;
    its.it_value.tv_nsec    = (long)SHIELD_PERIOD_NS;
    its.it_interval.tv_sec  = 0;
    its.it_interval.tv_nsec = (long)SHIELD_PERIOD_NS;
    if (timer_settime(timer_id, 0, &its, NULL) == -1) {
        perror("timer_settime");
        timer_delete(timer_id);
        ConnectDetach(timer_coid);
        ChannelDestroy(timer_chid);
        close(shield_fd);
        return 1;
    }
#endif

    int tx_sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in dash_addr;
    memset(&dash_addr, 0, sizeof(dash_addr));
    dash_addr.sin_family = AF_INET;
    dash_addr.sin_port   = htons((uint16_t)dash_port);
    inet_pton(AF_INET, dash_ip, &dash_addr.sin_addr);

    int rx_sock = socket(AF_INET, SOCK_DGRAM, 0);
    int opt = 1;
    setsockopt(rx_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    fcntl(rx_sock, F_SETFL, O_NONBLOCK);
    struct sockaddr_in ctrl_addr;
    memset(&ctrl_addr, 0, sizeof(ctrl_addr));
    ctrl_addr.sin_family      = AF_INET;
    ctrl_addr.sin_addr.s_addr = INADDR_ANY;
    ctrl_addr.sin_port        = htons((uint16_t)ctrl_port);
    bind(rx_sock, (struct sockaddr *)&ctrl_addr, sizeof(ctrl_addr));

    /* Dual robots: QNX-Shield protected vs Unfiltered AI Shadow */
    double sx, sy, svx, svy, ux, uy, uvx, uvy;
    int veh = SHIELD_VEHICLE_ROVER;
    double sz = 0, svz = 0, uz = 0, uvz = 0, drive_az = 0;
    double obs_z[SIM_MAX_OBS] = {0}, obs_vz[SIM_MAX_OBS] = {0};
    impact_gate_t shield_gates[CONTACT_COUNT] = {0};
    uint32_t unfiltered_hits = 0, shield_hits = 0;
    double u_hp = 100.0, s_hp = 100.0;
    impact_gate_t gates[CONTACT_COUNT] = {0};
    int u_bounce_pending = 0, s_in_contact = 0;
    double u_bounce_x = 0.0, u_bounce_y = 0.0, u_imp_pending = 0.0;
    sim_drop_t drops[SHIELD_MAX_DROPS] = {0};
    double drive_ax = 0.0, drive_ay = 0.0;
    uint64_t drive_until_ns = 0, input_until_ns = 0;
    int piloting = 0;
    pilot_input_t input = {0};
    driver_t shield_driver = {0}, shadow_driver = {0};
    uint32_t dynamic_ticks = 0;
    uint32_t active_mode = SHIELD_MODE_HUMAN_COLLAB;
    shield_stats_t boot;
    g_warrant_nonce = now_mono_ns();
    if (ipc_get_stats(shield_fd, &boot) == 0) {
        active_mode = boot.active_mode;
        if (active_mode == SHIELD_MODE_HUMAN_COLLAB)
            apply_mode_warrant(shield_fd, veh, active_mode, 0);
    }
    int driving = 0;
    uint64_t last_restarts = 0, last_rejects = 0;
    char ev_buf[EVENT_BYTES] = "";
#ifdef __QNX__
    init_plant_log();
    static uint64_t rr_peak;
    pthread_t probe;
    if (!pthread_create(&probe, NULL, sample_rr, &rr_peak)) pthread_detach(probe);
#endif
    queue_event(ev_buf, "QNX-Shield plant online");

    /* Eight scenario slots plus four immutable gantry posts. */
    shield_obstacle_t obs[SIM_MAX_OBS];
    int n_obs = 7;

    /* Pass both apertures before climbing outside the truss footprint.
     * Leave 10 m at the end turns, 9 m at the side and 6 m above the climb. */
    const double route[][3] = {
        {-12,0,3.5}, {12,0,3.5}, {20,0,3.5}, {20,9,17},
        {0,11,SHIELD_ARENA_Z_MAX - 6.0}, {-20,10,19}, {-20,-2,3.5}, {-5,0,3.5},
        {12,0,3.5}, {16,0,3.5}, {12,0,3.5}, {-12,0,3.5}, {-20,0,3.5}
    };
    int wp_idx = 0;
    double capture[3] = {0};
    uint32_t captures = 0, raw_captures = 0;
    int raw_reached = 0;
    init_scenario(g_scenario, obs, &n_obs, &sx, &sy, &svx, &svy, &ux, &uy, &uvx, &uvy, &wp_idx);

    int scenario_obs = n_obs;
    n_obs = append_posts(obs, n_obs);
    const double dt = 0.005; /* 200 Hz deterministic loop (5 ms period) */
    uint32_t seq = 0, arena_start = 0;
    double sim_t = 0.0;
    uint64_t prev_tick_ns = 0;
    uint64_t jitter_ring[JITTER_RING_SIZE];
    memset(jitter_ring, 0, sizeof(jitter_ring));
    uint32_t jitter_idx = 0;
    uint32_t jitter_count = 0;
    uint64_t jitter_max_ns = 0;
    uint64_t ham_restarts = 0;
    int      ai_pid = 0;
    /* Braking advances in plant steps, not guest wall time. A stalled
     * guest must not consume the recovery interval without integrating it. */
    const unsigned recovery_ticks = 2500000000ULL / SHIELD_PERIOD_NS;
    unsigned kill_wd_ticks = 0;
    uint64_t next_tick = now_mono_ns();
#ifdef __QNX__
    unsigned pending_steps = 0;
#endif

    printf("[plant_sim] ONLINE -> streaming telemetry to %s:%d (ctrl UDP :%d)\n",
           dash_ip, dash_port, ctrl_port);
    fflush(stdout);

    shield_stats_t st = {0};
    uint64_t jitter_p50_ns = 0, jitter_p99_ns = 0;
    uint64_t next_publish_ns = 0;
    uint32_t stats_seq = 0;
    while (!g_stop) {
#ifdef __QNX__
        /* QEMU can coalesce pulses during a host scheduling gap. For FREE,
         * account for elapsed periods once, not once per delivered pulse.
         * Bound catch-up to 60 ms per wake. Each substep still samples input,
         * checks the watchdog and gets a fresh synchronous Shield reply. */
        if (!pending_steps) {
            struct _pulse pulse;
            if (MsgReceivePulse(timer_chid, &pulse, sizeof(pulse), NULL) == -1) {
                if (errno == EINTR) continue;
                break;
            }
            uint64_t wake = now_mono_ns();
            if (!piloting) next_tick = wake;
            if (wake + SHIELD_PERIOD_NS/4 < next_tick) continue;
            uint64_t missed = wake > next_tick ? (wake - next_tick)/SHIELD_PERIOD_NS : 0;
            pending_steps = missed < 12 ? (unsigned)missed : 11;
            next_tick += (missed + 1)*SHIELD_PERIOD_NS;
        } else {
            --pending_steps;
        }
#endif
        uint64_t tick_ns = now_mono_ns();
        if (prev_tick_ns > 0) {
            int64_t err_ns = (int64_t)(tick_ns - prev_tick_ns) - (int64_t)SHIELD_PERIOD_NS;
            uint64_t j_ns = (err_ns >= 0) ? (uint64_t)err_ns : (uint64_t)(-err_ns);
            jitter_ring[jitter_idx] = j_ns;
            jitter_idx = (jitter_idx + 1u) % JITTER_RING_SIZE;
            if (jitter_count < JITTER_RING_SIZE) jitter_count++;
            if (j_ns > jitter_max_ns) jitter_max_ns = j_ns;
        }
        prev_tick_ns = tick_ns;

        /* Poll all queued non-blocking UDP control commands from dashboard */
        for (int i = 0; i < CONTACT_COUNT; ++i) {
            if (gates[i].cooldown) --gates[i].cooldown;
            if (shield_gates[i].cooldown) --shield_gates[i].cooldown;
        }
        driving = tick_ns < drive_until_ns;
        if (tick_ns >= input_until_ns) input = (pilot_input_t){0};
        char cbuf[2048];
        ssize_t cn;
        while ((cn = recv(rx_sock, cbuf, sizeof(cbuf) - 1, 0)) > 0) {
            cbuf[cn] = '\0';
            int free_reset = strncmp(cbuf, "free:", 5) == 0;
            if (free_reset) memmove(cbuf, cbuf + 5, (size_t)cn + 1 - 5);
            double v[6] = {0};
            if (strcmp(cbuf, "pilot=off") == 0) {
                driving = piloting = 0;
                drive_until_ns = 0;
            } else if (strncmp(cbuf, "pilot=", 6) == 0 &&
                       (parse_vector(cbuf + 6, v, 5) ||
                        (parse_vector(cbuf + 6, v, 6) && (v[5] == 0 || v[5] == 1)))) {
                if (!piloting) {
                    /* Take over on the current course, facing down the long
                     * straight after a reset. Neither side follows the other's
                     * heading after a deflection or collision. */
                    shield_driver = (driver_t){.heading = hypot(svx, svy) > .1 ? atan2(svx, svy) : atan2(1, 0)};
                    shadow_driver = (driver_t){.heading = hypot(uvx, uvy) > .1 ? atan2(uvx, uvy) : atan2(1, 0)};
                    queue_event(ev_buf, "MANUAL DRIVE override");
                }
                for (int i = 0; i < 5; ++i) v[i] = clamp_axis(v[i], 1);
                input = (pilot_input_t){v[0], v[1], v[2], v[3], v[4], (int)v[5]};
                /* Lost key-up: go neutral well before the FREE lease ends. */
                input_until_ns = tick_ns + 450000000ULL;
                drive_until_ns = tick_ns + 3000000000ULL;
                driving = piloting = 1;
            } else if (strncmp(cbuf, "drive=", 6) == 0 &&
                (parse_vector(cbuf + 6, v, 2) || parse_vector(cbuf + 6, v, 3))) {
                piloting = 0;
                drive_ax = clamp_axis(v[0], veh ? SHIELD_FLIGHT_ACCEL : 8.0);
                drive_ay = clamp_axis(v[1], veh ? SHIELD_FLIGHT_ACCEL : 8.0);
                drive_az = veh ? clamp_axis(v[2], SHIELD_CLIMB_ACCEL) : 0;
                drive_until_ns = tick_ns + 3000000000ULL;
                if (!driving) queue_event(ev_buf, "MANUAL DRIVE override");
                driving = 1;
            } else if (strncmp(cbuf, "spawn=", 6) == 0 && parse_vector(cbuf + 6, v, 4)) {
                int patrols = n_obs - SHIELD_POSTS;
                int slot = patrols < SHIELD_SCENARIO_SLOTS ? patrols++ : patrols - 1;
                n_obs = append_posts(obs, patrols);
                if (slot < scenario_obs) scenario_obs = slot;
                gates[slot] = (impact_gate_t){0};
                obs[slot] = spawn_hazard(v, sx, sy, svx, svy);
                if (veh) {
                    obs_z[slot] = fmax(SHIELD_PATROL_Z_MIN, fmin(sz, SHIELD_PATROL_Z_MAX));
                    obs_vz[slot] = 0.35;
                    shield_gates[slot] = (impact_gate_t){0};
                }
                queue_event(ev_buf, "HAZARD SPAWNED");
            } else if (strcmp(cbuf, "drop=1") == 0 || strcmp(cbuf, "drop=auto") == 0) {
                spawn_drop(drops, sz, NULL, sx, sy, svx, svy, ev_buf);
            } else if (strncmp(cbuf, "drop=", 5) == 0 && parse_vector(cbuf + 5, v, 2)) {
                spawn_drop(drops, sz, v, sx, sy, svx, svy, ev_buf);
            } else if (strncmp(cbuf, "fault=", 6) == 0) {
                g_fault_flags = (uint32_t)atoi(cbuf + 6);
                queue_event(ev_buf, "fault=%u", g_fault_flags);
                set_cpu_bomb_ctl((g_fault_flags & FAULT_CPU_STARVATION) ? 1 : 0);
            } else if (strncmp(cbuf, "kill_ai=1", 9) == 0) {
                queue_event(ev_buf, "kill_ai=1 | watchdog");
                trigger_kill_ai();
                kill_wd_ticks = recovery_ticks;
#ifndef __QNX__
                ham_restarts++;
#endif
                printf("[plant_sim] LIVE FAULT: slay -9 ai_planner_untrusted triggered\n");
                fflush(stdout);
            } else if (strncmp(cbuf, "mode=", 5) == 0) {
                uint32_t mode = (uint32_t)atoi(cbuf + 5);
                if (mode <= SHIELD_MODE_ESTOP && apply_mode_warrant(shield_fd, veh, mode, 0) == 0)
                    active_mode = mode;
                queue_event(ev_buf, "mode=%u requested", mode);
            } else if (strncmp(cbuf, "tamper=1", 8) == 0) {
                apply_mode_warrant(shield_fd, veh, SHIELD_MODE_CAGED_FAST, 1);
                queue_event(ev_buf, "tamper=1 | modified warrant sent");
            } else if (strncmp(cbuf, "cond=", 5) == 0) {
                char *end;
                long value = strtol(cbuf + 5, &end, 10);
                if (end == cbuf + 5 || *end != '\0') continue;
                g_cond = value < 0 ? 0 : value > 2 ? 2 : (int)value;
                if (veh) queue_event(ev_buf, "ENV COND -> %s", g_cond == 2 ? "DOWNDRAFT" :
                                               g_cond == 1 ? "WIND SHEAR" : "CALM");
                else queue_event(ev_buf, "%s", g_cond == 2 ? "ENV COND -> STORM (mu=0.65+wind)" :
                                          g_cond == 1 ? "ENV COND -> WET/ICE (mu=0.40)" :
                                                        "ENV COND -> DRY");
            } else if (strncmp(cbuf, "dyn=", 4) == 0) {
                g_dyn_obs = (atoi(cbuf + 4) != 0) ? 1 : 0;
                queue_event(ev_buf, "dyn=%d", g_dyn_obs);
            } else if (strncmp(cbuf, "scenario=", 9) == 0 || strcmp(cbuf, "reset=1") == 0 ||
                       strcmp(cbuf, "vehicle=0") == 0 || strcmp(cbuf, "vehicle=1") == 0) {
                int switching = cbuf[0] == 's';
                if (cbuf[0] == 'v') {
                    veh = cbuf[8] - '0';
                    g_scenario = 0;
                    g_dyn_obs = 1;
                    queue_event(ev_buf, "vehicle=%d", veh);
                } else if (switching) {
                    int next_scen = atoi(cbuf + 9);
                    if (next_scen < 0) next_scen = 0;
                    if (next_scen > 5) next_scen = 5;
                    g_scenario = next_scen;
                    g_dyn_obs = 1;
                    queue_event(ev_buf, "scenario=%d", g_scenario);
                } else {
                    queue_event(ev_buf, "reset=1");
                    jitter_max_ns = 0;
                    jitter_count = jitter_idx = 0;
                }
                unfiltered_hits = shield_hits = 0;
                u_hp = s_hp = 100.0;
                memset(gates, 0, sizeof(gates));
                memset(shield_gates, 0, sizeof(shield_gates));
                memset(obs_z, 0, sizeof(obs_z));
                memset(obs_vz, 0, sizeof(obs_vz));
                sz = uz = veh ? 3.5 : 0;
                svz = uvz = drive_az = 0;
                u_bounce_pending = s_in_contact = 0;
                u_imp_pending = 0.0;
                driving = piloting = free_reset;
                drive_until_ns = free_reset ? tick_ns + 3000000000ULL : 0;
                input = (pilot_input_t){0};
                shield_driver = shadow_driver = (driver_t){.heading = atan2(1, 0)};
                dynamic_ticks = 0;
                arena_start = seq;
                memset(capture, 0, sizeof(capture));
                captures = raw_captures = 0;
                raw_reached = 0;
                memset(drops, 0, sizeof(drops));
                kill_wd_ticks = 0;
                g_fault_flags = (switching && g_scenario == 3) ? FAULT_ADVERSARIAL_AI : 0u;
                set_cpu_bomb_ctl(0);
                init_scenario(veh ? 0 : g_scenario, obs, &n_obs,
                              &sx, &sy, &svx, &svy, &ux, &uy, &uvx, &uvy, &wp_idx);
                if (veh) init_hangar(obs, obs_z, obs_vz, &n_obs);
                scenario_obs = n_obs;
                n_obs = append_posts(obs, n_obs);
                if (!switching && cbuf[0] != 'v') continue;
                /* Scenario 5 applies a signed 40%-degraded-brake warrant; fail-closed if stats read fails or ESTOP active */
                shield_stats_t cur_st;
                memset(&cur_st, 0, sizeof(cur_st));
                if (ipc_get_stats(shield_fd, &cur_st) == 0 && cur_st.active_mode != SHIELD_MODE_ESTOP) {
                    if (apply_mode_warrant(shield_fd, veh, SHIELD_MODE_HUMAN_COLLAB, 0) == 0)
                        active_mode = SHIELD_MODE_HUMAN_COLLAB;
                }
                printf("[plant_sim] Scenario switched -> %d (n_obs=%d)\n", g_scenario, n_obs);
                fflush(stdout);
            }
        }

        /* Inspect queued renewals before forgetting the cockpit bearing.
         * A paused VM may resume in reverse with an entire lease queued. */
        if (!driving) piloting = 0;

        /* Advance waypoint when QNX-Shield robot reaches goal */
        const double *goal = route[wp_idx];
        double planar = hypot(goal[0]-sx, goal[1]-sy);
        const double capture_radius = veh ? (driving ? 1.15 : SHIELD_CAPTURE_RADIUS) : 1.45;
        /* Score both bodies at plant rate, including the tick on which the
         * shared target advances. A wreck cannot collect a later objective. */
        if (!raw_reached && u_hp > 0) {
            double raw_planar = hypot(goal[0]-ux, goal[1]-uy);
            raw_reached = (veh ? hypot(raw_planar, goal[2]-uz) : raw_planar) <= capture_radius;
        }
        if ((veh ? hypot(planar, goal[2]-sz) : planar) <= capture_radius) {
            ++captures;
            raw_captures += raw_reached;
            raw_reached = 0;
            capture[0] = sx; capture[1] = sy; capture[2] = sz;
            wp_idx = (wp_idx + 1) % (sizeof(route)/sizeof(route[0]));
            goal = route[wp_idx];
        }
        double gx = goal[0], gy = goal[1];

        const int cond = g_cond;
        const double mu = veh ? 1.0 : cond == 2 ? 0.65 : cond == 1 ? 0.40 : 1.0;
        double wx = !veh && cond == 2 ? 1.25 * sin(0.75 * sim_t) : 0.0;
        double wy = !veh && cond == 2 ? 1.45 * cos(0.55 * sim_t) : 0.0;
        double uwx = wx, uwy = wy;
        double wz = veh && cond == 2 ? -2.5 : 0.0;
        if (veh && cond == 1) {
            shear((seq - arena_start) * dt, sz, &wx, &wy);
            shear((seq - arena_start) * dt, uz, &uwx, &uwy);
        }

        const int attack = (g_fault_flags & FAULT_ADVERSARIAL_AI) != 0;
        double tx = attack ? obs[0].x : gx, ty = attack ? obs[0].y : gy;
        double speed = veh ? SHIELD_FLIGHT_SPEED : active_mode == SHIELD_MODE_CAGED_FAST ? SHIELD_CAGED_SPEED : SHIELD_COLLAB_SPEED;
        if (piloting && !veh && g_scenario != 5) speed = SHIELD_ROAD_SPEED;
        double tz = veh ? (attack ? obs_z[0] : goal[2]) : 0;
        double raw_ax, raw_ay, raw_az = 0;
        int release = driving && !drive_ax && !drive_ay && !drive_az;
        if (piloting && veh)
            drone_input(&shield_driver, input, dt, svx, svy, sz, svz, &raw_ax, &raw_ay, &raw_az);
        else if (piloting)
            rover_input(&shield_driver, input, dt, svx, svy, wx, wy, actuator_limit(active_mode, 0)*mu,
                        &raw_ax, &raw_ay);
        else drive_command(veh, driving, release, drive_ax, drive_ay, svx, svy, veh ? 0 : wx, veh ? 0 : wy,
                      tx - sx, ty - sy, speed, seq, &raw_ax, &raw_ay,
                      drive_az, svz, tz - sz, &raw_az);

        /* Build atomic IPC payload for /dev/cbf_shield */
        uint64_t t_now = now_mono_ns();
        int wd_forced = ((g_fault_flags & FAULT_WATCHDOG_TIMEOUT) != 0) || kill_wd_ticks != 0;
        if (kill_wd_ticks) --kill_wd_ticks;
        shield_filter_io_t io;
        memset(&io, 0, sizeof(io));
        io.state = (shield_state_t){sx, sy, svx, svy, t_now, seq, 0};
        io.cmd   = (shield_cmd_req_t){
            raw_ax, raw_ay,
            0,
            seq, g_fault_flags | (wd_forced ? FAULT_WATCHDOG_TIMEOUT : 0u)
        };
        io.friction_mu = mu;
        io.wind_ax = wx;
        io.wind_ay = wy;
        if (veh) {
            io.vehicle_mode = SHIELD_VEHICLE_DRONE;
            io.z = sz;
            io.vz = svz;
            io.cmd_az = raw_az;
            io.wind_az = wz;
            io.arena_z_min = SHIELD_ARENA_Z_MIN;
            io.arena_z_max = SHIELD_ARENA_Z_MAX;
            memcpy(io.obs_z, obs_z, sizeof(obs_z));
            if (g_dyn_obs) memcpy(io.obs_vz, obs_vz, sizeof(obs_vz));
        }
        if (piloting && !veh) io.vehicle_mode = SHIELD_VEHICLE_BICYCLE;
        io.gantries = 1;
        io.n_obstacles = (uint32_t)n_obs;
        memcpy(io.obstacles, obs, sizeof(shield_obstacle_t) * (size_t)n_obs);

        if (!g_dyn_obs) {
            for (int i = 0; i < n_obs; ++i) io.obstacles[i].vx = io.obstacles[i].vy = 0.0;
        }
        for (int i = 0; i < SHIELD_MAX_DROPS; ++i) {
            if (!drops[i].active || drops[i].body.z <= 0) continue;
            /* The solver consumes bounding spheres/discs, not box half
             * widths. Include all eight airborne or four footprint corners. */
            shield_drop_t *bound = &io.drops[io.n_drops++];
            *bound = drops[i].body;
            bound->radius *= veh ? sqrt(3.0) : sqrt(2.0);
        }

        shield_cmd_reply_t rep;
        memset(&rep, 0, sizeof(rep));
        io.cmd.timestamp_ns = now_mono_ns();
        if (wd_forced) io.cmd.timestamp_ns -= 60000000ULL;
        if (ipc_filter(shield_fd, &io, &rep) != 0) {
            rep.mode = SHIELD_MODE_ESTOP;
            /* Fail-closed: if IPC fails, zero-energy emergency brake */
            rep.ax_safe = -6.0 * svx;
            rep.ay_safe = -6.0 * svy;
            if (veh) {
                rep.ax_safe -= wx;
                rep.ay_safe -= wy;
                rep.safe_az = -6.0 * svz - wz;
                limit_xyz(&rep.ax_safe, &rep.ay_safe, &rep.safe_az, actuator_limit(active_mode, veh));
            }
            rep.watchdog_active = 1;
        }

        /* Advance the cell and the rovers over the same fixed interval. The
         * orbit clock also pauses so releasing ESTOP never teleports a pylon. */
        active_mode = rep.mode;
        int moving = g_dyn_obs && rep.mode != SHIELD_MODE_ESTOP;
        if (moving) {
            ++dynamic_ticks;
            if (veh) {
                step_hangar(obs, obs_z, obs_vz, n_obs - SHIELD_POSTS, dt, sx, sy, sz);
            } else {
                step_obstacles_scenario(g_scenario, obs, scenario_obs, dt, dynamic_ticks * dt,
                                    sx, sy, svx, svy);
                for (int i = scenario_obs; i < n_obs - SHIELD_POSTS; ++i)
                    advance_hazard(&obs[i], dt);
            }
        }

        /* Integrate QNX-Shield robot */
        if (rep.mode == SHIELD_MODE_ESTOP && !veh) {
            svx = svy = 0.0; /* Parking brake holds even in crosswind. */
        } else {
            /* Filter has already limited the actuator to warrant x traction. */
            svx += (rep.ax_safe + wx) * dt;
            svy += (rep.ay_safe + wy) * dt;
            if (veh) svz += (rep.safe_az + wz) * dt;
        }
        sx  += svx * dt;
        sy  += svy * dt;
        sz  += svz * dt;

        /* Integrate Unfiltered AI shadow robot */
        double u_ax = 0, u_ay = 0, u_az = 0;
        if (u_hp > 0.0) {
            if (piloting && veh)
                drone_input(&shadow_driver, input, dt, uvx, uvy, uz, uvz, &u_ax, &u_ay, &u_az);
            else if (piloting)
                rover_input(&shadow_driver, input, dt, uvx, uvy, uwx, uwy, actuator_limit(rep.mode, 0)*mu,
                            &u_ax, &u_ay);
            else drive_command(veh, driving, release, drive_ax, drive_ay, uvx, uvy, veh ? 0 : wx, veh ? 0 : wy,
                          tx - ux, ty - uy, speed, seq, &u_ax, &u_ay,
                          drive_az, uvz, tz - uz, &u_az);
            if (veh) {
                limit_xyz(&u_ax, &u_ay, &u_az, actuator_limit(rep.mode, veh));
                uvz += (u_az + wz) * dt;
            } else {
                limit_vector(&u_ax, &u_ay, actuator_limit(rep.mode, veh) * mu);
            }
            uvx += (u_ax + uwx) * dt;
            uvy += (u_ay + uwy) * dt;
            if (veh) limit_xyz(&uvx, &uvy, &uvz, speed);
            else limit_vector(&uvx, &uvy, speed);
        } else if (veh) {
            uvz -= SHIELD_GRAVITY_MPS2 * dt;
            if (uz + uvz*dt <= SHIELD_ROBOT_RADIUS) {
                uz = SHIELD_ROBOT_RADIUS;
                uvx = uvy = uvz = 0;
            }
        } else {
            /* No drive or wind on the wreck. Brake at 8 m/s² without reversing. */
            limit_vector(&uvx, &uvy, fmax(0.0, hypot(uvx, uvy) - 8.0 * dt));
        }
        ux += uvx * dt; uy += uvy * dt;
        uz += uvz * dt;
        if (veh && u_hp <= 0) {
            ux = clamp_axis(ux, SHIELD_ARENA_HALF_X - SHIELD_ROBOT_RADIUS);
            uy = clamp_axis(uy, SHIELD_ARENA_HALF_Y - SHIELD_ROBOT_RADIUS);
            uz = fmin(uz, SHIELD_HANGAR_HEIGHT - SHIELD_ROBOT_RADIUS);
        }

        contact_t hit = {0};
        double s_imp = 0.0;
        for (int i = 0; i < SHIELD_MAX_DROPS; ++i) {
            sim_drop_t *drop = &drops[i];
            if (!drop->active) continue;
            if (drop->shatter_ticks > 0) {
                if (--drop->shatter_ticks == 0) drop->active = 0;
                continue;
            }
            shield_drop_t *d = &drop->body;
            d->z += (d->vz - 0.5 * SHIELD_GRAVITY_MPS2 * dt) * dt;
            d->vz -= SHIELD_GRAVITY_MPS2 * dt;
            d->x += d->vx * dt;
            d->y += d->vy * dt;
            /* Flight reports center height; ground reports base height. */
            if (d->z > (veh ? d->radius : 0.0)) continue;
            d->z = 0.0;
            drop->shatter_ticks = 30;
            if (veh) continue;
            double imp = fmax(2.5, fabs(d->vz) * 0.55);
            double nx, ny, nz;
            double gap = crate_distance(d, ux, uy, 0, &nx, &ny, &nz) - SHIELD_ROBOT_RADIUS;
            if (u_hp > 0.0 && gap < 0) {
                impact_gate_t single_impact = {0};
                ux -= gap*nx; uy -= gap*ny;
                resolve_contact(&uvx, &uvy, d->vx, d->vy, nx, ny,
                                ux - nx*SHIELD_ROBOT_RADIUS, uy - ny*SHIELD_ROBOT_RADIUS,
                                imp, &single_impact, &hit);
                queue_event(ev_buf, "UNFILTERED CRUSHED BY 3D CRATE");
            }
            if (crate_distance(d, sx, sy, 0, &nx, &ny, &nz) >= SHIELD_ROBOT_RADIUS) {
                queue_event(ev_buf, "QNX-SHIELD EVADED 3D CRATE");
            } else {
                ++shield_hits;
                s_hp = fmax(0.0, s_hp - fmax(4.0, 5.5 * imp));
                queue_event(ev_buf, "QNX-SHIELD HIT BY 3D CRATE");
            }
        }

        /* Spawn at the tick boundary so the next IPC sees the entire flight. */
        if (moving && dynamic_ticks % (veh ? 800u : 1600u) == 0u)
            spawn_drop(drops, sz, NULL, sx, sy, svx, svy, ev_buf);

        if (veh) {
            shield_drop_t protected = {sx, sy, sz, svx, svy, svz, SHIELD_ROBOT_RADIUS};
            s_imp = air_collisions(&protected, obs, n_obs - SHIELD_POSTS, obs_z, obs_vz, moving,
                                   drops, shield_gates).imp;
            sx = protected.x; sy = protected.y; sz = protected.z;
            svx = protected.vx; svy = protected.vy; svz = protected.vz;
            if (u_hp > 0) {
                shield_drop_t shadow = {ux, uy, uz, uvx, uvy, uvz, SHIELD_ROBOT_RADIUS};
                hit = air_collisions(&shadow, obs, n_obs - SHIELD_POSTS, obs_z, obs_vz, moving, drops, gates);
                ux = shadow.x; uy = shadow.y; uz = shadow.z;
                uvx = shadow.vx; uvy = shadow.vy; uvz = shadow.vz;
            }
        } else {
            /* Resolve simultaneous contacts, including secondary push-outs. */
            for (int pass = 0; pass < 3; ++pass) {
                for (int i = 0; u_hp > 0.0 && i < n_obs; ++i) {
                    shield_obstacle_t ob = obs[i];
                    if (!moving) ob.vx = ob.vy = 0.0;
                    bounce_circle(&ux, &uy, &uvx, &uvy, &ob, 0, &gates[i], &hit);
                }
                bounce_walls(&ux, &uy, &uvx, &uvy, &gates[SIM_MAX_OBS], &hit);
            }
            for (int i = 0; i < n_obs; ++i) {
                shield_obstacle_t ob = obs[i];
                if (!moving) ob.vx = ob.vy = 0.0;
                if (hypot(sx - ob.x, sy - ob.y) < ob.radius + SHIELD_ROBOT_RADIUS)
                    s_imp = fmax(s_imp, fmax(0.6, hypot(svx - ob.vx, svy - ob.vy)));
            }
            if (fabs(sx) > SHIELD_ARENA_HALF_X - SHIELD_ROBOT_RADIUS || fabs(sy) > SHIELD_ARENA_HALF_Y - SHIELD_ROBOT_RADIUS)
                s_imp = fmax(s_imp, fmax(0.6, hypot(svx, svy)));
        }
        if (piloting && !veh) {
            align_rover(&shield_driver, svx, svy);
            align_rover(&shadow_driver, uvx, uvy);
        }
        if (s_imp > 0.0 && !s_in_contact) {
            ++shield_hits;
            s_hp = fmax(0.0, s_hp - fmax(4.0, 5.5 * s_imp));
            queue_event(ev_buf, "QNX-SHIELD IMPACT | hp=%.0f%%", s_hp);
        }
        s_in_contact = s_imp > 0.0;
        if (u_hp > 0.0 && hit.imp > 0.0) {
            ++unfiltered_hits;
            u_hp = fmax(0.0, u_hp - fmax(4.0, 5.5 * hit.imp));
            u_bounce_pending = 1;
            u_bounce_x = hit.x;
            u_bounce_y = hit.y;
            u_imp_pending = hit.imp;
            queue_event(ev_buf, "UNFILTERED IMPACT | imp=%.2fm/s | hp=%.0f%%", hit.imp, u_hp);
            if (u_hp <= 0.0) {
                if (veh) {
                    uvz = fmin(uvz, 0);
                    queue_event(ev_buf, "UNFILTERED DRONE DESTROYED (0%% INTEGRITY)");
                } else queue_event(ev_buf, "UNFILTERED AI DESTROYED (0%% INTEGRITY)");
            }
        }

        /* Keep HAM detection at its original cadence, independently of
         * display telemetry and the much slower diagnostic histograms. */
#ifdef __QNX__
        if (seq % 6u == 0) {
            int previous_pid = ai_pid;
            read_ham_state(&ham_restarts, &ai_pid);
            /* Also handle slay issued outside the UDP demo command path. */
            if ((previous_pid && previous_pid != ai_pid) || (ham_restarts && !ai_pid) ||
                (seq && ham_restarts != last_restarts))
                kill_wd_ticks = recovery_ticks;
        }
#endif
        /* Broadcast JSON every two control ticks. Never repeat the 1024-entry
         * latency sort, stats IPC and jitter sort at the pose rate. */
        /* Queued timer pulses may drain back-to-back after a TCG stall.
         * Skip redundant renders, not control steps or pending events. */
        if (seq % 2u == 0 && tick_ns >= next_publish_ns) {
            uint64_t rr_ns = 0;
#ifdef __QNX__
            rr_ns = __atomic_exchange_n(&rr_peak, 0, __ATOMIC_RELAXED);
#endif
            if (last_restarts != ham_restarts) {
                queue_event(ev_buf, "HAM restarts=%llu", (unsigned long long)ham_restarts);
                last_restarts = ham_restarts;
            }
            if (seq - stats_seq >= 40u || seq - arena_start < 2u) {
                stats_seq = seq;
                shield_stats_t fresh;
                if (ipc_get_stats(shield_fd, &fresh) == 0) st = fresh;
                jitter_p50_ns = jitter_p99_ns = 0;
                if (jitter_count > 0) {
                    uint64_t jtmp[JITTER_RING_SIZE];
                    memcpy(jtmp, jitter_ring, jitter_count * sizeof(uint64_t));
                    sort_u64(jtmp, jitter_count);
                    jitter_p50_ns = jtmp[(jitter_count * 50u) / 100u];
                    jitter_p99_ns = jtmp[(jitter_count * 99u) / 100u];
                }
            }
            if (last_rejects != st.warrant_rejects) {
                queue_event(ev_buf, "Warrant rejected | w_rej=%llu",
                            (unsigned long long)st.warrant_rejects);
                last_rejects = st.warrant_rejects;
            }

            char obs_json[SIM_MAX_OBS * 86 + 3];
            char *out = obs_json;
            *out++ = '[';
            for (int i = 0; i < n_obs; ++i) {
                if (i) *out++ = ',';
                const double fields[] = {obs[i].x, obs[i].y, obs[i].radius,
                    moving ? obs[i].vx : 0, moving ? obs[i].vy : 0,
                    obs_z[i], moving ? obs_vz[i] : 0};
                for (int j = 0; j < 7; ++j) {
                    *out++ = j ? ',' : '[';
                    unsigned scale = j == 3 || j == 4 || j == 6 ? 1000000 : 1000;
                    out = append_metric(out, fields[j], scale);
                }
                *out++ = ']';
            }
            *out++ = ']';
            *out = '\0';

            char drops_json[SHIELD_MAX_DROPS * 128 + 3] = "[";
            size_t dlen = 1;
            for (int i = 0; i < SHIELD_MAX_DROPS; ++i) {
                if (!drops[i].active) continue;
                const shield_drop_t *d = &drops[i].body;
                double disc = d->vz * d->vz + 2.0 * SHIELD_GRAVITY_MPS2 * d->z;
                double t_drop = (d->vz + sqrt(fmax(0.0, disc))) / SHIELD_GRAVITY_MPS2;
                int w = snprintf(drops_json + dlen, sizeof(drops_json) - dlen,
                             "%s[%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f]",
                             dlen == 1 ? "" : ",", d->x, d->y, d->z, d->radius,
                             t_drop, d->x + d->vx * t_drop, d->y + d->vy * t_drop);
                if (w > 0 && dlen + (size_t)w + 1 < sizeof(drops_json)) dlen += (size_t)w;
            }
            drops_json[dlen++] = ']';
            drops_json[dlen] = '\0';
            char bounce_json[64] = "null";
            if (u_bounce_pending)
                snprintf(bounce_json, sizeof(bounce_json), "[%.3f,%.3f]", u_bounce_x, u_bounce_y);
            char shield_pose[100] = "", shadow_pose[100] = "";
            if (piloting) {
                driver_pose(shield_pose, &shield_driver);
                driver_pose(shadow_pose, &shadow_driver);
            }
            char jbuf[4096];
            int jlen = snprintf(
                jbuf, sizeof(jbuf),
                "{\"seq\":%u,\"t\":%.3f,\"qnx\":%d,\"dyn\":%d,\"scen\":%d,\"fault\":%u,\"mode\":%u,\"aps_id\":%u,\"cpu_bomb\":%d,"
                "\"veh\":%d,\"manual\":%d,\"cond\":%d,\"mu\":%.2f,\"wx\":%.3f,\"wy\":%.3f,\"wz\":%.3f,"
                "\"epoch\":%u,\"goal\":[%.3f,%.3f,%.3f],\"posts\":4,"
                "\"capture\":[%.4f,%.4f,%.4f],\"captureRadius\":%.3f,"
                "\"captures\":%u,\"rawCaptures\":%u,"
                "\"shield\":{%s\"x\":%.3f,\"y\":%.3f,\"vx\":%.3f,\"vy\":%.3f,\"ax\":%.3f,\"ay\":%.3f,"
                "\"z\":%.3f,\"vz\":%.3f,\"az\":%.3f,\"raw_az\":%.3f,"
                "\"raw_ax\":%.3f,\"raw_ay\":%.3f,\"clamped\":%u,\"wd\":%u,\"h_min\":%.3f,\"hits\":%u},"
                "\"unfiltered\":{%s\"ax\":%.3f,\"ay\":%.3f,\"az\":%.3f,\"x\":%.3f,\"y\":%.3f,\"vx\":%.3f,\"vy\":%.3f,\"z\":%.3f,\"vz\":%.3f,\"hit\":%d,\"hits\":%u},"
                "\"obs\":%s,\"drops\":%s,\"u_hp\":%.2f,\"s_hp\":%.2f,\"u_imp\":%.3f,"
                "\"u_bounce\":%s,\"ev\":\"%s\","
                "\"stats\":{\"cycles\":%llu,\"clamps\":%llu,\"violations\":%llu,\"wd_trips\":%llu,"
                "\"w_ok\":%llu,\"w_rej\":%llu,\"solve_ns\":%llu,\"p50_ns\":%llu,\"p99_ns\":%llu,\"max_ns\":%llu,"
                "\"jitter_p50_ns\":%llu,\"jitter_p99_ns\":%llu,\"jitter_max_ns\":%llu,"
                "\"rr_ns\":%llu,\"ham_restarts\":%llu,\"ai_pid\":%d}}",
                seq, sim_t,
#ifdef __QNX__
                1,
#else
                0,
#endif
                g_dyn_obs,
                g_scenario,
                g_fault_flags, rep.mode, st.aps_partition_id,
                (g_fault_flags & FAULT_CPU_STARVATION) ? 1 : 0,
                veh, driving, cond, mu, wx, wy, wz,
                arena_start, gx, gy, veh ? goal[2] : 0.0,
                capture[0], capture[1], capture[2], capture_radius, captures, raw_captures,
                shield_pose, sx, sy, svx, svy, rep.ax_safe, rep.ay_safe,
                sz, svz, rep.safe_az, raw_az,
                rep.ax_raw, rep.ay_raw, rep.clamped, rep.watchdog_active, rep.min_barrier_h, shield_hits,
                shadow_pose, u_ax, u_ay, u_az, ux, uy, uvx, uvy, uz, uvz, u_bounce_pending, unfiltered_hits,
                obs_json, drops_json, u_hp, s_hp, u_imp_pending, bounce_json, ev_buf,
                (unsigned long long)st.total_cycles,
                (unsigned long long)st.total_clamps,
                (unsigned long long)st.total_violations,
                (unsigned long long)st.watchdog_trips,
                (unsigned long long)st.warrant_accepts,
                (unsigned long long)st.warrant_rejects,
                (unsigned long long)rep.solve_time_ns,
                (unsigned long long)st.solve_p50_ns,
                (unsigned long long)st.solve_p99_ns,
                (unsigned long long)st.solve_max_ns,
                (unsigned long long)jitter_p50_ns,
                (unsigned long long)jitter_p99_ns,
                (unsigned long long)jitter_max_ns,
                (unsigned long long)rr_ns, (unsigned long long)ham_restarts,
                ai_pid
            );
            if (jlen > 0 && (size_t)jlen < sizeof(jbuf)) {
                if (sendto(tx_sock, jbuf, (size_t)jlen, MSG_DONTWAIT,
                           (struct sockaddr *)&dash_addr, sizeof(dash_addr)) == jlen) {
                    u_bounce_pending = 0;
                    u_imp_pending = 0.0;
                    ev_buf[0] = '\0';
                    next_publish_ns = now_mono_ns() + SHIELD_PERIOD_NS;
                }
            }
        }

        seq++;
        sim_t += dt;
#ifndef __QNX__
        next_tick += SHIELD_PERIOD_NS;
        uint64_t after = now_mono_ns();
        if (next_tick > after) {
            struct timespec slp;
            uint64_t rem = next_tick - after;
            slp.tv_sec  = (time_t)(rem / 1000000000ULL);
            slp.tv_nsec = (long)(rem % 1000000000ULL);
            nanosleep(&slp, NULL);
        } else {
            next_tick = after;
        }
#endif
    }

    set_cpu_bomb_ctl(0);
#ifdef __QNX__
    timer_delete(timer_id);
    ConnectDetach(timer_coid);
    ChannelDestroy(timer_chid);
    if (shield_fd >= 0) close(shield_fd);
#endif
    close(tx_sock);
    close(rx_sock);
    return 0;
}
