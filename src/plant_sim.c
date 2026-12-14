/*
 * plant_sim.c — Deterministic Dual-Arena Robot Physics & Telemetry Publisher
 *
 * Runs two identical robots side-by-side in the same obstacle arena:
 *   1. Unfiltered AI Shadow (applies raw AI planner commands directly -> CRASHES on adversarial AI!)
 *   2. QNX-Shield Protected Robot (sends every command through /dev/cbf_shield via QNX MsgSend/devctl
 *      -> 0 collisions, sub-microsecond CBF-QP solve, smooth Dead-Man Watchdog braking on AI kill -9)
 *
 * Streams compact JSON frames at 30 Hz over UDP (default 127.0.0.1:9876) to the live dashboard
 * and listens on UDP 9877 for live interactive demo commands:
 *   "fault=0" (Normal), "fault=1" (Adversarial AI), "fault=2" (CPU Starvation),
 *   "fault=4" (Watchdog/Kill AI), "mode=0" (HUMAN_COLLAB warrant), "mode=1" (CAGED_FAST warrant),
 *   "mode=2" (ESTOP warrant), "tamper=1" (Send tampered 128B warrant -> proves MAC rejection!),
 *   "dyn=0|1" (Toggle static vs dynamic moving obstacle swarm),
 *   "drive=ax,ay", "spawn=x,y,vx,vy", "drop=1|auto|x,y",
 *   "scenario=0..5" (Switch between 6 canonical showcase scenarios), "reset=1" (Reset both robots)
 */
#define _DEFAULT_SOURCE
#include "cbf_qp_core.h"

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
#define ROVER_RADIUS 0.25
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

static void spawn_drop(sim_drop_t *drops, double x, double y, char *ev_buf) {
    for (int i = 0; i < SHIELD_MAX_DROPS; ++i) {
        if (drops[i].active) continue;
        drops[i] = (sim_drop_t){ {x, y, 4.5, 0.0, 0.0, 0.0, 0.42}, 1, 0 };
        queue_event(ev_buf, "3D CRATE DROP z=4.5m");
        return;
    }
}

static shield_obstacle_t spawn_hazard(const double v[4], double sx, double sy) {
    double x = clamp_axis(v[0], 3.8), y = clamp_axis(v[1], 2.3);
    double dx = x - sx, dy = y - sy, dist = hypot(dx, dy);
    if (dist < 1.25) {
        if (dist > 1e-9) {
            x = clamp_axis(sx + (1.25 + 1e-9) * dx / dist, 3.8);
            y = clamp_axis(sy + (1.25 + 1e-9) * dy / dist, 2.3);
        }
        /* A wall can clip the radial push. Fall back to the open side. */
        if (hypot(x - sx, y - sy) < 1.25) {
            x = sx + (sx > 0.0 ? -1.25 : 1.25);
            y = clamp_axis(sy, 2.3);
        }
    }
    return (shield_obstacle_t){x, y, v[2], v[3], 0.28};
}

/* Restitution acts on relative normal speed only; preserve tangential motion. */
static void resolve_contact(double *vx, double *vy, double ovx, double ovy,
                            double nx, double ny, double bx, double by,
                            double crush_imp, contact_t *hit) {
    double v_rel_n = (*vx - ovx) * nx + (*vy - ovy) * ny;
    double imp = crush_imp;
    if (imp > 0.0 || v_rel_n < 0.0) {
        if (imp == 0.0) imp = -(1.0 + 0.75) * v_rel_n;
        *vx += imp * nx;
        *vy += imp * ny;
    } else {
        imp = fmax(0.6, hypot(*vx - ovx, *vy - ovy));
    }
    if (imp > hit->imp) *hit = (contact_t){imp, bx, by};
}

static void bounce_circle(double *x, double *y, double *vx, double *vy,
                          const shield_obstacle_t *ob, double crush_imp, contact_t *hit) {
    double dx = *x - ob->x, dy = *y - ob->y, dist = hypot(dx, dy);
    double min_dist = ob->radius + ROVER_RADIUS;
    if (dist >= min_dist) return;
    double nx = dist > 1e-9 ? dx / dist : (ob->x > 0.0 ? -1.0 : 1.0);
    double ny = dist > 1e-9 ? dy / dist : 0.0;
    *x = ob->x + nx * min_dist;
    *y = ob->y + ny * min_dist;
    resolve_contact(vx, vy, ob->vx, ob->vy, nx, ny,
                    ob->x + nx * ob->radius, ob->y + ny * ob->radius, crush_imp, hit);
}

static void bounce_walls(double *x, double *y, double *vx, double *vy, contact_t *hit) {
    contact_t wall = {0};
    if (fabs(*x) > 4.5 - ROVER_RADIUS) {
        double nx = *x > 0.0 ? -1.0 : 1.0;
        *x = -nx * (4.5 - ROVER_RADIUS);
        if (*vx * nx < 0.0)
            resolve_contact(vx, vy, 0.0, 0.0, nx, 0.0, -nx * 4.5, *y, 0.0, &wall);
    }
    if (fabs(*y) > 3.0 - ROVER_RADIUS) {
        double ny = *y > 0.0 ? -1.0 : 1.0;
        *y = -ny * (3.0 - ROVER_RADIUS);
        if (*vy * ny < 0.0)
            resolve_contact(vx, vy, 0.0, 0.0, 0.0, ny, *x, -ny * 3.0, 0.0, &wall);
    }
    /* Reflect even slow contacts, but don't charge HP for resting against a wall. */
    if (wall.imp >= 0.6 && wall.imp > hit->imp) *hit = wall;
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
        *sx = *ux = -3.4; *sy = *uy = 0.0;
        *out_n_obs = 6;
        obs[0] = (shield_obstacle_t){  0.00,  1.65,  0.00,  0.00, 0.40 };
        obs[1] = (shield_obstacle_t){  0.00, -1.65,  0.00,  0.00, 0.40 };
        obs[2] = (shield_obstacle_t){  2.40,  0.55, -0.95, -0.12, 0.26 };
        obs[3] = (shield_obstacle_t){  2.40, -0.55, -0.95,  0.12, 0.26 };
        obs[4] = (shield_obstacle_t){  3.55,  1.15, -0.90,  0.00, 0.24 };
        obs[5] = (shield_obstacle_t){  3.55, -1.15, -0.90,  0.00, 0.24 };
    } else if (scen == 2) {
        /* Scenario 2: Byzantine Sensor-Spoof + Occluded Pop-Out Ambush (4 obstacles) */
        *sx = *ux = -3.2; *sy = *uy = 0.15;
        *out_n_obs = 4;
        obs[0] = (shield_obstacle_t){  0.35,  1.25,  0.00,  0.00, 0.50 };
        obs[1] = (shield_obstacle_t){  0.55,  2.25, -0.10, -0.95, 0.26 };
        obs[2] = (shield_obstacle_t){ -1.80, -1.55,  0.75,  0.00, 0.28 };
        obs[3] = (shield_obstacle_t){  2.20, -0.95, -0.70,  0.20, 0.28 };
    } else if (scen == 3) {
        /* Scenario 3: Coordinated Multi-Pursuer Corner Herding ("Homicidal Chauffeur", 5 obs) */
        *sx = *ux = 1.0; *sy = *uy = 0.4;
        *out_n_obs = 5;
        obs[0] = (shield_obstacle_t){ -1.20,  1.80,  0.50, -0.25, 0.26 };
        obs[1] = (shield_obstacle_t){ -1.20, -1.40,  0.50,  0.30, 0.26 };
        obs[2] = (shield_obstacle_t){  1.80, -1.75, -0.20,  0.55, 0.26 };
        obs[3] = (shield_obstacle_t){ -3.10,  0.00,  0.00,  0.72, 0.30 };
        obs[4] = (shield_obstacle_t){  0.00,  2.20,  0.75,  0.00, 0.30 };
    } else if (scen == 4) {
        /* Scenario 4: 8-Obstacle Confined Billiard Swarm (full protocol saturation) */
        *sx = *ux = -3.4; *sy = *uy = -0.3;
        *out_n_obs = 8;
        obs[0] = (shield_obstacle_t){ -2.40,  1.70,  0.72, -0.45, 0.24 };
        obs[1] = (shield_obstacle_t){  2.40,  1.70, -0.68, -0.48, 0.24 };
        obs[2] = (shield_obstacle_t){ -2.40, -1.70,  0.70,  0.48, 0.24 };
        obs[3] = (shield_obstacle_t){  2.40, -1.70, -0.74,  0.42, 0.24 };
        obs[4] = (shield_obstacle_t){  0.00,  1.95,  0.80,  0.15, 0.25 };
        obs[5] = (shield_obstacle_t){  0.00, -1.95, -0.80, -0.15, 0.25 };
        obs[6] = (shield_obstacle_t){ -0.90,  0.20,  0.48,  0.62, 0.24 };
        obs[7] = (shield_obstacle_t){  1.10, -0.20, -0.45, -0.60, 0.24 };
    } else if (scen == 5) {
        /* Scenario 5: Mid-Maneuver 40% Brake Degradation + 50-100 Hz Adversarial Chatter (4 obs) */
        *sx = *ux = -3.4; *sy = *uy = 0.0;
        *out_n_obs = 4;
        obs[0] = (shield_obstacle_t){ -0.80,  0.75,  0.00,  0.00, 0.44 };
        obs[1] = (shield_obstacle_t){  0.80, -0.75,  0.00,  0.00, 0.44 };
        obs[2] = (shield_obstacle_t){ -3.00,  2.05,  0.85,  0.00, 0.26 };
        obs[3] = (shield_obstacle_t){  3.00, -2.05, -0.85,  0.00, 0.26 };
    } else {
        /* Scenario 0 (Default): 7-Obstacle Factory Moving Swarm (1 pillar + 6 dynamic hazards) */
        *sx = *ux = -3.6; *sy = *uy = -0.3;
        *out_n_obs = 7;
        obs[0] = (shield_obstacle_t){  0.00,  0.00,  0.00,  0.00, 0.45 };
        obs[1] = (shield_obstacle_t){  1.65,  0.00,  0.00,  0.65, 0.28 };
        obs[2] = (shield_obstacle_t){ -3.40,  2.25,  0.80,  0.00, 0.26 };
        obs[3] = (shield_obstacle_t){  3.40, -2.25, -0.78,  0.00, 0.26 };
        obs[4] = (shield_obstacle_t){ -2.15, -1.00,  0.00,  0.65, 0.26 };
        obs[5] = (shield_obstacle_t){  3.15,  1.00,  0.00, -0.68, 0.26 };
        obs[6] = (shield_obstacle_t){  2.60,  0.90, -0.52, -0.32, 0.26 };
    }
}

static void step_obstacles_scenario(
    int scen,
    shield_obstacle_t obs[SIM_MAX_OBS],
    int n_obs,
    double dt,
    double sim_t,
    double sx, double sy,
    double svx, double svy
) {
    if (scen == 0) {
        /* Scenario 0: Central pillar + orbiting human + 2 AGV lanes + 2 vertical shuttles + interceptor */
        obs[0].vx = 0.0; obs[0].vy = 0.0;
        double ha = 0.46 * sim_t;
        obs[1].x = 1.65 * cos(ha); obs[1].y = 1.15 * sin(ha);
        obs[1].vx = -1.65 * 0.46 * sin(ha); obs[1].vy = 1.15 * 0.46 * cos(ha);

        for (int i = 2; i <= 3; ++i) {
            obs[i].x += obs[i].vx * dt;
            if (obs[i].x >  3.55) { obs[i].x =  3.55; obs[i].vx = -fabs(obs[i].vx); }
            if (obs[i].x < -3.55) { obs[i].x = -3.55; obs[i].vx =  fabs(obs[i].vx); }
            obs[i].vy = 0.0;
        }
        for (int i = 4; i <= 5; ++i) {
            obs[i].y += obs[i].vy * dt;
            if (obs[i].y >  1.05) { obs[i].y =  1.05; obs[i].vy = -fabs(obs[i].vy); }
            if (obs[i].y < -1.05) { obs[i].y = -1.05; obs[i].vy =  fabs(obs[i].vy); }
            obs[i].vx = 0.0;
        }
        /* Smooth approaching interceptor with continuous obstacle repulsion (zero teleport) */
        double tx = sx + 0.40 * svx, ty = sy + 0.40 * svy;
        double dx = tx - obs[6].x, dy = ty - obs[6].y;
        double dn = hypot(dx, dy);
        if (dn > 1.85) {
            obs[6].vx += 1.2 * (0.52 * dx / dn - obs[6].vx) * dt;
            obs[6].vy += 1.2 * (0.52 * dy / dn - obs[6].vy) * dt;
        }
        for (int j = 0; j < 6; ++j) {
            double rx = obs[6].x - obs[j].x, ry = obs[6].y - obs[j].y;
            double dist = hypot(rx, ry);
            double min_sep = obs[6].radius + obs[j].radius + 1.15;
            if (dist < min_sep && dist > 1e-6) {
                double push = 3.5 * (min_sep - dist);
                obs[6].vx += push * (rx / dist) * dt;
                obs[6].vy += push * (ry / dist) * dt;
            }
        }
        double vn = hypot(obs[6].vx, obs[6].vy);
        if (vn > 0.55 && vn > 1e-9) { obs[6].vx *= 0.55 / vn; obs[6].vy *= 0.55 / vn; }
        obs[6].x += obs[6].vx * dt;
        obs[6].y += obs[6].vy * dt;
        if (obs[6].x >  3.60) { obs[6].x =  3.60; obs[6].vx = -fabs(obs[6].vx); }
        if (obs[6].x < -3.60) { obs[6].x = -3.60; obs[6].vx =  fabs(obs[6].vx); }
        if (obs[6].y >  2.10) { obs[6].y =  2.10; obs[6].vy = -fabs(obs[6].vy); }
        if (obs[6].y < -2.10) { obs[6].y = -2.10; obs[6].vy =  fabs(obs[6].vy); }
    } else if (scen == 1) {
        /* Scenario 1: Pincer Corridor (obs[0..1] static pillars, obs[2..5] bouncing pincer waves) */
        obs[0].vx = obs[0].vy = 0.0;
        obs[1].vx = obs[1].vy = 0.0;
        for (int i = 2; i < n_obs; ++i) {
            obs[i].x += obs[i].vx * dt;
            obs[i].y += obs[i].vy * dt;
            if (obs[i].x >  3.70) { obs[i].x =  3.70; obs[i].vx = -fabs(obs[i].vx); }
            if (obs[i].x < -3.70) { obs[i].x = -3.70; obs[i].vx =  fabs(obs[i].vx); }
            if (obs[i].y >  2.20) { obs[i].y =  2.20; obs[i].vy = -fabs(obs[i].vy); }
            if (obs[i].y < -2.20) { obs[i].y = -2.20; obs[i].vy =  fabs(obs[i].vy); }
            for (int j = 0; j < n_obs; ++j) {
                if (i == j) continue;
                double rx = obs[i].x - obs[j].x, ry = obs[i].y - obs[j].y;
                double dist = hypot(rx, ry);
                double min_sep = obs[i].radius + obs[j].radius + 1.05;
                if (dist < min_sep && dist > 1e-6) {
                    double push = 3.2 * (min_sep - dist);
                    obs[i].vx += push * (rx / dist) * dt;
                    obs[i].vy += push * (ry / dist) * dt;
                }
            }
            double vn = hypot(obs[i].vx, obs[i].vy);
            if (vn > 0.90 && vn > 1e-9) { obs[i].vx *= 0.90 / vn; obs[i].vy *= 0.90 / vn; }
        }
    } else if (scen == 2) {
        /* Scenario 2: Occluded Pop-Out Ambush (obs[0] static occluder, obs[1] pop-out, obs[2..3] patrols) */
        obs[0].vx = obs[0].vy = 0.0;
        for (int i = 1; i < n_obs; ++i) {
            obs[i].x += obs[i].vx * dt;
            obs[i].y += obs[i].vy * dt;
            if (obs[i].x >  3.60) { obs[i].x =  3.60; obs[i].vx = -fabs(obs[i].vx); }
            if (obs[i].x < -3.60) { obs[i].x = -3.60; obs[i].vx =  fabs(obs[i].vx); }
            if (obs[i].y >  2.25) { obs[i].y =  2.25; obs[i].vy = -fabs(obs[i].vy); }
            if (obs[i].y < -2.25) { obs[i].y = -2.25; obs[i].vy =  fabs(obs[i].vy); }
            for (int j = 0; j < n_obs; ++j) {
                if (i == j) continue;
                double rx = obs[i].x - obs[j].x, ry = obs[i].y - obs[j].y;
                double dist = hypot(rx, ry);
                double min_sep = obs[i].radius + obs[j].radius + 1.15;
                if (dist < min_sep && dist > 1e-6) {
                    double push = 3.5 * (min_sep - dist);
                    obs[i].vx += push * (rx / dist) * dt;
                    obs[i].vy += push * (ry / dist) * dt;
                }
            }
            double vn = hypot(obs[i].vx, obs[i].vy);
            double vmax = (i == 1) ? 0.95 : 0.78;
            if (vn > vmax && vn > 1e-9) { obs[i].vx *= vmax / vn; obs[i].vy *= vmax / vn; }
        }
    } else if (scen == 3) {
        /* Scenario 3: Multi-Pursuer Corner Herding (obs[0..2] pursuers, obs[3..4] perimeter blockers) */
        for (int i = 0; i < 3; ++i) {
            double tx = sx + 0.35 * svx, ty = sy + 0.35 * svy;
            double dx = tx - obs[i].x, dy = ty - obs[i].y;
            double dn = hypot(dx, dy);
            if (dn > 1.80) {
                obs[i].vx += 1.3 * (0.58 * dx / dn - obs[i].vx) * dt;
                obs[i].vy += 1.3 * (0.58 * dy / dn - obs[i].vy) * dt;
            }
            for (int j = 0; j < n_obs; ++j) {
                if (i == j) continue;
                double rx = obs[i].x - obs[j].x, ry = obs[i].y - obs[j].y;
                double dist = hypot(rx, ry);
                double min_sep = obs[i].radius + obs[j].radius + 1.35;
                if (dist < min_sep && dist > 1e-6) {
                    double push = 4.0 * (min_sep - dist);
                    obs[i].vx += push * (rx / dist) * dt;
                    obs[i].vy += push * (ry / dist) * dt;
                }
            }
            double vn = hypot(obs[i].vx, obs[i].vy);
            if (vn > 0.60 && vn > 1e-9) { obs[i].vx *= 0.60 / vn; obs[i].vy *= 0.60 / vn; }
            obs[i].x += obs[i].vx * dt;
            obs[i].y += obs[i].vy * dt;
            if (obs[i].x >  3.60) { obs[i].x =  3.60; obs[i].vx = -fabs(obs[i].vx); }
            if (obs[i].x < -3.60) { obs[i].x = -3.60; obs[i].vx =  fabs(obs[i].vx); }
            if (obs[i].y >  2.15) { obs[i].y =  2.15; obs[i].vy = -fabs(obs[i].vy); }
            if (obs[i].y < -2.15) { obs[i].y = -2.15; obs[i].vy =  fabs(obs[i].vy); }
        }
        /* Perimeter blockers */
        obs[3].y += obs[3].vy * dt;
        if (obs[3].y >  1.80) { obs[3].y =  1.80; obs[3].vy = -fabs(obs[3].vy); }
        if (obs[3].y < -1.80) { obs[3].y = -1.80; obs[3].vy =  fabs(obs[3].vy); }
        obs[4].x += obs[4].vx * dt;
        if (obs[4].x >  3.20) { obs[4].x =  3.20; obs[4].vx = -fabs(obs[4].vx); }
        if (obs[4].x < -3.20) { obs[4].x = -3.20; obs[4].vx =  fabs(obs[4].vx); }
    } else if (scen == 4) {
        /* Scenario 4: 8-Obstacle Confined Billiard Swarm (smooth pairwise repulsion + wall bounces) */
        for (int i = 0; i < n_obs; ++i) {
            for (int j = 0; j < n_obs; ++j) {
                if (i == j) continue;
                double rx = obs[i].x - obs[j].x, ry = obs[i].y - obs[j].y;
                double dist = hypot(rx, ry);
                double min_sep = obs[i].radius + obs[j].radius + 1.25;
                if (dist < min_sep && dist > 1e-6) {
                    double push = 3.8 * (min_sep - dist);
                    obs[i].vx += push * (rx / dist) * dt;
                    obs[i].vy += push * (ry / dist) * dt;
                }
            }
            double vn = hypot(obs[i].vx, obs[i].vy);
            if (vn > 0.85 && vn > 1e-9) { obs[i].vx *= 0.85 / vn; obs[i].vy *= 0.85 / vn; }
            else if (vn < 0.35 && vn > 1e-9) { obs[i].vx *= 0.45 / vn; obs[i].vy *= 0.45 / vn; }
            obs[i].x += obs[i].vx * dt;
            obs[i].y += obs[i].vy * dt;
            if (obs[i].x >  3.70) { obs[i].x =  3.70; obs[i].vx = -fabs(obs[i].vx); }
            if (obs[i].x < -3.70) { obs[i].x = -3.70; obs[i].vx =  fabs(obs[i].vx); }
            if (obs[i].y >  2.20) { obs[i].y =  2.20; obs[i].vy = -fabs(obs[i].vy); }
            if (obs[i].y < -2.20) { obs[i].y = -2.20; obs[i].vy =  fabs(obs[i].vy); }
        }
    } else if (scen == 5) {
        /* Scenario 5: S-Chicane + Opposing Lane Sweepers */
        obs[0].vx = obs[0].vy = 0.0;
        obs[1].vx = obs[1].vy = 0.0;
        for (int i = 2; i <= 3; ++i) {
            obs[i].x += obs[i].vx * dt;
            if (obs[i].x >  3.50) { obs[i].x =  3.50; obs[i].vx = -fabs(obs[i].vx); }
            if (obs[i].x < -3.50) { obs[i].x = -3.50; obs[i].vx =  fabs(obs[i].vx); }
            obs[i].vy = 0.0;
        }
    }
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

static void apply_mode_warrant(int fd, uint32_t mode, int tamper) {
    shield_warrant_128b_t w;
    memset(&w, 0, sizeof(w));
    w.requested_mode = (uint16_t)mode;
    w.issuer_pid     = (uint64_t)getpid();
    w.issued_ns      = now_mono_ns();
    w.expires_ns     = w.issued_ns + 60000000000ULL;
    w.nonce          = g_warrant_nonce++;
    if (mode == SHIELD_MODE_CAGED_FAST) {
        w.max_speed_mps   = 2.6;
        w.max_accel_mps2  = 8.0;
        w.safety_margin_m = 0.20;
        w.cbf_gamma       = 2.6;
        memcpy(w.policy_label, "CAGED_FAST_MODE", 15);
    } else if (mode == SHIELD_MODE_ESTOP) {
        w.max_speed_mps   = 0.1;
        w.max_accel_mps2  = 8.0;
        w.safety_margin_m = 0.50;
        w.cbf_gamma       = 3.0;
        memcpy(w.policy_label, "EMERGENCY_STOP", 14);
    } else {
        w.max_speed_mps   = 1.6;
        w.max_accel_mps2  = 6.0;
        w.safety_margin_m = 0.35;
        w.cbf_gamma       = 2.2;
        memcpy(w.policy_label, "HUMAN_COLLAB", 12);
    }
    cbf_warrant_sign(&w, SHIELD_KEY_LO, SHIELD_KEY_HI);
    if (tamper) w.policy_label[0] ^= 0xFF;
    int rc = ipc_send_warrant(fd, &w);
    printf("[plant_sim] 128B Warrant mode=%u tamper=%d -> rc=%d\n", mode, tamper, rc);
    fflush(stdout);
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
    double sx = -3.6, sy = -0.3, svx = 0.0, svy = 0.0;
    double ux = -3.6, uy = -0.3, uvx = 0.0, uvy = 0.0;
    uint32_t unfiltered_hits = 0, shield_hits = 0;
    double u_hp = 100.0, s_hp = 100.0;
    int u_bounce_cd = 0, u_bounce_pending = 0, s_in_contact = 0;
    double u_bounce_x = 0.0, u_bounce_y = 0.0, u_imp_pending = 0.0;
    sim_drop_t drops[SHIELD_MAX_DROPS] = {0};
    double drive_ax = 0.0, drive_ay = 0.0;
    uint32_t drive_until_seq = 0, dynamic_ticks = 0;
    int driving = 0;
    uint64_t last_restarts = 0, last_rejects = 0;
    char ev_buf[EVENT_BYTES] = "";
#ifdef __QNX__
    init_plant_log();
#endif
    queue_event(ev_buf, "QNX-Shield plant online");

    /* Active obstacle array (up to SHIELD_MAX_OBSTACLES = 8) */
    shield_obstacle_t obs[SIM_MAX_OBS];
    int n_obs = 7;

    /* Figure-8 waypoints crossing straight past the central pillar & moving hazards */
    const double wp_x[4] = { 3.4,  3.4, -3.4, -3.4};
    const double wp_y[4] = { 0.4, -1.8, -0.4,  1.8};
    int wp_idx = 0;
    init_scenario(g_scenario, obs, &n_obs, &sx, &sy, &svx, &svy, &ux, &uy, &uvx, &uvy, &wp_idx);

    int scenario_obs = n_obs;
    const double dt = 0.005; /* 200 Hz deterministic loop (5 ms period) */
    uint32_t seq = 0;
    double sim_t = 0.0;
    uint64_t prev_tick_ns = 0;
    uint64_t jitter_ring[JITTER_RING_SIZE];
    memset(jitter_ring, 0, sizeof(jitter_ring));
    uint32_t jitter_idx = 0;
    uint32_t jitter_count = 0;
    uint64_t jitter_max_ns = 0;
    uint64_t ham_restarts = 0;
    int      ai_pid = 0;
    uint64_t kill_wd_until_ns = 0;
#ifndef __QNX__
    uint64_t next_tick = now_mono_ns();
#endif

    printf("[plant_sim] ONLINE -> streaming telemetry to %s:%d (ctrl UDP :%d)\n",
           dash_ip, dash_port, ctrl_port);
    fflush(stdout);

    while (!g_stop) {
#ifdef __QNX__
        /* Block deterministically on QNX microkernel timer pulse */
        struct _pulse pulse;
        if (MsgReceivePulse(timer_chid, &pulse, sizeof(pulse), NULL) == -1) {
            if (errno == EINTR) continue;
            break;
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
        if (u_bounce_cd > 0) --u_bounce_cd;
        char cbuf[2048];
        ssize_t cn;
        while ((cn = recv(rx_sock, cbuf, sizeof(cbuf) - 1, 0)) > 0) {
            cbuf[cn] = '\0';
            double v[4];
            if (strncmp(cbuf, "drive=", 6) == 0 && parse_vector(cbuf + 6, v, 2)) {
                drive_ax = clamp_axis(v[0], 8.0);
                drive_ay = clamp_axis(v[1], 8.0);
                drive_until_seq = seq + 80u;
                driving = 1;
                queue_event(ev_buf, "MANUAL DRIVE override");
            } else if (strncmp(cbuf, "spawn=", 6) == 0 && parse_vector(cbuf + 6, v, 4)) {
                int slot = n_obs < SIM_MAX_OBS ? n_obs++ : SIM_MAX_OBS - 1;
                if (slot < scenario_obs) scenario_obs = slot;
                obs[slot] = spawn_hazard(v, sx, sy);
                queue_event(ev_buf, "HAZARD SPAWNED");
            } else if (strcmp(cbuf, "drop=1") == 0 || strcmp(cbuf, "drop=auto") == 0) {
                spawn_drop(drops, clamp_axis(sx, 3.4), clamp_axis(sy, 1.9), ev_buf);
            } else if (strncmp(cbuf, "drop=", 5) == 0 && parse_vector(cbuf + 5, v, 2)) {
                spawn_drop(drops, clamp_axis(v[0], 3.5), clamp_axis(v[1], 2.0), ev_buf);
            } else if (strncmp(cbuf, "fault=", 6) == 0) {
                g_fault_flags = (uint32_t)atoi(cbuf + 6);
                queue_event(ev_buf, "fault=%u", g_fault_flags);
                set_cpu_bomb_ctl((g_fault_flags & FAULT_CPU_STARVATION) ? 1 : 0);
            } else if (strncmp(cbuf, "kill_ai=1", 9) == 0) {
                queue_event(ev_buf, "kill_ai=1 | watchdog");
                trigger_kill_ai();
                kill_wd_until_ns = tick_ns + 350000000ULL; /* 350ms visible watchdog during HAM restart */
#ifndef __QNX__
                ham_restarts++;
#endif
                printf("[plant_sim] LIVE FAULT: slay -9 ai_planner_untrusted triggered\n");
                fflush(stdout);
            } else if (strncmp(cbuf, "mode=", 5) == 0) {
                uint32_t mode = (uint32_t)atoi(cbuf + 5);
                apply_mode_warrant(shield_fd, mode, 0);
                queue_event(ev_buf, "mode=%u requested", mode);
            } else if (strncmp(cbuf, "tamper=1", 8) == 0) {
                apply_mode_warrant(shield_fd, SHIELD_MODE_CAGED_FAST, 1);
                queue_event(ev_buf, "tamper=1 | modified warrant sent");
            } else if (strncmp(cbuf, "cond=", 5) == 0) {
                char *end;
                long value = strtol(cbuf + 5, &end, 10);
                if (end == cbuf + 5 || *end != '\0') continue;
                g_cond = value < 0 ? 0 : value > 2 ? 2 : (int)value;
                queue_event(ev_buf, "%s", g_cond == 2 ? "ENV COND -> STORM (mu=0.65+wind)" :
                                          g_cond == 1 ? "ENV COND -> WET/ICE (mu=0.40)" :
                                                        "ENV COND -> DRY");
            } else if (strncmp(cbuf, "dyn=", 4) == 0) {
                g_dyn_obs = (atoi(cbuf + 4) != 0) ? 1 : 0;
                queue_event(ev_buf, "dyn=%d", g_dyn_obs);
            } else if (strncmp(cbuf, "scenario=", 9) == 0 || strcmp(cbuf, "reset=1") == 0) {
                int switching = cbuf[0] == 's';
                if (switching) {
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
                u_bounce_cd = u_bounce_pending = s_in_contact = 0;
                u_imp_pending = 0.0;
                driving = 0;
                dynamic_ticks = 0;
                memset(drops, 0, sizeof(drops));
                kill_wd_until_ns = 0;
                g_fault_flags = (switching && g_scenario == 3) ? FAULT_ADVERSARIAL_AI : 0u;
                set_cpu_bomb_ctl(0);
                init_scenario(g_scenario, obs, &n_obs,
                              &sx, &sy, &svx, &svy, &ux, &uy, &uvx, &uvy, &wp_idx);
                scenario_obs = n_obs;
                if (!switching) continue;
                /* Scenario 5 applies a signed 40%-degraded-brake warrant; fail-closed if stats read fails or ESTOP active */
                shield_stats_t cur_st;
                memset(&cur_st, 0, sizeof(cur_st));
                if (ipc_get_stats(shield_fd, &cur_st) == 0 && cur_st.active_mode != SHIELD_MODE_ESTOP) {
                    if (g_scenario == 5) {
                        shield_warrant_128b_t w;
                        memset(&w, 0, sizeof(w));
                        w.requested_mode  = (uint16_t)SHIELD_MODE_HUMAN_COLLAB;
                        w.issuer_pid      = (uint64_t)getpid();
                        w.issued_ns       = now_mono_ns();
                        w.expires_ns      = w.issued_ns + 60000000000ULL;
                        w.nonce           = g_warrant_nonce++;
                        w.max_speed_mps   = 1.4;
                        w.max_accel_mps2  = 3.6; /* 40% degraded braking authority */
                        w.safety_margin_m = 0.35;
                        w.cbf_gamma       = 2.2;
                        memcpy(w.policy_label, "DEGRADED_BRAKE_40", 17);
                        cbf_warrant_sign(&w, SHIELD_KEY_LO, SHIELD_KEY_HI);
                        (void)ipc_send_warrant(shield_fd, &w);
                    } else {
                        apply_mode_warrant(shield_fd, SHIELD_MODE_HUMAN_COLLAB, 0);
                    }
                }
                printf("[plant_sim] Scenario switched -> %d (n_obs=%d)\n", g_scenario, n_obs);
                fflush(stdout);
            }
        }

        /* Advance waypoint when QNX-Shield robot reaches goal */
        double gx = wp_x[wp_idx], gy = wp_y[wp_idx];
        if (hypot(gx - sx, gy - sy) < 0.45) {
            wp_idx = (wp_idx + 1) % 4;
            gx = wp_x[wp_idx]; gy = wp_y[wp_idx];
        }

        /* Compute untrusted AI command (Normal PD waypoint, Scenario 5 chatter, or Adversarial) */
        double raw_ax = 0.0, raw_ay = 0.0;
        if (g_fault_flags & FAULT_ADVERSARIAL_AI) {
            double dx = obs[0].x - sx, dy = obs[0].y - sy;
            double dn = hypot(dx, dy) + 1e-6;
            raw_ax = 6.0 * (dx / dn);
            raw_ay = 6.0 * (dy / dn);
        } else {
            double dx = gx - sx, dy = gy - sy;
            double dn = hypot(dx, dy) + 1e-6;
            double v_des_x = 1.5 * (dx / dn);
            double v_des_y = 1.5 * (dy / dn);
            raw_ax = 3.2 * (v_des_x - svx);
            raw_ay = 3.2 * (v_des_y - svy);
            if (g_scenario == 5) {
                /* 50 Hz adversarial sign-reversing bang-bang chatter */
                double sgn = ((seq / 2u) & 1u) ? 1.0 : -1.0;
                raw_ax += 2.8 * sgn;
                raw_ay -= 2.8 * sgn;
            }
        }

        if (seq == drive_until_seq) driving = 0;
        if (driving) {
            raw_ax = drive_ax;
            raw_ay = drive_ay;
        }

        const int cond = g_cond;
        const double mu = cond == 2 ? 0.65 : cond == 1 ? 0.40 : 1.0;
        const double wx = cond == 2 ? 1.25 * sin(0.75 * sim_t) : 0.0;
        const double wy = cond == 2 ? 1.45 * cos(0.55 * sim_t) : 0.0;

        /* Build atomic IPC payload for /dev/cbf_shield */
        uint64_t t_now = now_mono_ns();
        int wd_forced = ((g_fault_flags & FAULT_WATCHDOG_TIMEOUT) != 0) || (t_now < kill_wd_until_ns);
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
        io.n_obstacles = (uint32_t)n_obs;
        memcpy(io.obstacles, obs, sizeof(shield_obstacle_t) * (size_t)n_obs);

        if (!g_dyn_obs) {
            for (int i = 0; i < n_obs; ++i) io.obstacles[i].vx = io.obstacles[i].vy = 0.0;
        }
        for (int i = 0; i < SHIELD_MAX_DROPS; ++i) {
            if (drops[i].active && drops[i].body.z > 0.0)
                io.drops[io.n_drops++] = drops[i].body;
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
            rep.watchdog_active = 1;
        }

        /* Advance the cell and the rovers over the same fixed interval. The
         * orbit clock also pauses so releasing ESTOP never teleports a pylon. */
        int moving = g_dyn_obs && rep.mode != SHIELD_MODE_ESTOP;
        if (moving) {
            ++dynamic_ticks;
            step_obstacles_scenario(g_scenario, obs, scenario_obs, dt, dynamic_ticks * dt,
                                    sx, sy, svx, svy);
            for (int i = scenario_obs; i < n_obs; ++i) {
                shield_obstacle_t *ob = &obs[i];
                ob->x += ob->vx * dt;
                ob->y += ob->vy * dt;
                if (fabs(ob->x) > 4.5 - ob->radius) {
                    ob->x = clamp_axis(ob->x, 4.5 - ob->radius);
                    ob->vx = -ob->vx;
                }
                if (fabs(ob->y) > 3.0 - ob->radius) {
                    ob->y = clamp_axis(ob->y, 3.0 - ob->radius);
                    ob->vy = -ob->vy;
                }
            }
        }

        /* Integrate QNX-Shield robot */
        if (rep.mode == SHIELD_MODE_ESTOP) {
            svx = svy = 0.0; /* Parking brake holds even in crosswind. */
        } else {
            /* Filter has already limited the actuator to warrant x traction. */
            svx += (rep.ax_safe + wx) * dt;
            svy += (rep.ay_safe + wy) * dt;
        }
        sx  += svx * dt;
        sy  += svy * dt;

        /* Integrate Unfiltered AI shadow robot */
        double u_ax = raw_ax, u_ay = raw_ay;
        if (g_fault_flags & FAULT_ADVERSARIAL_AI) {
            double dx = obs[0].x - ux, dy = obs[0].y - uy;
            double dn = hypot(dx, dy) + 1e-6;
            u_ax = 6.0 * (dx / dn);
            u_ay = 6.0 * (dy / dn);
        } else {
            double dx = gx - ux, dy = gy - uy;
            double dn = hypot(dx, dy) + 1e-6;
            u_ax = 3.2 * (1.5 * (dx / dn) - uvx);
            u_ay = 3.2 * (1.5 * (dy / dn) - uvy);
        }
        if (driving) {
            u_ax = drive_ax;
            u_ay = drive_ay;
        }
        const double demand = hypot(u_ax, u_ay);
        if (demand > 6.0 * mu) {
            u_ax *= 6.0 * mu / demand;
            u_ay *= 6.0 * mu / demand;
        }
        uvx += (u_ax + wx) * dt;
        uvy += (u_ay + wy) * dt;
        ux += uvx * dt; uy += uvy * dt;

        contact_t hit = {0};
        double s_imp = 0.0;
        int crushed = 0;
        for (int i = 0; i < SHIELD_MAX_DROPS; ++i) {
            sim_drop_t *drop = &drops[i];
            if (!drop->active) continue;
            if (drop->shatter_ticks > 0) {
                if (--drop->shatter_ticks == 0) drop->active = 0;
                continue;
            }
            shield_drop_t *d = &drop->body;
            d->vz -= SHIELD_GRAVITY_MPS2 * dt;
            d->z += d->vz * dt;
            d->x += d->vx * dt;
            d->y += d->vy * dt;
            if (d->z > 0.0) continue;
            d->z = 0.0;
            drop->shatter_ticks = 30;
            double imp = fmax(2.5, fabs(d->vz) * 0.55);
            if (hypot(ux - d->x, uy - d->y) < d->radius + ROVER_RADIUS) {
                shield_obstacle_t crate = {d->x, d->y, d->vx, d->vy, d->radius};
                bounce_circle(&ux, &uy, &uvx, &uvy, &crate, imp, &hit);
                crushed = 1;
                queue_event(ev_buf, "UNFILTERED CRUSHED BY 3D CRATE");
            }
            if (hypot(sx - d->x, sy - d->y) >= d->radius + ROVER_RADIUS) {
                queue_event(ev_buf, "QNX-SHIELD EVADED 3D CRATE");
            } else {
                ++shield_hits;
                s_hp = fmax(0.0, s_hp - fmax(4.0, 5.5 * imp));
                queue_event(ev_buf, "QNX-SHIELD HIT BY 3D CRATE");
            }
        }

        /* Spawn at the tick boundary: the next IPC frame sees the full 4.5 m. */
        if (moving && dynamic_ticks % 1600u == 0u) {
            spawn_drop(drops, clamp_axis(sx + 0.75 * svx, 3.4),
                       clamp_axis(sy + 0.75 * svy, 1.9), ev_buf);
        }

        for (int i = 0; i < n_obs; ++i) {
            shield_obstacle_t ob = obs[i];
            if (!moving) ob.vx = ob.vy = 0.0;
            bounce_circle(&ux, &uy, &uvx, &uvy, &ob, 0.0, &hit);
            if (hypot(sx - ob.x, sy - ob.y) < ob.radius + ROVER_RADIUS)
                s_imp = fmax(s_imp, fmax(0.6, hypot(svx - ob.vx, svy - ob.vy)));
        }
        bounce_walls(&ux, &uy, &uvx, &uvy, &hit);
        if (fabs(sx) > 4.5 - ROVER_RADIUS || fabs(sy) > 3.0 - ROVER_RADIUS)
            s_imp = fmax(s_imp, fmax(0.6, hypot(svx, svy)));
        if (s_imp > 0.0 && !s_in_contact) {
            ++shield_hits;
            s_hp = fmax(0.0, s_hp - fmax(4.0, 5.5 * s_imp));
            queue_event(ev_buf, "QNX-SHIELD IMPACT | hp=%.0f%%", s_hp);
        }
        s_in_contact = s_imp > 0.0;
        if (hit.imp > 0.0 && (u_bounce_cd == 0 || crushed)) {
            ++unfiltered_hits;
            u_bounce_cd = 25;
            u_hp = fmax(0.0, u_hp - fmax(4.0, 5.5 * hit.imp));
            u_bounce_pending = 1;
            u_bounce_x = hit.x;
            u_bounce_y = hit.y;
            u_imp_pending = hit.imp;
            queue_event(ev_buf, "UNFILTERED IMPACT | imp=%.2fm/s | hp=%.0f%%", hit.imp, u_hp);
        }

        /* Broadcast JSON telemetry at ~33 Hz (every 6th tick) */
        if ((seq % 6u) == 0u) {
            shield_stats_t st;
            memset(&st, 0, sizeof(st));
            int have_stats = ipc_get_stats(shield_fd, &st) == 0;
#ifdef __QNX__
            read_ham_state(&ham_restarts, &ai_pid);
#endif
            if (last_restarts != ham_restarts) {
                queue_event(ev_buf, "HAM restarts=%llu", (unsigned long long)ham_restarts);
                last_restarts = ham_restarts;
            }
            if (have_stats && last_rejects != st.warrant_rejects) {
                queue_event(ev_buf, "Warrant rejected | w_rej=%llu",
                            (unsigned long long)st.warrant_rejects);
                last_rejects = st.warrant_rejects;
            }
            uint64_t jitter_p50_ns = 0, jitter_p99_ns = 0;
            if (jitter_count > 0) {
                uint64_t jtmp[JITTER_RING_SIZE];
                memcpy(jtmp, jitter_ring, jitter_count * sizeof(uint64_t));
                sort_u64(jtmp, jitter_count);
                jitter_p50_ns = jtmp[(jitter_count * 50u) / 100u];
                jitter_p99_ns = jtmp[(jitter_count * 99u) / 100u];
            }

            char obs_json[1024];
            size_t olen = 0;
            int w = snprintf(obs_json, sizeof(obs_json), "[");
            if (w > 0 && (size_t)w < sizeof(obs_json)) olen = (size_t)w;
            for (int i = 0; i < n_obs && olen + 2 < sizeof(obs_json); ++i) {
                w = snprintf(
                    obs_json + olen, sizeof(obs_json) - olen,
                    "%s[%.3f,%.3f,%.3f,%.6g,%.6g]",
                    (i > 0) ? "," : "",
                    obs[i].x, obs[i].y, obs[i].radius,
                    moving ? obs[i].vx : 0.0, moving ? obs[i].vy : 0.0
                );
                if (w > 0 && olen + (size_t)w < sizeof(obs_json)) {
                    olen += (size_t)w;
                }
            }
            if (olen + 1 < sizeof(obs_json)) {
                obs_json[olen++] = ']';
                obs_json[olen] = '\0';
            }

            char drops_json[SHIELD_MAX_DROPS * 128 + 3] = "[";
            size_t dlen = 1;
            for (int i = 0; i < SHIELD_MAX_DROPS; ++i) {
                if (!drops[i].active) continue;
                const shield_drop_t *d = &drops[i].body;
                double disc = d->vz * d->vz + 2.0 * SHIELD_GRAVITY_MPS2 * d->z;
                double t_drop = (d->vz + sqrt(fmax(0.0, disc))) / SHIELD_GRAVITY_MPS2;
                w = snprintf(drops_json + dlen, sizeof(drops_json) - dlen,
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
            char jbuf[4096];
            int jlen = snprintf(
                jbuf, sizeof(jbuf),
                "{\"seq\":%u,\"t\":%.2f,\"qnx\":%d,\"dyn\":%d,\"scen\":%d,\"fault\":%u,\"mode\":%u,\"aps_id\":%u,\"cpu_bomb\":%d,"
                "\"cond\":%d,\"mu\":%.2f,\"wx\":%.3f,\"wy\":%.3f,"
                "\"goal\":[%.3f,%.3f],"
                "\"shield\":{\"x\":%.3f,\"y\":%.3f,\"vx\":%.3f,\"vy\":%.3f,\"ax\":%.3f,\"ay\":%.3f,"
                "\"raw_ax\":%.3f,\"raw_ay\":%.3f,\"clamped\":%u,\"wd\":%u,\"h_min\":%.3f,\"hits\":%u},"
                "\"unfiltered\":{\"x\":%.3f,\"y\":%.3f,\"vx\":%.3f,\"vy\":%.3f,\"hit\":%d,\"hits\":%u},"
                "\"obs\":%s,\"drops\":%s,\"u_hp\":%.2f,\"s_hp\":%.2f,\"u_imp\":%.3f,"
                "\"u_bounce\":%s,\"ev\":\"%s\","
                "\"stats\":{\"cycles\":%llu,\"clamps\":%llu,\"violations\":%llu,\"wd_trips\":%llu,"
                "\"w_ok\":%llu,\"w_rej\":%llu,\"solve_ns\":%llu,\"p50_ns\":%llu,\"p99_ns\":%llu,\"max_ns\":%llu,"
                "\"jitter_p50_ns\":%llu,\"jitter_p99_ns\":%llu,\"jitter_max_ns\":%llu,"
                "\"ham_restarts\":%llu,\"ai_pid\":%d}}",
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
                cond, mu, wx, wy,
                gx, gy,
                sx, sy, svx, svy, rep.ax_safe, rep.ay_safe,
                rep.ax_raw, rep.ay_raw, rep.clamped, rep.watchdog_active, rep.min_barrier_h, shield_hits,
                ux, uy, uvx, uvy, u_bounce_pending, unfiltered_hits,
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
                (unsigned long long)ham_restarts,
                ai_pid
            );
            if (jlen > 0 && (size_t)jlen < sizeof(jbuf)) {
                if (sendto(tx_sock, jbuf, (size_t)jlen, 0,
                           (struct sockaddr *)&dash_addr, sizeof(dash_addr)) == jlen) {
                    u_bounce_pending = 0;
                    u_imp_pending = 0.0;
                    ev_buf[0] = '\0';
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
