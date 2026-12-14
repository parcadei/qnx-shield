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

#define SIM_MAX_OBS SHIELD_MAX_OBSTACLES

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
        obs[4] = (shield_obstacle_t){ -3.15, -1.00,  0.00,  0.65, 0.26 };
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
    double svx, double svy,
    int dyn_enabled
) {
    if (!dyn_enabled) {
        for (int i = 0; i < n_obs; ++i) {
            obs[i].vx = 0.0;
            obs[i].vy = 0.0;
        }
        return;
    }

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

    /* Active obstacle array (up to SHIELD_MAX_OBSTACLES = 8) */
    shield_obstacle_t obs[SIM_MAX_OBS];
    int n_obs = 7;

    /* Figure-8 waypoints crossing straight past the central pillar & moving hazards */
    const double wp_x[4] = { 3.4,  3.4, -3.4, -3.4};
    const double wp_y[4] = { 0.4, -1.8, -0.4,  1.8};
    int wp_idx = 0;
    init_scenario(g_scenario, obs, &n_obs, &sx, &sy, &svx, &svy, &ux, &uy, &uvx, &uvy, &wp_idx);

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
        char cbuf[128];
        ssize_t cn;
        while ((cn = recv(rx_sock, cbuf, sizeof(cbuf) - 1, 0)) > 0) {
            cbuf[cn] = '\0';
            if (strncmp(cbuf, "fault=", 6) == 0) {
                g_fault_flags = (uint32_t)atoi(cbuf + 6);
                set_cpu_bomb_ctl((g_fault_flags & FAULT_CPU_STARVATION) ? 1 : 0);
            } else if (strncmp(cbuf, "kill_ai=1", 9) == 0) {
                trigger_kill_ai();
                kill_wd_until_ns = tick_ns + 350000000ULL; /* 350ms visible watchdog during HAM restart */
#ifndef __QNX__
                ham_restarts++;
#endif
                printf("[plant_sim] LIVE FAULT: slay -9 ai_planner_untrusted triggered\n");
                fflush(stdout);
            } else if (strncmp(cbuf, "mode=", 5) == 0) {
                apply_mode_warrant(shield_fd, (uint32_t)atoi(cbuf + 5), 0);
            } else if (strncmp(cbuf, "tamper=1", 8) == 0) {
                apply_mode_warrant(shield_fd, SHIELD_MODE_CAGED_FAST, 1);
            } else if (strncmp(cbuf, "dyn=", 4) == 0) {
                g_dyn_obs = (atoi(cbuf + 4) != 0) ? 1 : 0;
                if (g_dyn_obs) {
                    int all_zero = 1;
                    for (int i = 0; i < n_obs; ++i) {
                        if (hypot(obs[i].vx, obs[i].vy) > 1e-3) { all_zero = 0; break; }
                    }
                    if (all_zero) {
                        init_scenario(g_scenario, obs, &n_obs,
                                      &sx, &sy, &svx, &svy, &ux, &uy, &uvx, &uvy, &wp_idx);
                    }
                }
                printf("[plant_sim] Dynamic moving obstacles -> %s\n", g_dyn_obs ? "ON" : "OFF (static)");
                fflush(stdout);
            } else if (strncmp(cbuf, "scenario=", 9) == 0) {
                int next_scen = atoi(cbuf + 9);
                if (next_scen < 0) next_scen = 0;
                if (next_scen > 5) next_scen = 5;
                g_scenario = next_scen;
                g_dyn_obs = 1;
                unfiltered_hits = shield_hits = 0;
                g_fault_flags = (g_scenario == 3) ? FAULT_ADVERSARIAL_AI : 0u;
                set_cpu_bomb_ctl(0);
                init_scenario(g_scenario, obs, &n_obs,
                              &sx, &sy, &svx, &svy, &ux, &uy, &uvx, &uvy, &wp_idx);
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
            } else if (strncmp(cbuf, "reset=1", 7) == 0) {
                unfiltered_hits = shield_hits = 0;
                g_fault_flags = 0;
                kill_wd_until_ns = 0;
                jitter_max_ns = 0;
                jitter_count = 0;
                jitter_idx = 0;
                init_scenario(g_scenario, obs, &n_obs,
                              &sx, &sy, &svx, &svy, &ux, &uy, &uvx, &uvy, &wp_idx);
                set_cpu_bomb_ctl(0);
            }
        }

        /* Update active scenario obstacles */
        step_obstacles_scenario(g_scenario, obs, n_obs, dt, sim_t, sx, sy, svx, svy, g_dyn_obs);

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

        /* Build atomic IPC payload for /dev/cbf_shield */
        uint64_t t_now = now_mono_ns();
        int wd_forced = ((g_fault_flags & FAULT_WATCHDOG_TIMEOUT) != 0) || (t_now < kill_wd_until_ns);
        shield_filter_io_t io;
        memset(&io, 0, sizeof(io));
        io.state = (shield_state_t){sx, sy, svx, svy, t_now, seq, 0};
        io.cmd   = (shield_cmd_req_t){
            raw_ax, raw_ay,
            wd_forced ? (t_now - 60000000ULL) : t_now,
            seq, g_fault_flags | (wd_forced ? FAULT_WATCHDOG_TIMEOUT : 0u)
        };
        io.n_obstacles = (uint32_t)n_obs;
        memcpy(io.obstacles, obs, sizeof(shield_obstacle_t) * (size_t)n_obs);

        shield_cmd_reply_t rep;
        memset(&rep, 0, sizeof(rep));
        if (ipc_filter(shield_fd, &io, &rep) != 0) {
            /* Fail-closed: if IPC fails, zero-energy emergency brake */
            rep.ax_safe = -6.0 * svx;
            rep.ay_safe = -6.0 * svy;
            rep.watchdog_active = 1;
        }

        /* Integrate QNX-Shield robot */
        svx += rep.ax_safe * dt;
        svy += rep.ay_safe * dt;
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
        uvx += u_ax * dt;
        uvy += u_ay * dt;
        /* Keep unfiltered robot inside arena box so it stays visible on screen */
        ux += uvx * dt; uy += uvy * dt;
        if (ux > 4.2)  { ux = 4.2;  uvx = -0.3 * uvx; }
        if (ux < -4.2) { ux = -4.2; uvx = -0.3 * uvx; }
        if (uy > 2.7)  { uy = 2.7;  uvy = -0.3 * uvy; }
        if (uy < -2.7) { uy = -2.7; uvy = -0.3 * uvy; }

        int u_colliding = 0, s_colliding = 0;
        for (int i = 0; i < n_obs; ++i) {
            if (hypot(ux - obs[i].x, uy - obs[i].y) < obs[i].radius + 0.25) u_colliding = 1;
            if (hypot(sx - obs[i].x, sy - obs[i].y) < obs[i].radius + 0.25) s_colliding = 1;
        }
        if (u_colliding) unfiltered_hits++;
        if (s_colliding) shield_hits++;

        /* Broadcast JSON telemetry at ~33 Hz (every 6th tick) */
        if ((seq % 6u) == 0u) {
            shield_stats_t st;
            memset(&st, 0, sizeof(st));
            (void)ipc_get_stats(shield_fd, &st);
#ifdef __QNX__
            read_ham_state(&ham_restarts, &ai_pid);
#endif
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
                    "%s[%.3f,%.3f,%.3f,%.3f,%.3f]",
                    (i > 0) ? "," : "",
                    obs[i].x, obs[i].y, obs[i].radius, obs[i].vx, obs[i].vy
                );
                if (w > 0 && olen + (size_t)w < sizeof(obs_json)) {
                    olen += (size_t)w;
                }
            }
            if (olen + 1 < sizeof(obs_json)) {
                obs_json[olen++] = ']';
                obs_json[olen] = '\0';
            }

            char jbuf[4096];
            int jlen = snprintf(
                jbuf, sizeof(jbuf),
                "{\"seq\":%u,\"t\":%.2f,\"qnx\":%d,\"dyn\":%d,\"scen\":%d,\"fault\":%u,\"mode\":%u,\"aps_id\":%u,\"cpu_bomb\":%d,"
                "\"goal\":[%.3f,%.3f],"
                "\"shield\":{\"x\":%.3f,\"y\":%.3f,\"vx\":%.3f,\"vy\":%.3f,\"ax\":%.3f,\"ay\":%.3f,"
                "\"raw_ax\":%.3f,\"raw_ay\":%.3f,\"clamped\":%u,\"wd\":%u,\"h_min\":%.3f,\"hits\":%u},"
                "\"unfiltered\":{\"x\":%.3f,\"y\":%.3f,\"vx\":%.3f,\"vy\":%.3f,\"hit\":%d,\"hits\":%u},"
                "\"obs\":%s,"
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
                gx, gy,
                sx, sy, svx, svy, rep.ax_safe, rep.ay_safe,
                rep.ax_raw, rep.ay_raw, rep.clamped, rep.watchdog_active, rep.min_barrier_h, shield_hits,
                ux, uy, uvx, uvy, u_colliding, unfiltered_hits,
                obs_json,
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
                (void)sendto(tx_sock, jbuf, (size_t)jlen, 0,
                             (struct sockaddr *)&dash_addr, sizeof(dash_addr));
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
