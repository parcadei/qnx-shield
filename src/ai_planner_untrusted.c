/*
 * ai_planner_untrusted.c — Untrusted AI/VLA Planner (Sandboxed via PROCMGR + APS + HAM)
 *
 * Demonstrates QNX 8.0 mixed-criticality isolation:
 *   1. Immediately drops ALL privileged PROCMGR abilities via procmgr_ability() so a compromised
 *      AI/VLA process cannot alter APS budgets, touch hardware, or reboot the target.
 *   2. Runs inside the `ai_untrusted` Adaptive Partitioning (APS) partition.
 *   3. Supervised by QNX HAM (`ham_guardian`) so `kill -9` triggers automatic recovery.
 *   4. Optional `--cpu-bomb` flag launches 100%-CPU busy-spin threads inside `ai_untrusted`
 *      to prove QNX APS protects /dev/cbf_shield's sub-microsecond real-time loop!
 */
#define _DEFAULT_SOURCE
#include "shield_protocol.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <sys/procmgr.h>
#include <sys/slog2.h>
#endif

#define CPU_BOMB_CTL_PATH "/tmp/qnx_shield_cpu_bomb"
#define CPU_BOMB_THREADS  4

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_burn_active = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static void *cpu_burn_worker(void *arg) {
    (void)arg;
    volatile uint64_t x = 1;
    while (!g_stop && g_burn_active) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
    }
    return NULL;
}

static int read_cpu_bomb_ctl(void) {
    FILE *fp = fopen(CPU_BOMB_CTL_PATH, "r");
    if (!fp) return 0;
    int ch = fgetc(fp);
    fclose(fp);
    return (ch == '1') ? 1 : 0;
}

static void drop_all_privileges(void) {
#ifdef __QNX__
    /* Lock down untrusted AI planner: deny every root ability permanently */
    int rc = procmgr_ability(
        0,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL
    );
    printf("[ai_planner_untrusted] QNX PROCMGR lockdown rc=%d (zero root abilities)\n", rc);
#else
    printf("[ai_planner_untrusted] Host-sim sandbox active (compile with qcc for QNX procmgr_ability)\n");
#endif
}

int main(int argc, char **argv) {
    int cli_bomb = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--cpu-bomb") == 0) cli_bomb = 1;
    }
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

#ifdef __QNX__
    slog2_buffer_set_config_t scfg;
    slog2_buffer_t sbuf = NULL;
    memset(&scfg, 0, sizeof(scfg));
    scfg.buffer_set_name = "qnx_shield_ai";
    scfg.num_buffers     = 1;
    scfg.verbosity_level = SLOG2_INFO;
    scfg.buffer_config[0].buffer_name = "ai_events";
    scfg.buffer_config[0].num_pages   = 2;
    (void)slog2_register(&scfg, &sbuf, 0);
#endif

    drop_all_privileges();
    printf("[ai_planner_untrusted] PID=%d ONLINE (cli_bomb=%d)\n", (int)getpid(), cli_bomb);
    fflush(stdout);
#ifdef __QNX__
    if (sbuf) slog2f(sbuf, 0x400, SLOG2_INFO, "ai_planner_untrusted PID=%d ONLINE (PROCMGR locked)", (int)getpid());
#endif

    pthread_t th[CPU_BOMB_THREADS];
    int spawned = 0;

    while (!g_stop) {
        int want_burn = cli_bomb || read_cpu_bomb_ctl();
        if (want_burn && !spawned) {
            g_burn_active = 1;
            for (int i = 0; i < CPU_BOMB_THREADS; ++i) {
                if (pthread_create(&th[i], NULL, cpu_burn_worker, NULL) == 0) {
                    spawned++;
                }
            }
            printf("[ai_planner_untrusted] CPU STARVATION ATTACK STARTED (%d threads @ prio 10r)\n", spawned);
            fflush(stdout);
#ifdef __QNX__
            if (sbuf) slog2f(sbuf, 0x401, SLOG2_WARNING, "CPU STARVATION ATTACK STARTED (%d threads @ 10r)", spawned);
#endif
        } else if (!want_burn && spawned > 0) {
            g_burn_active = 0;
            for (int i = 0; i < spawned; ++i) {
                pthread_join(th[i], NULL);
            }
            spawned = 0;
            printf("[ai_planner_untrusted] CPU STARVATION ATTACK STOPPED\n");
            fflush(stdout);
#ifdef __QNX__
            if (sbuf) slog2f(sbuf, 0x402, SLOG2_INFO, "CPU STARVATION ATTACK STOPPED");
#endif
        }
        struct timespec ts = {0, 50000000L}; /* 50 ms poll for dynamic CPU-bomb toggle */
        nanosleep(&ts, NULL);
    }

    if (spawned > 0) {
        g_burn_active = 0;
        for (int i = 0; i < spawned; ++i) {
            pthread_join(th[i], NULL);
        }
    }
    return 0;
}
