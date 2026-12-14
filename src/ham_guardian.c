/*
 * ham_guardian.c — QNX 8.0 High-Availability Process Guardian (HAM / QNX Native Watchdog)
 *
 * Supervises `ai_planner_untrusted` on QNX 8.0:
 *   - Uses native <ha/ham.h> (ham_attach + CONDDEATH + ham_action_restart) when available
 *   - Otherwise runs as a dedicated QNX 8.0 Guardian process (spawnl + waitpid + slog2)
 *     detecting `slay -9 ai_planner_untrusted` in < 1 ms and auto-restarting it while
 *     /dev/cbf_shield's Dead-Man Watchdog holds the robot in a zero-energy safe state.
 */
#define _DEFAULT_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __QNX__
#include <sched.h>
#include <sys/slog2.h>
#if defined(__has_include) && __has_include(<ha/ham.h>)
#include <ha/ham.h>
#define SHIELD_HAVE_HAM 1
#endif

#define HAM_STATE_TMP  "/tmp/qnx_shield_ham.state.tmp"
#define HAM_STATE_PATH "/tmp/qnx_shield_ham.state"

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static void publish_ham_state(unsigned long restarts, pid_t ai_pid) {
    FILE *fp = fopen(HAM_STATE_TMP, "w");
    if (!fp) return;
    fprintf(fp, "restarts=%lu pid=%d\n", restarts, (int)ai_pid);
    fclose(fp);
    (void)rename(HAM_STATE_TMP, HAM_STATE_PATH);
}

int main(int argc, char **argv) {
    const char *planner_bin = (argc > 1) ? argv[1] : "/tmp/qnx_shield/ai_planner_untrusted";

    slog2_buffer_set_config_t scfg;
    slog2_buffer_t sbuf = NULL;
    memset(&scfg, 0, sizeof(scfg));
    scfg.buffer_set_name = "qnx_shield_ham";
    scfg.num_buffers     = 1;
    scfg.verbosity_level = SLOG2_INFO;
    scfg.buffer_config[0].buffer_name = "ham_events";
    scfg.buffer_config[0].num_pages   = 2;
    slog2_register(&scfg, &sbuf, 0);

#ifdef SHIELD_HAVE_HAM
    const char *planner_cmd = (argc > 2) ? argv[2] : planner_bin;
    if (ham_connect(0) == 0) {
        ham_entity_t *ehdl = ham_attach("ai_planner_untrusted", ND_LOCAL_NODE, -1, planner_bin, 0);
        if (ehdl) {
            ham_condition_t *chdl = ham_condition(ehdl, CONDDEATH, "ai_planner_death", HREARMAFTERRESTART);
            if (chdl && ham_action_restart(chdl, "restart_ai_planner", planner_cmd, HREARMAFTERRESTART)) {
                if (sbuf) slog2f(sbuf, 0x300, SLOG2_INFO, "HAM armed for %s", planner_bin);
                printf("[ham_guardian] QNX 8.0 HAM armed -> auto-restart on CONDDEATH\n");
                ham_disconnect(0);
                return 0;
            }
        }
        ham_disconnect(0);
    }
#endif

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    unsigned long restarts = 0;
    printf("[ham_guardian] QNX 8.0 Guardian ONLINE -> supervising %s\n", planner_bin);
    fflush(stdout);
    if (sbuf) slog2f(sbuf, 0x300, SLOG2_INFO, "Guardian supervising %s", planner_bin);

    while (!g_stop) {
        pid_t pid = fork();
        if (pid == 0) {
            /* Force untrusted AI planner to low RT priority 10r (< /dev/cbf_shield 50r) */
            struct sched_param sp;
            memset(&sp, 0, sizeof(sp));
            sp.sched_priority = 10;
            (void)sched_setscheduler(0, SCHED_RR, &sp);
            execl(planner_bin, planner_bin, (char *)NULL);
            perror("execl ai_planner_untrusted");
            _exit(127);
        } else if (pid > 0) {
            publish_ham_state(restarts, pid);
            if (sbuf) {
                slog2f(sbuf, 0x301, SLOG2_INFO,
                       "ai_planner_untrusted spawned PID=%d (restarts=%lu, prio=10r)", (int)pid, restarts);
            }
            printf("[ham_guardian] ai_planner_untrusted running PID=%d (restarts=%lu, prio=10r)\n",
                   (int)pid, restarts);
            fflush(stdout);
            int status = 0;
            while (!g_stop && waitpid(pid, &status, 0) < 0) {
                continue;
            }
            if (g_stop) {
                kill(pid, SIGTERM);
                break;
            }
            restarts++;
            publish_ham_state(restarts, 0);
            if (sbuf) {
                slog2f(sbuf, 0x302, SLOG2_WARNING,
                       "FAULT DETECTED: ai_planner_untrusted PID=%d died (status=0x%x) -> AUTO-RESTART #%lu",
                       (int)pid, status, restarts);
            }
            printf("[ham_guardian] FAULT DETECTED: PID=%d died (status=0x%x) -> AUTO-RESTART #%lu\n",
                   (int)pid, status, restarts);
            fflush(stdout);
            usleep(200000); /* 200 ms restart backoff so Dead-Man Watchdog braking is visible */
        } else {
            perror("fork");
            break;
        }
    }
    return 0;
}

#else
int main(void) {
    printf("[ham_guardian] Host-sim stub (compile with qcc on QNX 8.0 for live Guardian/HAM)\n");
    return 0;
}
#endif
