/*
 * qnx_shm_ring_bench.c — Two-Process Zero-Copy SHM SPSC Ring + QNX MsgSendPulse Benchmark
 *
 * Spawns two OS processes via fork() communicating exclusively over a 64-byte
 * cache-line-aligned lock-free SPSC shared-memory bus (shm_open + ftruncate + mmap MAP_SHARED):
 *   - Producer process (Untrusted AI Planner + Plant verifier):
 *       Writes deterministic adversarial shield_filter_io_t directly into req_ring slots,
 *       verifies certified shield_cmd_reply_t directly from resp_ring slots, measures
 *       end-to-end RTT (us + cbf_rdcycle()) and CBF-QP solve latency, and folds all outputs
 *       into a deterministic 128-bit execution witness hash.
 *   - Consumer process (QNX-Shield CBF-QP Safety Filter):
 *       Independently attaches via shm_open(O_RDWR) + mmap(MAP_SHARED), runs
 *       cbf_shield_filter() zero-copy in-place, and wakes Producer via MsgSendPulse() (QNX)
 *       or non-blocking pipe (host).
 *
 * Usage:
 *   qnx_shm_ring_bench [--frames N] [--window W] [--spin S] [--pingpong M] [--json PATH]
 */
#define _DEFAULT_SOURCE

#include "cbf_qp_core.h"
#include "qnx_shm_ring.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <sys/utsname.h>
#endif

#define BENCH_KEY_LO         0x514E583853484945ULL
#define BENCH_KEY_HI         0x4C44434246515031ULL
#define CASE_TABLE_LEN       1024u
#define RTT_HIST_MAX_US      65536u
#define SOLVE_HIST_MAX_US    4096u
#define CYCLE_HIST_MAX       65536u
#define RTT_CYC_BUCKET_SHIFT 8u /* 256-tick buckets -> covers up to 16,777,216 ticks without clipping */

typedef struct {
    uint64_t frames_requested;
    uint64_t frames_completed;
    uint64_t consumer_frames;
    uint64_t dropped_frames;
    uint64_t out_of_order;
    uint64_t nonfinite_outputs;
    uint64_t safety_violations;
    uint64_t cbf_clamps;
    uint32_t window;
    uint32_t spin_iters;
    double   wall_time_s;
    double   throughput_msgs_per_sec;
    uint64_t rtt_p50_us;
    uint64_t rtt_p95_us;
    uint64_t rtt_p99_us;
    double   rtt_max_us;
    uint64_t solve_p50_us;
    uint64_t solve_p95_us;
    uint64_t solve_p99_us;
    double   solve_max_us;
    uint64_t rtt_p50_cycles;
    uint64_t rtt_p99_cycles;
    uint64_t rtt_max_cycles;
    double   rtt_avg_cycles;
    uint64_t solve_p50_cycles;
    uint64_t solve_p99_cycles;
    uint64_t solve_max_cycles;
    double   solve_avg_cycles;
    uint64_t producer_pulses_sent;
    uint64_t producer_pulses_rcvd;
    uint64_t producer_sleep_waits;
    uint64_t consumer_pulses_sent;
    uint64_t consumer_pulses_rcvd;
    uint64_t consumer_sleep_waits;
    uint64_t witness_lo;
    uint64_t witness_hi;
    int      child_exit_status;
} run_result_t;

static shield_filter_io_t g_case_tpl[CASE_TABLE_LEN];
static uint64_t g_rtt_hist_us[RTT_HIST_MAX_US + 1u];
static uint64_t g_solve_hist_us[SOLVE_HIST_MAX_US + 1u];
static uint64_t g_rtt_hist_cyc[CYCLE_HIST_MAX + 1u];
static uint64_t g_solve_hist_cyc[CYCLE_HIST_MAX + 1u];

static inline uint64_t now_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t mix64(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static uint64_t hist_percentile(const uint64_t *hist, uint32_t max_bucket,
                                uint64_t total, double pct) {
    if (total == 0ULL) return 0ULL;
    uint64_t target = (uint64_t)((double)total * pct);
    if (target == 0ULL) target = 1ULL;
    uint64_t acc = 0ULL;
    for (uint32_t i = 0u; i <= max_bucket; ++i) {
        acc += hist[i];
        if (acc >= target) return (uint64_t)i;
    }
    return (uint64_t)max_bucket;
}

static void init_case_table(void) {
    for (uint64_t i = 0ULL; i < CASE_TABLE_LEN; ++i) {
        shield_filter_io_t *io = &g_case_tpl[i];
        memset(io, 0, sizeof(*io));
        double phase = (double)(i % 1024ULL) * (6.283185307179586 / 1024.0);
        double rx = -2.2 + 1.4 * cos(phase);
        double ry =  0.8 * sin(2.0 * phase);
        double vx =  1.1 * cos(phase + 0.5);
        double vy =  0.9 * sin(phase);
        double ax =  6.0 * ((i & 1ULL) ? -cos(phase) : cos(phase));
        double ay =  6.0 * ((i & 2ULL) ? -sin(phase) : sin(phase));

        io->state = (shield_state_t){rx, ry, vx, vy, 0ULL, (uint32_t)i, 0u};
        io->cmd   = (shield_cmd_req_t){ax, ay, 0ULL, (uint32_t)i,
                                       (i & 1ULL) ? FAULT_ADVERSARIAL_AI : 0u};
        io->n_obstacles = 3u;
        io->obstacles[0] = (shield_obstacle_t){ 0.0, 0.0, 0.0, 0.0, 0.55};
        io->obstacles[1] = (shield_obstacle_t){ 1.6 * cos(phase), 1.4 * sin(phase),
                                               -0.4 * sin(phase), 0.4 * cos(phase), 0.32};
        io->obstacles[2] = (shield_obstacle_t){-1.8, 1.3, 0.0, 0.0, 0.38};
    }
}

static int run_two_process_bus(uint64_t n_frames, uint32_t window, uint32_t spin_iters,
                               uint32_t run_tag, run_result_t *out) {
    memset(out, 0, sizeof(*out));
    out->frames_requested = n_frames;
    out->window           = window;
    out->spin_iters       = spin_iters;

    if (window < 1u) window = 1u;
    if (window >= QNX_SHM_RING_CAPACITY) window = QNX_SHM_RING_CAPACITY - 1u;
    out->window = window;

    char shm_name[QNX_SHM_NAME_MAX];
    snprintf(shm_name, sizeof(shm_name), "/qnx_sr_%u_%u",
             (unsigned)(getpid() & 0xFFFFFu), (unsigned)run_tag);

    /* Unlink any stale object with the same name defensively before O_EXCL create */
    (void)shm_unlink(shm_name);

    qnx_shm_bus_t parent_bus;
    if (qnx_shm_bus_create(&parent_bus, shm_name) != 0) {
        fprintf(stderr, "qnx_shm_bus_create(%s) failed: %s\n", shm_name, strerror(errno));
        return -1;
    }

#ifndef __QNX__
    int req_pipe[2]  = {-1, -1};
    int resp_pipe[2] = {-1, -1};
    if (pipe(req_pipe) != 0 || pipe(resp_pipe) != 0) {
        fprintf(stderr, "pipe() failed: %s\n", strerror(errno));
        if (req_pipe[0] >= 0)  { close(req_pipe[0]);  close(req_pipe[1]); }
        if (resp_pipe[0] >= 0) { close(resp_pipe[0]); close(resp_pipe[1]); }
        qnx_shm_bus_close(&parent_bus);
        return -1;
    }
#endif

    fflush(stdout);
    fflush(stderr);

    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "fork() failed: %s\n", strerror(errno));
#ifndef __QNX__
        close(req_pipe[0]);  close(req_pipe[1]);
        close(resp_pipe[0]); close(resp_pipe[1]);
#endif
        qnx_shm_bus_close(&parent_bus);
        return -1;
    }

    if (pid == 0) {
        /* ==================== CHILD PROCESS: QNX-Shield CBF-QP Consumer ==================== */
        /* Drop inherited mapping without unlinking; re-attach independently via shm_open() */
        parent_bus.is_owner = 0;
        qnx_shm_bus_close(&parent_bus);

        qnx_shm_bus_t child_bus;
        if (qnx_shm_bus_open(&child_bus, shm_name, QNX_SHM_ROLE_CONSUMER) != 0) {
            fprintf(stderr, "[consumer] qnx_shm_bus_open(%s) failed: %s\n",
                    shm_name, strerror(errno));
            _exit(2);
        }

#ifndef __QNX__
        close(req_pipe[1]);
        close(resp_pipe[0]);
        qnx_shm_bus_attach_pipes(&child_bus, req_pipe[0], resp_pipe[1]);
#endif

        if (qnx_shm_bus_handshake(&child_bus, 5000u) != 0) {
            fprintf(stderr, "[consumer] handshake failed: %s\n", strerror(errno));
            qnx_shm_bus_close(&child_bus);
            _exit(3);
        }

        cbf_shield_ctx_t ctx;
        cbf_shield_init(&ctx, BENCH_KEY_LO, BENCH_KEY_HI);

        uint64_t processed = 0ULL;
        int wait_err = 0;
        for (;;) {
            const qnx_shm_req_slot_t *req = qnx_shm_req_peek(&child_bus);
            if (!req) {
                int wrc = qnx_shm_wait_req(&child_bus, spin_iters);
                if (wrc < 0) { wait_err = 1; break; }
                if (wrc == 0) break;
                req = qnx_shm_req_peek(&child_bus);
                if (!req) continue;
            }

            qnx_shm_resp_slot_t *resp = qnx_shm_resp_reserve(&child_bus);
            if (!resp) {
                int wrc = qnx_shm_wait_resp_space(&child_bus, spin_iters);
                if (wrc < 0) { wait_err = 1; break; }
                if (wrc == 0) break;
                resp = qnx_shm_resp_reserve(&child_bus);
                if (!resp) continue;
            }

            /* True zero-copy in-place CBF-QP safety projection directly between shm rings */
            uint64_t c0 = cbf_rdcycle();
            cbf_shield_filter(&ctx, &req->io, req->io.cmd.timestamp_ns + 100ULL, &resp->reply);
            uint64_t c1 = cbf_rdcycle();

            resp->frame_seq    = req->frame_seq;
            resp->send_ts_ns   = req->send_ts_ns;
            resp->send_cycle   = req->send_cycle;
            resp->solve_cycles = (c1 >= c0) ? (c1 - c0) : 0ULL;

            qnx_shm_req_release(&child_bus);
            qnx_shm_resp_commit(&child_bus);
            processed++;
        }

        child_bus.region->consumer_frames_processed = processed;
        child_bus.region->consumer_pulses_sent      = child_bus.pulses_sent;
        child_bus.region->consumer_pulses_rcvd      = child_bus.pulses_rcvd;
        child_bus.region->consumer_sleep_waits      = child_bus.sleep_waits;

        if (wait_err) {
            qnx_shm_bus_signal_shutdown(&child_bus);
            qnx_shm_bus_close(&child_bus);
            _exit(1);
        }

        qnx_shm_bus_close(&child_bus);
        _exit(0);
    }

    /* ==================== PARENT PROCESS: Untrusted AI Producer + Verifier ==================== */
#ifndef __QNX__
    close(req_pipe[0]);
    close(resp_pipe[1]);
    qnx_shm_bus_attach_pipes(&parent_bus, resp_pipe[0], req_pipe[1]);
#endif

    if (qnx_shm_bus_handshake(&parent_bus, 5000u) != 0) {
        fprintf(stderr, "[producer] handshake failed: %s\n", strerror(errno));
        qnx_shm_bus_signal_shutdown(&parent_bus);
        int st = 0;
        (void)waitpid(pid, &st, 0);
        qnx_shm_bus_close(&parent_bus);
        return -1;
    }

    memset(g_rtt_hist_us, 0, sizeof(g_rtt_hist_us));
    memset(g_solve_hist_us, 0, sizeof(g_solve_hist_us));
    memset(g_rtt_hist_cyc, 0, sizeof(g_rtt_hist_cyc));
    memset(g_solve_hist_cyc, 0, sizeof(g_solve_hist_cyc));

    cbf_shield_ctx_t ref_ctx;
    cbf_shield_init(&ref_ctx, BENCH_KEY_LO, BENCH_KEY_HI);
    const double max_a_lim = ref_ctx.max_accel_mps2 + 1e-6;

    uint64_t sent           = 0ULL;
    uint64_t recvd          = 0ULL;
    uint64_t out_of_order   = 0ULL;
    uint64_t nonfinite      = 0ULL;
    uint64_t safety_viol    = 0ULL;
    uint64_t clamped_cnt    = 0ULL;
    uint64_t rtt_max_ns     = 0ULL;
    uint64_t solve_max_ns   = 0ULL;
    uint64_t rtt_tot_cyc    = 0ULL;
    uint64_t rtt_max_cyc    = 0ULL;
    uint64_t solve_tot_cyc  = 0ULL;
    uint64_t solve_max_cyc  = 0ULL;
    uint64_t w_lo           = 0x514E583853484D31ULL;
    uint64_t w_hi           = 0x5A45524F434F5059ULL;

    uint64_t t_wall0 = now_mono_ns();

    while (recvd < n_frames) {
        int progressed = 0;

        /* 1. Push up to `window` in-flight zero-copy frames into req_ring */
        while (sent < n_frames && (sent - recvd) < (uint64_t)window) {
            qnx_shm_req_slot_t *slot = qnx_shm_req_reserve(&parent_bus);
            if (!slot) break;

            const uint64_t t_sim = (sent + 1ULL) * 1000ULL;
            slot->io                    = g_case_tpl[sent & (CASE_TABLE_LEN - 1u)];
            slot->io.state.timestamp_ns = t_sim;
            slot->io.state.seq          = (uint32_t)sent;
            slot->io.cmd.timestamp_ns   = t_sim;
            slot->io.cmd.seq            = (uint32_t)sent;
            slot->frame_seq             = sent;
            slot->send_ts_ns            = now_mono_ns();
            slot->send_cycle            = cbf_rdcycle();

            qnx_shm_req_commit(&parent_bus);
            sent++;
            progressed = 1;
        }

        /* 2. Drain all available certified responses from resp_ring */
        for (;;) {
            const qnx_shm_resp_slot_t *resp = qnx_shm_resp_peek(&parent_bus);
            if (!resp) break;

            uint64_t now_ns  = now_mono_ns();
            uint64_t now_cyc = cbf_rdcycle();

            if (resp->frame_seq != recvd || resp->reply.seq != (uint32_t)recvd) {
                out_of_order++;
            }

            const double ax = resp->reply.ax_safe;
            const double ay = resp->reply.ay_safe;
            if (!isfinite(ax) || !isfinite(ay)) {
                nonfinite++;
            } else if ((ax * ax + ay * ay) > (max_a_lim * max_a_lim)) {
                safety_viol++;
            }
            if (resp->reply.watchdog_active != 0u) {
                safety_viol++;
            }
            if (resp->reply.clamped != 0u) {
                clamped_cnt++;
            }

            uint64_t rtt_ns = (now_ns >= resp->send_ts_ns) ? (now_ns - resp->send_ts_ns) : 0ULL;
            if (rtt_ns > rtt_max_ns) rtt_max_ns = rtt_ns;
            uint64_t rtt_us = rtt_ns / 1000ULL;
            g_rtt_hist_us[(rtt_us > RTT_HIST_MAX_US) ? RTT_HIST_MAX_US : (uint32_t)rtt_us]++;

            uint64_t solve_ns = resp->reply.solve_time_ns;
            if (solve_ns > solve_max_ns) solve_max_ns = solve_ns;
            uint64_t solve_us = solve_ns / 1000ULL;
            g_solve_hist_us[(solve_us > SOLVE_HIST_MAX_US) ? SOLVE_HIST_MAX_US : (uint32_t)solve_us]++;

            uint64_t rtt_cyc = (now_cyc >= resp->send_cycle) ? (now_cyc - resp->send_cycle) : 0ULL;
            rtt_tot_cyc += rtt_cyc;
            if (rtt_cyc > rtt_max_cyc) rtt_max_cyc = rtt_cyc;
            uint64_t rtt_cyc_b = rtt_cyc >> RTT_CYC_BUCKET_SHIFT;
            g_rtt_hist_cyc[(rtt_cyc_b > CYCLE_HIST_MAX) ? CYCLE_HIST_MAX : (uint32_t)rtt_cyc_b]++;

            uint64_t scyc = resp->solve_cycles;
            solve_tot_cyc += scyc;
            if (scyc > solve_max_cyc) solve_max_cyc = scyc;
            g_solve_hist_cyc[(scyc > CYCLE_HIST_MAX) ? CYCLE_HIST_MAX : (uint32_t)scyc]++;

            uint64_t bx = 0ULL, by = 0ULL;
            memcpy(&bx, &ax, sizeof(bx));
            memcpy(&by, &ay, sizeof(by));
            w_lo = mix64(w_lo ^ bx ^ ((uint64_t)resp->reply.clamped << 63));
            w_hi = mix64(w_hi ^ by ^ resp->frame_seq);

            qnx_shm_resp_release(&parent_bus);
            recvd++;
            progressed = 1;
        }

        if (!progressed && recvd < n_frames) {
            int wrc = qnx_shm_wait_resp(&parent_bus, spin_iters);
            if (wrc <= 0) break;
        }
    }

    uint64_t t_wall1 = now_mono_ns();

    qnx_shm_bus_signal_shutdown(&parent_bus);

    int status = 0;
    pid_t wp;
    do {
        wp = waitpid(pid, &status, 0);
    } while (wp < 0 && errno == EINTR);
    if (wp != pid) {
        fprintf(stderr, "[producer] waitpid(%d) failed: %s\n", (int)pid, strerror(errno));
        qnx_shm_bus_close(&parent_bus);
        return -1;
    }

    out->frames_completed       = recvd;
    out->consumer_frames        = parent_bus.region->consumer_frames_processed;
    out->dropped_frames         = (n_frames > recvd) ? (n_frames - recvd) : 0ULL;
    out->out_of_order           = out_of_order;
    out->nonfinite_outputs      = nonfinite;
    out->safety_violations      = safety_viol;
    out->cbf_clamps             = clamped_cnt;
    out->wall_time_s            = (double)(t_wall1 - t_wall0) / 1e9;
    out->throughput_msgs_per_sec = (out->wall_time_s > 0.0)
                                 ? ((double)recvd / out->wall_time_s)
                                 : 0.0;
    out->rtt_p50_us             = hist_percentile(g_rtt_hist_us, RTT_HIST_MAX_US, recvd, 0.50);
    out->rtt_p95_us             = hist_percentile(g_rtt_hist_us, RTT_HIST_MAX_US, recvd, 0.95);
    out->rtt_p99_us             = hist_percentile(g_rtt_hist_us, RTT_HIST_MAX_US, recvd, 0.99);
    out->rtt_max_us             = (double)rtt_max_ns / 1000.0;
    out->solve_p50_us           = hist_percentile(g_solve_hist_us, SOLVE_HIST_MAX_US, recvd, 0.50);
    out->solve_p95_us           = hist_percentile(g_solve_hist_us, SOLVE_HIST_MAX_US, recvd, 0.95);
    out->solve_p99_us           = hist_percentile(g_solve_hist_us, SOLVE_HIST_MAX_US, recvd, 0.99);
    out->solve_max_us           = (double)solve_max_ns / 1000.0;
    out->rtt_p50_cycles         = hist_percentile(g_rtt_hist_cyc, CYCLE_HIST_MAX, recvd, 0.50) << RTT_CYC_BUCKET_SHIFT;
    out->rtt_p99_cycles         = hist_percentile(g_rtt_hist_cyc, CYCLE_HIST_MAX, recvd, 0.99) << RTT_CYC_BUCKET_SHIFT;
    out->rtt_max_cycles         = rtt_max_cyc;
    out->rtt_avg_cycles         = (recvd > 0ULL) ? ((double)rtt_tot_cyc / (double)recvd) : 0.0;
    out->solve_p50_cycles       = hist_percentile(g_solve_hist_cyc, CYCLE_HIST_MAX, recvd, 0.50);
    out->solve_p99_cycles       = hist_percentile(g_solve_hist_cyc, CYCLE_HIST_MAX, recvd, 0.99);
    out->solve_max_cycles       = solve_max_cyc;
    out->solve_avg_cycles       = (recvd > 0ULL) ? ((double)solve_tot_cyc / (double)recvd) : 0.0;
    out->producer_pulses_sent   = parent_bus.pulses_sent;
    out->producer_pulses_rcvd   = parent_bus.pulses_rcvd;
    out->producer_sleep_waits   = parent_bus.sleep_waits;
    out->consumer_pulses_sent   = parent_bus.region->consumer_pulses_sent;
    out->consumer_pulses_rcvd   = parent_bus.region->consumer_pulses_rcvd;
    out->consumer_sleep_waits   = parent_bus.region->consumer_sleep_waits;
    out->witness_lo             = w_lo;
    out->witness_hi             = w_hi;
    out->child_exit_status      = WIFEXITED(status) ? WEXITSTATUS(status) : -1;

    /* Cleanly munmap, close fd, detach/destroy QNX channels, and shm_unlink() */
    qnx_shm_bus_close(&parent_bus);
    return 0;
}

static void write_run_json(FILE *fp, const char *indent, const run_result_t *r) {
    fprintf(fp, "%s\"frames_requested\": %llu,\n", indent, (unsigned long long)r->frames_requested);
    fprintf(fp, "%s\"frames_completed\": %llu,\n", indent, (unsigned long long)r->frames_completed);
    fprintf(fp, "%s\"consumer_frames_processed\": %llu,\n", indent, (unsigned long long)r->consumer_frames);
    fprintf(fp, "%s\"dropped_frames\": %llu,\n", indent, (unsigned long long)r->dropped_frames);
    fprintf(fp, "%s\"out_of_order_sequences\": %llu,\n", indent, (unsigned long long)r->out_of_order);
    fprintf(fp, "%s\"nonfinite_outputs\": %llu,\n", indent, (unsigned long long)r->nonfinite_outputs);
    fprintf(fp, "%s\"safety_violations\": %llu,\n", indent, (unsigned long long)r->safety_violations);
    fprintf(fp, "%s\"cbf_clamps\": %llu,\n", indent, (unsigned long long)r->cbf_clamps);
    fprintf(fp, "%s\"window\": %u,\n", indent, r->window);
    fprintf(fp, "%s\"spin_iters\": %u,\n", indent, r->spin_iters);
    fprintf(fp, "%s\"wall_time_s\": %.6f,\n", indent, r->wall_time_s);
    fprintf(fp, "%s\"throughput_msgs_per_sec\": %.1f,\n", indent, r->throughput_msgs_per_sec);
    fprintf(fp, "%s\"rtt_us\": {\n", indent);
    fprintf(fp, "%s  \"p50\": %llu,\n", indent, (unsigned long long)r->rtt_p50_us);
    fprintf(fp, "%s  \"p95\": %llu,\n", indent, (unsigned long long)r->rtt_p95_us);
    fprintf(fp, "%s  \"p99\": %llu,\n", indent, (unsigned long long)r->rtt_p99_us);
    fprintf(fp, "%s  \"max\": %.1f\n", indent, r->rtt_max_us);
    fprintf(fp, "%s},\n", indent);
    fprintf(fp, "%s\"cbf_qp_solve_us\": {\n", indent);
    fprintf(fp, "%s  \"p50\": %llu,\n", indent, (unsigned long long)r->solve_p50_us);
    fprintf(fp, "%s  \"p95\": %llu,\n", indent, (unsigned long long)r->solve_p95_us);
    fprintf(fp, "%s  \"p99\": %llu,\n", indent, (unsigned long long)r->solve_p99_us);
    fprintf(fp, "%s  \"max\": %.1f\n", indent, r->solve_max_us);
    fprintf(fp, "%s},\n", indent);
    fprintf(fp, "%s\"rdcycle\": {\n", indent);
    fprintf(fp, "%s  \"rtt_p50_ticks\": %llu,\n", indent, (unsigned long long)r->rtt_p50_cycles);
    fprintf(fp, "%s  \"rtt_p99_ticks\": %llu,\n", indent, (unsigned long long)r->rtt_p99_cycles);
    fprintf(fp, "%s  \"rtt_max_ticks\": %llu,\n", indent, (unsigned long long)r->rtt_max_cycles);
    fprintf(fp, "%s  \"rtt_avg_ticks\": %.2f,\n", indent, r->rtt_avg_cycles);
    fprintf(fp, "%s  \"solve_p50_ticks\": %llu,\n", indent, (unsigned long long)r->solve_p50_cycles);
    fprintf(fp, "%s  \"solve_p99_ticks\": %llu,\n", indent, (unsigned long long)r->solve_p99_cycles);
    fprintf(fp, "%s  \"solve_max_ticks\": %llu,\n", indent, (unsigned long long)r->solve_max_cycles);
    fprintf(fp, "%s  \"solve_avg_ticks\": %.2f\n", indent, r->solve_avg_cycles);
    fprintf(fp, "%s},\n", indent);
    fprintf(fp, "%s\"wakeup_telemetry\": {\n", indent);
    fprintf(fp, "%s  \"producer_pulses_sent\": %llu,\n", indent, (unsigned long long)r->producer_pulses_sent);
    fprintf(fp, "%s  \"producer_pulses_rcvd\": %llu,\n", indent, (unsigned long long)r->producer_pulses_rcvd);
    fprintf(fp, "%s  \"producer_sleep_waits\": %llu,\n", indent, (unsigned long long)r->producer_sleep_waits);
    fprintf(fp, "%s  \"consumer_pulses_sent\": %llu,\n", indent, (unsigned long long)r->consumer_pulses_sent);
    fprintf(fp, "%s  \"consumer_pulses_rcvd\": %llu,\n", indent, (unsigned long long)r->consumer_pulses_rcvd);
    fprintf(fp, "%s  \"consumer_sleep_waits\": %llu\n", indent, (unsigned long long)r->consumer_sleep_waits);
    fprintf(fp, "%s},\n", indent);
    fprintf(fp, "%s\"child_exit_status\": %d,\n", indent, r->child_exit_status);
    fprintf(fp, "%s\"witness_128bit_hex\": \"%016llx%016llx\"\n", indent,
            (unsigned long long)r->witness_hi, (unsigned long long)r->witness_lo);
}

static void emit_report_json(FILE *fp, const run_result_t *stream_res,
                             const run_result_t *pulse_res, int has_pulse_run) {
    time_t now_t = time(NULL);
    struct tm utc_tm;
    gmtime_r(&now_t, &utc_tm);
    char ts_buf[32];
    strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);

#ifdef __QNX__
    const char *platform = "QNX OS 8.0.0 (live two-process shm_open + MsgSendPulse)";
    const char *wakeup_prim = "ChannelCreate() + ConnectAttach() + MsgSendPulse() / MsgReceivePulse()";
#elif defined(__APPLE__)
    const char *platform = "macOS Host (two-process shm_open + pipe wakeup)";
    const char *wakeup_prim = "POSIX shm_open() + mmap(MAP_SHARED) + non-blocking pipe wakeup";
#else
    const char *platform = "POSIX Host (two-process shm_open + pipe wakeup)";
    const char *wakeup_prim = "POSIX shm_open() + mmap(MAP_SHARED) + non-blocking pipe wakeup";
#endif

#if defined(__x86_64__)
    const char *arch = "x86_64";
    const char *rdcycle_src = "lfence; rdtsc";
#elif defined(__aarch64__)
    const char *arch = "aarch64";
    const char *rdcycle_src = "isb; mrs cntvct_el0";
#else
    const char *arch = "unknown";
    const char *rdcycle_src = "clock_gettime(CLOCK_MONOTONIC)";
#endif

    int all_pass = (stream_res->dropped_frames == 0ULL &&
                    stream_res->out_of_order == 0ULL &&
                    stream_res->nonfinite_outputs == 0ULL &&
                    stream_res->safety_violations == 0ULL &&
                    stream_res->frames_completed == stream_res->frames_requested &&
                    stream_res->child_exit_status == 0);
    if (has_pulse_run) {
        all_pass = all_pass &&
                   (pulse_res->dropped_frames == 0ULL &&
                    pulse_res->out_of_order == 0ULL &&
                    pulse_res->nonfinite_outputs == 0ULL &&
                    pulse_res->safety_violations == 0ULL &&
                    pulse_res->frames_completed == pulse_res->frames_requested &&
                    pulse_res->child_exit_status == 0);
    }

    fprintf(fp, "{\n");
    fprintf(fp, "  \"schema_version\": \"1.0\",\n");
    fprintf(fp, "  \"generated_utc\": \"%s\",\n", ts_buf);
    fprintf(fp, "  \"component\": \"qnx_shield_shm_ring\",\n");
    fprintf(fp, "  \"platform\": \"%s\",\n", platform);
    fprintf(fp, "  \"arch\": \"%s\",\n", arch);
    fprintf(fp, "  \"rdcycle_source\": \"%s\",\n", rdcycle_src);
    fprintf(fp, "  \"rdcycle_freq_hz\": %llu,\n", (unsigned long long)cbf_rdcycle_freq_hz());
    fprintf(fp, "  \"wakeup_primitive\": \"%s\",\n", wakeup_prim);
    fprintf(fp, "  \"bus_geometry\": {\n");
    fprintf(fp, "    \"cacheline_bytes\": %u,\n", QNX_SHM_CACHELINE_BYTES);
    fprintf(fp, "    \"ring_capacity_slots\": %u,\n", QNX_SHM_RING_CAPACITY);
    fprintf(fp, "    \"req_slot_bytes\": %zu,\n", sizeof(qnx_shm_req_slot_t));
    fprintf(fp, "    \"resp_slot_bytes\": %zu,\n", sizeof(qnx_shm_resp_slot_t));
    fprintf(fp, "    \"ring_meta_bytes\": %zu,\n", sizeof(qnx_shm_ring_meta_t));
    fprintf(fp, "    \"total_shm_bytes\": %zu,\n", sizeof(qnx_shm_bus_region_t));
    fprintf(fp, "    \"zero_heap_allocations\": true,\n");
    fprintf(fp, "    \"memory_ordering\": \"C11 stdatomic acquire/release + seq_cst Dekker wakeup fence\"\n");
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"all_invariants_passed\": %s,\n", all_pass ? "true" : "false");
    fprintf(fp, "  \"pipelined_zero_copy_stream\": {\n");
    write_run_json(fp, "    ", stream_res);
    fprintf(fp, "  }%s\n", has_pulse_run ? "," : "");
    if (has_pulse_run) {
        fprintf(fp, "  \"synchronous_pulse_pingpong\": {\n");
        write_run_json(fp, "    ", pulse_res);
        fprintf(fp, "  }\n");
    }
    fprintf(fp, "}\n");
}

int main(int argc, char **argv) {
    uint64_t n_frames        = 500000ULL;
    uint32_t window          = 64u;
    uint32_t spin_iters      = 32u;
    uint64_t pingpong_frames = 20000ULL;
    const char *json_path    = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            n_frames = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--window") == 0 && i + 1 < argc) {
            window = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--spin") == 0 && i + 1 < argc) {
            spin_iters = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--pingpong") == 0 && i + 1 < argc) {
            pingpong_frames = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) {
            json_path = argv[++i];
        } else {
            fprintf(stderr, "Usage: %s [--frames N] [--window W] [--spin S] [--pingpong M] [--json PATH]\n",
                    argv[0]);
            return 2;
        }
    }

    init_case_table();

    run_result_t stream_res;
    if (run_two_process_bus(n_frames, window, spin_iters, 1u, &stream_res) != 0) {
        return 1;
    }

    run_result_t pulse_res;
    memset(&pulse_res, 0, sizeof(pulse_res));
    int has_pulse = (pingpong_frames > 0ULL);
    if (has_pulse) {
        /* window=1, spin=0 forces kernel MsgSendPulse/MsgReceivePulse wakeup on every frame */
        if (run_two_process_bus(pingpong_frames, 1u, 0u, 2u, &pulse_res) != 0) {
            return 1;
        }
    }

    emit_report_json(stdout, &stream_res, &pulse_res, has_pulse);

    if (json_path) {
        FILE *fp = fopen(json_path, "w");
        if (!fp) {
            fprintf(stderr, "Failed to open %s for writing: %s\n", json_path, strerror(errno));
            return 1;
        }
        emit_report_json(fp, &stream_res, &pulse_res, has_pulse);
        fclose(fp);
    }

    int ok = (stream_res.dropped_frames == 0ULL &&
              stream_res.out_of_order == 0ULL &&
              stream_res.nonfinite_outputs == 0ULL &&
              stream_res.safety_violations == 0ULL &&
              stream_res.frames_completed == stream_res.frames_requested &&
              stream_res.child_exit_status == 0);
    if (has_pulse) {
        ok = ok &&
             (pulse_res.dropped_frames == 0ULL &&
              pulse_res.out_of_order == 0ULL &&
              pulse_res.nonfinite_outputs == 0ULL &&
              pulse_res.safety_violations == 0ULL &&
              pulse_res.frames_completed == pulse_res.frames_requested &&
              pulse_res.child_exit_status == 0);
    }
    return ok ? 0 : 1;
}
