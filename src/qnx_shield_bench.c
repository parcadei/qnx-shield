/*
 * qnx_shield_bench.c — QNX-Shield High-Throughput IPC & 1B Multi-Core Stress Benchmark
 *
 * Modes:
 *   1. Single-command IPC (default):
 *        qnx_shield_bench [N]
 *      Sends N synchronous MsgSend() packets to /dev/cbf_shield on QNX 8.0 (or runs
 *      the C99 CBF-QP core directly on host).
 *   2. Batched QNX MsgSendv() IPC:
 *        qnx_shield_bench [N] --batch B      (1 <= B <= SHIELD_BATCH_MAX)
 *      Uses 2-part scatter-gather MsgSendv() -> MsgRead() -> MsgReplyv() against
 *      /dev/cbf_shield with zero heap allocations in the hot path.
 *   3. Multi-core native C99 stress benchmark (1,000,000,000+ solves):
 *        qnx_shield_bench [N] --threads T    (1 <= T <= 64)
 *      Runs N deterministic adversarial CBF-QP solves across T worker threads with
 *      per-thread cbf_shield_ctx_t, hardware cbf_rdcycle() telemetry, and deterministic
 *      ordered 128-bit witness combination.
 */
#define _DEFAULT_SOURCE
#include "cbf_qp_core.h"

#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <sys/neutrino.h>
#endif

/* Fine-grained 1-us histogram buckets (4096 us for single/solve, 65536 us for batch RTT) */
#define HIST_MAX_US       4096
#define HIST_BATCH_MAX_US 65536
#define CYCLE_HIST_MAX    4096
#define MAX_THREADS    64
#define CASE_TABLE_LEN 1024

#define BENCH_KEY_LO   0x514E583853484945ULL
#define BENCH_KEY_HI   0x4C44434246515031ULL

static shield_filter_io_t g_case_tpl[CASE_TABLE_LEN];
static shield_filter_io_t g_batch_io[SHIELD_BATCH_MAX];
static shield_cmd_reply_t g_batch_rep[SHIELD_BATCH_MAX];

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

static uint64_t hist_percentile(const uint64_t *hist, uint32_t max_bucket, uint64_t total, double pct) {
    if (total == 0) return 0;
    uint64_t target = (uint64_t)((double)total * pct);
    if (target == 0) target = 1;
    uint64_t acc = 0;
    for (uint32_t i = 0; i <= max_bucket; ++i) {
        acc += hist[i];
        if (acc >= target) return (uint64_t)i;
    }
    return max_bucket;
}

static void build_deterministic_case(uint64_t i, uint64_t t_now, shield_filter_io_t *io) {
    memset(io, 0, sizeof(*io));
    double phase = (double)(i % 1024ULL) * (6.283185307179586 / 1024.0);
    /* Deterministic mix of safe cruise, adversarial obstacle rush, moving human, and wall approach */
    double rx = -2.2 + 1.4 * cos(phase);
    double ry =  0.8 * sin(2.0 * phase);
    double vx =  1.1 * cos(phase + 0.5);
    double vy =  0.9 * sin(phase);
    double ax =  6.0 * ((i & 1ULL) ? -cos(phase) : cos(phase));
    double ay =  6.0 * ((i & 2ULL) ? -sin(phase) : sin(phase));

    io->state = (shield_state_t){rx, ry, vx, vy, t_now, (uint32_t)i, 0};
    io->cmd   = (shield_cmd_req_t){ax, ay, t_now, (uint32_t)i, (i & 1ULL) ? FAULT_ADVERSARIAL_AI : 0u};
    io->n_obstacles = 3;
    io->obstacles[0] = (shield_obstacle_t){ 0.0, 0.0, 0.0, 0.0, 0.55};
    io->obstacles[1] = (shield_obstacle_t){ 1.6 * cos(phase), 1.4 * sin(phase), -0.4 * sin(phase), 0.4 * cos(phase), 0.32};
    io->obstacles[2] = (shield_obstacle_t){-1.8, 1.3, 0.0, 0.0, 0.38};
}

static void init_case_table(void) {
    for (uint64_t i = 0; i < CASE_TABLE_LEN; ++i) {
        build_deterministic_case(i, 0ULL, &g_case_tpl[i]);
    }
}

typedef struct {
    uint32_t tid;
    uint64_t start_idx;
    uint64_t end_idx;
    uint64_t clamped_cnt;
    uint64_t nonfinite_cnt;
    uint64_t actuator_err_cnt;
    uint64_t witness_lo;
    uint64_t witness_hi;
    uint64_t total_cycles;
    uint64_t sampled_cnt;
    uint64_t min_cycles;
    uint64_t max_cycles;
    uint64_t cycle_hist[CYCLE_HIST_MAX + 1];
} worker_arg_t;

static void *native_worker_fn(void *arg) {
    worker_arg_t *w = (worker_arg_t *)arg;
    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, BENCH_KEY_LO, BENCH_KEY_HI);

    const double max_a_lim = ctx.max_accel_mps2 + 1e-6;
    uint64_t w_lo = 0x514E583857495431ULL ^ ((uint64_t)w->tid * 0x9e3779b97f4a7c15ULL);
    uint64_t w_hi = 0x4342465150444554ULL ^ ((uint64_t)w->tid * 0xbf58476d1ce4e5b9ULL);
    uint64_t clamped = 0;
    uint64_t nonfinite = 0;
    uint64_t act_err = 0;
    uint64_t tot_cyc = 0;
    uint64_t samp_cnt = 0;
    uint64_t min_cyc = UINT64_MAX;
    uint64_t max_cyc = 0;
    memset(w->cycle_hist, 0, sizeof(w->cycle_hist));

    for (uint64_t i = w->start_idx; i < w->end_idx; ++i) {
        shield_filter_io_t io = g_case_tpl[i & (CASE_TABLE_LEN - 1u)];
        const uint64_t t_sim = (i + 1ULL) * 1000ULL;
        io.state.timestamp_ns = t_sim;
        io.state.seq          = (uint32_t)i;
        io.cmd.timestamp_ns   = t_sim;
        io.cmd.seq            = (uint32_t)i;

        shield_cmd_reply_t rep;
        const int sample = ((i & 63ULL) == 0ULL);
        uint64_t c0 = sample ? cbf_rdcycle() : 0ULL;
        cbf_shield_filter(&ctx, &io, t_sim + 100ULL, &rep);
        if (sample) {
            uint64_t c1 = cbf_rdcycle();
            uint64_t dc = (c1 >= c0) ? (c1 - c0) : 0ULL;
            tot_cyc += dc;
            samp_cnt++;
            if (dc < min_cyc) min_cyc = dc;
            if (dc > max_cyc) max_cyc = dc;
            w->cycle_hist[(dc > CYCLE_HIST_MAX) ? CYCLE_HIST_MAX : (uint32_t)dc]++;
        }

        if (rep.clamped) clamped++;
        if (!isfinite(rep.ax_safe) || !isfinite(rep.ay_safe)) {
            nonfinite++;
        } else if ((rep.ax_safe * rep.ax_safe + rep.ay_safe * rep.ay_safe) > (max_a_lim * max_a_lim)) {
            act_err++;
        }

        uint64_t bx = 0, by = 0;
        memcpy(&bx, &rep.ax_safe, sizeof(bx));
        memcpy(&by, &rep.ay_safe, sizeof(by));
        w_lo = mix64(w_lo ^ bx ^ ((uint64_t)rep.clamped << 63));
        w_hi = mix64(w_hi ^ by ^ i);
    }

    w->clamped_cnt      = clamped;
    w->nonfinite_cnt    = nonfinite;
    w->actuator_err_cnt = act_err;
    w->witness_lo       = w_lo;
    w->witness_hi       = w_hi;
    w->total_cycles     = tot_cyc;
    w->sampled_cnt      = samp_cnt;
    w->min_cycles       = (samp_cnt > 0) ? min_cyc : 0ULL;
    w->max_cycles       = max_cyc;
    return NULL;
}

static int run_multicore_bench(uint64_t n_msgs, uint32_t n_threads) {
    if (n_threads == 0) n_threads = 1;
    if (n_threads > MAX_THREADS) n_threads = MAX_THREADS;

    init_case_table();

    static worker_arg_t workers[MAX_THREADS];
    pthread_t tids[MAX_THREADS];

    printf("=== QNX-Shield Native Multi-Core C99 CBF-QP Benchmark ===\n");
    printf("Running %llu deterministic adversarial solves across %u threads...\n",
           (unsigned long long)n_msgs, n_threads);
    fflush(stdout);

    uint64_t t_wall0 = now_mono_ns();
    uint64_t c_wall0 = cbf_rdcycle();

    uint64_t base = n_msgs / n_threads;
    uint64_t rem  = n_msgs % n_threads;
    uint64_t cur  = 0;

    for (uint32_t t = 0; t < n_threads; ++t) {
        uint64_t cnt = base + ((t < rem) ? 1ULL : 0ULL);
        workers[t].tid       = t;
        workers[t].start_idx = cur;
        workers[t].end_idx   = cur + cnt;
        cur += cnt;
        if (pthread_create(&tids[t], NULL, native_worker_fn, &workers[t]) != 0) {
            perror("pthread_create");
            return 1;
        }
    }

    for (uint32_t t = 0; t < n_threads; ++t) {
        pthread_join(tids[t], NULL);
    }

    uint64_t c_wall1 = cbf_rdcycle();
    uint64_t t_wall1 = now_mono_ns();

    uint64_t total_clamps = 0;
    uint64_t total_nonfinite = 0;
    uint64_t total_act_err = 0;
    uint64_t total_cycles = 0;
    uint64_t total_samples = 0;
    uint64_t min_cycles = UINT64_MAX;
    uint64_t max_cycles = 0;
    static uint64_t agg_cycle_hist[CYCLE_HIST_MAX + 1];
    memset(agg_cycle_hist, 0, sizeof(agg_cycle_hist));

    uint64_t witness_lo = 0x514E583857495431ULL;
    uint64_t witness_hi = 0x4342465150444554ULL;

    /* Deterministic ordered witness reduction across threads 0..T-1 */
    for (uint32_t t = 0; t < n_threads; ++t) {
        total_clamps    += workers[t].clamped_cnt;
        total_nonfinite += workers[t].nonfinite_cnt;
        total_act_err   += workers[t].actuator_err_cnt;
        total_cycles    += workers[t].total_cycles;
        total_samples   += workers[t].sampled_cnt;
        if (workers[t].sampled_cnt > 0 && workers[t].min_cycles < min_cycles) {
            min_cycles = workers[t].min_cycles;
        }
        if (workers[t].max_cycles > max_cycles) {
            max_cycles = workers[t].max_cycles;
        }
        for (uint32_t b = 0; b <= CYCLE_HIST_MAX; ++b) {
            agg_cycle_hist[b] += workers[t].cycle_hist[b];
        }
        witness_lo = mix64(witness_lo ^ workers[t].witness_lo ^ (uint64_t)t);
        witness_hi = mix64(witness_hi ^ workers[t].witness_hi ^ ((uint64_t)t << 32));
    }

    double elapsed_s   = (double)(t_wall1 - t_wall0) / 1e9;
    double throughput  = (elapsed_s > 0.0) ? ((double)n_msgs / elapsed_s) : 0.0;
    double avg_cycles  = (total_samples > 0) ? ((double)total_cycles / (double)total_samples) : 0.0;
    uint64_t freq_hz   = cbf_rdcycle_freq_hz();
    uint64_t wall_cyc  = (c_wall1 >= c_wall0) ? (c_wall1 - c_wall0) : 0ULL;

    printf("RESULT:\n");
    printf("  Mode / Threads         : Native Multi-Core C99 | %u threads\n", n_threads);
    printf("  Solves / Errors        : %llu / %llu\n", (unsigned long long)n_msgs, (unsigned long long)total_act_err);
    printf("  Wall Time / Throughput : %.3f s | %.0f solves/sec\n", elapsed_s, throughput);
    printf("  CBF Clamps / NonFinite : %llu / %llu\n", (unsigned long long)total_clamps, (unsigned long long)total_nonfinite);
    printf("  cbf_rdcycle() Stats    : min=%llu avg=%.2f p50=%llu p99=%llu max=%llu (samples=%llu, freq_hz=%llu, wall_ticks=%llu)\n",
           (unsigned long long)((total_samples > 0) ? min_cycles : 0ULL),
           avg_cycles,
           (unsigned long long)hist_percentile(agg_cycle_hist, CYCLE_HIST_MAX, total_samples, 0.50),
           (unsigned long long)hist_percentile(agg_cycle_hist, CYCLE_HIST_MAX, total_samples, 0.99),
           (unsigned long long)max_cycles,
           (unsigned long long)total_samples,
           (unsigned long long)freq_hz,
           (unsigned long long)wall_cyc);
    printf("  128-bit Witness Hash   : %016llx%016llx\n",
           (unsigned long long)witness_hi, (unsigned long long)witness_lo);

    return (total_act_err == 0 && total_nonfinite == 0) ? 0 : 1;
}

static int run_batch_bench(uint64_t n_msgs, uint32_t batch_size) {
    if (batch_size == 0) batch_size = 1;
    if (batch_size > SHIELD_BATCH_MAX) batch_size = SHIELD_BATCH_MAX;

    init_case_table();

#ifdef __QNX__
    int fd = open(SHIELD_DEVICE_PATH, O_RDWR);
    if (fd < 0) {
        perror("open /dev/cbf_shield (start cbf_shield_resmgr first!)");
        return 1;
    }
    const char *mode_str = "QNX 8.0 Native MsgSendv() Batched IPC -> /dev/cbf_shield";
#else
    cbf_shield_ctx_t local_ctx;
    cbf_shield_init(&local_ctx, BENCH_KEY_LO, BENCH_KEY_HI);
    const char *mode_str = "Host Direct C99 Batched Emulation";
#endif

    static uint64_t hist_batch_rtt[HIST_BATCH_MAX_US + 1];
    static uint64_t hist_solve[HIST_MAX_US + 1];
    memset(hist_batch_rtt, 0, sizeof(hist_batch_rtt));
    memset(hist_solve, 0, sizeof(hist_solve));

    uint64_t witness_lo = 0x514E583857495431ULL;
    uint64_t witness_hi = 0x4342465150444554ULL;
    uint64_t clamped_cnt = 0;
    uint64_t nonfinite_cnt = 0;
    uint64_t max_batch_rtt_ns = 0;
    uint64_t max_solve_ns = 0;
    uint64_t ipc_errors = 0;
    uint64_t batches_sent = 0;
    uint64_t cmds_ok = 0;
    uint64_t total_ipc_cycles = 0;

    printf("=== QNX-Shield Batched IPC Benchmark (%s) ===\n", mode_str);
    printf("Running %llu deterministic commands in batches of %u...\n",
           (unsigned long long)n_msgs, batch_size);
    fflush(stdout);

    uint64_t t_wall0 = now_mono_ns();

    for (uint64_t base = 0; base < n_msgs; base += batch_size) {
        uint32_t cur = (uint32_t)((n_msgs - base < batch_size) ? (n_msgs - base) : batch_size);
        uint64_t t0 = now_mono_ns();

        for (uint32_t k = 0; k < cur; ++k) {
            uint64_t idx = base + k;
            g_batch_io[k] = g_case_tpl[idx & (CASE_TABLE_LEN - 1u)];
            g_batch_io[k].state.timestamp_ns = t0;
            g_batch_io[k].state.seq          = (uint32_t)idx;
            g_batch_io[k].cmd.timestamp_ns   = t0;
            g_batch_io[k].cmd.seq            = (uint32_t)idx;
        }

        uint64_t c0 = cbf_rdcycle();
#ifdef __QNX__
        shield_batch_hdr_t hdr;
        hdr.type    = SHIELD_MSG_TYPE_BATCH_FILTER;
        hdr.subtype = 0u;
        hdr.count   = cur;

        iov_t siov[2];
        iov_t riov[1];
        SETIOV(&siov[0], &hdr, sizeof(hdr));
        SETIOV(&siov[1], g_batch_io, (size_t)cur * sizeof(shield_filter_io_t));
        SETIOV(&riov[0], g_batch_rep, (size_t)cur * sizeof(shield_cmd_reply_t));

        if (MsgSendv(fd, siov, 2, riov, 1) == -1) {
            ipc_errors++;
            continue;
        }
#else
        for (uint32_t k = 0; k < cur; ++k) {
            cbf_shield_filter(&local_ctx, &g_batch_io[k], t0, &g_batch_rep[k]);
        }
#endif
        uint64_t c1 = cbf_rdcycle();
        uint64_t t1 = now_mono_ns();
        batches_sent++;
        cmds_ok += cur;
        if (c1 >= c0) total_ipc_cycles += (c1 - c0);

        uint64_t rtt_ns = (t1 >= t0) ? (t1 - t0) : 0ULL;
        uint64_t rtt_us = rtt_ns / 1000ULL;
        hist_batch_rtt[(rtt_us > HIST_BATCH_MAX_US) ? HIST_BATCH_MAX_US : (uint32_t)rtt_us]++;
        if (rtt_ns > max_batch_rtt_ns) max_batch_rtt_ns = rtt_ns;

        for (uint32_t k = 0; k < cur; ++k) {
            const shield_cmd_reply_t *rep = &g_batch_rep[k];
            uint64_t sol_us = rep->solve_time_ns / 1000ULL;
            hist_solve[(sol_us > HIST_MAX_US) ? HIST_MAX_US : (uint32_t)sol_us]++;
            if (rep->solve_time_ns > max_solve_ns) max_solve_ns = rep->solve_time_ns;
            if (rep->clamped) clamped_cnt++;
            if (!isfinite(rep->ax_safe) || !isfinite(rep->ay_safe)) nonfinite_cnt++;

            uint64_t bx = 0, by = 0;
            memcpy(&bx, &rep->ax_safe, sizeof(bx));
            memcpy(&by, &rep->ay_safe, sizeof(by));
            witness_lo = mix64(witness_lo ^ bx ^ ((uint64_t)rep->clamped << 63));
            witness_hi = mix64(witness_hi ^ by ^ (base + k));
        }
    }

    uint64_t t_wall1 = now_mono_ns();
    double elapsed_s  = (double)(t_wall1 - t_wall0) / 1e9;
    double throughput = (elapsed_s > 0.0) ? ((double)cmds_ok / elapsed_s) : 0.0;
    double avg_cyc_per_cmd = (cmds_ok > 0) ? ((double)total_ipc_cycles / (double)cmds_ok) : 0.0;

    printf("RESULT:\n");
    printf("  Commands / Batches     : %llu / %llu (batch=%u)\n",
           (unsigned long long)cmds_ok, (unsigned long long)batches_sent, batch_size);
    printf("  IPC Errors / NonFinite : %llu / %llu\n",
           (unsigned long long)ipc_errors, (unsigned long long)nonfinite_cnt);
    printf("  Wall Time / Throughput : %.3f s | %.0f cmds/sec\n", elapsed_s, throughput);
    printf("  CBF Clamps             : %llu\n", (unsigned long long)clamped_cnt);
    printf("  Batch RTT Latency (us) : p50=%llu p95=%llu p99=%llu p99.9=%llu max=%.1f\n",
           (unsigned long long)hist_percentile(hist_batch_rtt, HIST_BATCH_MAX_US, batches_sent, 0.50),
           (unsigned long long)hist_percentile(hist_batch_rtt, HIST_BATCH_MAX_US, batches_sent, 0.95),
           (unsigned long long)hist_percentile(hist_batch_rtt, HIST_BATCH_MAX_US, batches_sent, 0.99),
           (unsigned long long)hist_percentile(hist_batch_rtt, HIST_BATCH_MAX_US, batches_sent, 0.999),
           (double)max_batch_rtt_ns / 1000.0);
    printf("  CBF-QP Solve (us)      : p50=%llu p95=%llu p99=%llu p99.9=%llu max=%.1f\n",
           (unsigned long long)hist_percentile(hist_solve, HIST_MAX_US, cmds_ok, 0.50),
           (unsigned long long)hist_percentile(hist_solve, HIST_MAX_US, cmds_ok, 0.95),
           (unsigned long long)hist_percentile(hist_solve, HIST_MAX_US, cmds_ok, 0.99),
           (unsigned long long)hist_percentile(hist_solve, HIST_MAX_US, cmds_ok, 0.999),
           (double)max_solve_ns / 1000.0);
    printf("  cbf_rdcycle() Avg/Cmd  : %.2f cycles/ticks\n", avg_cyc_per_cmd);
    printf("  128-bit Witness Hash   : %016llx%016llx\n",
           (unsigned long long)witness_hi, (unsigned long long)witness_lo);

#ifdef __QNX__
    close(fd);
#endif
    return (ipc_errors == 0 && nonfinite_cnt == 0) ? 0 : 1;
}

static int run_single_bench(uint64_t n_msgs) {
#ifdef __QNX__
    int fd = open(SHIELD_DEVICE_PATH, O_RDWR);
    if (fd < 0) {
        perror("open /dev/cbf_shield (start cbf_shield_resmgr first!)");
        return 1;
    }
    const char *mode_str = "QNX 8.0 Native MsgSend() -> /dev/cbf_shield";
#else
    cbf_shield_ctx_t local_ctx;
    cbf_shield_init(&local_ctx, BENCH_KEY_LO, BENCH_KEY_HI);
    const char *mode_str = "Host Direct C99 CBF-QP Core";
#endif

    static uint64_t hist_rtt[HIST_MAX_US + 1];
    static uint64_t hist_solve[HIST_MAX_US + 1];
    memset(hist_rtt, 0, sizeof(hist_rtt));
    memset(hist_solve, 0, sizeof(hist_solve));

    uint64_t witness_lo = 0x514E583857495431ULL;
    uint64_t witness_hi = 0x4342465150444554ULL;
    uint64_t clamped_cnt = 0;
    uint64_t nonfinite_cnt = 0;
    uint64_t max_rtt_ns = 0;
    uint64_t max_solve_ns = 0;
    uint64_t ipc_errors = 0;
    uint64_t msgs_ok = 0;
    uint64_t total_cycles = 0;

    printf("=== QNX-Shield 1M IPC Benchmark (%s) ===\n", mode_str);
    printf("Running %llu deterministic messages...\n", (unsigned long long)n_msgs);
    fflush(stdout);

    uint64_t t_wall0 = now_mono_ns();

    for (uint64_t i = 0; i < n_msgs; ++i) {
        uint64_t t0 = now_mono_ns();
        shield_ipc_msg_t msg;
        msg.type    = SHIELD_MSG_TYPE_FILTER;
        msg.subtype = 0;
        msg.flags   = 0;
        build_deterministic_case(i, t0, &msg.io);

        shield_cmd_reply_t rep;
        uint64_t c0 = cbf_rdcycle();
#ifdef __QNX__
        if (MsgSend(fd, &msg, sizeof(msg), &rep, sizeof(rep)) == -1) {
            ipc_errors++;
            continue;
        }
#else
        cbf_shield_filter(&local_ctx, &msg.io, t0, &rep);
#endif
        uint64_t c1 = cbf_rdcycle();
        uint64_t t1 = now_mono_ns();
        msgs_ok++;
        if (c1 >= c0) total_cycles += (c1 - c0);

        uint64_t rtt_ns = (t1 >= t0) ? (t1 - t0) : 0ULL;
        uint64_t rtt_us = rtt_ns / 1000ULL;
        uint64_t sol_us = rep.solve_time_ns / 1000ULL;

        hist_rtt[(rtt_us > HIST_MAX_US) ? HIST_MAX_US : (uint32_t)rtt_us]++;
        hist_solve[(sol_us > HIST_MAX_US) ? HIST_MAX_US : (uint32_t)sol_us]++;
        if (rtt_ns > max_rtt_ns) max_rtt_ns = rtt_ns;
        if (rep.solve_time_ns > max_solve_ns) max_solve_ns = rep.solve_time_ns;
        if (rep.clamped) clamped_cnt++;
        if (!isfinite(rep.ax_safe) || !isfinite(rep.ay_safe)) nonfinite_cnt++;

        /* Fold exact IEEE-754 output bits into 128-bit deterministic execution witness */
        uint64_t bx = 0, by = 0;
        memcpy(&bx, &rep.ax_safe, sizeof(bx));
        memcpy(&by, &rep.ay_safe, sizeof(by));
        witness_lo = mix64(witness_lo ^ bx ^ ((uint64_t)rep.clamped << 63));
        witness_hi = mix64(witness_hi ^ by ^ i);
    }

    uint64_t t_wall1 = now_mono_ns();
    double elapsed_s = (double)(t_wall1 - t_wall0) / 1e9;
    double throughput = (elapsed_s > 0.0) ? ((double)msgs_ok / elapsed_s) : 0.0;
    double avg_cyc = (msgs_ok > 0) ? ((double)total_cycles / (double)msgs_ok) : 0.0;

    printf("RESULT:\n");
    printf("  Messages Sent / Errors : %llu / %llu\n", (unsigned long long)msgs_ok, (unsigned long long)ipc_errors);
    printf("  Wall Time / Throughput : %.3f s | %.0f msgs/sec\n", elapsed_s, throughput);
    printf("  CBF Clamps / NonFinite : %llu / %llu\n", (unsigned long long)clamped_cnt, (unsigned long long)nonfinite_cnt);
    printf("  IPC RTT Latency (us)   : p50=%llu p95=%llu p99=%llu p99.9=%llu max=%.1f\n",
           (unsigned long long)hist_percentile(hist_rtt, HIST_MAX_US, msgs_ok, 0.50),
           (unsigned long long)hist_percentile(hist_rtt, HIST_MAX_US, msgs_ok, 0.95),
           (unsigned long long)hist_percentile(hist_rtt, HIST_MAX_US, msgs_ok, 0.99),
           (unsigned long long)hist_percentile(hist_rtt, HIST_MAX_US, msgs_ok, 0.999),
           (double)max_rtt_ns / 1000.0);
    printf("  CBF-QP Solve (us)      : p50=%llu p95=%llu p99=%llu p99.9=%llu max=%.1f\n",
           (unsigned long long)hist_percentile(hist_solve, HIST_MAX_US, msgs_ok, 0.50),
           (unsigned long long)hist_percentile(hist_solve, HIST_MAX_US, msgs_ok, 0.95),
           (unsigned long long)hist_percentile(hist_solve, HIST_MAX_US, msgs_ok, 0.99),
           (unsigned long long)hist_percentile(hist_solve, HIST_MAX_US, msgs_ok, 0.999),
           (double)max_solve_ns / 1000.0);
    printf("  cbf_rdcycle() Avg/Msg  : %.2f cycles/ticks\n", avg_cyc);
    printf("  128-bit Witness Hash   : %016llx%016llx\n",
           (unsigned long long)witness_hi, (unsigned long long)witness_lo);

#ifdef __QNX__
    close(fd);
#endif
    return (ipc_errors == 0 && nonfinite_cnt == 0) ? 0 : 1;
}

int main(int argc, char **argv) {
    uint64_t n_msgs     = 1000000ULL;
    uint32_t batch_size = 0u;
    uint32_t n_threads  = 0u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--batch") == 0 && i + 1 < argc) {
            batch_size = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            n_threads = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (argv[i][0] != '-') {
            uint64_t parsed = strtoull(argv[i], NULL, 10);
            if (parsed > 0) n_msgs = parsed;
        }
    }

    if (n_threads > 0) {
        return run_multicore_bench(n_msgs, n_threads);
    }
    if (batch_size > 0) {
        return run_batch_bench(n_msgs, batch_size);
    }
    return run_single_bench(n_msgs);
}
