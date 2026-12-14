/*
 * cbf_shield_resmgr.c — QNX 8.0 Native iofunc Resource Manager (/dev/cbf_shield)
 *
 * QNX 8.0 Native Primitives Used:
 *   1. iofunc Resource Manager (dispatch_create / resmgr_attach / _IO_DEVCTL)
 *   2. Priority-Inherited Synchronous IPC (MsgSend / MsgReceive / MsgReply)
 *   3. Adaptive Partitioning Scheduler (APS) partition verification via SchedCtl()
 *   4. PROCMGR least-privilege capability lockdown via procmgr_ability()
 *   5. Lock-free System Logger 2 (slog2_register / slog2f) audit trail
 *
 * Also compiles cleanly on macOS/Linux (Unix domain socket /tmp/cbf_shield.sock)
 * for instant host-side end-to-end testing before booting QNX 8.0 QEMU.
 */
#define _DEFAULT_SOURCE
#include "cbf_qp_core.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <sched.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/resmgr.h>
#include <sys/slog2.h>
#if defined(__has_include) && __has_include(<sys/sched_aps.h>)
#include <sys/sched_aps.h>
#define SHIELD_HAVE_APS 1
#endif
#else
#include <sys/socket.h>
#include <sys/un.h>
#endif

#define SHIELD_KEY_LO 0x514E583853484945ULL
#define SHIELD_KEY_HI 0x4C44434246515031ULL

static volatile sig_atomic_t g_stop = 0;

static void on_sigint(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint64_t now_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

#ifdef __QNX__

static cbf_shield_ctx_t   g_ctx;
static slog2_buffer_t     g_slog_buf = NULL;
/* Preallocated zero-heap batch buffers (live in resmgr, NEVER in cbf_qp_core.c) */
static shield_filter_io_t g_batch_io[SHIELD_BATCH_MAX];
static shield_cmd_reply_t g_batch_rep[SHIELD_BATCH_MAX];

static void init_qnx_slog2(void) {
    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = "qnx_shield";
    cfg.num_buffers     = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "cbf_audit";
    cfg.buffer_config[0].num_pages   = 4;
    if (slog2_register(&cfg, &g_slog_buf, 0) == 0) {
        slog2f(g_slog_buf, 0x100, SLOG2_INFO,
               "QNX-Shield /dev/cbf_shield initialized (0-alloc C99 CBF-QP)");
    }
}

static void lock_qnx_procmgr_abilities(void) {
    /*
     * Retain only what the Safety Resource Manager needs (pathspace attach,
     * real-time priority, APS query) and deny all other root abilities.
     */
    int rc = procmgr_ability(
        0,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PRIORITY,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY  | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL
    );
    if (g_slog_buf) {
        slog2f(g_slog_buf, 0x101, SLOG2_INFO,
               "PROCMGR least-privilege lock rc=%d (PATHSPACE+PRIORITY only)", rc);
    }
}

static void query_qnx_aps_partition(void) {
#ifdef SHIELD_HAVE_APS
    sched_aps_lookup_parms aps;
    memset(&aps, 0, sizeof(aps));
    aps.name = "safety";
    if (SchedCtl(SCHED_APS_LOOKUP, &aps, sizeof(aps)) == EOK) {
        g_ctx.stats.aps_partition_id = (uint32_t)aps.id;
        if (g_slog_buf) {
            slog2f(g_slog_buf, 0x102, SLOG2_INFO,
                   "Verified APS partition 'safety' id=%d", aps.id);
        }
        return;
    }
#endif
    struct sched_param sp;
    int pol = 0;
    if (pthread_getschedparam(pthread_self(), &pol, &sp) == 0) {
        g_ctx.stats.aps_partition_id = (uint32_t)sp.sched_priority;
        if (g_slog_buf) {
            slog2f(g_slog_buf, 0x102, SLOG2_INFO,
                   "Verified QNX RT scheduler policy=%d priority=%d", pol, sp.sched_priority);
        }
    }
}

static int io_devctl_handler(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int sts = iofunc_devctl_default(ctp, msg, ocb);
    if (sts != _RESMGR_DEFAULT) return sts;

    void *data = _DEVCTL_DATA(msg->i);
    int nbytes = 0;

    switch (msg->i.dcmd) {
    case DCMD_SHIELD_FILTER: {
        shield_filter_io_t io_copy;
        memcpy(&io_copy, data, sizeof(io_copy));
        shield_cmd_reply_t rep;
        cbf_shield_filter(&g_ctx, &io_copy, now_mono_ns(), &rep);
        if (rep.clamped && g_slog_buf && (g_ctx.stats.total_clamps % 50u == 1u)) {
            slog2f(g_slog_buf, 0x200, SLOG2_NOTICE,
                   "CBF CLAMP pid=%d seq=%u h_min=%.3fm |du|=%.2f solve=%lluns wd=%u",
                   (int)ctp->info.pid, rep.seq, rep.min_barrier_h, rep.intervention_norm,
                   (unsigned long long)rep.solve_time_ns, rep.watchdog_active);
        }
        memcpy(data, &rep, sizeof(rep));
        nbytes = (int)sizeof(rep);
        break;
    }
    case DCMD_SHIELD_WARRANT: {
        shield_warrant_128b_t w;
        memcpy(&w, data, sizeof(w));
        int rc = cbf_warrant_apply(&g_ctx, &w, now_mono_ns());
        if (g_slog_buf) {
            slog2f(g_slog_buf, 0x201, rc == 0 ? SLOG2_INFO : SLOG2_WARNING,
                   "Ring-0 128B Warrant pid=%d mode=%u nonce=%llu rc=%d",
                   (int)ctp->info.pid, (unsigned)w.requested_mode, (unsigned long long)w.nonce, rc);
        }
        if (rc != 0) return EACCES;
        break;
    }
    case DCMD_SHIELD_GET_STATS: {
        cbf_shield_refresh_percentiles(&g_ctx);
        memcpy(data, &g_ctx.stats, sizeof(g_ctx.stats));
        nbytes = (int)sizeof(g_ctx.stats);
        break;
    }
    default:
        return ENOSYS;
    }

    memset(&msg->o, 0, sizeof(msg->o));
    msg->o.nbytes = nbytes;
    return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + nbytes);
}

static int io_read_handler(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    iofunc_ocb_t *iocb = (iofunc_ocb_t *)ocb;
    int sts = iofunc_read_verify(ctp, msg, iocb, NULL);
    if (sts != EOK) return sts;
    if (iocb->offset > 0) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }
    cbf_shield_refresh_percentiles(&g_ctx);
    char buf[512];
    int len = snprintf(
        buf, sizeof(buf),
        "QNX-Shield /dev/cbf_shield\n"
        "mode=%u aps_id=%u cycles=%llu clamps=%llu violations=%llu wd_trips=%llu "
        "warrant_ok=%llu warrant_rej=%llu p50_ns=%llu p99_ns=%llu max_ns=%llu\n",
        g_ctx.stats.active_mode, g_ctx.stats.aps_partition_id,
        (unsigned long long)g_ctx.stats.total_cycles,
        (unsigned long long)g_ctx.stats.total_clamps,
        (unsigned long long)g_ctx.stats.total_violations,
        (unsigned long long)g_ctx.stats.watchdog_trips,
        (unsigned long long)g_ctx.stats.warrant_accepts,
        (unsigned long long)g_ctx.stats.warrant_rejects,
        (unsigned long long)g_ctx.stats.solve_p50_ns,
        (unsigned long long)g_ctx.stats.solve_p99_ns,
        (unsigned long long)g_ctx.stats.solve_max_ns
    );
    if (len < 0) len = 0;
    MsgReply(ctp->rcvid, len, buf, (size_t)len);
    iocb->offset += len;
    return _RESMGR_NOREPLY;
}

static int raw_ipc_filter_handler(message_context_t *ctp, int code, unsigned flags, void *handle) {
    (void)code; (void)flags; (void)handle;
    const shield_ipc_msg_t *req = (const shield_ipc_msg_t *)ctp->msg;
    shield_cmd_reply_t rep;
    cbf_shield_filter(&g_ctx, &req->io, now_mono_ns(), &rep);
    MsgReply(ctp->rcvid, EOK, &rep, sizeof(rep));
    return 0;
}

static int raw_ipc_batch_filter_handler(message_context_t *ctp, int code, unsigned flags, void *handle) {
    (void)code; (void)flags; (void)handle;
    if ((size_t)ctp->info.msglen < sizeof(shield_batch_hdr_t)) {
        (void)MsgError(ctp->rcvid, EMSGSIZE);
        return 0;
    }

    shield_batch_hdr_t hdr;
    memcpy(&hdr, ctp->msg, sizeof(hdr));
    if (hdr.type != SHIELD_MSG_TYPE_BATCH_FILTER ||
        hdr.subtype != 0u ||
        hdr.count == 0u ||
        hdr.count > SHIELD_BATCH_MAX) {
        (void)MsgError(ctp->rcvid, EINVAL);
        return 0;
    }

    const uint32_t count = hdr.count;
    const size_t req_bytes = (size_t)count * sizeof(shield_filter_io_t);
    const size_t rep_bytes = (size_t)count * sizeof(shield_cmd_reply_t);
    if ((size_t)ctp->info.srcmsglen != sizeof(hdr) + req_bytes ||
        (size_t)ctp->info.dstmsglen < rep_bytes) {
        (void)MsgError(ctp->rcvid, EMSGSIZE);
        return 0;
    }

    const ssize_t got = MsgRead(ctp->rcvid, g_batch_io, req_bytes, sizeof(hdr));
    if (got != (ssize_t)req_bytes) {
        (void)MsgError(ctp->rcvid, EMSGSIZE);
        return 0;
    }

    const uint64_t t_now = now_mono_ns();
    for (uint32_t i = 0; i < count; ++i) {
        cbf_shield_filter(&g_ctx, &g_batch_io[i], t_now, &g_batch_rep[i]);
    }

    iov_t riov[1];
    SETIOV(&riov[0], g_batch_rep, rep_bytes);
    (void)MsgReplyv(ctp->rcvid, EOK, riov, 1);
    return 0;
}

int main(void) {
    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    cbf_shield_init(&g_ctx, SHIELD_KEY_LO, SHIELD_KEY_HI);
    init_qnx_slog2();
    query_qnx_aps_partition();

    dispatch_t *dpp = dispatch_create();
    if (!dpp) { perror("dispatch_create"); return 1; }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max   = 1;
    rattr.msg_max_size = sizeof(shield_ipc_msg_t) + 256;

    static resmgr_connect_funcs_t connect_funcs;
    static resmgr_io_funcs_t      io_funcs;
    static iofunc_attr_t          attr;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.devctl = io_devctl_handler;
    io_funcs.read   = io_read_handler;
    iofunc_attr_init(&attr, S_IFNAM | 0666, 0, 0);

    if (resmgr_attach(dpp, &rattr, SHIELD_DEVICE_PATH, _FTYPE_ANY, 0,
                      &connect_funcs, &io_funcs, &attr) == -1) {
        perror("resmgr_attach /dev/cbf_shield");
        return 1;
    }

    /* Register zero-copy raw MsgSend() single & MsgSendv() batch handlers on the same dispatch channel */
    message_attach(dpp, NULL, SHIELD_MSG_TYPE_FILTER, SHIELD_MSG_TYPE_FILTER,
                   raw_ipc_filter_handler, NULL);
    message_attach(dpp, NULL, SHIELD_MSG_TYPE_BATCH_FILTER, SHIELD_MSG_TYPE_BATCH_FILTER,
                   raw_ipc_batch_filter_handler, NULL);

    /* Drop unnecessary root capabilities after attaching /dev/cbf_shield */
    lock_qnx_procmgr_abilities();

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (!ctp) { perror("dispatch_context_alloc"); return 1; }

    printf("[cbf_shield_resmgr] QNX 8.0 Resource Manager ONLINE at %s (aps_id=%u)\n",
           SHIELD_DEVICE_PATH, g_ctx.stats.aps_partition_id);
    fflush(stdout);

    while (!g_stop) {
        if ((ctp = dispatch_block(ctp)) == NULL) {
            if (errno == EINTR) continue;
            perror("dispatch_block");
            break;
        }
        dispatch_handler(ctp);
    }
    return 0;
}

#else /* Portable macOS/Linux host-simulation Resource Manager over Unix Domain Socket */

#define HOST_SOCK_PATH "/tmp/cbf_shield.sock"

typedef struct {
    uint32_t dcmd;
    union {
        shield_filter_io_t    filter_io;
        shield_warrant_128b_t warrant;
    } payload;
} host_req_t;

int main(void) {
    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    cbf_shield_ctx_t ctx;
    cbf_shield_init(&ctx, SHIELD_KEY_LO, SHIELD_KEY_HI);

    unlink(HOST_SOCK_PATH);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) { perror("socket"); return 1; }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, HOST_SOCK_PATH, sizeof(addr.sun_path) - 1);

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    printf("[cbf_shield_resmgr] Host-sim mode ONLINE at %s (build with qcc for QNX 8.0 /dev/cbf_shield)\n",
           HOST_SOCK_PATH);
    fflush(stdout);

    while (!g_stop) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) {
            if (errno == EINTR) continue;
            break;
        }
        host_req_t req;
        ssize_t n = recv(cli, &req, sizeof(req), MSG_WAITALL);
        if (n >= (ssize_t)sizeof(uint32_t)) {
            if (req.dcmd == DCMD_SHIELD_FILTER) {
                shield_cmd_reply_t rep;
                cbf_shield_filter(&ctx, &req.payload.filter_io, now_mono_ns(), &rep);
                (void)send(cli, &rep, sizeof(rep), 0);
            } else if (req.dcmd == DCMD_SHIELD_WARRANT) {
                int32_t rc = cbf_warrant_apply(&ctx, &req.payload.warrant, now_mono_ns());
                (void)send(cli, &rc, sizeof(rc), 0);
            } else if (req.dcmd == DCMD_SHIELD_GET_STATS) {
                cbf_shield_refresh_percentiles(&ctx);
                (void)send(cli, &ctx.stats, sizeof(ctx.stats), 0);
            }
        }
        close(cli);
    }
    close(srv);
    unlink(HOST_SOCK_PATH);
    return 0;
}

#endif
