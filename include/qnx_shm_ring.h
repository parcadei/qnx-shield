/*
 * qnx_shm_ring.h — Zero-Copy Lock-Free SPSC Shared-Memory Robotics Bus
 *
 * Architecture:
 *   - Two unidirectional, cache-line-aligned (64 B) lock-free SPSC rings mapped
 *     into a single POSIX/QNX shared-memory region (shm_open + ftruncate + mmap MAP_SHARED):
 *       1. req_ring  : Untrusted AI Planner  -> QNX-Shield CBF-QP Safety Filter
 *       2. resp_ring : QNX-Shield Safety Filter -> Motors / Plant
 *   - Strict C11 <stdatomic.h> acquire/release memory ordering on head/tail indices,
 *     paired with a seq_cst Dekker fence on the sleep/wakeup path (zero lost wakeups).
 *   - Zero dynamic allocation (no malloc/calloc/free anywhere).
 *   - On QNX OS 8.0 (__QNX__): real cross-process ChannelCreate() + ConnectAttach() +
 *     MsgSendPulse() / MsgReceivePulse() wakeup notification between fork()'d processes.
 *   - On host (macOS / Linux): portable shm_open() + mmap(MAP_SHARED) + non-blocking pipe
 *     wakeup fallback for native ASan + UBSan verification.
 */
#ifndef QNX_SHM_RING_H
#define QNX_SHM_RING_H

#include "shield_protocol.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __QNX__
#include <sys/neutrino.h>
#include <sys/netmgr.h>
#endif

#define QNX_SHM_RING_MAGIC        0x5153484Du  /* "QSHM" */
#define QNX_SHM_RING_VERSION      1u
#define QNX_SHM_CACHELINE_BYTES   64u
#define QNX_SHM_RING_CAPACITY     1024u        /* power of 2 */
#define QNX_SHM_RING_MASK         (QNX_SHM_RING_CAPACITY - 1u)
#define QNX_SHM_NAME_MAX          32u          /* fits macOS PSHMNAMLEN (31) & QNX /dev/shmem */

_Static_assert((QNX_SHM_RING_CAPACITY & QNX_SHM_RING_MASK) == 0u,
               "QNX_SHM_RING_CAPACITY must be a power of 2");

#ifdef __QNX__
#define QNX_SHM_PULSE_REQ         ((int8_t)(_PULSE_CODE_MINAVAIL + 1))
#define QNX_SHM_PULSE_RESP        ((int8_t)(_PULSE_CODE_MINAVAIL + 2))
#define QNX_SHM_PULSE_SPACE       ((int8_t)(_PULSE_CODE_MINAVAIL + 3))
#define QNX_SHM_PULSE_SHUTDOWN    ((int8_t)(_PULSE_CODE_MINAVAIL + 4))
#else
#define QNX_SHM_PULSE_REQ         ((int8_t)1)
#define QNX_SHM_PULSE_RESP        ((int8_t)2)
#define QNX_SHM_PULSE_SPACE       ((int8_t)3)
#define QNX_SHM_PULSE_SHUTDOWN    ((int8_t)4)
#endif

typedef enum {
    QNX_SHM_ROLE_PRODUCER = 0,  /* AI Planner / Plant driver (writes req, reads resp) */
    QNX_SHM_ROLE_CONSUMER = 1   /* QNX-Shield CBF-QP filter  (reads req, writes resp) */
} qnx_shm_role_t;

/*
 * Zero-copy request slot (AI -> Shield), 64-byte cache-line aligned.
 * Producer writes directly into slot; Consumer passes &slot->io directly to cbf_shield_filter().
 */
typedef struct {
    _Alignas(QNX_SHM_CACHELINE_BYTES) uint64_t frame_seq;
    uint64_t           send_ts_ns;
    uint64_t           send_cycle;
    shield_filter_io_t io;
} qnx_shm_req_slot_t;

_Static_assert(_Alignof(qnx_shm_req_slot_t) == QNX_SHM_CACHELINE_BYTES,
               "qnx_shm_req_slot_t must be 64-byte aligned");
_Static_assert((sizeof(qnx_shm_req_slot_t) % QNX_SHM_CACHELINE_BYTES) == 0u,
               "qnx_shm_req_slot_t size must be a multiple of 64 bytes");

/*
 * Zero-copy response slot (Shield -> Motors/Plant), 64-byte cache-line aligned.
 * Consumer writes cbf_shield_filter() output directly into &slot->reply.
 */
typedef struct {
    _Alignas(QNX_SHM_CACHELINE_BYTES) uint64_t frame_seq;
    uint64_t           send_ts_ns;
    uint64_t           send_cycle;
    uint64_t           solve_cycles;
    shield_cmd_reply_t reply;
} qnx_shm_resp_slot_t;

_Static_assert(_Alignof(qnx_shm_resp_slot_t) == QNX_SHM_CACHELINE_BYTES,
               "qnx_shm_resp_slot_t must be 64-byte aligned");
_Static_assert((sizeof(qnx_shm_resp_slot_t) % QNX_SHM_CACHELINE_BYTES) == 0u,
               "qnx_shm_resp_slot_t size must be a multiple of 64 bytes");

/*
 * Cache-line-isolated SPSC ring metadata (128 bytes = 2 cache lines).
 *   Line 0 (offset 0)  : Producer-owned head + producer_waiting
 *   Line 1 (offset 64) : Consumer-owned tail + consumer_waiting
 * Zero false sharing between producer writes and consumer writes.
 */
typedef struct {
    _Alignas(QNX_SHM_CACHELINE_BYTES) _Atomic uint64_t head;
    _Atomic uint32_t producer_waiting;
    uint32_t         _pad_p0;
    uint8_t          _pad_p1[QNX_SHM_CACHELINE_BYTES - 16u];

    _Alignas(QNX_SHM_CACHELINE_BYTES) _Atomic uint64_t tail;
    _Atomic uint32_t consumer_waiting;
    uint32_t         _pad_c0;
    uint8_t          _pad_c1[QNX_SHM_CACHELINE_BYTES - 16u];
} qnx_shm_ring_meta_t;

_Static_assert(offsetof(qnx_shm_ring_meta_t, head) == 0u,
               "head must sit at cache line 0");
_Static_assert(offsetof(qnx_shm_ring_meta_t, tail) == QNX_SHM_CACHELINE_BYTES,
               "tail must sit at cache line 1 (64 B)");
_Static_assert(sizeof(qnx_shm_ring_meta_t) == 2u * QNX_SHM_CACHELINE_BYTES,
               "qnx_shm_ring_meta_t must be exactly 128 bytes");

/*
 * Entire shared-memory region mapped MAP_SHARED by both processes.
 */
typedef struct {
    /* Cache line 0: immutable geometry + QNX channel/PID handshake */
    _Alignas(QNX_SHM_CACHELINE_BYTES) _Atomic uint32_t magic;
    uint32_t         version;
    uint32_t         capacity;
    uint32_t         mask;
    _Atomic uint32_t producer_ready;
    _Atomic uint32_t consumer_ready;
    _Atomic uint32_t shutdown;
    int32_t          producer_pid;
    int32_t          consumer_pid;
    int32_t          req_chid;   /* consumer's QNX ChannelCreate() ID */
    int32_t          resp_chid;  /* producer's QNX ChannelCreate() ID */
    uint32_t         _pad_hdr;

    /* Ring metadata (each 128 B, 64 B aligned) */
    qnx_shm_ring_meta_t req_meta;
    qnx_shm_ring_meta_t resp_meta;

    /* Ring slot arrays (each 64 B aligned) */
    qnx_shm_req_slot_t  req_slots[QNX_SHM_RING_CAPACITY];
    qnx_shm_resp_slot_t resp_slots[QNX_SHM_RING_CAPACITY];

    /* Consumer teardown telemetry (written by consumer before exit, read by owner after waitpid) */
    _Alignas(QNX_SHM_CACHELINE_BYTES) uint64_t consumer_frames_processed;
    uint64_t consumer_pulses_sent;
    uint64_t consumer_pulses_rcvd;
    uint64_t consumer_sleep_waits;
} qnx_shm_bus_region_t;

_Static_assert((offsetof(qnx_shm_bus_region_t, req_meta) % QNX_SHM_CACHELINE_BYTES) == 0u,
               "req_meta must be 64-byte aligned");
_Static_assert((offsetof(qnx_shm_bus_region_t, resp_meta) % QNX_SHM_CACHELINE_BYTES) == 0u,
               "resp_meta must be 64-byte aligned");
_Static_assert((offsetof(qnx_shm_bus_region_t, req_slots) % QNX_SHM_CACHELINE_BYTES) == 0u,
               "req_slots must be 64-byte aligned");
_Static_assert((offsetof(qnx_shm_bus_region_t, resp_slots) % QNX_SHM_CACHELINE_BYTES) == 0u,
               "resp_slots must be 64-byte aligned");

/*
 * Process-local bus handle (caller-owned, zero dynamic allocation).
 */
typedef struct {
    char                  shm_name[QNX_SHM_NAME_MAX];
    int                   shm_fd;
    int                   is_owner;
    qnx_shm_role_t        role;
    qnx_shm_bus_region_t *region;
    size_t                region_size;

#ifdef __QNX__
    int                   local_chid;
    int                   peer_coid;
#else
    int                   rx_pipe_fd;  /* blocking read end for incoming wakeups */
    int                   tx_pipe_fd;  /* non-blocking write end for outgoing wakeups */
#endif

    /* Process-local telemetry counters (no shared-memory atomics) */
    uint64_t              pulses_sent;
    uint64_t              pulses_rcvd;
    uint64_t              pulse_errors;
    uint64_t              sleep_waits;
} qnx_shm_bus_t;

/*
 * Lifecycle & cross-process attachment.
 * Returns 0 on success, -1 on error (with errno set where applicable).
 */
int  qnx_shm_bus_create(qnx_shm_bus_t *bus, const char *shm_name);
int  qnx_shm_bus_open(qnx_shm_bus_t *bus, const char *shm_name, qnx_shm_role_t role);

#ifndef __QNX__
/* Attach pre-created pipe FDs for host wakeup fallback before calling qnx_shm_bus_handshake(). */
void qnx_shm_bus_attach_pipes(qnx_shm_bus_t *bus, int rx_pipe_fd, int tx_pipe_fd);
#endif

/*
 * Establish cross-process wakeup link:
 *   - On QNX: ChannelCreate() + publish (pid, chid) + ConnectAttach() to peer channel.
 *   - On host: synchronize ready flags over shared memory.
 * Returns 0 on success, -1 on timeout or error.
 */
int  qnx_shm_bus_handshake(qnx_shm_bus_t *bus, uint32_t timeout_ms);

/* Signal clean shutdown to peer and wake it if blocked. */
void qnx_shm_bus_signal_shutdown(qnx_shm_bus_t *bus);

/* Detach/destroy channels, munmap, close fd, and shm_unlink if owner. */
void qnx_shm_bus_close(qnx_shm_bus_t *bus);

/*
 * Zero-copy SPSC Request Ring (Producer -> Consumer).
 */
qnx_shm_req_slot_t       *qnx_shm_req_reserve(qnx_shm_bus_t *bus);
void                      qnx_shm_req_commit(qnx_shm_bus_t *bus);
const qnx_shm_req_slot_t *qnx_shm_req_peek(qnx_shm_bus_t *bus);
void                      qnx_shm_req_release(qnx_shm_bus_t *bus);

/*
 * Zero-copy SPSC Response Ring (Consumer -> Producer).
 */
qnx_shm_resp_slot_t       *qnx_shm_resp_reserve(qnx_shm_bus_t *bus);
void                       qnx_shm_resp_commit(qnx_shm_bus_t *bus);
const qnx_shm_resp_slot_t *qnx_shm_resp_peek(qnx_shm_bus_t *bus);
void                       qnx_shm_resp_release(qnx_shm_bus_t *bus);

/*
 * Adaptive spin + MsgReceivePulse() (QNX) / pipe read (host) wait helpers.
 * Return: 1 = ready, 0 = peer shutdown & drained, -1 = error.
 */
int qnx_shm_wait_req(qnx_shm_bus_t *bus, uint32_t spin_iters);
int qnx_shm_wait_req_space(qnx_shm_bus_t *bus, uint32_t spin_iters);
int qnx_shm_wait_resp(qnx_shm_bus_t *bus, uint32_t spin_iters);
int qnx_shm_wait_resp_space(qnx_shm_bus_t *bus, uint32_t spin_iters);

/* Non-blocking occupancy inspection. */
uint64_t qnx_shm_req_count(const qnx_shm_bus_t *bus);
uint64_t qnx_shm_resp_count(const qnx_shm_bus_t *bus);

#endif /* QNX_SHM_RING_H */
