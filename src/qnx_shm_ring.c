/*
 * qnx_shm_ring.c — Zero-Copy Lock-Free SPSC Shared-Memory Robotics Bus Implementation
 *
 * Invariants:
 *   - 0 B mutable global __DATA / .bss
 *   - Zero dynamic allocation (no malloc/calloc/free)
 *   - Strict C11 <stdatomic.h> acquire/release ordering on SPSC head/tail +
 *     seq_cst Dekker fence on wakeup arming (eliminates StoreLoad lost-wakeup race)
 *   - Clean shm_unlink() on owner teardown
 */
#define _DEFAULT_SOURCE

#include "qnx_shm_ring.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#ifndef __QNX__
#include <signal.h>
#endif
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static inline void cpu_relax(void) {
#if defined(__x86_64__)
    __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#else
    sched_yield();
#endif
}

static inline uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline void sleep_short_us(uint32_t us) {
    struct timespec req;
    req.tv_sec  = (time_t)(us / 1000000u);
    req.tv_nsec = (long)((us % 1000000u) * 1000u);
    (void)nanosleep(&req, NULL);
}

static void bus_init_defaults(qnx_shm_bus_t *bus, qnx_shm_role_t role, int is_owner) {
    memset(bus, 0, sizeof(*bus));
    bus->shm_fd   = -1;
    bus->is_owner = is_owner;
    bus->role     = role;
    bus->region   = NULL;
    bus->region_size = sizeof(qnx_shm_bus_region_t);
#ifdef __QNX__
    bus->local_chid = -1;
    bus->peer_coid  = -1;
#else
    bus->rx_pipe_fd = -1;
    bus->tx_pipe_fd = -1;
#endif
}

static inline void notify_peer(qnx_shm_bus_t *bus, int8_t code, int32_t val) {
#ifdef __QNX__
    if (bus->peer_coid >= 0) {
        for (uint32_t attempt = 0u; attempt < 64u; ++attempt) {
            if (MsgSendPulse(bus->peer_coid, -1, code, val) == 0) {
                bus->pulses_sent++;
                return;
            }
            if (errno != EAGAIN) {
                break;
            }
            cpu_relax();
        }
        bus->pulse_errors++;
    }
#else
    (void)val;
    if (bus->tx_pipe_fd >= 0) {
        uint8_t b = (uint8_t)code;
        ssize_t n;
        do {
            n = write(bus->tx_pipe_fd, &b, 1u);
        } while (n < 0 && errno == EINTR);
        if (n == 1) {
            bus->pulses_sent++;
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            bus->pulse_errors++;
        }
    }
#endif
}

static inline int wait_peer_pulse(qnx_shm_bus_t *bus) {
#ifdef __QNX__
    if (bus->local_chid < 0) {
        errno = EINVAL;
        return -1;
    }
    struct _pulse pulse;
    for (;;) {
        /* 50 ms receive timeout guard prevents indefinite block even on transient kernel EAGAIN */
        uint64_t timeout_ns = 50000000ULL;
        if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, &timeout_ns, NULL) == -1) {
            return -1;
        }
        int r = MsgReceivePulse(bus->local_chid, &pulse, sizeof(pulse), NULL);
        if (r == 0) {
            bus->pulses_rcvd++;
            return 0;
        }
        if (errno == ETIMEDOUT) {
            return 0; /* caller re-checks lock-free ring and shutdown flag */
        }
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
#else
    if (bus->rx_pipe_fd < 0) {
        errno = EINVAL;
        return -1;
    }
    uint8_t buf[64];
    for (;;) {
        ssize_t n = read(bus->rx_pipe_fd, buf, sizeof(buf));
        if (n > 0) {
            bus->pulses_rcvd += (uint64_t)n;
            return 0;
        }
        if (n == 0) {
            if (atomic_load_explicit(&bus->region->shutdown, memory_order_acquire) != 0u) {
                return 0; /* clean peer shutdown */
            }
            errno = EPIPE;
            return -1; /* unexpected peer disconnect */
        }
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
#endif
}

int qnx_shm_bus_create(qnx_shm_bus_t *bus, const char *shm_name) {
    if (!bus || !shm_name || shm_name[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    size_t len = strlen(shm_name);
    if (len < 2u || len >= QNX_SHM_NAME_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }

    bus_init_defaults(bus, QNX_SHM_ROLE_PRODUCER, 0);

    int fd = shm_open(shm_name, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) {
        return -1;
    }
    /* Only claim ownership after O_EXCL creation succeeds so failed open never unlinks peer */
    bus->is_owner = 1;
    memcpy(bus->shm_name, shm_name, len + 1u);
    bus->shm_fd = fd;

    if (ftruncate(fd, (off_t)bus->region_size) != 0) {
        int saved = errno;
        close(fd);
        shm_unlink(shm_name);
        bus->shm_fd = -1;
        bus->is_owner = 0;
        bus->shm_name[0] = '\0';
        errno = saved;
        return -1;
    }

    void *addr = mmap(NULL, bus->region_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (addr == MAP_FAILED) {
        int saved = errno;
        close(fd);
        shm_unlink(shm_name);
        bus->shm_fd = -1;
        bus->is_owner = 0;
        bus->shm_name[0] = '\0';
        errno = saved;
        return -1;
    }

    qnx_shm_bus_region_t *reg = (qnx_shm_bus_region_t *)addr;
    memset(reg, 0, sizeof(*reg));

    reg->version      = QNX_SHM_RING_VERSION;
    reg->capacity     = QNX_SHM_RING_CAPACITY;
    reg->mask         = QNX_SHM_RING_MASK;
    reg->producer_pid = 0;
    reg->consumer_pid = 0;
    reg->req_chid     = -1;
    reg->resp_chid    = -1;

    atomic_init(&reg->magic, 0u);
    atomic_init(&reg->producer_ready, 0u);
    atomic_init(&reg->consumer_ready, 0u);
    atomic_init(&reg->shutdown, 0u);

    atomic_init(&reg->req_meta.head, 0ULL);
    atomic_init(&reg->req_meta.producer_waiting, 0u);
    atomic_init(&reg->req_meta.tail, 0ULL);
    atomic_init(&reg->req_meta.consumer_waiting, 0u);

    atomic_init(&reg->resp_meta.head, 0ULL);
    atomic_init(&reg->resp_meta.producer_waiting, 0u);
    atomic_init(&reg->resp_meta.tail, 0ULL);
    atomic_init(&reg->resp_meta.consumer_waiting, 0u);

    /* Publish magic LAST with release semantics so concurrent openers never see half-init state */
    atomic_store_explicit(&reg->magic, QNX_SHM_RING_MAGIC, memory_order_release);

    bus->region = reg;
    return 0;
}

int qnx_shm_bus_open(qnx_shm_bus_t *bus, const char *shm_name, qnx_shm_role_t role) {
    if (!bus || !shm_name || shm_name[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    size_t len = strlen(shm_name);
    if (len < 2u || len >= QNX_SHM_NAME_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }

    bus_init_defaults(bus, role, 0);
    memcpy(bus->shm_name, shm_name, len + 1u);

    int fd = shm_open(shm_name, O_RDWR, 0);
    if (fd < 0) {
        return -1;
    }
    bus->shm_fd = fd;

    struct stat st;
    if (fstat(fd, &st) != 0 || (size_t)st.st_size < bus->region_size) {
        int saved = (errno != 0) ? errno : EPROTO;
        close(fd);
        bus->shm_fd = -1;
        errno = saved;
        return -1;
    }

    void *addr = mmap(NULL, bus->region_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (addr == MAP_FAILED) {
        int saved = errno;
        close(fd);
        bus->shm_fd = -1;
        errno = saved;
        return -1;
    }

    qnx_shm_bus_region_t *reg = (qnx_shm_bus_region_t *)addr;
    if (atomic_load_explicit(&reg->magic, memory_order_acquire) != QNX_SHM_RING_MAGIC ||
        reg->version != QNX_SHM_RING_VERSION ||
        reg->capacity != QNX_SHM_RING_CAPACITY ||
        reg->mask != QNX_SHM_RING_MASK) {
        munmap(addr, bus->region_size);
        close(fd);
        bus->shm_fd = -1;
        errno = EPROTO;
        return -1;
    }

    bus->region = reg;
    return 0;
}

#ifndef __QNX__
void qnx_shm_bus_attach_pipes(qnx_shm_bus_t *bus, int rx_pipe_fd, int tx_pipe_fd) {
    if (!bus) return;
    (void)signal(SIGPIPE, SIG_IGN);
    bus->rx_pipe_fd = rx_pipe_fd;
    bus->tx_pipe_fd = tx_pipe_fd;
    if (tx_pipe_fd >= 0) {
        int fl = fcntl(tx_pipe_fd, F_GETFL, 0);
        if (fl >= 0) {
            (void)fcntl(tx_pipe_fd, F_SETFL, fl | O_NONBLOCK);
        }
    }
}
#endif

int qnx_shm_bus_handshake(qnx_shm_bus_t *bus, uint32_t timeout_ms) {
    if (!bus || !bus->region) {
        errno = EINVAL;
        return -1;
    }
    qnx_shm_bus_region_t *reg = bus->region;

#ifdef __QNX__
    int chid = ChannelCreate(0);
    if (chid < 0) {
        return -1;
    }
    bus->local_chid = chid;

    if (bus->role == QNX_SHM_ROLE_PRODUCER) {
        reg->producer_pid = (int32_t)getpid();
        reg->resp_chid    = chid;
        atomic_store_explicit(&reg->producer_ready, 1u, memory_order_release);

        uint64_t deadline = mono_ns() + (uint64_t)timeout_ms * 1000000ULL;
        while (atomic_load_explicit(&reg->consumer_ready, memory_order_acquire) == 0u) {
            if (atomic_load_explicit(&reg->shutdown, memory_order_acquire) != 0u) {
                errno = ECONNRESET;
                return -1;
            }
            if (mono_ns() >= deadline) {
                atomic_store_explicit(&reg->shutdown, 1u, memory_order_release);
                errno = ETIMEDOUT;
                return -1;
            }
            sleep_short_us(200u);
        }

        int coid = ConnectAttach(ND_LOCAL_NODE, (pid_t)reg->consumer_pid,
                                 reg->req_chid, _NTO_SIDE_CHANNEL, 0);
        if (coid < 0) {
            atomic_store_explicit(&reg->shutdown, 1u, memory_order_release);
            return -1;
        }
        bus->peer_coid = coid;
    } else {
        reg->consumer_pid = (int32_t)getpid();
        reg->req_chid     = chid;
        atomic_store_explicit(&reg->consumer_ready, 1u, memory_order_release);

        uint64_t deadline = mono_ns() + (uint64_t)timeout_ms * 1000000ULL;
        while (atomic_load_explicit(&reg->producer_ready, memory_order_acquire) == 0u) {
            if (atomic_load_explicit(&reg->shutdown, memory_order_acquire) != 0u) {
                errno = ECONNRESET;
                return -1;
            }
            if (mono_ns() >= deadline) {
                atomic_store_explicit(&reg->shutdown, 1u, memory_order_release);
                errno = ETIMEDOUT;
                return -1;
            }
            sleep_short_us(200u);
        }

        int coid = ConnectAttach(ND_LOCAL_NODE, (pid_t)reg->producer_pid,
                                 reg->resp_chid, _NTO_SIDE_CHANNEL, 0);
        if (coid < 0) {
            atomic_store_explicit(&reg->shutdown, 1u, memory_order_release);
            return -1;
        }
        bus->peer_coid = coid;
    }
#else
    if (bus->role == QNX_SHM_ROLE_PRODUCER) {
        reg->producer_pid = (int32_t)getpid();
        atomic_store_explicit(&reg->producer_ready, 1u, memory_order_release);

        uint64_t deadline = mono_ns() + (uint64_t)timeout_ms * 1000000ULL;
        while (atomic_load_explicit(&reg->consumer_ready, memory_order_acquire) == 0u) {
            if (mono_ns() >= deadline) {
                errno = ETIMEDOUT;
                return -1;
            }
            sleep_short_us(200u);
        }
    } else {
        reg->consumer_pid = (int32_t)getpid();
        atomic_store_explicit(&reg->consumer_ready, 1u, memory_order_release);

        uint64_t deadline = mono_ns() + (uint64_t)timeout_ms * 1000000ULL;
        while (atomic_load_explicit(&reg->producer_ready, memory_order_acquire) == 0u) {
            if (mono_ns() >= deadline) {
                errno = ETIMEDOUT;
                return -1;
            }
            sleep_short_us(200u);
        }
    }
#endif
    return 0;
}

void qnx_shm_bus_signal_shutdown(qnx_shm_bus_t *bus) {
    if (!bus || !bus->region) return;
    atomic_store_explicit(&bus->region->shutdown, 1u, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    notify_peer(bus, QNX_SHM_PULSE_SHUTDOWN, 0);
}

void qnx_shm_bus_close(qnx_shm_bus_t *bus) {
    if (!bus) return;
#ifdef __QNX__
    if (bus->peer_coid >= 0) {
        (void)ConnectDetach(bus->peer_coid);
        bus->peer_coid = -1;
    }
    if (bus->local_chid >= 0) {
        (void)ChannelDestroy(bus->local_chid);
        bus->local_chid = -1;
    }
#else
    if (bus->rx_pipe_fd >= 0) {
        close(bus->rx_pipe_fd);
        bus->rx_pipe_fd = -1;
    }
    if (bus->tx_pipe_fd >= 0) {
        close(bus->tx_pipe_fd);
        bus->tx_pipe_fd = -1;
    }
#endif
    if (bus->region) {
        (void)munmap(bus->region, bus->region_size);
        bus->region = NULL;
    }
    if (bus->shm_fd >= 0) {
        close(bus->shm_fd);
        bus->shm_fd = -1;
    }
    if (bus->is_owner && bus->shm_name[0] != '\0') {
        (void)shm_unlink(bus->shm_name);
        bus->shm_name[0] = '\0';
        bus->is_owner = 0;
    }
}

/* ========================= Request Ring (Producer -> Consumer) ========================= */

qnx_shm_req_slot_t *qnx_shm_req_reserve(qnx_shm_bus_t *bus) {
    qnx_shm_bus_region_t *reg = bus->region;
    uint64_t h = atomic_load_explicit(&reg->req_meta.head, memory_order_relaxed);
    uint64_t t = atomic_load_explicit(&reg->req_meta.tail, memory_order_acquire);
    if ((h - t) >= QNX_SHM_RING_CAPACITY) {
        return NULL;
    }
    return &reg->req_slots[h & QNX_SHM_RING_MASK];
}

void qnx_shm_req_commit(qnx_shm_bus_t *bus) {
    qnx_shm_bus_region_t *reg = bus->region;
    uint64_t h = atomic_load_explicit(&reg->req_meta.head, memory_order_relaxed);
    atomic_store_explicit(&reg->req_meta.head, h + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    if (atomic_load_explicit(&reg->req_meta.consumer_waiting, memory_order_relaxed) != 0u) {
        notify_peer(bus, QNX_SHM_PULSE_REQ, (int32_t)((h + 1ULL) & 0x7FFFFFFFULL));
    }
}

const qnx_shm_req_slot_t *qnx_shm_req_peek(qnx_shm_bus_t *bus) {
    qnx_shm_bus_region_t *reg = bus->region;
    uint64_t t = atomic_load_explicit(&reg->req_meta.tail, memory_order_relaxed);
    uint64_t h = atomic_load_explicit(&reg->req_meta.head, memory_order_acquire);
    if (t == h) {
        return NULL;
    }
    return &reg->req_slots[t & QNX_SHM_RING_MASK];
}

void qnx_shm_req_release(qnx_shm_bus_t *bus) {
    qnx_shm_bus_region_t *reg = bus->region;
    uint64_t t = atomic_load_explicit(&reg->req_meta.tail, memory_order_relaxed);
    atomic_store_explicit(&reg->req_meta.tail, t + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    if (atomic_load_explicit(&reg->req_meta.producer_waiting, memory_order_relaxed) != 0u) {
        notify_peer(bus, QNX_SHM_PULSE_SPACE, (int32_t)((t + 1ULL) & 0x7FFFFFFFULL));
    }
}

/* ========================= Response Ring (Consumer -> Producer) ========================= */

qnx_shm_resp_slot_t *qnx_shm_resp_reserve(qnx_shm_bus_t *bus) {
    qnx_shm_bus_region_t *reg = bus->region;
    uint64_t h = atomic_load_explicit(&reg->resp_meta.head, memory_order_relaxed);
    uint64_t t = atomic_load_explicit(&reg->resp_meta.tail, memory_order_acquire);
    if ((h - t) >= QNX_SHM_RING_CAPACITY) {
        return NULL;
    }
    return &reg->resp_slots[h & QNX_SHM_RING_MASK];
}

void qnx_shm_resp_commit(qnx_shm_bus_t *bus) {
    qnx_shm_bus_region_t *reg = bus->region;
    uint64_t h = atomic_load_explicit(&reg->resp_meta.head, memory_order_relaxed);
    atomic_store_explicit(&reg->resp_meta.head, h + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    if (atomic_load_explicit(&reg->resp_meta.consumer_waiting, memory_order_relaxed) != 0u) {
        notify_peer(bus, QNX_SHM_PULSE_RESP, (int32_t)((h + 1ULL) & 0x7FFFFFFFULL));
    }
}

const qnx_shm_resp_slot_t *qnx_shm_resp_peek(qnx_shm_bus_t *bus) {
    qnx_shm_bus_region_t *reg = bus->region;
    uint64_t t = atomic_load_explicit(&reg->resp_meta.tail, memory_order_relaxed);
    uint64_t h = atomic_load_explicit(&reg->resp_meta.head, memory_order_acquire);
    if (t == h) {
        return NULL;
    }
    return &reg->resp_slots[t & QNX_SHM_RING_MASK];
}

void qnx_shm_resp_release(qnx_shm_bus_t *bus) {
    qnx_shm_bus_region_t *reg = bus->region;
    uint64_t t = atomic_load_explicit(&reg->resp_meta.tail, memory_order_relaxed);
    atomic_store_explicit(&reg->resp_meta.tail, t + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    if (atomic_load_explicit(&reg->resp_meta.producer_waiting, memory_order_relaxed) != 0u) {
        notify_peer(bus, QNX_SHM_PULSE_SPACE, (int32_t)((t + 1ULL) & 0x7FFFFFFFULL));
    }
}

/* ========================= Adaptive Spin + Pulse Wait Helpers ========================= */

int qnx_shm_wait_req(qnx_shm_bus_t *bus, uint32_t spin_iters) {
    qnx_shm_bus_region_t *reg = bus->region;
    for (;;) {
        for (uint32_t s = 0; s < spin_iters; ++s) {
            if (qnx_shm_req_peek(bus) != NULL) return 1;
            if (atomic_load_explicit(&reg->shutdown, memory_order_acquire) != 0u) {
                return (qnx_shm_req_peek(bus) != NULL) ? 1 : 0;
            }
            cpu_relax();
        }
        atomic_store_explicit(&reg->req_meta.consumer_waiting, 1u, memory_order_relaxed);
        atomic_thread_fence(memory_order_seq_cst);
        if (qnx_shm_req_peek(bus) != NULL) {
            atomic_store_explicit(&reg->req_meta.consumer_waiting, 0u, memory_order_relaxed);
            return 1;
        }
        if (atomic_load_explicit(&reg->shutdown, memory_order_acquire) != 0u) {
            int has_more = (qnx_shm_req_peek(bus) != NULL) ? 1 : 0;
            atomic_store_explicit(&reg->req_meta.consumer_waiting, 0u, memory_order_relaxed);
            return has_more;
        }
        bus->sleep_waits++;
        int rc = wait_peer_pulse(bus);
        atomic_store_explicit(&reg->req_meta.consumer_waiting, 0u, memory_order_relaxed);
        if (rc < 0) return -1;
    }
}

int qnx_shm_wait_req_space(qnx_shm_bus_t *bus, uint32_t spin_iters) {
    qnx_shm_bus_region_t *reg = bus->region;
    for (;;) {
        for (uint32_t s = 0; s < spin_iters; ++s) {
            if (qnx_shm_req_reserve(bus) != NULL) return 1;
            if (atomic_load_explicit(&reg->shutdown, memory_order_acquire) != 0u) return 0;
            cpu_relax();
        }
        atomic_store_explicit(&reg->req_meta.producer_waiting, 1u, memory_order_relaxed);
        atomic_thread_fence(memory_order_seq_cst);
        if (qnx_shm_req_reserve(bus) != NULL) {
            atomic_store_explicit(&reg->req_meta.producer_waiting, 0u, memory_order_relaxed);
            return 1;
        }
        if (atomic_load_explicit(&reg->shutdown, memory_order_acquire) != 0u) {
            atomic_store_explicit(&reg->req_meta.producer_waiting, 0u, memory_order_relaxed);
            return 0;
        }
        bus->sleep_waits++;
        int rc = wait_peer_pulse(bus);
        atomic_store_explicit(&reg->req_meta.producer_waiting, 0u, memory_order_relaxed);
        if (rc < 0) return -1;
    }
}

int qnx_shm_wait_resp(qnx_shm_bus_t *bus, uint32_t spin_iters) {
    qnx_shm_bus_region_t *reg = bus->region;
    for (;;) {
        for (uint32_t s = 0; s < spin_iters; ++s) {
            if (qnx_shm_resp_peek(bus) != NULL) return 1;
            if (atomic_load_explicit(&reg->shutdown, memory_order_acquire) != 0u) {
                return (qnx_shm_resp_peek(bus) != NULL) ? 1 : 0;
            }
            cpu_relax();
        }
        atomic_store_explicit(&reg->resp_meta.consumer_waiting, 1u, memory_order_relaxed);
        atomic_thread_fence(memory_order_seq_cst);
        if (qnx_shm_resp_peek(bus) != NULL) {
            atomic_store_explicit(&reg->resp_meta.consumer_waiting, 0u, memory_order_relaxed);
            return 1;
        }
        if (atomic_load_explicit(&reg->shutdown, memory_order_acquire) != 0u) {
            int has_more = (qnx_shm_resp_peek(bus) != NULL) ? 1 : 0;
            atomic_store_explicit(&reg->resp_meta.consumer_waiting, 0u, memory_order_relaxed);
            return has_more;
        }
        bus->sleep_waits++;
        int rc = wait_peer_pulse(bus);
        atomic_store_explicit(&reg->resp_meta.consumer_waiting, 0u, memory_order_relaxed);
        if (rc < 0) return -1;
    }
}

int qnx_shm_wait_resp_space(qnx_shm_bus_t *bus, uint32_t spin_iters) {
    qnx_shm_bus_region_t *reg = bus->region;
    for (;;) {
        for (uint32_t s = 0; s < spin_iters; ++s) {
            if (qnx_shm_resp_reserve(bus) != NULL) return 1;
            if (atomic_load_explicit(&reg->shutdown, memory_order_acquire) != 0u) return 0;
            cpu_relax();
        }
        atomic_store_explicit(&reg->resp_meta.producer_waiting, 1u, memory_order_relaxed);
        atomic_thread_fence(memory_order_seq_cst);
        if (qnx_shm_resp_reserve(bus) != NULL) {
            atomic_store_explicit(&reg->resp_meta.producer_waiting, 0u, memory_order_relaxed);
            return 1;
        }
        if (atomic_load_explicit(&reg->shutdown, memory_order_acquire) != 0u) {
            atomic_store_explicit(&reg->resp_meta.producer_waiting, 0u, memory_order_relaxed);
            return 0;
        }
        bus->sleep_waits++;
        int rc = wait_peer_pulse(bus);
        atomic_store_explicit(&reg->resp_meta.producer_waiting, 0u, memory_order_relaxed);
        if (rc < 0) return -1;
    }
}

uint64_t qnx_shm_req_count(const qnx_shm_bus_t *bus) {
    uint64_t h = atomic_load_explicit(&bus->region->req_meta.head, memory_order_acquire);
    uint64_t t = atomic_load_explicit(&bus->region->req_meta.tail, memory_order_acquire);
    return h - t;
}

uint64_t qnx_shm_resp_count(const qnx_shm_bus_t *bus) {
    uint64_t h = atomic_load_explicit(&bus->region->resp_meta.head, memory_order_acquire);
    uint64_t t = atomic_load_explicit(&bus->region->resp_meta.tail, memory_order_acquire);
    return h - t;
}
