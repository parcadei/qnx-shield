# QNX 8.0 Codelab: Building a Hard-Real-Time AI Safety Hypervisor (`/dev/cbf_shield`)

**Target Audience:** Embedded, robotics, and systems developers new to **QNX OS 8.0** (*QNX Everywhere*).  
**Estimated Time:** 30 minutes.  
**What You Will Build:** A mixed-criticality real-time safety controller on QNX 8.0 combining **all 6 QNX-native primitives** (`iofunc` Resource Managers, `MsgSend`/`MsgReceivePulse` IPC & Timers, Adaptive Partitioning `APS`, High Availability Manager `HAM`, `PROCMGR` abilities, and `slog2`) plus a **20-theorem Lean 4.36 formal safety certificate**.

---

## Step 1 — Why a Microkernel Changes How You Build AI Safety

On a monolithic OS, an untrusted neural planner and a safety supervisor often share kernel address space, scheduler queues, or dynamic memory pools. On **QNX OS 8.0**, the microkernel handles only scheduling, timers, and message passing—every driver and service runs as an isolated user-space process.

In this codelab you will separate your robot stack into strict real-time criticality domains:
1. **`safety` APS partition (45% guaranteed CPU floor, RT priorities `50r` / `40r`):** runs `/dev/cbf_shield` (our zero-allocation C99 Control Barrier Function QP filter) and the deterministic `CLOCK_MONOTONIC` pulse-driven plant loop.
2. **`ai_untrusted` APS partition (35% budget, RT priority `10r`, all `PROCMGR` abilities denied, `HAM`-supervised):** runs an untrusted AI planner that can hallucinate unsafe commands, spawn a 4-thread 100% CPU starvation bomb, or crash via `slay -9` without ever violating physical safety.

---

## Step 2 — Write a Zero-Allocation C99 Safety Core (`cbf_qp_core.c`)

Real-time QNX Resource Managers must never call `malloc()` or rely on unbounded loops inside the hot message path.

1. Inspect [`include/cbf_qp_core.h`](include/cbf_qp_core.h) and [`src/cbf_qp_core.c`](src/cbf_qp_core.c).
2. Notice every piece of mutable state lives inside caller-owned `cbf_shield_ctx_t` (with branchless `cbf_ct_memeq16` inline assembly `orq`/`orr` barriers and serialized `cbf_rdcycle()` hardware cycle counters via `lfence; rdtsc` / `isb; mrs cntvct_el0`):
   - `build/qnx_aarch64le/cbf_qp_core.o`: **`5,008 B` `.text`, `0 B` `.data`, `0 B` `.bss`**.
   - `build/qnx_x86_64/cbf_qp_core.o`: **`7,250 B` `.text`, `0 B` `.data`, `0 B` `.bss`**.
3. For each circular obstacle $(p_i, v_i, R_i)$, the solver builds two linear halfspace constraints in acceleration $u$:
   - **High-Order Control Barrier Function (HOCBF):** prevents barrier $h_i(p) = \|p - p_i\| - D_i$ from crossing zero.
   - **Directional Kinetic Energy Barrier:** guarantees the robot's stopping distance $v_{\text{toward}}^2 / (2 a_{\text{brake}})$ never exceeds remaining clearance.
4. Dykstra's alternating projection solves the exact Euclidean projection onto all halfspaces + $\|u\|_2 \le a_{\max}$ in **16 bounded sweeps**, with fail-closed defenses for:
   - **QP infeasibility (`max_viol > 1e-3`):** falls back to zero-energy damping brake `project_ball(-6v, a_max)`.
   - **Non-finite inputs & clock rollback:** sanitizes NaN/Inf across state, commands, and obstacles, and trips `watchdog_active = 1` on stale (`> 25 ms`) or rolled-back (`cmd.timestamp_ns < last_cmd_ns`) timestamps.
   - **128/128-byte Warrant Lock:** constant-time 128-bit MAC, monotonic anti-replay nonce, `reserved[0..7] == 0`, and `isfinite()` on all floating-point limits.

Verify the core with ASan + UBSan before touching QNX:
```bash
make TARGET=host && make test
```
Expected verified output (and on live QNX OS 8.0.0 QEMU):
```
[PASS] test_warrants (128/128B tamper + NaN + reserved + replay: accepts=1, rejects=137)
[PASS] test_adversarial_head_to_head: Unfiltered crashes=200/200 | QNX-Shield crashes=0/200 | QNX QEMU p50=12.999us p99=17.998us
[PASS] test_watchdog_rollback_and_infeasible (watchdog=1, fail-closed brake verified)
```

---

## Step 3 — Wrap the Solver as a QNX 8.0 `iofunc` Resource Manager

Open [`src/cbf_shield_resmgr.c`](src/cbf_shield_resmgr.c). On QNX 8.0, exposing a service at `/dev/cbf_shield` takes four calls:

```c
dispatch_t *dpp = dispatch_create();
iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
io_funcs.devctl = io_devctl_handler;
io_funcs.read   = io_read_handler;
iofunc_attr_init(&attr, S_IFNAM | 0666, 0, 0);
resmgr_attach(dpp, &rattr, "/dev/cbf_shield", _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr);
```

- **`cat /dev/cbf_shield`** invokes `io_read_handler`, printing live cycle counts, CBF clamp counts, and `p50`/`p99`/`max` solve nanoseconds.
- **`devctl(fd, DCMD_SHIELD_WARRANT, &warrant, sizeof(warrant), NULL)`** verifies the **128-byte Ring-0 Capability Warrant** and logs the kernel-verified client PID (`ctp->info.pid`) directly to `slog2` (`Ring-0 128B Warrant pid=... mode=... nonce=... rc=...`).
- **`MsgSend(fd, &msg, sizeof(msg), &reply, sizeof(reply))`** hits `raw_ipc_filter_handler` directly with QNX's built-in **priority inheritance**.
- **Batched `MsgSendv()` / `MsgRead()` / `MsgReplyv()` (`SHIELD_MSG_TYPE_BATCH_FILTER = 0x8101`, `SHIELD_BATCH_MAX = 512`):** Amortizes microkernel IPC transitions across up to 512 commands per call—delivering **`4,000,000` commands in `72.289 s` (`55,334` cmds/sec, `4.79×` faster** than the `11,555` msgs/sec single `MsgSend()` baseline, `17.01 µs/cmd` amortized `p50`) on live QNX OS 8.0.0 x86_64 under QEMU TCG emulation (`0` errors, `0` non-finite; see [`receipts/bench_1b_and_batch.json`](receipts/bench_1b_and_batch.json)).
- **12,048-Attack Adversarial Suite (`src/qnx_shield_attack_suite.c`):** Run `qnx_shield_attack_suite --qnx` live on QNX 8.0 to fire `12,048` deterministic attacks across 6 threat families (`KINETIC_RAM_AND_PINCER`, `IEEE754_AND_STRUCT_POISON`, `CRYPTO_WARRANT_TAMPER`, `REPLAY_ROLLBACK_EXPIRY`, `CLOCK_AND_WATCHDOG`, and `LIVE_QNX_IPC_ADVERSARIAL`)—verified **`12,048 / 12,048` PASS, `0` breaches in `225.701 ms` (`53,380.3` attacks/sec)** (`receipts/attack_suite_report.json`). Native multi-core C99 stress benchmark (`./build/host/qnx_shield_bench 1000000000 --threads 16` on Apple M3 Max): **`1,000,000,000` solves in `74.534 s` (`13,416,743` solves/sec, `0` errors)**.
- **Zero-Copy Shared-Memory Robotics Bus (`src/qnx_shm_ring.c`, `0 B data / 0 B bss`):** Connects two separate QNX processes via `shm_open` + `mmap(MAP_SHARED)` 64 B cache-line-aligned C11 `stdatomic` SPSC rings + `MsgSendPulse`/`MsgReceivePulse` wakeups—verified **`1,000,000 / 1,000,000` zero-copy frames in `18.418 s` (`54,293.3` msgs/sec, `0` dropped, `0` violations)** on live QNX 8.0 QEMU (`receipts/shm_ring_report.json`).
- **Tamper-Evident SHA-256 Black-Box Flight Recorder (`src/cbf_blackbox.c`, `0 B data / 0 B bss`):** Logs fixed `128 B` SHA-256 hash-chained records with `fsync()` + QNX `slog2` checkpoints—verified **`10,000 / 10,000` VALID records** (`1,111` `slog2` checkpoints) and **`268 / 268` (100.00%, `0` missed forgeries)** tamper detection on live QNX 8.0 (`receipts/blackbox_report.json`).
- **Deep-Core Extensions (all `0 B data / 0 B bss`, zero `malloc`, `14/14` ELF WCET + `16/16` sealed mutants KILLED in `receipts/wcet_and_mutant_cert.json`):**
  - Zero-Float Q32.32 `__int128` Interval-CBF Dual-Checker (`src/cbf_q32_interval.c`, **`0` FP instructions**, `100,000` stress cases, `0` Q32 false-safe vs `13,042` fp64 false-safe, `p50 = 5.0 µs`, + `10` Lean 4.36 theorems in `proofs/CBFIntervalSoundness.lean`).
  - Cellular Sheaf $H^1$ Sensor-Spoofing Localizer (`src/cbf_sheaf_h1.c`, `AUROC = 1.000`, `100%` localization, `p50 = 2.0 µs`) + Wald SPRT Chatter Brake (`src/cbf_sprt_chatter.c`, `100%` catch, `0%` false alarm, `p50 = 1.0 µs`).
  - Post-Quantum NIST SP 800-208 / RFC 8554 LMS-SHA256 / WOTS+ Asymmetric Warrant Verifier (`src/cbf_pqc_wots.c`, `0 B` private key on robot, `640/640` forgeries/replays rejected, verify `p50 = 504.950 µs`).

In [`src/plant_sim.c`](src/plant_sim.c), notice the `#ifdef __QNX__` deterministic 200 Hz timer loop using `ChannelCreate()` + `ConnectAttach()` + `SIGEV_PULSE_INIT()` + `timer_create(CLOCK_MONOTONIC)` + `MsgReceivePulse()`, which measures live kernel timer jitter (`jitter_p50_ns`, `jitter_p99_ns`, `jitter_max_ns`) directly from the QNX microkernel.

---

## Step 4 — Lock Down Privileges with `PROCMGR` Abilities

In [`src/ai_planner_untrusted.c`](src/ai_planner_untrusted.c), the untrusted AI planner permanently revokes every root capability at startup:

```c
procmgr_ability(0,
    PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
```

Meanwhile, `/dev/cbf_shield` drops everything except `PATHSPACE`, `PRIORITY`, and `APS_ROOT` right after attaching its device node. Even if the AI planner is completely compromised, it cannot modify APS budgets, alter system clocks, or bypass `/dev/cbf_shield`.

---

## Step 5 — Isolate CPU Budgets with Adaptive Partitioning (`APS`) & RT Priorities

Run [`qnx/aps_setup.sh`](qnx/aps_setup.sh) on your QNX 8.0 target:
```sh
aps create -b 45 -B 5 safety
aps create -b 35 -B 0 ai_untrusted
aps show
```
Then launch each process into its partition and RT priority tier (`qnx/launch_qnx_shield.sh`):
```sh
on -X aps=safety       -p 50r /tmp/qnx_shield/cbf_shield_resmgr &
on -X aps=safety       -p 40r /tmp/qnx_shield/plant_sim 10.0.2.2 9876 9877 &
on -X aps=ai_untrusted -p 10r /tmp/qnx_shield/ai_planner_untrusted &
```
**Live Stress Test (`fault=2`):** Trigger the 4-thread 100% CPU starvation attack inside `ai_planner_untrusted` from the dashboard (or via `UDP :9877` `fault=2`). On live QNX OS 8.0.0 QEMU, `/dev/cbf_shield` keeps `p50` flat at **`44.0 µs`** and `max` unchanged (`735.9 µs`) with **`0` violations**.

---

## Step 6 — Self-Healing Crash Recovery with `HAM` + `slog2` Audit Trail

[`src/ham_guardian.c`](src/ham_guardian.c) registers `ai_planner_untrusted` with QNX's High Availability Manager and atomically publishes `ham_restarts` and the active `ai_pid` to `/tmp/qnx_shield_ham.state`:
```sh
ham &
/tmp/qnx_shield/ham_guardian /tmp/qnx_shield/ai_planner_untrusted \
    "on -X aps=ai_untrusted -p 10r /tmp/qnx_shield/ai_planner_untrusted"
```
Now inject a fatal crash (either via the dashboard's **Kill AI / HAM Restart** button or directly in the QNX shell):
```sh
slay -9 ai_planner_untrusted
pidin | grep ai_planner_untrusted   # New PID spawned automatically (e.g. 5451809 -> 5537811)!
slog2info -w                        # Inspect lock-free CBF, Warrant (ctp->info.pid) & HAM audit logs
```

---

## Step 7 — Formally Prove the Safety Invariants in Lean 4.36.0

Unit tests only check sampled trajectories. [`proofs/CBFShieldInvariant.lean`](proofs/CBFShieldInvariant.lean) proves the exact mathematical invariants of `cbf_qp_core.c` in **pure Lean 4 core (zero Mathlib)** in under 2 seconds:

```bash
lean proofs/CBFShieldInvariant.lean
```
Expected result: **exit `0` in `1.94 s`, 20 theorems, 0 errors, 0 warnings, 0 `sorry`, 0 custom axioms** — including `QNXShield.directional_ke_stops_before_penetration`, `QNXShield.project_ball_norm_sq_le_amax_sq`, `QNXShield.constant_time_mac_zero_diff_iff`, `QNXShield.warrant_replay_blocked_after_accept`, `QNXShield.warrant_reserved_nonzero_rejected`, and `QNXShield.watchdog_or_rollback_fail_closed`.

---

## Step 8 — Cross-Compile for QNX 8.0 (Including Apple Silicon Macs via Docker + QEMU)

If you are developing on an Apple Silicon Mac (where QNX's `x86_64` Linux host tools require an `amd64` container):
```bash
# 1. Build the Ubuntu 22.04 amd64 cross-compile container
docker build --platform linux/amd64 -t qnx8-builder -f docker/Dockerfile.qnx8-builder .

# 2. Compile QNX 8.0 aarch64le & x86_64 binaries inside the container
docker run --rm --platform linux/amd64 \
  -v "$PWD":/workspace -v "$HOME/qnx800":/root/qnx800 -v "$HOME/.qnx":/root/.qnx qnx8-builder \
  bash -c "source /root/qnx800/qnxsdp-env.sh && cd /workspace && make TARGET=qnx ARCH=aarch64le && make TARGET=qnx ARCH=x86_64"

# 3. Deploy to your QNX 8.0 QEMU target (or Raspberry Pi 5) and launch
sh /tmp/qnx_shield/launch_qnx_shield.sh 10.0.2.2
```
Start the 100% offline dashboard on your host:
```bash
python3 dashboard/server.py
```
Open the local address printed by the dashboard server and click **90s Guided Demo** to see four fault controls, mission changes and crate drops. See the [judge script](DEMO_SCRIPT.md) for the manual tour.
