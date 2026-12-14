# QNX-Shield (`/dev/cbf_shield`)

**A Hard-Real-Time, Zero-Allocation C99 Control-Barrier-Function (CBF-QP) Safety Hypervisor for Untrusted AI & Robotics on QNX OS 8.0 — Backed by a 30-Theorem Lean 4.36 Formal Proof, Zero-Float Q32.32 Interval Dual-Checker, Sheaf $H^1$ & Wald SPRT Monitors, Post-Quantum LMS-SHA256 Warrants, and 14/14 ELF WCET Certification**

> **Track:** Low-level Software *(+ Best Use of QNX-Specific Technologies & Best Codelab / Tutorial)*  
> **Target:** QNX SDP 8.0 (`aarch64le` & `x86_64`, QEMU & Raspberry Pi 5)  
> **License:** MIT ([`LICENSE`](LICENSE))

---

## Why QNX-Shield Exists

Modern robotics and autonomous vehicles increasingly rely on neural planners (VLAs, LLMs, RL policies) that **hallucinate unsafe accelerations, suffer unpredictable latency spikes, or crash outright**. Running an untrusted AI planner inside a monolithic OS means a single memory corruption, CPU spin bug, or stalled process can compromise physical safety.

**QNX-Shield** implements a formal **STAMP Safety Control Structure** directly on **QNX OS 8.0**, placing a mathematically certified, `0 B __DATA`, `0 B __BSS`, zero-`malloc` **High-Order Control Barrier Function + Directional Kinetic Energy (`CBF-QP`)** safety filter inside an isolated user-space **QNX Resource Manager (`/dev/cbf_shield`)** strictly between the untrusted AI planner and the physical actuators.

---

## All 6 Native QNX 8.0 Microkernel Primitives Working Together

| # | QNX 8.0 Primitive | Exact Role in QNX-Shield | Source File |
|---|---|---|---|
| 1 | **`iofunc` Resource Manager** (`/dev/cbf_shield`) | Exposes the C99 CBF-QP safety controller as an isolated user-space POSIX/QNX device (`open`, `read`, `devctl`) | [`src/cbf_shield_resmgr.c`](src/cbf_shield_resmgr.c) |
| 2 | **Synchronous `MsgSend` / `MsgReceive` / `MsgReply` + `MsgReceivePulse` + Priority Inheritance** | Zero-copy deterministic IPC (`50r` shield > `40r` plant > `30r` guardian > `10r` AI) + native `ChannelCreate` / `timer_create(CLOCK_MONOTONIC)` / `MsgReceivePulse` 200 Hz loop measuring live kernel timer jitter | [`include/shield_protocol.h`](include/shield_protocol.h), [`src/plant_sim.c`](src/plant_sim.c) |
| 3 | **Adaptive Partitioning Scheduler (`APS`)** | Isolates `/dev/cbf_shield` in a hard-guaranteed `safety` partition (`45%` CPU floor, `5 ms` critical budget) vs `ai_untrusted` (`35%` budget); holds flat CBF-QP solve latency under a 4-thread 100%-CPU starvation attack | [`qnx/aps_setup.sh`](qnx/aps_setup.sh) |
| 4 | **High Availability Manager (`HAM`) / Guardian** | Supervises `ai_planner_untrusted` (`ham_attach` + `CONDDEATH` + `ham_action_restart`); when `slay -9` terminates the AI planner mid-trajectory, the Dead-Man Watchdog smoothly brakes to zero energy while HAM auto-restarts the planner and publishes live restart counts + new PIDs | [`src/ham_guardian.c`](src/ham_guardian.c) |
| 5 | **`PROCMGR` Abilities (`procmgr_ability`)** | Enforces strict least-privilege capability lockdown: `ai_planner_untrusted` permanently drops all root abilities; `/dev/cbf_shield` retains only `PATHSPACE`, `PRIORITY`, and `APS_ROOT` | [`src/ai_planner_untrusted.c`](src/ai_planner_untrusted.c) |
| 6 | **System Logger 2 (`slog2`)** | Lock-free binary audit logging of every CBF clamp, `128 B` Ring-0 Warrant accept/reject with kernel-verified client PID (`ctp->info.pid`), Dead-Man Watchdog trip, CPU starvation toggle, and HAM recovery (`slog2info -w`) | [`src/cbf_shield_resmgr.c`](src/cbf_shield_resmgr.c) |

---

## Architecture

```
  ┌─────────────────────────────────────────┐       ┌──────────────────────────────────────────────────┐
  │  APS Partition: ai_untrusted (35% cap)  │       │      APS Partition: safety (45% hard floor)      │
  │  QNX RT Priority: 10r                   │       │      QNX RT Priority: 50r (/dev/cbf_shield)      │
  │  PROCMGR: ALL root abilities DENIED     │       │      PROCMGR: PATHSPACE + PRIORITY + APS only    │
  │  HAM: Supervised (auto-restart)         │       │                                                  │
  │                                         │       │  ┌────────────────────────────────────────────┐  │
  │   ┌───────────────────────────────┐     │MsgSend│  │  /dev/cbf_shield (iofunc Resource Manager) │  │
  │   │  ai_planner_untrusted         │─────┼───────┼─▶│  • C99 0-alloc, 0 B data/bss HOCBF-QP Core │  │
  │   │  (Adversarial / 4-Thr CPU     │◀────┼───────┼──│  • Directional-KE + Infeasibility Brake    │  │
  │   │   Bomb / slay -9 injection)   │MsgReply     │  │  • 128/128B Ring-0 Warrant MAC + ctp->pid  │  │
  │   └───────────────────────────────┘     │       │  │  • 25 ms Dead-Man Watchdog + Rollback Guard│  │
  └─────────────────────────────────────────┘       │  └────────────────────┬───────────────────────┘  │
                                                    │                       │ slog2f()  │ UDP :9876    │
                                                    │                       ▼           ▼              │
                                                    │              [ QNX slogger2 ] [ Offline Dash ]   │
                                                    └──────────────────────────────────────────────────┘
```

---

## Verified Quantitative Results (Live QNX OS 8.0.0 & Host)

| Metric | Unfiltered AI Planner | **QNX-Shield (`/dev/cbf_shield`)** |
|---|---|---|
| Adversarial Obstacle Collisions (200 episodes, QNX 8.0 & Host ASan/UBSan) | **`200 / 200` (100% crash)** | **`0 / 200` (0.0% violations)** |
| Static Mutable Footprint (`build/qnx_aarch64le/cbf_qp_core.o`) | — | **`5,008 B` text, `0 B` data, `0 B` bss, `0` heap allocs** |
| Static Mutable Footprint (`build/qnx_x86_64/cbf_qp_core.o`) | — | **`7,250 B` text, `0 B` data, `0 B` bss, `0` heap allocs** |
| Surgical Cross-Arch Inline Assembly (`cbf_qp_core.h` / `.c`) | — | Branchless `cbf_ct_memeq16` (`orq`/`orr` `__asm__ volatile` barrier, `objdump`-verified) + serialized `cbf_rdcycle()` (`lfence; rdtsc` / `isb; mrs cntvct_el0`) |
| **1,000,000,000 (1B) Native Multi-Core C99 Stress Benchmark** *(Apple M3 Max, 16 threads, native C99)* | — | **`1,000,000,000` solves in `74.534 s` (`13,416,743` solves/sec)**, `0` errors, `0` non-finite, `712,890,642` clamps; `cntvct_el0` `p50=542` / `p99=1,000` ticks; witness `4d5397754de38108b03eb6d06c45f217` ([`receipts/bench_1b_and_batch.json`](receipts/bench_1b_and_batch.json)) |
| **Batched QNX 8.0 `MsgSendv()` IPC Benchmark** *(Live QNX OS 8.0.0 x86_64 under QEMU TCG emulation, `batch=512`)* | — | **`4,000,000` cmds (`7,813` batches) in `72.289 s` (`55,334` cmds/sec, `4.79×` speedup** vs single `MsgSend()` `11,555` msgs/sec baseline); `0` IPC errors, `0` non-finite; amortized `p50 = 17.01 µs/cmd`, solve `p50 = 14 µs` / `p99 = 30 µs`; witness `58395b9cf5417001140ae1ef9f13167c` |
| **Zero-Copy `shm_open` + `MsgSendPulse` SPSC Ring Bus** *(Live QNX OS 8.0.0 x86_64 QEMU TCG, 2 processes, `qnx_shm_ring.o`: `0 B data / 0 B bss`)* | — | **Pipelined (`window=512`): `1,000,000 / 1,000,000` frames in `18.418 s` (`54,293.3` msgs/sec — `4.70×` single `MsgSend`, zero kernel data copies)**, `0` dropped, `0` out-of-order, `0` violations, solve `p50=14 µs`/`p99=41 µs`, witness `f7a10687ab36b9a4198be50bb6cf6cb4`; **Sync `MsgSendPulse` ping-pong (`window=1`): `20,000 / 20,000`** (`0` lost wakeups, `39,934` pulses, RTT `p50=77 µs`, solve `p50=18 µs`, witness `77984045df2d536a0364358ece6e6450`) ([`receipts/shm_ring_report.json`](receipts/shm_ring_report.json)) |
| **Tamper-Evident SHA-256 Black-Box Flight Recorder** *(Live QNX OS 8.0.0 `x86pc` QEMU TCG, `cbf_blackbox.o`: `0 B data / 0 B bss`, pure C99 FIPS 180-4 SHA-256 + `slog2`)* | — | **`10,000 / 10,000` VALID `128 B` records** (`1,280,000` B, `10` `fsync()`s, `1,111` `slog2` checkpoints, chain head `2d229108caca3df002404aeca47d465451083dd6192f3315736722460446fa29`); **Tamper Proof: `268 / 268` DETECTED (`100.00%`, `0` missed forgeries)** across `256` single-byte flips (`128/128` offsets) + `12` structural attacks ([`receipts/blackbox_report.json`](receipts/blackbox_report.json)) |
| **Zero-Float Q32.32 `__int128` Interval-CBF Dual-Checker** *(Live QNX OS 8.0.0 x86_64 QEMU TCG, `cbf_q32_interval.o`: `0 B data/bss`, **`0` FP insns** via `objdump` on both `x86_64` & `aarch64le`)* | `13,042` IEEE-754 `double` false-safe hazards | **`100,000` boundary-ULP & sensor-box cases: `0` Q32 false-safe certifications, `13,042 / 13,042` fp64 hazards caught (`100.0%`)**; live QNX 8.0 latency `p50 = 5.0 µs`, `p99 = 7.0 µs` ([`receipts/q32_interval_report.json`](receipts/q32_interval_report.json)) |
| **Cellular Sheaf $H^1$ Sensor-Spoofing Localizer & Wald SPRT Chatter Brake** *(Live QNX OS 8.0.0 x86_64 QEMU TCG, Hansen & Ghrist 2019 + Wald 1945 + Lohmiller & Slotine 1998, `0 B data/bss`)* | Unmitigated spoofing / limit cycles | **Sheaf $H^1$ (`10,000` scenarios): `AUROC = 1.000`, `100.0%` exact sensor localization (`5,000/5,000`), `FPR = 0.001`, `p50 = 2.0 µs` / `p99 = 3.0 µs`**; **Wald SPRT (`10,000` traces = `320,000` steps): `100.0%` catch (`5,000/5,000`), `0.0%` false alarms, `98.87%` oscillation energy reduction, `p50 = 1.0 µs` / `p99 = 2.0 µs`** ([`receipts/sheaf_sprt_report.json`](receipts/sheaf_sprt_report.json)) |
| **Post-Quantum LMS-SHA256 / WOTS+ Asymmetric Warrant Verifier** *(Live QNX OS 8.0.0 `x86pc` QEMU TCG, NIST SP 800-208 / RFC 8554, `cbf_pqc_wots.o`: `0 B data/bss`, `0 B` private key on robot)* | — | **`16/16` valid leaves verified, 17th rejected; `640 / 640` forgery & replay attacks rejected (`100.00%`, `0` accepted forgeries)**; live QNX 8.0 verify `p50 = 504.950 µs` / `p99 = 701.929 µs`; Merkle root PK `193d0fe95fbc9ede8bdd85d41c4bba190e849db85a4d648b638180892f6a0c5a` ([`receipts/pqc_warrant_report.json`](receipts/pqc_warrant_report.json)) |
| **ISO 26262 / DO-178C 16/16 Sealed-Mutant Gate + 14/14 Static ELF WCET Certifier** | — | **`16 / 16` adversarial code mutants KILLED (`100.0%`, `0` survived)** + **`14 / 14` QNX ELF object passes** across all 7 core `.o` modules on both `x86_64` and `aarch64le` (`0 B data`, `0 B bss`, `0` heap relocs, `0` recursion, bounded WCET instruction envelopes) ([`receipts/wcet_and_mutant_cert.json`](receipts/wcet_and_mutant_cert.json)) |
| **1,000,000-Msg Single QNX 8.0 `MsgSend()` Run** *(Live QNX OS 8.0.0 x86_64 QEMU TCG, concurrent with `plant_sim`)* | — | **`1,000,000 / 1,000,000` (`0` errors, `0` NaN/Inf)**; `9,546` msgs/sec (`p50 = 61 µs` RTT, `p50 = 17 µs` solve) |
| **12,048-Attack Deterministic Adversarial Suite** *(Live QNX OS 8.0.0 x86pc QEMU TCG with `--qnx` against `/dev/cbf_shield`)* | — | **`12,048 / 12,048` PASS (`0` breaches, `0` crashes, `0` non-finite) in `225.701 ms` (`53,380.3` attacks/sec)** across 6 threat families; witness `9546d6431a8383213c6da3d701d80128` ([`receipts/attack_suite_report.json`](receipts/attack_suite_report.json)) |
| QNX 8.0 QEMU `test_cbf_qp_core` Solver Latency (`p50` / `p99`) | — | **`12.999 µs` / `17.998 µs`** (bounded 16-sweep Dykstra-KKT) |
| Live QNX 8.0 QEMU `MsgSend` Loop Under 4-Thread 100% CPU Bomb (`fault=2`) | Starves / crashes | **Flat `p50 = 44.0 µs`, unchanged `max = 735.9 µs`, `jitter_p50 = 408 µs`, `0` violations over `3,691+` cycles** |
| `128/128-Byte` Warrant Tamper Suite (all `1,024/1,024` bit-flips + NaN + replay + expiry + `reserved!=0`) | — | **`100%` rejected** (`test_warrants`: `accepts = 1`, `rejects = 137`; `CRYPTO_WARRANT_TAMPER`: `2,048 / 2,048` rejected) + `ctp->info.pid` logged to `slog2` |
| Live `slay -9 ai_planner_untrusted` (`kill_ai=1`) on QNX 8.0 | Uncontrolled drift / crash | **`ham_restarts: 0 -> 1`, PID `5451809 -> 5537811`, `70` smooth watchdog brake ticks (350 ms), `0` violations** |
| Formal Safety Proofs (`proofs/CBFShieldInvariant.lean` + `proofs/CBFIntervalSoundness.lean`, Lean 4.36.0) | — | **30 theorems (`20 + 10`), `0` errors, `0` warnings, `0` `sorry`, `0` custom axioms** |

### 12,048-Attack Adversarial Matrix (Live QNX OS 8.0.0 `x86pc` QEMU TCG, Seed `0x514e58384154544b`)

| Threat Family | Attacks | Breaches | Non-Finite | QNX 8.0 Wall Time | Coverage |
|---|---:|---:|---:|---:|---|
| `KINETIC_RAM_AND_PINCER` | `3,000` | **`0`** | **`0`** | `66.776 ms` | High-speed head-on rams, 2–4 obstacle pincer box-ins, corners, saturation |
| `IEEE754_AND_STRUCT_POISON` | `2,500` | **`0`** | **`0`** | `38.955 ms` | `NaN`, `±Inf`, subnormals, `DBL_MAX`, `1e300` cmds, invalid radii / counts |
| `CRYPTO_WARRANT_TAMPER` | `2,048` | **`0`** | **`0`** | `6.739 ms` | All `1,024/1,024` single-bit flips (`128/128` B), multi-bit, wrong key, reserved smuggling |
| `REPLAY_ROLLBACK_EXPIRY` | `1,750` | **`0`** | **`0`** | `5.740 ms` | Duplicate/backward nonces, expired warrants, invalid physical bounds |
| `CLOCK_AND_WATCHDOG` | `1,750` | **`0`** | **`0`** | `39.123 ms` | Monotonic clock rollback, frozen heartbeats (`> 25 ms`), extreme `dt` jumps |
| `LIVE_QNX_IPC_ADVERSARIAL` | `1,000` | **`0`** | **`0`** | `68.071 ms` | Live QNX 8.0 `MsgSend()` & `devctl()` attacks directly against `/dev/cbf_shield` |
| **TOTAL** | **`12,048`** | **`0`** | **`0`** | **`225.701 ms`** | **Also verified natively under `clang` ASan+UBSan (`11,048` offline attacks, `8.51 ms`, `0` errors)** |

> **Honest Hardware Attribution:** Native 1B throughput (`13.42M` solves/sec) runs on Apple M3 Max (16 native ARM64 cores). Live QNX OS 8.0.0 benchmarks (`54,293.3` msgs/sec zero-copy `shm_open` + `MsgSendPulse`, `55,334` cmds/sec batched `MsgSendv()` `B=512`, `11,555` msgs/sec 100K single `MsgSend()`, `9,546` msgs/sec 1M single `MsgSend()`, `53,380.3` attacks/sec adversarial suite, `5.0 µs` Q32.32 interval dual-check, `2.0 µs` Sheaf $H^1$, `1.0 µs` Wald SPRT, `504.950 µs` PQC LMS-SHA256 verify) execute inside **QEMU x86_64 TCG software emulation** on the Apple Silicon host—bare-metal QNX 8.0 hardware (e.g. Raspberry Pi 5 `aarch64le` or x86_64 IPC) eliminates TCG translation overhead.
>
> **QNX 8.0 Quick Start vs Commercial `APS`/`HAM`:** Compiles natively against `<sys/sched_aps.h>` and `<ha/ham.h>` via `#if __has_include(...)` when commercial QNX packages are present; on the free QNX Everywhere Quick Start QEMU image (which omits those add-on headers), seamlessly runs QNX `SCHED_FIFO` strict RT priority separation (`50r` safety vs `10r` untrusted AI) + our native QNX Guardian (`fork`/`execl`/`waitpid`/`slog2`, auto-restart on `slay -9`).

---

## Machine-Checked Lean 4.36.0 Formal Safety Certificates (30 Theorems, 0 `sorry`)

[`proofs/CBFShieldInvariant.lean`](proofs/CBFShieldInvariant.lean) (**20 theorems**) and [`proofs/CBFIntervalSoundness.lean`](proofs/CBFIntervalSoundness.lean) (**10 theorems**) use **pure Lean 4 core (zero Mathlib dependency)** with **30 verified theorems**, **0 `sorry`**, **0 `native_decide`**, and **0 custom axioms**:

```bash
lean proofs/CBFShieldInvariant.lean   # 20 theorems, exit 0, 0 sorry
lean proofs/CBFIntervalSoundness.lean # 10 theorems, exit 0, 0 sorry
```

1. **Directional-KE Stopping-Distance Invariance:** `QNXShield.directional_ke_stops_before_penetration`, `QNXShield.directional_ke_continuous_nonpenetration`, `QNXShield.directional_ke_discrete_step_invariant`.
2. **Actuator L2 Ball Projection & Dykstra Halfspace Feasibility:** `QNXShield.actuator_ball_projection_exact`, `QNXShield.project_ball_norm_sq_le_amax_sq`, `QNXShield.halfspace_projection_satisfies_constraint`.
3. **128-Byte Ring-0 Capability Warrant Soundness:** `QNXShield.constant_time_mac_zero_diff_iff`, `QNXShield.warrant_accept_strictly_increases_nonce`, `QNXShield.warrant_trace_nonce_monotone`, `QNXShield.warrant_replay_blocked_after_accept`, `QNXShield.warrant_expired_rejected`, `QNXShield.warrant_tampered_mac_rejected`, `QNXShield.warrant_reserved_nonzero_rejected`, `QNXShield.warrant_invalid_mode_rejected`.
4. **Dead-Man Watchdog, Clock-Rollback & E-STOP Fail-Closed Invariant:** `QNXShield.watchdog_stale_cmd_activates`, `QNXShield.watchdog_rollback_activates`, `QNXShield.watchdog_or_rollback_fail_closed`, `QNXShield.watchdog_fault_flag_activates`, `QNXShield.watchdog_or_estop_dissipates_ke`, `QNXShield.watchdog_or_estop_strictly_dissipates_ke_when_moving`.
5. **Q32.32 Outward-Rounded Interval-CBF Soundness (`CBFIntervalSoundness.lean`):** `QNXShieldInterval.interval_add_sound`, `interval_sub_sound`, `interval_mul_outward_sound`, `interval_sq_upper_bound`, `interval_ke_stopping_sound`, `interval_ke_stopping_box_sound`, `interval_actuator_ball_sound`, `interval_sensor_noise_fail_closed`, `interval_malformed_fails_closed`, `interval_dual_checker_nonpenetration`.

---

## Quick Start (Build & Run)

### 1. Native QNX 8.0 Build (`aarch64le` & `x86_64`)
With QNX SDP 8.0 sourced (`source ~/qnx800/qnxsdp-env.sh`):
```bash
make TARGET=qnx ARCH=aarch64le
make TARGET=qnx ARCH=x86_64
```
Deploy `build/qnx_x86_64/*` (or `build/qnx_aarch64le/*` for Raspberry Pi 5) and `qnx/*.sh` to `/tmp/qnx_shield/` on your QNX 8.0 target, then run:
```sh
sh /tmp/qnx_shield/launch_qnx_shield.sh 10.0.2.2
```
Inspect live QNX-native telemetry from the QNX shell:
```sh
cat /dev/cbf_shield
slog2info -w
slay -9 ai_planner_untrusted && pidin | grep ai_planner   # Live HAM auto-restart!
```

### 2. Offline Dual-Arena Dashboard & 90-Second Guided Judge Demo (on Host)
```bash
python3 dashboard/server.py
# Open http://127.0.0.1:8080 (zero external CDN deps — works 100% offline)
```
Click **"▶ Run 90-Second Guided Judge Demo"** to automatically step through all 5 attacks (`Normal` → `Adversarial AI` → `4-Thread CPU Starvation` → `Live slay -9 / HAM Auto-Restart` → `Dead-Man Watchdog` → `128B Tampered & Signed Warrants`), or trigger any attack individually.

### 3. Host-Side C99 ASan/UBSan Verification & Simulation (macOS / Linux)
```bash
make TARGET=host && make test
./build/host/cbf_shield_resmgr &
./build/host/plant_sim 127.0.0.1 9876 9877 &
python3 dashboard/server.py
```

---

## Additional Documentation

- **[`CODELAB.md`](CODELAB.md)** — Complete 30-minute hands-on QNX OS 8.0 tutorial covering `iofunc`, `MsgSend`/`MsgReceivePulse`, `APS`, `HAM`, `PROCMGR`, `slog2`, and Lean 4 formal verification.
- **[`DEVPOST.md`](DEVPOST.md)** — Full Devpost submission write-up.
- **[`DEMO_SCRIPT.md`](DEMO_SCRIPT.md)** — Exact 2m 30s YouTube judge demo shot list & voiceover script.
