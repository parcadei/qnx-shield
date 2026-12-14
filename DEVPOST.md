# QNX-Shield (`/dev/cbf_shield`) — Devpost Submission

## Tagline
Hard-real-time, zero-allocation C99 Control-Barrier-Function safety hypervisor on QNX OS 8.0 with 128-byte Ring-0 capability warrants, HAM auto-recovery, and a 20-theorem Lean 4 formal proof.

---

## Inspiration
Modern robotics and autonomous vehicles increasingly delegate motion planning to neural policies (VLAs, LLMs, RL). Those planners are powerful—and fundamentally untrustworthy: they hallucinate obstacle-bound accelerations, stall under load, or crash outright. On a monolithic OS, an untrusted AI process shares scheduler queues, kernel address space, or dynamic memory pools with safety-critical control loops.

We asked a simple systems question: **what if physical safety did not depend on the AI ever behaving well?**  
Using **QNX OS 8.0**'s microkernel architecture, we built **`/dev/cbf_shield`**—an isolated, mathematically certified, `0 B __DATA`, zero-`malloc` user-space Resource Manager that sits strictly between an untrusted AI planner and the robot's actuators.

---

## What It Does
**QNX-Shield** runs two identical robots side-by-side in a live obstacle arena (static industrial pillar, moving human operator, side equipment) driven by the exact same untrusted AI planner:
- **Unfiltered AI (Left Arena):** Commands go directly to the actuators. Under adversarial AI hallucinations, it crashes **200 / 200 episodes (100%)** and lights up the dashboard with red impact flashes.
- **QNX-Shield `/dev/cbf_shield` (Right Arena):** Every command crosses a synchronous QNX `MsgSend()` boundary into `/dev/cbf_shield`, which projects the command onto **High-Order Control Barrier Function (HOCBF)** + **Directional Kinetic Energy stopping-distance** halfspaces and an L2 actuator ball in 16 bounded Dykstra-KKT sweeps—achieving **0 / 200 violations (0.0%)**.

Interactive (and one-click **90-Second Guided Judge Demo**) live attacks against QNX OS 8.0:
1. **Adversarial AI (`fault=1`):** AI slams full-throttle into the central pillar; `/dev/cbf_shield` bends the red raw vector into the green safe vector with `0` violations.
2. **100% CPU Starvation Bomb (`fault=2`):** Spawns 4 threads burning 100% CPU inside `ai_planner_untrusted` at priority `10r` while `/dev/cbf_shield` holds priority `50r` + APS safety floor—CBF-QP solve `p50` stays flat at `44.0 µs` on live QNX 8.0 QEMU (`max` unchanged).
3. **Live `slay -9` Crash + HAM Auto-Restart (`kill_ai=1`):** Kills `ai_planner_untrusted` mid-trajectory; QNX Guardian/HAM auto-restarts it with a fresh PID (`5451809 -> 5537811`, `ham_restarts: 0 -> 1`) while `/dev/cbf_shield` smoothly brakes for 350 ms (`70` watchdog ticks, `0` violations).
4. **Dead-Man Watchdog & Clock-Rollback Protection (`fault=4`):** Stale timestamps (`> 25 ms`) or monotonic clock rollback immediately trigger fail-closed zero-energy braking (`u = -6v`).
5. **128-Byte Ring-0 Capability Warrants (`mode=0|1|2`, `tamper=1`):** Operating envelope switches (`HUMAN_COLLAB` ↔ `CAGED_FAST` ↔ `E-STOP`) require a 128-byte warrant verified in constant time (128-bit keyed MAC + strictly monotonic anti-replay nonce + `reserved[8] == 0` 128/128-byte lock + `isfinite()` checks + kernel-verified `ctp->info.pid` logged to `slog2`).

---

## How We Built It (All 6 Native QNX 8.0 Primitives + Lean 4.36.0)
1. **`iofunc` Resource Manager (`/dev/cbf_shield`):** Pure C99 user-space device supporting `read` (`cat /dev/cbf_shield`), `devctl` (`DCMD_SHIELD_WARRANT`, `DCMD_SHIELD_GET_STATS`), and raw `MsgSend` filtering (`src/cbf_shield_resmgr.c`).
2. **Synchronous `MsgSend`/`MsgReceive`/`MsgReply` + Priority Inheritance + Pulse Timers:** Zero-copy IPC with microkernel priority inheritance (`50r` shield > `40r` plant > `30r` guardian > `10r` AI) plus a native `ChannelCreate` + `ConnectAttach` + `SIGEV_PULSE_INIT` + `timer_create(CLOCK_MONOTONIC)` + `MsgReceivePulse` 200 Hz control loop measuring live kernel timer jitter (`src/plant_sim.c`).
3. **Adaptive Partitioning Scheduler (`APS`):** Hard CPU floor isolation (`safety` 45% floor vs `ai_untrusted` 35% cap, `qnx/aps_setup.sh`).
4. **High Availability Manager (`HAM` / Guardian):** Supervises `ai_planner_untrusted`, auto-restarts on `slay -9`, and publishes atomic `/tmp/qnx_shield_ham.state` restart counts and live PIDs (`src/ham_guardian.c`).
5. **`PROCMGR` Abilities (`procmgr_ability`):** Permanently revokes all root capabilities from `ai_planner_untrusted`; `/dev/cbf_shield` retains only minimal required privileges.
6. **System Logger 2 (`slog2`):** Lock-free binary audit trail of every CBF clamp, 128B warrant accept/reject with kernel-verified client PID (`ctp->info.pid`), watchdog trip, and HAM restart (`slog2info -w`).
7. **Machine-Checked Lean 4.36.0 Formal Certificate (`proofs/CBFShieldInvariant.lean`):** Pure Lean 4 core (zero Mathlib, compiles in `1.94 s`), **20 verified theorems**, **0 `sorry`**, **0 custom axioms** proving stopping-distance non-penetration, L2 ball projection, constant-time MAC & anti-replay soundness, reserved-byte lock, and fail-closed watchdog/rollback braking.
8. **100% Offline Telemetry Dashboard (`dashboard/server.py` + `dashboard/index.html`):** Pure Python 3 stdlib UDP-to-SSE bridge + zero-CDN HTML5 Canvas console with a One-Click **90-Second Guided Judge Demo**.

---

## Verified Metrics (Real QNX OS 8.0.0 QEMU TCG & Native Apple Silicon Measurements)
- **Zero Static Mutable Footprint (`cbf_qp_core.o`) + Surgical Cross-Arch Assembly:**
  - QNX 8.0 `aarch64le`: **`5,008 B` `.text`, `0 B` `.data`, `0 B` `.bss`**, `0` heap allocations.
  - QNX 8.0 `x86_64`: **`7,250 B` `.text`, `0 B` `.data`, `0 B` `.bss`**, `0` heap allocations.
  - Branchless constant-time 16B MAC compare (`cbf_ct_memeq16`, `orq`/`orr` `__asm__ volatile` barrier verified via `objdump`) + serialized hardware cycle counter `cbf_rdcycle()` (`lfence; rdtsc` / `isb; mrs cntvct_el0`).
- **1,000,000,000 (1B) Native Multi-Core C99 Stress Test** *(Apple M3 Max, 16 threads, native C99)*: **`1,000,000,000` solves in `74.534 s` (`13,416,743` solves/sec)**, `0` errors, `0` non-finite, `712,890,642` clamps, `cntvct_el0` `p50 = 542` / `p99 = 1,000` ticks, witness `4d5397754de38108b03eb6d06c45f217` (`receipts/bench_1b_and_batch.json`).
- **Batched Live QNX OS 8.0.0 `MsgSendv()` IPC** *(QEMU x86_64 TCG emulation, `batch = 512`)*: **`4,000,000` commands (`7,813` batches) in `72.289 s` (`55,334` cmds/sec, `4.79×` speedup** over `11,555` msgs/sec 100K single `MsgSend()` baseline; `0` IPC errors, `0` non-finite, amortized `p50 = 17.01 µs/cmd`, solve `p50 = 14 µs` / `p99 = 30 µs`, witness `58395b9cf5417001140ae1ef9f13167c`). Earlier sustained 1M single `MsgSend()` run: **`1,000,000 / 1,000,000` (`0` errors, `9,546` msgs/sec, RTT `p50 = 61 µs`)** concurrent with live `plant_sim`.
- **Zero-Copy Shared-Memory Robotics Bus (`shm_open` + `MsgSendPulse` + C11 SPSC Ring)** *(Live QNX OS 8.0.0 x86_64 QEMU TCG, `qnx_shm_ring.o`: `0 B data / 0 B bss`)*: **`1,000,000 / 1,000,000` pipelined zero-copy frames in `18.418 s` (`54,293.3` msgs/sec — `4.70×` single `MsgSend`, zero kernel data copies)**, `0` dropped, `0` out-of-order, `0` violations, solve `p50 = 14 µs` / `p99 = 41 µs`, witness `f7a10687ab36b9a4198be50bb6cf6cb4`; synchronous `MsgSendPulse` ping-pong (`window=1`): **`20,000 / 20,000`** (`0` lost wakeups, `39,934` pulses, RTT `p50 = 77 µs`) (`receipts/shm_ring_report.json`).
- **Tamper-Evident SHA-256 Black-Box Flight Recorder** *(Live QNX OS 8.0.0 `x86pc` QEMU TCG, `cbf_blackbox.o`: `0 B data / 0 B bss`, built-in FIPS 180-4 SHA-256 + `slog2`)*: **`10,000 / 10,000` VALID `128 B` records** (`1,280,000` B, `10` `fsync()`s, `1,111` `slog2` checkpoints, chain head `2d229108caca3df002404aeca47d465451083dd6192f3315736722460446fa29`) and **`268 / 268` (100.00%, `0` missed forgeries)** tamper-detection proof (`256/256` single-byte flips across all `128/128` byte offsets + `12/12` structural attacks) (`receipts/blackbox_report.json`).
- **Zero-Float Q32.32 `__int128` Interval-CBF Dual-Checker** *(Live QNX OS 8.0.0 x86_64 QEMU TCG, `0` FP insns on both `x86_64` & `aarch64le`, `0 B data/bss`)*: **`100,000` stress cases — `0` Q32 false-safe vs `13,042` IEEE-754 `double` false-safe hazards (`13,042 / 13,042` caught = `100.0%`)**, `p50 = 5.0 µs` / `p99 = 7.0 µs`, backed by `10` new Lean 4.36.0 interval-soundness theorems (`proofs/CBFIntervalSoundness.lean`, `receipts/q32_interval_report.json`).
- **Cellular Sheaf $H^1$ Sensor-Spoofing Localizer & Wald SPRT Chatter Brake** *(Live QNX OS 8.0.0 x86_64 QEMU TCG, `0 B data/bss`)*: Sheaf $H^1$ (`10,000` scenarios): **`AUROC = 1.000`, `100.0%` exact sensor localization (`5,000/5,000`), `p50 = 2.0 µs`**; Wald SPRT (`10,000` traces): **`100.0%` catch (`5,000/5,000`), `0.0%` false alarm, `98.87%` oscillation reduction, `p50 = 1.0 µs`** (`receipts/sheaf_sprt_report.json`).
- **Post-Quantum LMS-SHA256 / WOTS+ Asymmetric Warrant Verifier** *(Live QNX OS 8.0.0 `x86pc` QEMU TCG, NIST SP 800-208 / RFC 8554, `0 B data/bss`, `0 B` private key on robot)*: **`16/16` valid leaves, `640 / 640` forgery & replay attacks rejected (`100.00%`, `0` accepted)**, verify `p50 = 504.950 µs` / `p99 = 701.929 µs` (`receipts/pqc_warrant_report.json`).
- **ISO 26262 / DO-178C 16/16 Sealed-Mutant Gate + 14/14 Static ELF WCET Certification:** **`16 / 16` code mutants KILLED (`100.0%`, `0` survived)** + **`14 / 14` QNX ELF passes** across all 7 core `.o` modules (`x86_64` & `aarch64le`, `0 B data/bss`, `0` heap relocs, `0` recursion) (`receipts/wcet_and_mutant_cert.json`).
- **12,048-Attack Deterministic Adversarial Suite** *(Live QNX OS 8.0.0 `x86pc` QEMU TCG with `--qnx` against `/dev/cbf_shield`)*: **`12,048 / 12,048` PASS, `0` breaches, `0` crashes, `0` non-finite in `225.701 ms` (`53,380.3` attacks/sec)** across 6 threat families (`3,000` kinetic ram/pincer, `2,500` IEEE-754/struct poison, `2,048` crypto warrant tamper incl. all `1,024/1,024` single-bit flips, `1,750` replay/rollback/expiry, `1,750` clock/watchdog, `1,000` live QNX IPC adversarial packets), witness `9546d6431a8383213c6da3d701d80128` (`receipts/attack_suite_report.json`). Also verified under native `clang` ASan+UBSan (`11,048` offline attacks, `8.51 ms`, `0` errors).
- **Safety Guarantee (200 Adversarial Episodes):** Unfiltered AI **`200 / 200` crashes** vs QNX-Shield **`0 / 200` crashes** (verified both on host ASan+UBSan and live QNX OS 8.0.0 QEMU).
- **Live QNX OS 8.0.0 QEMU Solver Latency:** `test_cbf_qp_core` **`p50 = 12.999 µs`, `p99 = 17.998 µs`**; live 200 Hz `MsgSend` loop **`p50 = 44.0 µs`** held completely flat under 4-thread 100% CPU starvation (`fault=2`) with **`0` violations across `3,691+` cycles**.
- **Formal Verification:** `lean proofs/CBFShieldInvariant.lean` (`20` theorems) + `lean proofs/CBFIntervalSoundness.lean` (`10` theorems) -> **30 theorems total, 0 errors, 0 warnings, 0 `sorry`, 0 custom axioms**.

---

## Challenges We Ran Into
- **Cross-compiling QNX SDP 8.0 from Apple Silicon:** We containerized QNX's `x86_64` Linux toolchain inside an `amd64` Docker builder (`docker/Dockerfile.qnx8-builder`) producing both `aarch64le` (Raspberry Pi 5) and `x86_64` (QEMU) binaries cleanly with `-Wall -Wextra -Werror`.
- **Closing subtle IEEE-754 & padding attack vectors:** During adversarial review, we caught that IEEE-754 `NaN` comparisons silently bypass `<`/`>` range checks and that trailing `reserved[8]` bytes in a 128B struct could smuggle unauthenticated bits. We locked both down with `isfinite()` guards, a strict 128/128-byte bit-flip test suite, and formal Lean 4 theorems.

---

## Accomplishments That We're Proud Of
- Uniting **6 native QNX OS 8.0 microkernel primitives**, a **`0 B __DATA` C99 real-time QP solver**, a **20-theorem 0-`sorry` Lean 4.36.0 proof**, and a **100% offline live visual dashboard** in one cohesive, reproducible open-source repository.
- Writing a complete, beginner-friendly 30-minute QNX 8.0 tutorial ([`CODELAB.md`](CODELAB.md)) so any robotics or embedded engineer can build their own QNX Resource Manager + APS + HAM + `slog2` safety controller from scratch.

---

## What's Next for QNX-Shield
- Deploy the `aarch64le` build directly onto a Raspberry Pi 5 running QNX OS 8.0 controlling a physical 2D/6-DoF robotic platform over CAN/EtherCAT.
- Extend the 2D HOCBF + Directional-KE formulation to 3D articulated manipulator self-collision and human-skeleton capsule envelopes.
- Export hardware-enforced QNX Hypervisor (QVM) isolation so an entire Linux ROS 2 + PyTorch guest VM runs untrusted while `/dev/cbf_shield` stays inside the bare-metal QNX 8.0 safety host.
