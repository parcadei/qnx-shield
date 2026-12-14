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

## Verified Metrics (Real QNX OS 8.0.0 & Host Measurements)
- **Zero Static Mutable Footprint (`cbf_qp_core.o`):**
  - QNX 8.0 `aarch64le`: **`4,936 B` `.text`, `0 B` `.data`, `0 B` `.bss`**, `0` heap allocations.
  - QNX 8.0 `x86_64`: **`7,210 B` `.text`, `0 B` `.data`, `0 B` `.bss`**, `0` heap allocations.
- **Safety Guarantee (200 Adversarial Episodes):** Unfiltered AI **`200 / 200` crashes** vs QNX-Shield **`0 / 200` crashes** (verified both on host ASan+UBSan and live QNX OS 8.0.0 QEMU).
- **Live QNX OS 8.0.0 QEMU Solver Latency:** `test_cbf_qp_core` **`p50 = 12.999 µs`, `p99 = 17.998 µs`**; live 200 Hz `MsgSend` loop **`p50 = 44.0 µs`** held completely flat under 4-thread 100% CPU starvation (`fault=2`) with **`0` violations across `3,691+` cycles**.
- **128/128-Byte Warrant Tamper Suite:** `accepts = 1, rejects = 137` (every single byte `0..127` bit-flip, NaN payload, expired timestamp, replay nonce, and invalid mode rejected).
- **Formal Verification:** `lean proofs/CBFShieldInvariant.lean` -> **exit `0` in `1.94 s`, 20 theorems, 0 errors, 0 warnings, 0 `sorry`, 0 custom axioms**.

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
