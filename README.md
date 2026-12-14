# QNX-Shield (`/dev/cbf_shield`)

**A Hard-Real-Time, Zero-Allocation C99 Control-Barrier-Function (CBF-QP) Safety Hypervisor for Untrusted AI & Robotics on QNX OS 8.0 — Backed by a 20-Theorem Lean 4.36 Formal Proof**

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
| Static Mutable Footprint (`build/qnx_aarch64le/cbf_qp_core.o`) | — | **`4,936 B` text, `0 B` data, `0 B` bss, `0` heap allocs** |
| Static Mutable Footprint (`build/qnx_x86_64/cbf_qp_core.o`) | — | **`7,210 B` text, `0 B` data, `0 B` bss, `0` heap allocs** |
| QNX 8.0 QEMU `test_cbf_qp_core` Solver Latency (`p50` / `p99`) | — | **`12.999 µs` / `17.998 µs`** (bounded 16-sweep Dykstra-KKT) |
| Live QNX 8.0 QEMU `MsgSend` Loop Under 4-Thread 100% CPU Bomb (`fault=2`) | Starves / crashes | **Flat `p50 = 44.0 µs`, unchanged `max = 735.9 µs`, `jitter_p50 = 408 µs`, `0` violations over `3,691+` cycles** |
| `128/128-Byte` Warrant Tamper Suite (every byte `0..127` + NaN + replay + expiry + `reserved!=0`) | — | **`100%` rejected (`accepts = 1`, `rejects = 137`)** + `ctp->info.pid` logged to `slog2` |
| Live `slay -9 ai_planner_untrusted` (`kill_ai=1`) on QNX 8.0 | Uncontrolled drift / crash | **`ham_restarts: 0 -> 1`, PID `5451809 -> 5537811`, `70` smooth watchdog brake ticks (350 ms), `0` violations** |
| Formal Safety Proof (`proofs/CBFShieldInvariant.lean`, Lean 4.36.0) | — | **20 theorems, `0` errors, `0` warnings, `0` `sorry`, `0` custom axioms (`1.94 s` compile)** |

---

## Machine-Checked Lean 4.36.0 Formal Safety Certificate

[`proofs/CBFShieldInvariant.lean`](proofs/CBFShieldInvariant.lean) uses **pure Lean 4 core (zero Mathlib dependency)** and compiles in `1.94 s` with **20 verified theorems**, **0 `sorry`**, and **0 custom axioms** (all `#print axioms` strictly within `[propext, Classical.choice, Quot.sound]`):

```bash
lean proofs/CBFShieldInvariant.lean   # exit 0, 0 sorry, 0 custom axioms
```

1. **Directional-KE Stopping-Distance Invariance:** `QNXShield.directional_ke_stops_before_penetration`, `QNXShield.directional_ke_continuous_nonpenetration`, `QNXShield.directional_ke_discrete_step_invariant`.
2. **Actuator L2 Ball Projection & Dykstra Halfspace Feasibility:** `QNXShield.actuator_ball_projection_exact`, `QNXShield.project_ball_norm_sq_le_amax_sq`, `QNXShield.halfspace_projection_satisfies_constraint`.
3. **128-Byte Ring-0 Capability Warrant (BT-132) Soundness:** `QNXShield.constant_time_mac_zero_diff_iff`, `QNXShield.warrant_accept_strictly_increases_nonce`, `QNXShield.warrant_trace_nonce_monotone`, `QNXShield.warrant_replay_blocked_after_accept`, `QNXShield.warrant_expired_rejected`, `QNXShield.warrant_tampered_mac_rejected`, `QNXShield.warrant_reserved_nonzero_rejected`, `QNXShield.warrant_invalid_mode_rejected`.
4. **Dead-Man Watchdog, Clock-Rollback & E-STOP Fail-Closed Invariant:** `QNXShield.watchdog_stale_cmd_activates`, `QNXShield.watchdog_rollback_activates`, `QNXShield.watchdog_or_rollback_fail_closed`, `QNXShield.watchdog_fault_flag_activates`, `QNXShield.watchdog_or_estop_dissipates_ke`, `QNXShield.watchdog_or_estop_strictly_dissipates_ke_when_moving`.

| **1,000,000-Msg Live QNX 8.0 `MsgSend()` Benchmark** (`qnx_shield_bench`) | — | **`1,000,000 / 1,000,000` (`0` errors, `0` NaN/Inf)** concurrent with live `plant_sim`; **`9,546` IPC msgs/sec** (`p50=61 µs` RTT, `p50=17 µs` solve under software QEMU TCG); **`1,464,060` solves/sec** (`p99.9=1 µs`) native C99 |
| **QNX 8.0 Quick Start vs Commercial `APS`/`HAM` Note** | — | Compiles natively against `<sys/sched_aps.h>` and `<ha/ham.h>` via `#if __has_include(...)` when commercial QNX packages are present; on the free QNX Everywhere Quick Start QEMU image (which omits those add-on headers), seamlessly runs QNX `SCHED_FIFO` strict RT priority separation (`50r` safety vs `10r` untrusted AI) + our native QNX Guardian (`fork`/`execl`/`waitpid`/`slog2`, `204 ms` auto-restart on `slay -9`). |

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
