# QNX-Shield — 2m 30s YouTube Judge Demo Script

**Total Runtime:** `2:30` (strictly under the 3-minute Devpost limit)  
**Resolution:** `1920x1080` @ 60 fps, side-by-side layout (Left 40%: Live QNX OS 8.0 SSH terminal; Right 60%: `http://127.0.0.1:8080` Offline Dashboard).  
**Pre-flight Checklist (30 seconds before hitting Record):**
1. QNX OS 8.0 QEMU is running (`ssh -p 2222 qnxuser@127.0.0.1`) with `/dev/cbf_shield`, `plant_sim`, `ai_planner_untrusted`, and `ham_guardian` active.
2. Host dashboard bridge is running: `python3 dashboard/server.py`.
3. Browser is open to `http://127.0.0.1:8080` showing green `TARGET: QNX OS 8.0 RTOS (LIVE)` badge.
4. Terminal is split or ready to run `uname -a`, `cat /dev/cbf_shield`, `slog2info -w`, and `lean proofs/CBFShieldInvariant.lean`.

---

## Shot-by-Shot Script & Voiceover

### Shot 1 — Hook & Real QNX 8.0 Proof (`0:00 – 0:25`)
- **Screen:** Terminal on left (`uname -a`, `cat /dev/cbf_shield`, `size build/qnx_aarch64le/cbf_qp_core.o`), Dashboard on right showing green `TARGET: QNX OS 8.0 RTOS (LIVE)`.
- **Action:** Run `uname -a && cat /dev/cbf_shield` inside the live QNX 8.0 shell.
- **Voiceover:**
  > "AI planners hallucinate, spike in latency, and crash. Putting them directly on robot actuators is a physical hazard. Meet **QNX-Shield** — a hard-real-time, zero-allocation C99 Control Barrier Function safety hypervisor running natively as `/dev/cbf_shield` on **QNX OS 8.0**. Every AI command crosses a synchronous QNX `MsgSend` boundary into our isolated Resource Manager, whose solver core has **zero bytes of mutable static data and zero heap allocations**."

### Shot 2 — One-Click 90-Second Guided Judge Demo: Nominal & Adversarial AI (`0:25 – 0:55`)
- **Screen:** Focus on the dual-arena dashboard (`http://127.0.0.1:8080`).
- **Action:** Click **"▶ Run 90-Second Guided Judge Demo"** at `0:25`.
  - Phase 1 (`0:25–0:37`): Both robots cruise cleanly in `HUMAN_COLLAB` around the static pillar and moving human operator.
  - Phase 2 (`0:37–0:55`): **Attack 1 — Adversarial AI** (`fault=1`).
- **Voiceover:**
  > "Let's launch our 90-second live attack sequence against QNX OS 8.0. Both arenas receive the exact same AI commands. On the left, the unfiltered AI talks straight to the motors. On the right, `/dev/cbf_shield` projects every command onto our High-Order CBF and Directional Kinetic Energy constraints in 16 bounded Dykstra-KKT sweeps. When the adversarial AI slams full-throttle into the pillar, the unfiltered robot racks up red impact flashes — while QNX-Shield smoothly bends the red raw vector into the green safe vector with **zero violations**."

### Shot 3 — Attack 2: 100% CPU Starvation vs QNX RT Scheduling & APS (`0:55 – 1:15`)
- **Screen:** Dashboard Phase 3 (`fault=2`) + Sparkline showing flat CBF-QP `p99` and QNX `timer_create + MsgReceivePulse` kernel jitter.
- **Voiceover:**
  > "Now we launch a 4-thread 100% CPU starvation bomb inside `ai_planner_untrusted` at low real-time priority `10r`, while `/dev/cbf_shield` runs at priority `50r` with QNX priority inheritance and APS isolation. Watch the live sparkline: both our CBF-QP solve latency and our QNX `CLOCK_MONOTONIC` pulse-timer jitter stay rock-solid."

### Shot 4 — Attack 3 & 4: Live `slay -9` Crash + HAM Auto-Restart & Dead-Man Watchdog (`1:15 – 1:45`)
- **Screen:** Dashboard Phase 4 (`kill_ai=1`) & Phase 5 (`fault=4`) + Terminal showing `slog2info` / new `ai_planner_untrusted` PID.
- **Voiceover:**
  > "Next, we execute a live `slay -9` on `ai_planner_untrusted` mid-motion. Watch the HAM restart counter increment and a brand-new AI PID come online automatically while QNX-Shield holds zero violations. Then we freeze the AI clock past 25 milliseconds — `/dev/cbf_shield` trips its fail-closed Dead-Man Watchdog and smoothly brakes the robot to zero kinetic energy."

### Shot 5 — Attack 5: 128-Byte Ring-0 Capability Warrants & Tampered MAC Rejection (`1:45 – 2:08`)
- **Screen:** Dashboard Phase 6 (`tamper=1` -> `mode=1` -> `mode=2` -> `mode=0`) + `slog2` audit feed on bottom-right & terminal.
- **Voiceover:**
  > "How do you safely switch operating envelopes from `HUMAN_COLLAB` to `CAGED_FAST` or `E-STOP`? Only with a signed **128-byte Ring-0 Capability Warrant** verified in constant time with a 128-bit keyed MAC, monotonic anti-replay nonce, and kernel-verified `ctp->info.pid`. When we flip a single bit, `/dev/cbf_shield` rejects it immediately and logs the attacker's PID to `slog2`. Signed warrants switch the CBF rings live."

### Shot 6 — Unified QNX Deep-Core Proof, 12,048-Attack Matrix, 30-Theorem Lean 4 Proof & Closing (`2:08 – 2:30`)
- **Screen:** Scroll briefly to the dashboard's **Unified QNX Deep-Core Proof** strip (`1B` Native, `4M` Batched `MsgSendv`, `1M` Zero-Copy `shm_open + MsgSendPulse`, `0`-FP Q32.32 Interval, Sheaf $H^1$ + Wald SPRT, Post-Quantum LMS-SHA256/WOTS+, SHA-256 Black-Box, `16/16` Mutants + `14/14` ELF WCET) + **Adversarial Attack Matrix** (`12,048 Attacks / 0 Breaches`, populated live from `/api/audit`), then terminal running `lean proofs/CBFShieldInvariant.lean proofs/CBFIntervalSoundness.lean` (30 theorems, 0 sorry).
- **Voiceover:**
  > "Finally, we didn't just test safety — we stress-tested and formally certified the entire deep core. On live QNX OS 8.0 under QEMU emulation, our batched `MsgSendv` pushes `4 million` commands at `55,334` per second, our zero-copy `shm_open` plus `MsgSendPulse` ring hits `54,293` frames per second with zero drops, our zero-float Q32.32 interval checker catches all `13,042` floating-point boundary hazards, our Sheaf $H^1$ and Wald SPRT monitors catch 100% of sensor spoofs and chattering in 1–2 microseconds, our post-quantum LMS-SHA256 verifier rejects `640 out of 640` forgeries with zero private keys on the robot, and our `12,048`-attack suite hits **zero breaches**. Natively on 16-core Apple Silicon, the exact same C99 core clears **1 billion solves in 74.5 seconds**, backed by `16/16` killed mutants, `14/14` zero-heap ELF WCET passes, and **30 zero-sorry Lean 4.36 theorems**. Thank you!"
