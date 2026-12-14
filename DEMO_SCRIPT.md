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

### Shot 6 — Machine-Checked Lean 4 Proof & Closing (`2:08 – 2:30`)
- **Screen:** Terminal running `lean proofs/CBFShieldInvariant.lean` (exit 0, 0 sorry, 0 custom axioms) + quick flash of `CODELAB.md`.
- **Voiceover:**
  > "Finally, we don't just test safety — we formally prove it. Our standalone **Lean 4.36** certificate compiles in seconds with **zero `sorry`s and zero custom axioms**, proving our stopping-distance bound, L2 actuator ball projection, constant-time MAC & anti-replay soundness, and fail-closed watchdog invariant. Zero violations, sub-microsecond C99 execution, all 6 QNX 8.0 microkernel primitives, and a complete 30-minute Codelab. Thank you!"
