# QNX-Shield · `/dev/cbf_shield`

**Drive the same command with and without a safety filter.** On QNX OS 8.0.0, a user-space resource manager checks acceleration at 200 Hz. Compare the unfiltered simulation on the left with the filtered trajectory on the right.

| Rover · open-air sky-deck | Drone · aerial patrol |
|:---:|:---:|
| [![Rover split view](docs/hero_skydeck_rover.png)](docs/hero_skydeck_rover.png) | [![Drone split view](docs/hero_aerial_drone.png)](docs/hero_aerial_drone.png) |

[Quick start](#quick-start-build--run) · [Judge script](DEMO_SCRIPT.md) · [Devpost](DEVPOST.md) · [Codelab](CODELAB.md) · [MIT](LICENSE)

## Try the cockpit

Click **ROVER | DRONE** on the **60 m × 40 m × 36 m** proving ground. Steer toward a moving obstacle, then release the controls. Watch the live **Tactical Callout** and compare crash counters. The pill interprets telemetry rather than tracing the solver directly.

- **Rover · DRY / WET / STORM.** Try Swarm, Pincer, Pop-Out, 3-Pursuer, Billiard and Chatter. Steer at rest to turn the wheels without rotating the car. Hold S to brake through a stop into reverse; release to coast. Wet pavement and storm winds reduce the available cornering and acceleration budget.
- **Drone · CALM / WIND SHEAR / DOWNDRAFT.** All six missions have aerial variants, including climbing and diving jaws, three lead pursuers and 3D bank shots. The controller compensates for wind and limits the protected center to 0.5–34.25 m, reserving 1.75 m below the 36 m ceiling. Aerial debris starts at 45 m; ground runs retain the 9 m drop.
- **FREE · M.** The browser sends five normalized axes (throttle, steering/yaw, forward arrow, strafe, climb). Each simulated vehicle evaluates the same input against its own velocity at 200 Hz. The [controller](src/manual_control.h) requests acceleration; only the Shield reply and environment advance the protected vehicle. The signed road profile permits up to 15 m/s in manual Rover frames, not AUTO or legacy world-vector commands (8 m/s collaborative, 12 m/s caged). Chatter retains its original envelope. Missing inputs go neutral after 450 ms; the manual lease expires after 3 s.
- **AUTO · Twin gates.** Patrol speed increases 5% per simulated second up to +65% at 13 s. Pausing patrols freezes the ramp. Follow the diamonds through the 6.7 m gaps at x = ±12 m. Amber posts are solid; green arrows mark open space. The drone can pass beneath the 7.5 m lintel or fly over it. Four reserved posts supplement eight scenario slots. Rebuild and deploy both IPC peers together because the filter payload size changed.
- **Minimal intervention.** The [solver](src/cbf_qp_core.c) prefers safe corrections close to the request. Drone looks ahead **0.60–1.00 s** at up to **15 m/s**; Rover uses **0.90 s** for multiple hazards and up to **1.40 s** for falling crates. The [plant](src/plant_sim.c) updates each 3D crate in O(1) time with fixed-capacity storage.
- **Contact.** The unfiltered vehicle bounces with restitution 0.55. Slow contact suppresses rebound. At **0% integrity** it becomes a **Destroyed** wreck until reset.
- **Rendering.** The zero-CDN WebGL2 cockpit caps rendering at **60.0 FPS** independently of the plant clock. A [C++20 baker](tools/bake_gi.cpp) supplies three-bounce global illumination, probes and a PBR floor from [local assets](dashboard/assets/gi_meta.json).

| Keys | Action |
|---|---|
| WASD / arrows | Rover: drive and turn. Drone: W/S accelerate or brake through reverse, A/D yaw, arrows move or strafe, Q/E rise or fall. |
| Tab · C · F | Cycle ISO / Chase / Orbit · recenter Chase · cycle Split / Shield / Unfiltered |
| V · Space · R | Switch vehicle · drop 3D crate · reset/respawn both |
| K · P · H | Kernel HUD · Proofs HUD · Zen |
| **[1] Poison AI** · **[2] CPU Bomb** · **[3] Kill AI** · **[4] Forge Warrant** | Simulator fault hotbar. Reset between trials to clear sustained faults. |

**Local review:** 36 accelerated host runs (2 vehicles × 6 selections × 3 conditions, 12 simulated seconds each) exercised autonomous motion, manual input, braking, reversal and a crate drop. The Shield recorded **0 hits** versus **21 unfiltered hits**. These are observations, not a guarantee for arbitrary inputs.

## Eight recorded receipts

Open **P** to inspect saved reports alongside live telemetry. The billion-solve run used native Apple Silicon; live QNX results used an x86_64 QEMU guest. Earlier benchmark timings are not measurements of every current scene.

| Report | Recorded result |
|---|---|
| [Solver and IPC](receipts/bench_1b_and_batch.json) | 1B native solves, zero errors; 4M QNX commands via batched `MsgSendv` |
| [Zero-copy ring](receipts/shm_ring_report.json) | 1M `shm_open` frames, none dropped or out of order |
| [Live QNX suite](receipts/attack_suite_report.json) | 12,048/12,048 passed, zero breaches |
| [SHA-256 Black-Box](receipts/blackbox_report.json) | 10K records verified; 268/268 tamper cases detected |
| [Zero-Float Q32.32](receipts/q32_interval_report.json) | 100K stress cases, zero false-safe certifications; **30 Lean 4 theorems, 0 `sorry`** across both proof files below |
| [Sheaf H¹ and Wald SPRT](receipts/sheaf_sprt_report.json) | 20K cases: 10K sensor scenarios and 10K chatter traces |
| [PQC warrants](receipts/pqc_warrant_report.json) | 640/640 rejections in the compact LM-OTS/LMS-SHA256-style profile |
| [Mutation and ELF gates](receipts/wcet_and_mutant_cert.json) | 16/16 mutants killed; 14/14 QNX ELF objects passed, **0 B data/bss** each (seven modules × two architectures) |

The static gate checks objects, not entire processes or hardware timing. The hotbar tests a demo MAC warrant, separate from the PQC benchmark. The public demo key constants are test fixtures, not production credentials.

## QNX integration

The [launcher](qnx/launch_qnx_shield.sh) starts the [resource manager](src/cbf_shield_resmgr.c), [Guardian](src/ham_guardian.c) and plant. The plant uses timer pulses and synchronous `MsgSend` IPC. The resource manager exposes `devctl` for warrants and stats. Process abilities limit privileges, and `slog2` records events. Quick Start images without APS or HAM use real-time priorities and the native Guardian fallback.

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
Deploy `build/qnx_x86_64/*` (or `build/qnx_aarch64le/*` for Raspberry Pi 5) and `qnx/*.sh` to `/tmp/qnx_shield/` on your QNX 8.0 target. Set `DASHBOARD_HOST` to the host reachable from the guest, then run:
```sh
sh /tmp/qnx_shield/launch_qnx_shield.sh "$DASHBOARD_HOST"
```
Inspect live QNX-native telemetry from the QNX shell:
```sh
cat /dev/cbf_shield
slog2info -w
```

### 2. Dashboard on the host

```bash
python3 dashboard/server.py
```

Open the loopback address printed by the server (port 8080). Confirm the QNX live indicator before recording. Choose **90s Guided Demo** for the scripted tour, or use the hotbar manually.

### 3. Host-only alternative

With the QNX feed disconnected, run these from the project root. Host simulation uses a local socket, not the QNX device.

```bash
make TARGET=host && make test
node --test tests/test_dashboard.cjs tests/test_drone_controls.cjs tests/test_frame_parity.cjs
./build/host/cbf_shield_resmgr &
./build/host/plant_sim &
python3 dashboard/server.py
```
