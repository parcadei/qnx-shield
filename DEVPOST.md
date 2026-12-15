# QNX-Shield · When the planner gets it wrong

**A 200 Hz QNX OS 8.0.0 resource manager checks motion commands before they reach a simulated rover or drone.** Drive both sides of the comparison and see exactly when their paths diverge.

## Why we built it

A planner can send a perfectly valid number that takes a robot straight into an obstacle. A timeout alone cannot catch that. We wanted to test the command itself, without taking steering away from the operator when the path is clear.

## What judges can try

On the **60 m × 40 m × 36 m open-air sky-deck**, click **ROVER | DRONE** to switch from driving to flight. In Split, steer toward traffic and release. The live Tactical Callout describes what the filtered vehicle is doing. Drop a 3D crate with Space and compare the result. An unfiltered impact produces a damped elastic bounce; at 0% integrity, the vehicle stays Destroyed until respawn.

Rover has six missions and DRY / WET / STORM traction. Drone shares one patrol layout across mission selections, with CALM / WIND SHEAR / DOWNDRAFT. Use **[1] Poison AI · [2] CPU Bomb · [3] Kill AI · [4] Forge Warrant** to exercise the simulator. The Kernel panel shows timing and recovery; Proofs opens the recorded evidence.

## How it works

The plant sends a motion request to `/dev/cbf_shield` over synchronous QNX IPC. A fixed-storage C99 control-barrier filter checks braking distance, speed and available acceleration. Minimal intervention means preferring a safe command close to the driver's request. The Drone rollout looks ahead 0.60 s; Rover uses 0.90 s for multiple hazards and extends to 1.40 s for airborne crates. Each falling crate takes O(1) work per physics tick.

Timer pulses pace the plant independently of the browser. Process abilities and `slog2` support isolation and audit. On targets without APS or HAM, the demo uses real-time priorities and a Guardian supervisor. A C++20 offline baker produces three-bounce GI and PBR floor textures. The zero-CDN WebGL2 cockpit measured **60.0 FPS** in a local 1080p Chrome sample with replayed host telemetry.

## What we learned

The most useful comparison was a quiet one: a drone holding altitude in a downdraft. The controller adds thrust even when the pilot asks for no climb. The HUD now subtracts the wind contribution before calling that a maneuver. In 36 short host runs spanning both vehicles, six mission selections and three conditions, the Shield recorded zero hits. That measures the tested trajectories, not every possible flight.

## Eight saved reports

| Evidence | Result |
|---|---|
| [Compute and IPC](receipts/bench_1b_and_batch.json) | 1B native Apple Silicon solves; 4M batched `MsgSendv` commands on QNX |
| [Shared memory](receipts/shm_ring_report.json) | 1M zero-copy `shm_open` frames, zero drops |
| [Live QNX suite](receipts/attack_suite_report.json) | 12,048 attacks, zero breaches |
| [SHA-256 Black-Box](receipts/blackbox_report.json) | 10K records verified; 268/268 tamper cases detected |
| [Zero-Float Q32.32](receipts/q32_interval_report.json) | 100K cases; **30 Lean 4 theorems, 0 `sorry`** across [control](proofs/CBFShieldInvariant.lean) and [intervals](proofs/CBFIntervalSoundness.lean) |
| [Sheaf H¹ + Wald SPRT](receipts/sheaf_sprt_report.json) | 20K combined sensor scenarios and control traces |
| [Compact LM-OTS/LMS-SHA256-style PQC](receipts/pqc_warrant_report.json) | 640/640 forgery and replay cases rejected, separate from the hotbar MAC test |
| [Static and mutation checks](receipts/wcet_and_mutant_cert.json) | 16/16 mutants killed; 14/14 QNX ELF objects with 0 B data/bss on x86_64 and aarch64le |

The live QNX measurements used x86_64 QEMU, not bare metal. Next we want to measure end-to-end latency on physical hardware and compare modeled braking with measured tire and motor response.

[Run it locally](README.md) · [Follow the 2:30 demo](DEMO_SCRIPT.md)
