# QNX-Shield · 2:30 judge demo

**Before recording:** Follow the [quick start](README.md#quick-start-build--run). Confirm QNX OS 8.0.0 and `/dev/cbf_shield` on the guest, then check that the dashboard shows live QNX telemetry, not Host Sim. Start in Rover, Split, Chase, DRY, Swarm. Use the manual sequence below instead of running the 90s tour at the same time. Capture at 1080p; the zero-CDN WebGL2 cockpit targets 60.0 FPS.

| Time | Show | Say |
|---|---|---|
| 0:00–0:15 | Show the device stats, then fill the screen with Split. | “One command, two outcomes. The left vehicle takes the raw request. The right checks it with a QNX resource manager every five milliseconds.” |
| 0:15–0:35 | Steer with WASD. Release, then try WET and STORM. Point at the Tactical Callout. | “This open-air sky-deck is 60 by 40 by 36 metres. Less grip means less steering and braking authority. Watch where the two paths separate.” |
| 0:35–0:55 | Space drops a 3D crate. Use Tab for an overhead view. Show an unfiltered rebound if it occurs. | “Each crate takes constant work per tick. Rover looks 0.90 seconds ahead in traffic and extends to 1.40 for falling crates. Impacts bounce and lose energy. At zero percent the wreck stays Destroyed until respawn.” |
| 0:55–1:20 | R, then click **ROVER → DRONE**. Select CALM, WIND SHEAR, DOWNDRAFT. Use Q/E, release, then F to isolate Shield. | “The drone uses a 0.60-second lookahead. It favors the smallest safe change. Here it adds thrust to counter the downdraft without asking for a climb.” |
| 1:20–1:35 | Cycle F back to Split. V returns to Rover. Show **[1] Poison AI**, reset, then **[2] CPU Bomb** with K open. | “These are different tests: a bad command and a busy processor. Compare the trajectory first, then the kernel timing.” |
| 1:35–1:55 | Reset. **[3] Kill AI**: watch the watchdog and restart count. **[4] Forge Warrant**: show the rejection event. | “When the planner disappears the watchdog brakes. The supervisor restarts it. The modified demo warrant is a separate test: look for the rejection counter.” |
| 1:55–2:20 | P → inspect receipts. Overlay the two evidence cards below. | “These are recorded runs. One billion solves ran on the host. The IPC and live attack suite ran on QNX in QEMU. The proof and object checks cover specific invariants, not every possible trajectory.” |
| 2:20–2:30 | Close the dialog. H for Zen, then return to Split with HUD visible. | “A C++20 baker supplies three-bounce GI and the PBR floor. The browser draws the comparison. QNX makes the control decision.” |

### Evidence cards

1. **Compute and telemetry:** 1B native solves · 4M batched `MsgSendv` commands · 1M zero-copy `shm_open` frames · 12,048 live QNX attacks, zero breaches · 10K SHA-256 Black-Box records, 268/268 tamper cases detected.
2. **Verification:** 100K Zero-Float Q32.32 cases · **30 Lean 4 theorems, 0 `sorry`** · 20K Sheaf H¹ + Wald SPRT cases · 640/640 compact LM-OTS/LMS-SHA256-style PQC rejections · 16/16 mutants killed · 14/14 QNX ELF objects, 0 B data/bss.

[All eight source reports](README.md#eight-recorded-receipts). Show observed counters rather than narrating a crash or restart that has not appeared. C recenters Chase; R resets both vehicles.
