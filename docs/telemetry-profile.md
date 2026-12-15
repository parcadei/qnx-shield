# QNX → UDP → SSE → WebGL2 profile · 2026-12-15

QNX OS 8.0.0 x86_64, four virtual CPUs under QEMU TCG. Local Python bridge,
Chrome WebGL2, 1280 × 800 at device scale 1, Split / Chase, AUTO, scenario 0,
calm or dry. These are samples, not worst-case execution-time guarantees.
The host was under very high, changing load (one-minute load averages in the
hundreds). Guest time, server time and browser time are **different clocks**.

## Where the time went

Guest: 600 control ticks per run, Rover, monotonic timestamps in a temporary
instrumented build, logged after sampling. Per-stage measurements exclude
the first five ticks. Bridge: timestamps immediately after UDP receive and
after SSE flush in the same process. First cached snapshot excluded.

| Stage (ms, p50 / p90 / max) | Before | After |
|---|---:|---:|
| QNX tick interval | 6.22 / 23.75 / 121.89 | 5.63 / 29.27 / 104.02 |
| Pulse wait | 2.38 / 13.96 / 121.37 | 2.69 / 10.82 / 87.14 |
| Filter IPC, including solve | 0.25 / 1.69 / 107.30 | 0.24 / 1.37 / 73.96 |
| Physics | 0.042 / 0.071 / 3.68 | 0.043 / 0.098 / 37.39 |
| Diagnostics per published pose, including HAM | 4.27 / 24.69 / 95.35 | 0.002 / 3.08 / 94.85 |
| JSON formatting | 1.83 / 16.87 / 52.50 | 0.69 / 3.79 / 101.93 |
| UDP send | 0.62 / 2.23 / 30.83 | 0.53 / 4.08 / 46.37 |
| Guest send-completion intervals | 57.31 / 109.47 / 170.81 | 17.04 / 69.80 / 173.32 |
| Host UDP arrival intervals | 35.58 / 73.91 / 245.26 | 19.50 / 55.20 / 331.81 |
| UDP receive → SSE flush | 0.30 / 0.82 / 3.43 | 0.28 / 1.02 / 6.47 |
| SSE write intervals (314 / 553 intervals) | 35.65 / 73.90 / 245.28 | 19.62 / 54.72 / 331.56 |

- QNX uses a 5 ms periodic pulse, not a sleep. The host-only loop uses
  nanosleep. The IPC and timer tails are real; the bridge was not the source
  of the large gaps. The original reported SSE trace was 95.7 / 199.2 /
  900.5 ms. Separate pre-change checks here also saw gaps of 1.87 and 4.78 s.
- The plant now offers one pose per two ticks rather than six. When queued
  pulses drain, a 5 ms minimum gap after a send avoids catch-up bursts.
  Control steps still run. Histograms refresh every 40 ticks, HAM polling
  remains every six, and obstacle JSON uses bounded fixed-point formatting.
- The UDP receive buffer measured 786,896 bytes. TCP_NODELAY was off and is
  now enabled. The stream has one latest snapshot, no per-client FIFO,
  nonblocking writes and a 5 ms guard only for bunched arrivals. In the
  final bridge trace: zero skipped publications, 5.76 ms minimum write gap.
  A buffered Python reader saw five sub-2 ms gaps despite this. A separate
  15 s socket read test saw 379 frames, 20.64 / 93.55 / 341.27 ms,
  zero multi-event reads and zero sub-2 ms gaps. Client scheduling matters.
- That socket test advanced **7.38 simulation seconds in 15.05 wall seconds**.
  The median cadence improved, but TCG did not sustain 200 Hz wall time.
  The measured SSE maximum was worse than the local paired baseline.
  None of the interpolation, frame cap or metrics changes the simulation clock.

## Browser results

300 consecutive rendered frames per vehicle after 90 warm-up frames.
Values are before → after. The profiler used the shield side's actual sampled
pose, attitude and Chase vectors; FPS is 299 divided by elapsed seconds.
Variance is population variance of the magnitude of consecutive deltas
(m² or rad²). Acceleration is the norm of the change in displayed velocity
over frame time, not a reported actuator command.

| Metric | Drone | Rover |
|---|---:|---:|
| Cursor past last confirmed pose | 42/300 (14%) → 0/300 | 13/300 (4.33%) → 0/300 |
| FPS | 60.0 → 60.0 | 60.0 → 60.0 |
| Frame ms p50 / p95 / max | 16.7 / 16.8 / 16.8 → 16.7 / 16.8 / 16.8 | 16.7 / 16.7 / 16.8 → 16.7 / 16.7 / 16.8 |
| Simulation seconds in the frame window | 3.12 → 3.26 | 3.63 → 2.67 |
| Position delta variance | 9.170e-4 → 4.639e-4 | 6.122e-4 → 5.026e-4 |
| Acceleration p95 / max (m/s²) | 32.05 / 66.40 → 11.88 / 13.83 | 42.92 / 69.77 → 18.65 / 23.84 |
| Yaw delta variance | 3.812e-5 → 5.920e-5 | 1.976e-6 → 1.131e-6 |
| Pitch delta variance | 7.801e-5 → 7.200e-5 | 1.163e-6 → 3.732e-7 |
| Roll delta variance | 1.815e-5 → 1.619e-5 | 1.235e-7 → 3.504e-8 |
| Eye delta variance | 7.900e-4 → 3.569e-4 | 6.129e-4 → 5.021e-4 |
| Target delta variance | 9.541e-4 → 4.567e-4 | 6.122e-4 → 5.026e-4 |

Drone yaw traveled farther (1.69 → 1.89 rad) and its delta variance rose,
but the peak change in signed yaw step fell from 0.00477 to 0.00240 rad.
A separate constant-speed replay of the same pre-change packet arrival
times through both samplers reduced position delta variance by 63% (Drone)
and 57% (Rover), with total travel differing by less than 0.003 m.

Playback drains confirmed simulation time smoothly, targeting about 180 ms
of wall-time reserve in AUTO and 85 ms in manual mode. No extrapolation.
Zero cursor overruns does **not** mean uninterrupted telemetry. Both final
300-frame samples also had zero stationary frames and zero packet-age
timeouts. In a longer 2,226-frame climb, 31 frames had packet age above
350 ms, with zero cursor overruns. Long outages slow and eventually stop
motion; the dashboard does not invent positions.

### WebGL2

Separate disjoint timer query runs; median ms per sampled pass. The final
composite is timed for the second split column. These asynchronous GPU
measurements vary with other GPU users and should not be summed as CPU time.

| Pass | Drone before → after | Rover before → after |
|---|---:|---:|
| Shadow | 0.53 → 2.49 | 0.44 → 0.85 |
| Reflection | 0.62 → 2.69 | 0.96 → 1.26 |
| Main scene | 1.03 → 3.19 | 1.30 → 1.75 |
| Atmosphere | 0.74 → 0.83 | 0.85 → 0.80 |
| Bloom | 0.78 → 0.88 | 0.90 → 0.84 |
| Composite | 0.91 → 1.09 | 1.09 → 1.04 |

The observed GPU passes did not get uniformly faster. The symptom was
uneven motion at an already steady frame rate. No shaders or assets were
disabled to reach 60 FPS.

## Controller, geometry and checks

- On accelerated 60 s host routes, large lateral acceleration sign changes
  (opposite signs and a step over 1 m/s²) fell from 438 to 64 for Rover.
  The discrete escape fan now tests smaller corrections toward the projected
  command, rechecking the entire clearance rollout. There was no repeated
  ceiling oscillation: two vertical velocity reversals above 33 m in two
  passes before and after. Both vehicles finished with zero shield hits.
- The grid is at Y=36 m, and the actual shell radius is 0.60 m. The protected
  center limit is now 34.25 m, reserving 1.75 m. Host peak center was 35.772
  → 34.023 m; at these peaks the default static Chase calculation gives
  eye Y=37.597 → 35.809 m. The live QNX climb reached 34.021 m, with displayed
  bubble top 34.620 m and eye peak 35.808 m. The eye limit is 35.90 m.
- Both guides retain a forward tangent through stops, vertical flight and
  braking. The 600 ms cruise path remains ballistic. When forward speed
  is low, the strip indicates heading, not predicted stopping distance.
- Drone dock overflow at 1280 / 1366 px fell from 6 / 43 px to 0 / 0 px.
  Also zero at 1024, 1152, 1201, 1321, 1440 and 1536 px.
- Both live AUTO snapshots: qnx=1, s_hp=100, shield.hits=0. No page errors,
  glError=0, no external requests. No new assets or third-party code.
  Host tests passed; dashboard 5/5, frame parity 6/6. The regenerated
  [receipt](../receipts/wcet_and_mutant_cert.json) records 16/16 mutants
  killed and 14/14 certified QNX core objects with zero data/bss. These
  object checks are not whole-executable memory or timing guarantees.
