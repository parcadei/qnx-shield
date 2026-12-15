// Exercise the shipped packet sampler and quantized animation bounds without a GPU.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { runInNewContext } = require('node:vm');
const { join } = require('node:path');
const read = file => readFileSync(join(__dirname, '..', 'dashboard', file));
const html = read('index.html').toString();
const section = (a, b) => html.slice(html.indexOf(a), html.indexOf(b, html.indexOf(a)));

test('58 ms confirmed playback, no inter-packet thrust decay, same-mode restart', () => {
  const ctx = { free: false, rigs: [{}, {}], sim: { veh: 1 }, smoke: [], rings: [], sparks: [] };
  runInNewContext([section('const clamp =', 'const canvas ='), section('let lastSample;', 'function ingest('),
    section('function axis(value)', 'function cameraFor(')].join('\n'), ctx);
  function packet(seq, x, epoch = 0) {
    const r = { x, y: 0, z: 3, vx: 2, vy: 0, vz: 0, ax: 1, ay: 0, az: 0 };
    ctx.recordPose({seq, epoch, veh: 1, t: seq/200, shield: r, unfiltered: r,
      drops: [], obs: [[x,0,.3,2,0,3,0]]}, seq*5);
  }
  packet(0, 0);
  packet(8, .08);
  assert(Math.abs(ctx.renderPose(78, .016).obs[0][0] - .04) < 1e-8);
  const endpoint = ctx.renderPose(198, .016).shield;
  assert.equal(endpoint.vx, 2);
  assert.equal(endpoint.ax, 1);
  assert(ctx.renderPose(240, .016).shield.vx < 2);
  packet(40, -.4, 40);
  assert.equal(ctx.renderPose(201, .016).shield.x, -.4);

  // Replay a slow QEMU clock with burst delivery and a 160 ms wall gap.
  // Real progress, not just a capped timestamp: no freeze or catch-up jump.
  let lastX = 0, seq = 0;
  for (let i = 0; i < 240; ++i) {
    const now = i * 1000 / 60;
    if (i % 3 === 0 && (i < 90 || i >= 99)) {
      for (let j = 0; j < 3; ++j) {
        seq += 2;
        const r = { x: seq / 100, y: 0, z: 34.25, vx: 2, vy: 0, vz: 0, ax: 0, ay: 0, az: 0 };
        ctx.recordPose({ qnx: 1, veh: 1, seq, epoch: 1, t: seq / 200,
          shield: r, unfiltered: r, obs: [], drops: [] }, now);
      }
    }
    const pose = ctx.renderPose(now, 1/60).shield;
    assert(pose.x <= seq / 100 && !pose.stalled);
    if (i > 30) assert(pose.x > lastX && pose.x - lastX < .035);
    lastX = pose.x;
  }
  assert(seq / 100 - lastX < .5);
  assert(ctx.renderPose(4600, 1/60).shield.stalled);

  // Switch locally to FREE before the manual telemetry bit catches up.
  ctx.free = true;
  for (let i = 0; i < 120; ++i) {
    const now = 4700 + i * 10;
    const r = { x: i / 100, y: 0, vx: 1, vy: 0 };
    ctx.recordPose({ qnx: 1, veh: 1, seq: i, epoch: 2, t: i / 100,
      shield: r, unfiltered: r, obs: [], drops: [] }, now);
    ctx.renderPose(now, .01);
  }
  const lag = runInNewContext('lastSample.time - cursor', ctx);
  assert(Math.abs(lag + 10 - 58) < 1, 'FREE playout reserve before the frame step');
  ctx.renderPose(5956, .066);
  assert(runInNewContext('cursor <= lastSample.time', ctx), 'long frames cannot outrun telemetry');
});

test('animated CAD stays within the 250 mm hull and the wheels meet the deck', () => {
  const meta = JSON.parse(read('assets/models_meta.json'));
  for (const name of ['rover', 'drone']) {
    const spec = meta[name], bin = read('assets/' + spec.file);
    let bound = 0;
    for (const [id, part] of Object.entries(spec.parts)) {
      const [px,py,pz] = part.pivot;
      let tread = 0;
      for (let j = 0; j < part.indexCount; j++) {
        const offset = bin.readUInt16LE(part.indexOffset + 2*j)*meta.stride;
        const [x,y,z] = [0,2,4].map(k => bin.readInt16LE(offset+k)/32767);
        let radius;
        if (name === 'drone') {
          radius = Math.hypot(Math.hypot(px,pz) + Math.hypot(x,z), py+y);
        } else if (/^(wheel|hub)/.test(id)) {
          tread = Math.max(tread, Math.hypot(y,z));
          radius = Math.hypot(px,pz) + Math.hypot(x,y,z);
        } else {
          // Bound steering-independent hull pitch and roll about axle height.
          radius = Math.hypot(px,pz) + Math.hypot(x,z) + .071*Math.abs(py+y-.223);
        }
        bound = Math.max(bound, radius * spec.metersPerUnit);
      }
      if (id.startsWith('wheel')) assert(Math.abs(py - tread) * spec.metersPerUnit < .00001);
    }
    assert(bound <= .2500001 && bound > .249, name + ' swept radius: ' + bound);
  }
});

test('only a confirmed capture bursts, once, at the fixed 3D core on the display clock', () => {
  const ctx = { sim: { veh: 1, goal: [1,2,17], captureRadius: .32,
    unfiltered: { x: 1, y: 2, z: 17.7 } }, lastPacket: 100, paintHUD() {}, tone() {} };
  runInNewContext([section('const clamp =', 'const canvas ='),
    section('const goals =', 'function paintHUD()'), 'this.bursts = collections;'].join('\n'), ctx);
  ctx.trackGoal({});
  const old = ctx.sim;
  ctx.sim = { ...old, goal: [1,2,35.8] };
  ctx.trackGoal(old);
  ctx.presentGoal({ x: 1, y: 2, z: 16.6 }, 160);
  assert.equal(ctx.bursts.length, 0);
  ctx.presentGoal({ x: 1, y: 2, z: 16.8 }, 220);
  ctx.presentGoal({ x: 1, y: 2, z: 17 }, 230);
  assert.equal(ctx.bursts.length, 1);
  assert.deepEqual({ ...ctx.bursts[0] }, { side: 1, x: 1, y: 17, z: 2, born: .22 });
});

test('gantry skin and crate hardware stay on their metric bounds', () => {
  const vertices = [], sink = { vertex(p) { vertices.push(p); } };
  const ctx = { sink, sim: { veh: 1 }, carbon: [], point() {} };
  runInNewContext([section('const clamp =', 'const canvas ='),
    section('const add =', 'function buildBay()'), section('function drawCrate(', 'function prediction('),
    'batch = sink; gantry();'].join('\n'), ctx);
  let legs = 0, beam = 0;
  for (const [x,y,z] of vertices) {
    if (y < .05) continue; // exclude the painted deck
    const dx = Math.abs(x) - 12, dz = Math.abs(z) - 4.2;
    const postError = Math.hypot(dx, dz, Math.max(0, y-7.95)) - .85;
    const beamError = Math.hypot(dx, Math.max(0, dz), y-7.95) - .45;
    if (Math.abs(postError) < 1e-8) legs++;
    else {
      assert(Math.abs(beamError) < 1e-8);
      beam++;
    }
  }
  assert(legs && beam);
  for (const veh of [0,1]) {
    ctx.sim.veh = veh;
    vertices.length = 0;
    ctx.drawCrate({ crates: sink, body: { vertex() {} } },
      { x: 0, y: 0, z: 19, r: .42, tx: 0, ty: 0 }, 1, 0);
    for (const [i, center] of [0, veh ? 19 : 19.42, 0].entries()) {
      const axis = vertices.map(p => p[i] - center);
      assert(Math.abs(Math.min(...axis) + .42) < 1e-8);
      assert(Math.abs(Math.max(...axis) - .42) < 1e-8);
    }
  }
});

test('light frustum covers the deck through the entire 45 m crate release volume', () => {
  const ctx = {};
  runInNewContext([section('const clamp =', 'const canvas ='), section('const add =', 'const steel ='),
    section('function viewMatrix(', '// Measure HUD occlusion'), 'this.light = lightVP;'].join('\n'), ctx);
  const m = ctx.light;
  for (const x of [-30,30]) for (const y of [0,45.42]) for (const z of [-20,20]) {
    for (let i = 0; i < 3; i++)
      assert(Math.abs(x*m[i] + y*m[i+4] + z*m[i+8] + m[i+12]) < 1);
  }
});

test('a stalled packet never pulls the CHASE target back or unbanks the drone', () => {
  const ctx = {
    camera: 'CHASE', chaseOffset: { yaw: 0, pitch: 0 }, canvas: { height: 800 },
    targets: { main: { w: 1280 } }, sides: [1], sim: { veh: 1, s_hp: 100 },
    free: false, altimeters: [null, { style: {} }],
  };
  runInNewContext([section('const clamp =', 'const canvas ='), section('const wrapAngle =', 'const tracks ='),
    section('const add =', 'const steel ='), section('function fly(', 'function aircraft('),
    section('function viewMatrix(', 'const sunDir ='), section('function axis(value)', 'function drawView(')
  ].join('\n'), ctx);
  const rig = { snap: true }, pose = { x: 0, y: 0, z: 3.5, vx: 7, vy: 0, vz: 0, ax: 1, ay: 0 };
  for (let i = 0; i < 90; i++) {
    if (i === 60) Object.assign(pose, { stalled: true, vx: 0, ax: 0 });
    const pitch = rig.pitch;
    ctx.fly(rig, pose, 1, 1/60);
    const view = ctx.cameraFor(rig, pose, 1, i/60, 1/60);
    if (rig.camera) assert(view.target[0] >= rig.camera.target[0] - 1e-9);
    if (pose.stalled) assert.equal(rig.pitch, pitch);
    rig.camera = view;
  }
});

test('epoch scores survive missed legs and duplicates; pending bursts use the capture-time radius', () => {
  const ctx = { sim: { veh: 1, goal: [12,0,3.5], captures: 4, rawCaptures: 2 },
    lastPacket: 100, paintHUD() {}, notes: 0, tone() { ctx.notes++; } };
  runInNewContext([section('const clamp =', 'const canvas ='), section('const goals =', 'function paintHUD()'),
    'this.score = goals; this.bursts = collections; resetGoals();'].join('\n'), ctx);
  assert.deepEqual({...ctx.score}, {protected: 4, raw: 2});
  function packet(data) {
    const old = ctx.sim;
    ctx.sim = {...old, ...data};
    ctx.trackGoal(old);
  }
  packet({ captures: 6, rawCaptures: 3 }); // same target after two missed legs
  assert.deepEqual({...ctx.score}, {protected: 6, raw: 3});
  assert.equal(ctx.notes, 0);
  packet({ captures: 7, rawCaptures: 4, goal: [16,0,3.5], captureRadius: 1.15 });
  packet({ captureRadius: .32 });
  ctx.presentGoal({x: 11, y: 0, z: 3.5}, 110);
  packet({});
  ctx.presentGoal({x: 12, y: 0, z: 3.5}, 120);
  assert.equal(ctx.bursts.length, 2);
  assert.equal(ctx.notes, 4);
  assert.deepEqual({...ctx.score}, {protected: 7, raw: 4});
  packet({ captures: 8, goal: [12,0,3.5] });
  ctx.sim = { ...ctx.sim, captures: 0, rawCaptures: 0 };
  ctx.resetGoals();
  ctx.presentGoal({x: 16, y: 0, z: 3.5}, 400);
  assert.equal(ctx.notes, 4);
  assert.deepEqual({...ctx.score}, {protected: 0, raw: 0});
});

test('a world-vector drone command without cockpit heading still turns to its course', () => {
  const ctx = { sim: { veh: 1, s_hp: 100, manual: 1 }, free: false, altimeters: [null, {style:{}}] };
  runInNewContext([section('const clamp =', 'const canvas ='), section('const wrapAngle =', 'const tracks ='),
    section('function fly(', 'function aircraft(')].join('\n'), ctx);
  const rig = {snap: true};
  const pose = {x: 0, y: 0, z: 3, vx: 0, vy: 2, ax: 0, ay: 0, vz: 0};
  ctx.fly(rig, pose, 1, 1/60);
  for (let i = 0; i < 100; ++i) ctx.fly(rig, {...pose, vx: 3, vy: 0}, 1, 1/60);
  assert(Math.sin(rig.yaw) > .99);
});

test('a new epoch at the same seq clears near-ground crates and cannot fake a capture', () => {
  let resets = 0, impacts = 0, recenters = 0;
  const ctx = {
    seqKey: null, lastPacket: -Infinity, fresh: true, performance: { now: () => 1 },
    $: () => ({}), sim: { veh: 0, cond: 0, stats: {}, shield: {}, unfiltered: {}, drops: [] },
    prevBounce: '', prevEvent: '', audio: null, recordPose() {}, updateTactical() {},
    updateChart() {}, paintHUD() {}, connection() {}, logEvent() {}, impactSound() {},
    recenterChase() { recenters++; }, burst() { impacts++; },
    resetGoals() { resets++; }, trackGoal(old) { assert.equal(old.goal, undefined); },
  };
  runInNewContext([section('const clamp =', 'const canvas ='), section('function roverData(', 'function flightAction('),
    section('function ingest(', 'function connect()')].join('\n'), ctx);
  const packet = { qnx: 1, seq: 10, epoch: 0, t: .05, veh: 0, scen: 1, manual: 0,
    goal: [12,0,0], u_hp: 100, s_hp: 100, shield: {}, unfiltered: {}, drops: [[1,1,.3,.42,.01,1,1]] };
  ctx.ingest(packet);
  const reset = {...packet, epoch: 10, goal: [-12,0,0], drops: []};
  ctx.ingest(reset);
  ctx.ingest(reset);
  assert.equal(resets, 2);
  assert.equal(recenters, 2);
  assert.equal(impacts, 0);
});
