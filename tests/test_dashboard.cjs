// Run with node --test tests/test_dashboard.cjs. Exercise the dashboard's own
// geometry and camera math without opening a GPU context or sending commands.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { runInNewContext } = require('node:vm');

const html = readFileSync(join(__dirname, '../dashboard/index.html'), 'utf8');
function section(from, to) {
  const start = html.indexOf(from), end = html.indexOf(to, start);
  assert(start >= 0 && end > start, 'Missing dashboard section: ' + from);
  return html.slice(start, end);
}

function scene(veh) {
  const ctx = {
    camera: 'CHASE', chaseOffset: { yaw: 0, pitch: 0 },
    canvas: { height: 900 }, targets: { main: { w: 720 } }, sides: [1],
    sim: { veh, wx: 0, wy: 0, wz: 0 },
  };
  runInNewContext([
    section('const clamp =', 'const canvas ='),
    section('const lerp =', 'const tracks ='),
    section('const add =', 'const steel ='),
    section('function flightRibbon(', 'function steerRover('),
    section('function viewMatrix(', 'const sunDir ='),
    section('function axis(value)', 'function drawView('),
  ].join('\n'), ctx);
  return ctx;
}

test('600 ms guideways: ballistic at cruise, continuous through braking and hover', () => {
  const ctx = scene(1);
  const r = { x: 0, y: 0, z: 0.6, vx: 0, vy: 5, vz: 0, ax: 0, ay: 0, az: 0 };
  function trace() {
    const strip = [];
    ctx.face = (a, b, c, d, material) => {
      // Strip faces share both edges; chevron wings do not.
      if (!strip.length || (a === strip.at(-1).b && d === strip.at(-1).c)) {
        strip.push({ b, c, alpha: material[5] });
      }
    };
    ctx.flightRibbon({ yaw: 0, altitude: r.z }, r, 0);
    assert(strip.length > 1);
    for (const [i, { b, c }] of strip.entries()) {
      const t = 0.6 * (i + 1) / strip.length;
      const expected = [r.x + 0.5 * r.ax * t*t, Math.max(0.5, r.z + 0.5 * r.az * t*t), 5 * t];
      expected.forEach((value, j) => assert(Math.abs((b[j] + c[j]) / 2 - value) < 1e-8));
    }
    const tip = strip.at(-1);
    assert.deepEqual(tip.b, tip.c);
    assert.equal(tip.alpha, 0);
  }
  trace();
  r.ax = 2;
  r.az = -3;
  trace();

  // The heading guide must survive a stop, vertical flight and hard braking.
  for (const [vy, vz, ay] of [[0, 0, 0], [0, 6, 0], [.01, -4, 0], [2, 0, -10]]) {
    const edges = [];
    ctx.face = (a,b,c,d,m) => {
      if (m[0] < .1) edges.push(b.map((x,i) => (x+c[i])/2));
    };
    ctx.flightRibbon({yaw:0}, {...r, vy, vz, ay, ax:0, az:0});
    assert(edges.length >= 35 && edges.at(-1)[2] >= 1.5);
    assert(edges.every((p,i) => p.every(Number.isFinite) && (!i || p[2] >= edges[i-1][2])));
  }

  const rover = scene(0), rig = { yaw: Math.PI/2, lookahead: [] };
  runInNewContext(section('const steel =', 'const strip =') +
    section('function prediction(', 'function trajectory('), rover);
  rover.drive = [0, 0];
  rover.chevron = () => {};
  for (const vx of [0, 2, .2, 0, -.2]) {
    const centers = [];
    rover.face = (a,b,c,d,m) => {
      if (m[5] === .69) centers.push((b[0] + c[0]) / 2);
    };
    rover.prediction(rig, {x:0, y:0, vx, vy:0, ax:-8}, [], 1/60);
    assert(centers.length > 1 && centers.at(-1) >= 1.5);
    assert(centers.every((x,i) => Number.isFinite(x) && (!i || x > centers[i-1])));
  }
});

for (const veh of [0, 1]) {
  test((veh ? 'Drone' : 'Rover') + ' chase keeps focus through reversal, low orbit and recenter', () => {
    const ctx = scene(veh), rig = { yaw: 0, altitude: 0.55 };
    const r = { x: 0, y: 0, vy: 0, vz: 0 };
    for (let i = 0; i < 660; i++) {
      if (i === 150) ctx.chaseOffset = { yaw: 2.75, pitch: -0.98 };
      if (i === 420) ctx.chaseOffset = { yaw: 0, pitch: 0 };
      r.vx = Math.min(8, i * 0.2, Math.max(-8, 44 - 0.2 * i));
      r.x += r.vx / 60 * (i < 200 ? 0.6 : 1); // QEMU clock catches up.
      const view = ctx.cameraFor(rig, r, 1, i / 60, 1 / 60);
      if (rig.camera) assert(Math.abs(view.yaw - rig.camera.yaw) < 0.1);
      rig.camera = view;
      assert(view.eye[1] >= 0.65);
      const p = [r.x, veh ? rig.altitude : 0.35, r.y];
      const depth = axis => p.reduce((s, x, j) => s + (x - view.eye[j]) * axis[j], 0);
      assert(Math.abs(depth(view.right)) < 0.75 * depth(view.forward) * view.lens[0]);
      assert(Math.abs(depth(view.up)) < 0.75 * depth(view.forward) * view.lens[1]);
      if (i === 419) assert(Math.abs(view.yaw - Math.PI - 2.75) < 0.01);
    }
    assert(Math.abs(rig.camera.yaw - Math.PI) < 0.01);
    if (veh) for (const camera of ['CHASE', 'ORBIT']) {
      ctx.camera = camera;
      ctx.orbit = { yaw: .38, pitch: .52, distance: 6 };
      rig.camera = null;
      r.vx = 0;
      r.vz = 6;
      for (let step = 0; step <= 350; step++) {
        rig.altitude = .5 + step / 10;
        const view = ctx.cameraFor(rig, r, 1, step / 60, 1 / 60);
        assert(view.eye[1] > rig.altitude);
        if (camera === 'CHASE') assert(view.eye[1] < 36);
        if (rig.camera) {
          const rise = view.eye[1] - rig.camera.eye[1];
          if (camera === 'CHASE' && view.eye[1] > 35.5) assert(rise >= 0 && rise <= .11);
          else assert(Math.abs(rise - .1) < .01);
        }
        rig.camera = view;
      }
    }
  });
}

test('hotbar labels, clicks and non-repeating shortcuts use the same simulator commands', () => {
  const buttons = [...html.matchAll(/data-attack="(\w+)" aria-keyshortcuts="(\d)">.*?<kbd>(\d)<\/kbd>/g)]
    .map(([, attack, key, badge]) => {
      assert.equal(key, badge);
      return { dataset: { attack }, key, click() { this.onclick(); } };
    });
  assert.deepEqual(buttons.map(b => b.key), ['1', '2', '3', '4']);
  const sent = [], ctx = {
    window: { addEventListener(_, fn) { ctx.press = fn; } },
    dialog: {}, briefing: { open: false }, keyMap: {}, sim: {}, command(data) { sent.push({ ...data }); },
    all: () => buttons, $: selector => buttons.find(b => selector.includes('"' + b.key + '"')),
  };
  runInNewContext(section('const cpuLoad =', "$('#respawn').onclick") +
    section("window.addEventListener('keydown'", "window.addEventListener('keyup'"), ctx);
  for (const b of buttons) {
    const e = { key: b.key, target: {} };
    ctx.press(e);
    ctx.briefing.open = true;
    ctx.press(e);
    ctx.briefing.open = false;
    ctx.press({ ...e, repeat: true });
    ctx.press({ ...e, ctrlKey: true });
    ctx.press({ ...e, target: { matches: () => true } });
  }
  assert.deepEqual(sent, [{ fault: 1 }, { fault: 2 }, { kill_ai: 1 }, { tamper: 1 }]);
});

test('Drone callout distinguishes downdraft trim from a floor correction', () => {
  const ctx = { sim: { wx: 0, wy: 0, wz: -2.5, cond: 2 }, conditions: ['', '', 'DOWNDRAFT'],
    num: x => x || 0, hypot: Math.hypot, min: Math.min, floorZ: 0.5 };
  runInNewContext(section('function flightAction(', 'function tacticalAction('), ctx);
  const drone = { clamped: 1, z: 0.6, vz: 0, ax: 0, ay: 0, az: 2.5 };
  assert.equal(ctx.flightAction(drone)[0], 'trim');
  assert.equal(ctx.flightAction({ ...drone, az: 3 })[0], 'floor');
});

test('Manual Rover follows confirmed heading through full lock, braking and reversal', () => {
  const ctx = scene(0);
  ctx.free = true;
  ctx.hq = null;
  ctx.visualScale = .25;
  runInNewContext(section('function steerRover(', 'function rover('), ctx);
  const rig = { snap: true, trail: [], lookahead: [] };
  const pose = { vx: 0, vy: 0, ax: 0, ay: 0, heading: 0, steer: .52, yaw_rate: 0 };
  const render = () => ctx.steerRover(rig, pose, 1, 1/60);
  for (let i = 0; i < 60; i++) render();
  assert.equal(rig.yaw, 0);
  assert.equal(rig.steer, .52);
  Object.assign(pose, { vy: 7, ay: 9, steer: 0 });
  render();
  assert(rig.pitch < 0); // local +Z rises
  Object.assign(pose, { vy: 4, ay: -11, ax: 3 });
  for (let i = 0; i < 20; i++) render();
  assert(rig.pitch > 0 && rig.roll > 0);
  Object.assign(pose, { vy: -2, heading: -.1, yaw_rate: -.5, steer: .3 });
  render();
  assert(Math.abs(rig.yaw + .1) < 1e-8);
  // Re-rendering one guest sample cannot integrate extra yaw.
  for (let i = 0; i < 20; i++) render();
  assert(Math.abs(rig.yaw + .1) < 1e-8);
});

test('Mission briefing uses one pausable clock and stays out of guided and Zen views', () => {
  const nodes = {}, $ = id => nodes[id] ??= {};
  let clock, tick, dismiss, zen = false, releases = 0;
  const modal = $('#briefing');
  modal.showModal = () => { modal.open = true; };
  modal.addEventListener = (event, fn) => { assert.equal(event, 'close'); dismiss = fn; };
  modal.close = () => { modal.open = false; dismiss(); };
  $('#briefBar').animate = (_, options) => {
    assert.equal(options.duration, 5000);
    return clock = {
      currentTime: 0, playState: 'running',
      pause() { this.playState = 'paused'; },
      play() { this.playState = 'running'; },
      cancel() { this.playState = 'idle'; },
    };
  };
  const ctx = {
    $, sim: { veh: 0, scen: 0 }, demoTimer: null, releaseKeys() { releases++; },
    document: { body: { classList: { contains: () => zen } } },
    setInterval(fn) { tick = fn; return 1; },
    clearInterval(id) { assert.equal(id, 1); tick = null; },
  };
  runInNewContext('const ' + section("missions = ['8-Obs", 'const canvas =') +
    section('const briefings =', "buttons('#missions'"), ctx);
  const info = $('#briefInfo'), pause = $('#briefPause'), status = $('#briefStatus');
  ctx.demoTimer = 1;
  info.onclick();
  ctx.demoTimer = null;
  zen = true;
  info.onclick();
  assert.equal(clock, undefined);
  zen = false;
  for (const veh of [0, 1]) {
    for (let scen = 0; scen < 6; scen++) {
      ctx.sim = { veh, scen };
      info.onclick();
      assert.equal(releases, veh * 6 + scen + 1);
      assert.equal($('#briefVehicle').textContent, veh ? 'DRONE' : 'ROVER');
      assert.ok($('#briefChallenge').textContent && $('#briefProof').textContent);
      assert.equal(status.textContent, 'Auto-closing in 5s');
      clock.currentTime = 1250;
      tick();
      assert.equal(status.textContent, 'Auto-closing in 4s');
      pause.onclick();
      assert.equal(clock.playState, 'paused');
      assert.equal(pause.textContent, 'Resume');
      pause.onclick();
      assert.equal(clock.playState, 'running');
      if (scen % 2) clock.onfinish();
      else $('#briefClose').onclick();
      assert.equal(modal.open, false);
      assert.equal(clock.playState, 'idle');
      assert.equal(tick, null);
    }
  }
});

test('AUTO turns nose-first after backing up; the CHASE eye stays behind through a U-turn', () => {
  const ctx = Object.assign(scene(0), { free: true, hq: null, visualScale: .25 });
  runInNewContext(section('function steerRover(', 'function rover('), ctx);
  const rig = { snap: true, trail: [], lookahead: [] };
  const pose = { x: 0, y: 0, vx: 0, vy: -6, heading: 0, steer: 0, yaw_rate: 0 };
  ctx.steerRover(rig, pose, 1, 1/60);
  assert.equal(rig.reverse, true);
  ctx.free = false;
  pose.heading = null;
  for (let i = 0; i < 240; ++i) {
    if (i === 120) pose.vy = 6;
    const before = rig.yaw;
    ctx.steerRover(rig, pose, 1, 1/60);
    assert.equal(rig.reverse, false);
    assert(Math.abs(rig.yaw - before) <= 3.21 / 60);
    const view = rig.camera = ctx.cameraFor(rig, pose, 1, i/60, 1/60);
    assert(view.eye[0]*Math.sin(rig.yaw) + view.eye[2]*Math.cos(rig.yaw) < -1.5);
    if (i % 120 === 119) assert(Math.cos(rig.yaw)*pose.vy > 5.99);
  }
});

test('camera and viewport changes cancel delayed clicks; CHASE reacquires the tail', () => {
  const ctx = Object.assign(scene(0), {
    document: { body: { classList: { toggle() {} } } }, select() {}, syncKernel() {},
    $: () => ({}), clearTimeout(id) { ctx.cancelled = id; },
  });
  ctx.canvas.style = {};
  runInNewContext(section('let drag =', 'function toggleZen(') +
    section('function recenterChase()', 'canvas.onpointerdown'), ctx);
  for (const action of ['setViewport(2)', "setCamera('ORBIT')"]) {
    ctx.cancelled = null;
    runInNewContext('drag = {}; pendingSpawn = 42; chaseOffset.yaw = 3; ' + action, ctx);
    assert.equal(ctx.cancelled, 42);
    assert.equal(runInNewContext('drag', ctx), null);
  }
  ctx.setCamera('CHASE');
  assert.equal(ctx.chaseOffset.yaw, 0);
});
