// Exercise the dashboard's actual input loop with a deterministic clock and no IPC.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { runInNewContext } = require('node:vm');

const html = readFileSync(join(__dirname, '../dashboard/index.html'), 'utf8');
function section(start, end) {
  const i = html.indexOf(start), j = html.indexOf(end, i);
  assert(i >= 0 && j > i);
  return html.slice(i, j);
}

function cockpit(veh = 1) {
  let now = 0;
  const sent = [];
  const ctx = {
    $: () => ({ classList: { toggle() {} } }), sim: { veh }, free: true, all: () => [], performance: { now: () => now },
    command: async data => { sent.push([...data.pilot]); },
  };
  const sample = runInNewContext([
    section('const held =', 'let lastWarning'),
    section('const driverSide =', 'function releaseKeys()'),
    `async (...keys) => {
      held.clear();
      for (const key of keys) held.add(key);
      updateDrive();
      await Promise.resolve();
    }`,
  ].join('\n'), ctx);
  return async (...keys) => {
    now += 50;
    await sample(...keys);
    return sent.at(-1);
  };
}

test('Drone inputs survive repeat packets; no HTTP clock or velocity feedback required', async () => {
  const tick = cockpit();
  for (let i = 0; i < 30; i++) assert.deepEqual(await tick('w'), [1, 0, 0, 0, 0, 0]);
  assert.deepEqual(await tick('s'), [-1, 0, 0, 0, 0, 0]);
  assert.deepEqual(await tick(), [0, 0, 0, 0, 0, 0]);
});

test('Drone yaw, movement and climb use independent keys', async () => {
  const tick = cockpit();
  assert.deepEqual(await tick('w', 'a', 'q'), [1, 1, 0, 0, 1, 0]);
  assert.deepEqual(await tick('S', 'D', 'E'), [-1, -1, 0, 0, -1, 0]);
  assert.deepEqual(await tick('arrowleft', 'arrowdown'), [0, 0, -1, 1, 0, 0]);
  assert.deepEqual(await tick('arrowright', 'arrowup'), [0, 0, 1, -1, 0, 0]);
});

test('Rover arrows and pedals use the same axes, including opposing inputs', async () => {
  const tick = cockpit(0);
  assert.deepEqual(await tick('arrowleft'), [0, 1, 0, 0, 0, 0]);
  assert.deepEqual(await tick('arrowup', 'd'), [1, -1, 0, 0, 0, 0]);
  assert.deepEqual(await tick('s', 'arrowright'), [-1, -1, 0, 0, 0, 0]);
  assert.deepEqual(await tick('w', 's', 'a', 'd'), [0, 0, 0, 0, 0, 0]);
});

test('Shift engages and releases turbo without dropping the motion axes', async () => {
  for (const veh of [0, 1]) {
    const tick = cockpit(veh);
    assert.deepEqual(await tick('shift', 'W', 'a'), [1, 1, 0, 0, 0, 1]);
    assert.deepEqual(await tick('w', 'a'), [1, 1, 0, 0, 0, 0]);
  }
});

test('Guided demo releases manual control before the first split-screen mission', () => {
  for (const free of [true, false]) {
    const nodes = {}, events = [];
    const ctx = {
      free, sim: { manual: 1 }, $: id => nodes[id] ??= {},
      select() {}, setCamera() {}, setCond() {}, setInterval: () => 1,
      performance: { now: () => 0 }, releaseKeys() {},
      sendDrive: () => events.push(ctx.free ? 'pilot' : 'off'),
      setViewport: i => events.push('view:' + i),
      command: data => events.push('scenario:' + data.scenario),
    };
    runInNewContext([
      section('function setFree(', 'let sendingDrive'),
      'const cpuLoad = { fault: 2 };',
      section('const tour =', 'window.__QNX_DEBUG ='),
    ].join('\n'), ctx);
    nodes['#demo'].onclick();
    assert.deepEqual(events, ['off', 'view:0', 'scenario:0']);
    assert.equal(ctx.free, false);
  }
});

test('A hidden FREE cockpit releases its lease without disturbing another pilot from AUTO', () => {
  const document = {
    hidden: false,
    addEventListener(event, callback) { this[event] = callback; },
  };
  const sent = [];
  const ctx = {
    document, free: true, sim: { manual: 1 }, select() {}, releaseKeys() {},
    sendDrive: () => sent.push(ctx.free),
  };
  runInNewContext([
    section('function setFree(', 'let sendingDrive'),
    section("document.addEventListener('visibilitychange'", 'function spawnAt('),
  ].join('\n'), ctx);
  document.visibilitychange();
  assert.deepEqual(sent, []);
  document.hidden = true;
  document.visibilitychange();
  document.visibilitychange();
  assert.deepEqual(sent, [false]);
});

test('manual takeover cancels the tour; a mission cannot replay held boost or overtake a pilot packet', async () => {
  const nodes = {}, sent = [];
  let finish;
  const ctx = {
    free: false, sim: { manual: 0, veh: 0 }, $: id => nodes[id] ??= {classList: {toggle() {}}},
    select() {}, setCamera() {}, setCond() {}, setViewport() {}, all: () => [], offline: false,
    performance: {now: () => 0}, setInterval: () => 1, clearInterval() {}, AbortSignal,
    fetch: async (_, options) => {
      sent.push(JSON.parse(options.body));
      if (sent.length === 1) await new Promise(resolve => { finish = resolve; });
      return { ok: true, json: async () => ({ok: true}) };
    },
  };
  runInNewContext([section('const held =', 'let lastWarning'),
    section('let commandTail =', 'function setCond('),
    section('const driverSide =', 'for (const k of all(\'#drive kbd\'))'),
    'const cpuLoad = {fault: 2};', section('const tour =', 'window.__QNX_DEBUG ='),
    "demoTimer = 1; held.add('shift'); held.add('w'); updateDrive();"].join('\n'), ctx);
  assert.equal(runInNewContext('demoTimer', ctx), null);
  assert.equal(ctx.free, true);
  const mission = ctx.command({scenario: 2});
  await Promise.resolve();
  assert.deepEqual(sent, [{fault: 0}]);
  finish();
  await mission;
  await runInNewContext('commandTail', ctx);
  assert.deepEqual(sent[1].pilot, [1,0,0,0,0,1]);
  assert.deepEqual(sent[2], {scenario: 2, pilot: [0,0,0,0,0,0]});
  assert.equal(runInNewContext('held.size', ctx), 0);
  assert.deepEqual(sent.at(-1).pilot, [0,0,0,0,0,0]);
});
