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
