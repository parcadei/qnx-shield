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

function cockpit() {
  let now = 0;
  const shield = { vx: 0, vy: 0, vz: 0 };
  const ctx = {
    sim: { veh: 1, shield }, viewport: 0, free: true, rigs: [{}, { yaw: 0 }],
    all: () => [], performance: { now: () => now }, command: async () => {},
  };
  const sample = runInNewContext([
    section('const clamp =', 'const canvas ='),
    section('const held =', 'let lastWarning'),
    section('const driverSide =', 'function releaseKeys()'),
    `async (...keys) => {
      held.clear();
      for (const key of keys) held.add(key);
      updateDrive();
      await Promise.resolve();
      return { vector: drive, steering, airSpeed };
    }`,
  ].join('\n'), ctx);
  return { shield, tick: (...keys) => { now += 50; return sample(...keys); } };
}

test('Drone throttle builds progressively, brakes through zero, then reverses', async () => {
  const { shield, tick } = cockpit();
  const first = await tick('w');
  assert(first.vector[1] > 0 && first.vector[1] < 15);
  assert((await tick('w')).vector[1] > first.vector[1]);
  for (let i = 0; i < 20; ++i) await tick('w');
  assert.equal((await tick('w')).airSpeed, 15);
  shield.vy = 10;
  await tick();
  const brake = await tick('s');
  assert(brake.airSpeed > 0 && brake.vector[1] < 0);
  for (let i = 0; i < 20; ++i) await tick('s');
  assert((await tick('s')).airSpeed < 0);
  assert.deepEqual([...(await tick()).vector], [0, 0, 0]);
});

test('Drone yaw, movement and climb use independent keys', async () => {
  const { shield, tick } = cockpit();
  assert.equal((await tick('q')).vector[2], 12);
  assert.equal((await tick('e')).vector[2], -12);
  assert.equal((await tick('a')).steering, 1);
  assert.equal((await tick('d')).steering, -1);
  assert.equal((await tick('arrowleft')).steering, 0);
  assert((await tick('arrowright')).vector[0] < 0);
  assert((await tick('arrowdown')).vector[1] < 0);
  shield.vy = 11;
  const { vector } = await tick('arrowup', 'arrowleft');
  assert(vector[0] > 0 && vector[1] < 0);
  assert(Math.hypot(...vector) <= 15 + 1e-9);
});
