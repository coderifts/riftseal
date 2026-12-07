// Covers: no CONF row; audit-5 F1 (M23), m23-ports: the port helper of the tests (test/free-port.js). A test's own server listens on
// port 0; a src/ service that needs its ports in advance gets them from freePort (20000-32767, a block per process, an explicit
// listen check, m23-ports Folytatás 1: an atomic reservation per number) and is started again with fresh ports on EADDRINUSE, a
// bounded number of times.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { listenZero, freePort, withFreshPorts, START_ATTEMPTS } from './free-port.js';

const close = (s) => new Promise((r) => { s.close(r); });

test('audit-5 F1 (M23) listenZero: the server listens on the port the system gave, read from address()', async () => {
  const s = createServer();
  const port = await listenZero(s);
  try {
    assert.ok(Number.isInteger(port) && port > 0);
    assert.equal(s.address().port, port);
  } finally { await close(s); }
});

test('audit-5 F1 (M23) withFreshPorts: a start that meets EADDRINUSE (a port taken between the choice and the listen) is made again with other, distinct ports; it then listens', async () => {
  const blocker = createServer();
  const taken = await listenZero(blocker);
  const seen = [];
  try {
    const port = await withFreshPorts(2, async (ports) => {
      seen.push(ports);
      assert.notEqual(ports[0], ports[1]);
      const s = createServer();
      // the first start is given the taken port, as the race in CI did
      const want = seen.length === 1 ? taken : ports[0];
      await new Promise((resolve, reject) => { s.once('error', reject); s.listen(want, '127.0.0.1', resolve); });
      await close(s);
      return want;
    });
    assert.equal(seen.length, 2, 'one more start after EADDRINUSE');
    assert.notEqual(port, taken);
  } finally { await close(blocker); }
});

test('audit-5 F1 (M23) withFreshPorts: another error is not retried; EADDRINUSE on every start ends after START_ATTEMPTS starts with that error', async () => {
  let n = 0;
  await assert.rejects(() => withFreshPorts(1, async () => { n += 1; throw Object.assign(new Error('boom'), { code: 'EOTHER' }); }), /boom/);
  assert.equal(n, 1);
  n = 0;
  await assert.rejects(() => withFreshPorts(1, async () => { n += 1; throw Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' }); }), (e) => e.code === 'EADDRINUSE');
  assert.equal(n, START_ATTEMPTS);
  assert.ok(Number.isInteger(await freePort()));
});

// m23-ports: freePort takes its candidates from 20000-32767, below the ephemeral range of Linux (32768-60999) and macOS
// (49152-65535), so neither a listen(0) nor the source port of an outgoing connection gets the same number; each process starts
// in its own block of 100 numbers (process.pid mod 128) and counts on, so two test files that run at the same time do not choose
// the same number. Measured in two child processes of their own, 50 calls each.
const BAND = [20000, 32767];
const CHILD = `import { freePort } from ${JSON.stringify(new URL('./free-port.js', import.meta.url).href)};
const ports = []; for (let i = 0; i < 50; i += 1) ports.push(await freePort());
process.stdout.write(JSON.stringify({ pid: process.pid, ports }));`;
const child = () => new Promise((resolve, reject) => {
  const p = spawn(process.execPath, ['--input-type=module', '-e', CHILD], { stdio: ['ignore', 'pipe', 'inherit'] });
  let out = '';
  p.stdout.on('data', (d) => { out += d; });
  p.once('error', reject);
  p.once('close', (code) => (code === 0 ? resolve(JSON.parse(out)) : reject(new Error(`child exit ${code}`))));
});

test('m23-ports freePort: two processes at the same time, 50 calls each, choose no common number; every number is in 20000-32767 and distinct within its process', async () => {
  const [a, b] = await Promise.all([child(), child()]);
  // m23-ports Folytatás 1: two processes in one block (pid the same mod 128) are measured below with startSlot; the reservation
  // keeps them apart as well, so this test no longer makes a child again
  const inBand = (p) => Number.isInteger(p) && p >= BAND[0] && p <= BAND[1];
  const common = a.ports.filter((p) => b.ports.includes(p));
  assert.deepEqual({
    common, outOfBand: [...a.ports, ...b.ports].filter((p) => !inBand(p)), distinct: [new Set(a.ports).size, new Set(b.ports).size],
  }, { common: [], outOfBand: [], distinct: [50, 50] });
});

test('m23-ports freePort: a taken candidate is skipped (an explicit listen on 127.0.0.1 is the check), the next number of the block is given', async () => {
  const first = await freePort();
  assert.ok(first >= BAND[0] && first < BAND[1] - 1, `in the band with two more numbers after it: ${first}`);
  const blocker = createServer();
  await new Promise((resolve, reject) => { blocker.once('error', reject); blocker.listen(first + 1, '127.0.0.1', resolve); });
  try {
    assert.deepEqual([await freePort()], [first + 2], 'the taken number first + 1 is skipped');
  } finally { await close(blocker); }
});

test('m23-ports freePort({ ipv6: true }): the number is free on 127.0.0.1 and on ::1 (the approver service listens on both); a number taken on ::1 only is skipped', async () => {
  const first = await freePort({ ipv6: true });
  const s4 = createServer();
  const s6 = createServer();
  await new Promise((resolve, reject) => { s4.once('error', reject); s4.listen(first, '127.0.0.1', resolve); });
  await new Promise((resolve, reject) => { s6.once('error', reject); s6.listen(first, '::1', resolve); });
  await close(s4);
  await close(s6);
  const blocker = createServer();
  await new Promise((resolve, reject) => { blocker.once('error', reject); blocker.listen(first + 1, '::1', resolve); });
  try {
    assert.deepEqual([await freePort({ ipv6: true })], [first + 2], 'the number taken on ::1 is skipped');
  } finally { await close(blocker); }
});

// m23-ports Folytatás 1: the reservation. Every process takes a number with an atomic mkdir in riftseal-ports under os.tmpdir() (the
// pid and the time in owner.json) before the listen check; it holds the number until it exits; a reservation older than an hour, or
// one whose pid does not live, is taken over. startSlot puts a process into a given slot of the band (only this helper has it).
const RESERVE_DIR = join(tmpdir(), 'riftseal-ports');
const OWNER = 'owner.json';
const ONE_SLOT = 12000; // 32000-: the two children below, in one block
const STALE_SLOT = 11000; // 31000-: the stale reservations
const EXIT_SLOT = 11500; // 31500-: the reservations of a child that exits
const slotChild = (slot, n) => new Promise((resolve, reject) => {
  const code = `import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { freePort } from ${JSON.stringify(new URL('./free-port.js', import.meta.url).href)};
const ports = []; for (let i = 0; i < ${n}; i += 1) ports.push(await freePort({ startSlot: ${slot} }));
const owner = (p) => { try { return JSON.parse(readFileSync(join(${JSON.stringify(RESERVE_DIR)}, String(p), ${JSON.stringify(OWNER)}), 'utf8')).pid; } catch { return null; } };
process.stdout.write(JSON.stringify({ pid: process.pid, ports, owners: ports.map(owner) }));`;
  const p = spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['ignore', 'pipe', 'inherit'] });
  let out = '';
  p.stdout.on('data', (d) => { out += d; });
  p.once('error', reject);
  p.once('close', (c) => (c === 0 ? resolve(JSON.parse(out)) : reject(new Error(`child exit ${c}`))));
});

// freeport-fix-1: the two children of one block are held alive until both lists are in. A child that exited has released its
// reservations (releaseAll on exit), so a slower child that reached its first freePort only then saw an empty block and got the same
// numbers from 32000 on (the Node 24 CI run on 631f9b1). Each child writes its list with a newline and waits on stdin; the parent
// writes to both stdins after both lines arrived, or ends both stdins when one child fails, so no child is left waiting.
const heldSlotPair = (slot, n) => new Promise((resolve, reject) => {
  const code = `import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { freePort } from ${JSON.stringify(new URL('./free-port.js', import.meta.url).href)};
const ports = []; for (let i = 0; i < ${n}; i += 1) ports.push(await freePort({ startSlot: ${slot} }));
const owner = (p) => { try { return JSON.parse(readFileSync(join(${JSON.stringify(RESERVE_DIR)}, String(p), ${JSON.stringify(OWNER)}), 'utf8')).pid; } catch { return null; } };
process.stdout.write(JSON.stringify({ pid: process.pid, ports, owners: ports.map(owner) }) + '\\n');
await new Promise((go) => { process.stdin.once('data', go); process.stdin.once('end', go); });`;
  const kids = [0, 1].map(() => spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['pipe', 'pipe', 'inherit'] }));
  const outs = ['', ''];
  const lists = [null, null];
  let released = false;
  let failed = false;
  const release = (data) => {
    if (released) return;
    released = true;
    for (const k of kids) { if (data) k.stdin.write('go'); k.stdin.end(); }
  };
  const fail = (e) => { if (!failed) { failed = true; release(false); reject(e); } };
  kids.forEach((p, i) => {
    p.stdin.on('error', () => { /* a child that is gone: its close reports it */ });
    p.stdout.on('data', (d) => {
      outs[i] += d;
      if (outs.every((s) => s.includes('\n'))) release(true);
    });
    p.once('error', fail);
    p.once('close', (c) => {
      if (c !== 0) { fail(new Error(`child exit ${c}`)); return; }
      try { lists[i] = JSON.parse(outs[i]); } catch (e) { fail(e); return; }
      if (!failed && lists.every(Boolean)) resolve(lists);
    });
  });
});

test('m23-ports Folytatás 1 freePort: two processes forced into one block (the same startSlot), at the same time, 50 calls each, choose no common number; each number is held by the process that got it', async () => {
  const [a, b] = await heldSlotPair(ONE_SLOT, 50);
  const block = (p) => p >= BAND[0] + ONE_SLOT && p < BAND[0] + ONE_SLOT + 300;
  assert.deepEqual({
    common: a.ports.filter((p) => b.ports.includes(p)), outOfBlock: [...a.ports, ...b.ports].filter((p) => !block(p)),
    distinct: [new Set(a.ports).size, new Set(b.ports).size], ownersA: a.owners.every((o) => o === a.pid), ownersB: b.owners.every((o) => o === b.pid),
  }, { common: [], outOfBlock: [], distinct: [50, 50], ownersA: true, ownersB: true });
});

test('m23-ports Folytatás 1 freePort: a stale reservation (a pid that does not live, or older than an hour, or both) is taken over; a reservation of a living pid not older than an hour is skipped', async () => {
  mkdirSync(RESERVE_DIR, { recursive: true });
  const dead = await new Promise((resolve, reject) => { const p = spawn(process.execPath, ['-e', '0'], { stdio: 'ignore' }); p.once('error', reject); p.once('close', () => resolve(p.pid)); });
  const old = Date.now() - 2 * 60 * 60 * 1000;
  // the four numbers after `first` are planted; the block is also the own block of a process whose pid is 110 mod 128, so when one
  // of them is held already (EEXIST) the planted ones are removed and the next number is tried as `first` (at most 20 times)
  let first = null;
  let planted = [];
  for (let i = 0; i < 20 && first === null; i += 1) {
    const f = await freePort({ startSlot: STALE_SLOT });
    const owners = [{ pid: dead, time: Date.now() }, { pid: process.ppid, time: Date.now() }, { pid: process.ppid, time: old }, { pid: dead, time: old }];
    planted = [];
    try {
      owners.forEach((owner, k) => { const dir = join(RESERVE_DIR, String(f + 1 + k)); mkdirSync(dir); planted.push(dir); writeFileSync(join(dir, OWNER), JSON.stringify(owner)); });
      first = f;
    } catch (e) {
      if (e?.code !== 'EEXIST') throw e;
      for (const dir of planted) rmSync(dir, { recursive: true, force: true });
      planted = [];
    }
  }
  assert.ok(first !== null, 'four free numbers to plant');
  try {
    const got = [];
    for (let i = 0; i < 3; i += 1) got.push(await freePort({ startSlot: STALE_SLOT }));
    const ownerOf = (p) => JSON.parse(readFileSync(join(RESERVE_DIR, String(p), OWNER), 'utf8')).pid;
    assert.deepEqual({ got, owners: got.map(ownerOf), skippedStillHeld: ownerOf(first + 2) },
      { got: [first + 1, first + 3, first + 4], owners: [process.pid, process.pid, process.pid], skippedStillHeld: process.ppid });
  } finally {
    // a planted reservation this process did not take over (the skipped one, or every one when the assertion failed) is removed
    for (const dir of planted) {
      let pid = null;
      try { pid = JSON.parse(readFileSync(join(dir, OWNER), 'utf8')).pid; } catch { /* gone */ }
      if (pid !== process.pid) rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('m23-ports Folytatás 1 freePort: a process holds its reservations while it runs (owner.json names its pid) and they are gone from riftseal-ports after it exits', async () => {
  const c = await slotChild(EXIT_SLOT, 3);
  assert.deepEqual({ heldWhileRunning: c.owners, afterExit: c.ports.map((p) => existsSync(join(RESERVE_DIR, String(p)))) },
    { heldWhileRunning: [c.pid, c.pid, c.pid], afterExit: [false, false, false] });
});
