// Covers: no CONF row; e2e-exit-1: the bounded stop of a child process (src/bounded-stop.js), shared by the swtpm children
// (src/store/tpm/swtpm.js stopChild) and the e2e test's browser (test-e2e/approver.e2e.test.js): a child that ignores SIGTERM is
// killed after the bound and the stop ends within twice the bound; a graceful step that never finishes (a hung browser close) is
// followed by SIGKILL to the child's process group, so a wrapper and its child both end; an exited child resolves at once.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { boundedStop, killGroup } from '../src/bounded-stop.js';
import { boundedAfter } from './bounded-after.js';

const GRACE = 300;
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const IGNORES_TERM = "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000); process.stdout.write('up ' + process.pid + '\\n')";

/** Waits for the "up <pid>" lines of `n` processes on the child's stdout. @returns the pids */
function upPids(child, n) {
  return new Promise((resolve) => {
    let text = '';
    child.stdout.on('data', (d) => {
      text += d;
      const pids = [...text.matchAll(/up (\d+)\n/g)].map((m) => Number(m[1]));
      if (pids.length >= n) resolve(pids);
    });
  });
}

test('e2e-exit-1 bounded stop: a child that ignores SIGTERM is killed after the bound, the stop ends within twice the bound, and the child does not live on', async () => {
  const child = spawn(process.execPath, ['-e', IGNORES_TERM], { stdio: ['ignore', 'pipe', 'ignore'] });
  const [pid] = await upPids(child, 1);
  const t0 = Date.now();
  const r = await boundedStop(child, { graceMs: GRACE });
  const took = Date.now() - t0;
  assert.ok(took >= GRACE - 50 && took < 2 * GRACE + 300, `took ${took} ms`);
  assert.deepEqual([r.killed, child.signalCode], [true, 'SIGKILL']);
  assert.equal(alive(pid), false);
  assert.equal(child.stdout.destroyed, true, 'the stdio streams are destroyed');
});

test('e2e-exit-1 bounded stop: a graceful step that never finishes (a hung browser close) is followed by SIGKILL to the process group: the wrapper and its child, both ignoring SIGTERM, end; the onKill line is called once', async () => {
  // a detached wrapper (a process group leader, as Playwright launches the browser) with a child of its own
  const wrapper = `const { spawn } = require('node:child_process'); spawn(process.execPath, ['-e', ${JSON.stringify(IGNORES_TERM)}], { stdio: ['ignore', 'inherit', 'ignore'] }); ${IGNORES_TERM}`;
  const child = spawn(process.execPath, ['-e', wrapper], { stdio: ['ignore', 'pipe', 'ignore'], detached: true });
  const pids = await upPids(child, 2);
  let kills = 0;
  const t0 = Date.now();
  const r = await boundedStop(child, { graceMs: GRACE, begin: () => new Promise(() => {}), kill: () => killGroup(child), onKill: () => { kills += 1; } });
  const took = Date.now() - t0;
  assert.ok(took < 2 * GRACE + 300, `took ${took} ms`);
  assert.deepEqual([r.killed, kills], [true, 1]);
  await new Promise((res) => setTimeout(res, 100));
  assert.deepEqual(pids.map(alive), [false, false], `the wrapper and its child (${pids.join(', ')}) are gone`);
});

test('e2e-exit-1 bounded stop: an exited child resolves at once, without the forced step (the inline swtpm stop threw a ReferenceError there)', async () => {
  const child = spawn(process.execPath, ['-e', '0'], { stdio: 'ignore' });
  await new Promise((r) => child.once('exit', r));
  assert.deepEqual(await boundedStop(child, { graceMs: GRACE }), { killed: false, exited: true });
});

test('e2e-exit-1 the e2e test closes its browser with the shared bounded stop (browser close, then the process group) and the swtpm stop is the same helper', () => {
  const e2e = readFileSync(new URL('../test-e2e/approver.e2e.test.js', import.meta.url), 'utf8');
  assert.match(e2e, /^import \{ boundedStop, killGroup \} from '\.\.\/src\/bounded-stop\.js';$/m);
  assert.match(e2e, /boundedStop\(child, \{\n {4}graceMs: CLOSE_MS,\n {4}begin: .*browser\.close\(\).*\n {4}kill: \(\) => killGroup\(child\),/);
  assert.match(e2e, /^after\(async \(\) => \{$/m);
  const swtpm = readFileSync(new URL('../src/store/tpm/swtpm.js', import.meta.url), 'utf8');
  assert.match(swtpm, /return boundedStop\(child, \{ graceMs: STOP_GRACE_MS, onDone: \(\) => LIVE\.delete\(child\) \}\)/);
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
