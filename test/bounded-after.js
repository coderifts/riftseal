// ci-flake-1: the bounded end of a test file that opens servers, GitHub worlds or child processes (the 7224c98 e2e solution,
// test-e2e/approver.e2e.test.js, for the unit suite). A file calls boundedAfter() once, after its tests; its after hook closes
// what the file registered (trackCloser, trackServer, trackChild), each step within CLOSE_MS (a child with src/bounded-stop.js:
// SIGTERM, then SIGKILL to its process group), lets the closes' callbacks run (up to SETTLE_MS), and compares
// process.getActiveResourcesInfo() with the BASELINE. A resource left beyond it fails the hook by name (assert.fail) after the
// hook has force-closed what is still open (process._getActiveHandles(): a child's process group killed, a server's connections
// and the server closed, a socket destroyed, anything else unref'd), so the file exits with the failure instead of running into
// the CI job's limit. Test code only: nothing here is read by src/.
import { after } from 'node:test';
import assert from 'node:assert/strict';
import { boundedStop, killGroup } from '../src/bounded-stop.js';

/** The bound of each close step of the hook, in milliseconds. */
export const CLOSE_MS = 5000;
/**
 * How long the hook lets the closes' callbacks and the last timers of the code under test run before it fails on what is left
 * (10 ms turns, ended as soon as nothing beyond the baseline is left). Measured 2026-11-28 on test/agent-request.test.js at rest: a
 * Timeout of the code under test still ran 3.0 s into the hook and then ended; SETTLE_MS is ten times that.
 */
export const SETTLE_MS = 30000;
/**
 * The active resources of a test file of this runner that opens nothing, in its after hook (measured 2026-11-28 on macOS: Node 24
 * and Node 20 two PipeWrap, the stdio pipes to the runner; Node 20 also a transient CloseReq, which the settle turns let go).
 */
export const BASELINE = Object.freeze(['PipeWrap', 'PipeWrap']);

const OPEN = { closers: new Set(), servers: new Set(), children: new Set() };
const say = (line) => process.stderr.write(`test cleanup: ${line}\n`);

/** Registers `close` (an async close of something the file opened, e.g. a GitHub world); @returns the function that drops it again. */
export function trackCloser(name, close) {
  const entry = { name, close };
  OPEN.closers.add(entry);
  return () => OPEN.closers.delete(entry);
}

/** Registers a listening server (dropped when it closes). */
export function trackServer(srv) {
  OPEN.servers.add(srv);
  srv.once('close', () => OPEN.servers.delete(srv));
  return srv;
}

/** Registers a child process (dropped when it exits). */
export function trackChild(child) {
  OPEN.children.add(child);
  child.once('exit', () => OPEN.children.delete(child));
  return child;
}

/** `promise` within `ms` (the timer cleared either way); @returns { done, error? } */
function within(promise, ms) {
  let timer;
  return Promise.race([
    Promise.resolve().then(() => promise).then(() => ({ done: true }), (error) => ({ done: true, error })),
    new Promise((r) => { timer = setTimeout(() => r({ done: false }), ms); }),
  ]).finally(() => clearTimeout(timer));
}

/**
 * ci-flake-3: one step of a test's closing chain (an approver stop, a serve stop, a world close) within `ms`: a step that does not
 * end fails by name ("test cleanup: <name> did not end within <ms> ms") instead of holding the test to its timeout (three
 * runner-only holds of test/agent-request.test.js ended at the test timeout without naming the step). @returns the step's value
 */
export async function stepWithin(name, promise, ms) {
  let timer;
  const held = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`test cleanup: ${name} did not end within ${ms} ms`)), ms); });
  try { return await Promise.race([promise, held]); } finally { clearTimeout(timer); }
}

/** A server's open connections closed, then the server, within CLOSE_MS. */
function closeServer(srv) {
  return new Promise((resolve) => {
    srv.closeAllConnections?.();
    if (!srv.listening) { resolve(true); return; }
    const timer = setTimeout(() => resolve(false), CLOSE_MS);
    srv.close(() => { clearTimeout(timer); resolve(true); });
  });
}

/** The entries of `now` beyond the baseline (by type and count). */
export function beyondBaseline(now, baseline = BASELINE) {
  const left = [...baseline];
  return now.filter((x) => { const i = left.indexOf(x); if (i === -1) return true; left.splice(i, 1); return false; });
}

/** The handles still open after the hook's closes, force-closed so that the file can exit; @returns their constructor names. */
function forceClose() {
  const names = [];
  // process._getActiveHandles(): the only API that hands out the handles behind getActiveResourcesInfo()
  for (const h of process._getActiveHandles?.() ?? []) {
    if (h === process.stdout || h === process.stderr || h === process.stdin) continue;
    names.push(h?.constructor?.name ?? typeof h);
    try {
      if (typeof h.kill === 'function' && typeof h.pid === 'number') killGroup(h);
      else if (typeof h.closeAllConnections === 'function' || (typeof h.close === 'function' && typeof h.listening === 'boolean')) { h.closeAllConnections?.(); h.close(); h.unref?.(); }
      else if (typeof h.destroy === 'function') h.destroy();
      else h.unref?.();
    } catch { h.unref?.(); }
  }
  return names;
}

/** The file's after hook: the registered closes, children and servers, then the resources against the baseline. */
export function boundedAfter() {
  after(async () => {
    for (const c of [...OPEN.closers]) {
      const r = await within(c.close(), CLOSE_MS);
      if (!r.done) say(`${c.name} did not close within ${CLOSE_MS} ms`);
      else if (r.error) say(`${c.name}: its close failed (${r.error.message})`);
    }
    for (const s of [...OPEN.servers]) if (!(await closeServer(s))) say(`a server did not close within ${CLOSE_MS} ms`);
    for (const child of [...OPEN.children]) {
      const r = await boundedStop(child, { graceMs: CLOSE_MS, kill: () => killGroup(child), onKill: () => say(`child ${child.pid} did not exit within ${CLOSE_MS} ms of SIGTERM; its process group was killed with SIGKILL`) });
      if (!r.exited) say(`child ${child.pid} had not exited ${2 * CLOSE_MS} ms after SIGTERM`);
    }
    // the settle turns wait on unref'd timers: when nothing holds the process any more it exits here, the results already reported
    // (measured: an entry such as a Timeout can stay listed in getActiveResourcesInfo() without holding the loop); only a resource
    // that does hold it lets the turns run out and fails the hook by name
    let left = beyondBaseline(process.getActiveResourcesInfo());
    for (let turn = 0; left.length && turn < SETTLE_MS / 10; turn += 1) {
      await new Promise((r) => setTimeout(r, 10).unref());
      left = beyondBaseline(process.getActiveResourcesInfo());
    }
    if (!left.length) return;
    const forced = forceClose();
    say(`active resources beyond the baseline (${BASELINE.join(', ')}) after the closes: ${left.join(', ')}; force-closed: ${forced.join(', ') || 'none'}`);
    // a timer the file left (a pending wait of the code under test) is not a handle the forced close reaches: the last resort is
    // the exit itself, CLOSE_MS after this failure is reported, and only while something still holds the process (unref'd)
    setTimeout(() => { say(`the process was still held ${CLOSE_MS} ms after the forced close; exit 1`); process.exit(1); }, CLOSE_MS).unref();
    assert.fail(`test cleanup: active resources left after the file's closes, beyond the baseline (${BASELINE.join(', ')}): ${left.join(', ')}`);
  });
}
