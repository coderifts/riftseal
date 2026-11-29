// Starts swtpm (TPM 2.0 software emulator, libtpms) for the tests: its own instance with a temporary state directory, TCP
// command and control ports on 127.0.0.1, and shutdown. swtpm is test material only: the "TPM" state lives in the temporary
// directory, it does not touch the machine's TPM or system state.
import { spawn, spawnSync } from 'node:child_process';
import { EXEC_TIMEOUT_MS } from '../../timed-exec.js';
import { mkdtempSync, rmSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer, connect } from 'node:net';
import { boundedStop } from '../../bounded-stop.js';

export function swtpmVersion() {
  // hygiene-2 (7): with a time limit; a swtpm that does not answer counts as no swtpm (status null)
  const r = spawnSync('swtpm', ['--version'], { encoding: 'utf8', timeout: EXEC_TIMEOUT_MS });
  return r.status === 0 ? r.stdout.trim() : null;
}

/** Instances still running; all stop when the process exits (a single exit listener). */
const LIVE = new Set();
process.once('exit', () => { for (const c of LIVE) c.kill('SIGKILL'); });

/** How long a stopping swtpm gets after SIGTERM before SIGKILL; the stop never waits longer than twice this. */
export const STOP_GRACE_MS = 2000;

/**
 * Stops one swtpm child within a bound (live-6: a Node 20 CI job hung for 6 hours after the last TPM test, an swtpm child and the
 * test process still alive): SIGTERM, SIGKILL after STOP_GRACE_MS, the stdio streams destroyed, the child unref'd; resolves on the
 * exit or at the latest 2 × STOP_GRACE_MS after the call, never waits forever.
 */
export function stopChild(child) {
  // e2e-exit-1: the shared bounded stop (src/bounded-stop.js) with the same steps: SIGTERM, SIGKILL after STOP_GRACE_MS, resolved on
  // the exit or after 2 × STOP_GRACE_MS, the stdio destroyed, unref'd, removed from LIVE (an exited child now resolves at once; the
  // inline version threw a ReferenceError there, its timers not yet declared)
  return boundedStop(child, { graceMs: STOP_GRACE_MS, onDone: () => LIVE.delete(child) }).then(() => undefined);
}

/** Stops every swtpm child this process started (the after hook of every test file that starts one). */
export function stopAllSwtpm() {
  return Promise.all([...LIVE].map(stopChild));
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
    s.on('error', reject);
  });
}

function waitOpen(port, ms = 5000) {
  const until = Date.now() + ms;
  return new Promise((resolve, reject) => {
    const tryOnce = () => {
      const c = connect(port, '127.0.0.1');
      c.on('connect', () => { c.destroy(); resolve(); });
      c.on('error', () => { if (Date.now() > until) reject(new Error('swtpm did not start')); else setTimeout(tryOnce, 50); });
    };
    tryOnce();
  });
}

/**
 * New swtpm instance. @param o { dir (existing state directory, for backup restore) }
 * @returns { port, ctrlPort, dir, stop(), snapshot(), }
 */
export async function startSwtpm({ dir } = {}) {
  const stateDir = dir ?? mkdtempSync(join(tmpdir(), 'riftseal-swtpm-'));
  const [port, ctrlPort] = [await freePort(), await freePort()];
  const child = spawn('swtpm', [
    'socket', '--tpm2', '--tpmstate', `dir=${stateDir}`,
    '--server', `type=tcp,port=${port},bindaddr=127.0.0.1`, '--ctrl', `type=tcp,port=${ctrlPort},bindaddr=127.0.0.1`,
    '--flags', 'not-need-init,startup-clear',
  ], { stdio: 'ignore' });
  child.unref(); // does not keep the test process from exiting
  LIVE.add(child);
  child.once('exit', () => LIVE.delete(child));
  await waitOpen(port);
  await waitOpen(ctrlPort);
  const stop = () => stopChild(child);
  return {
    port, ctrlPort, dir: stateDir, stop,
    /** Copy of the state directory (a backup of the "TPM"; exact for a stopped instance). */
    snapshot: () => { const to = mkdtempSync(join(tmpdir(), 'riftseal-swtpm-snap-')); cpSync(stateDir, to, { recursive: true }); return to; },
    remove: () => rmSync(stateDir, { recursive: true, force: true }),
  };
}
