// Starts swtpm (TPM 2.0 software emulator, libtpms) for the tests: its own instance with a temporary state directory, TCP
// command and control ports on 127.0.0.1, and shutdown. swtpm is test material only: the "TPM" state lives in the temporary
// directory, it does not touch the machine's TPM or system state.
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer, connect } from 'node:net';

export function swtpmVersion() {
  const r = spawnSync('swtpm', ['--version'], { encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : null;
}

/** Instances still running; all stop when the process exits (a single exit listener). */
const LIVE = new Set();
process.once('exit', () => { for (const c of LIVE) c.kill('SIGKILL'); });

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
  const stop = () => new Promise((resolve) => {
    if (child.exitCode !== null) { resolve(); return; }
    child.ref(); // the event loop stays alive until shutdown completes
    child.once('exit', () => resolve());
    child.kill('SIGTERM');
  });
  return {
    port, ctrlPort, dir: stateDir, stop,
    /** Copy of the state directory (a backup of the "TPM"; exact for a stopped instance). */
    snapshot: () => { const to = mkdtempSync(join(tmpdir(), 'riftseal-swtpm-snap-')); cpSync(stateDir, to, { recursive: true }); return to; },
    remove: () => rmSync(stateDir, { recursive: true, force: true }),
  };
}
