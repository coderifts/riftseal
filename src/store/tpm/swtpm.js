// A swtpm (TPM 2.0 szoftveres emulátor, libtpms) indítása a tesztekhez: saját példány ideiglenes állapotkönyvtárral, TCP
// parancs- és vezérlőporttal a 127.0.0.1-en, és leállítás. A swtpm csak tesztanyag: a „TPM” állapota az ideiglenes
// könyvtárban él, a gép TPM-jét és rendszer-állapotát nem érinti.
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer, connect } from 'node:net';

export function swtpmVersion() {
  const r = spawnSync('swtpm', ['--version'], { encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : null;
}

/** A még futó példányok; a folyamat kilépésekor mind leáll (egyetlen exit-figyelő). */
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
      c.on('error', () => { if (Date.now() > until) reject(new Error('a swtpm nem indult el')); else setTimeout(tryOnce, 50); });
    };
    tryOnce();
  });
}

/**
 * Új swtpm-példány. @param o { dir (meglévő állapotkönyvtár, a mentés-visszaállításhoz) }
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
  child.unref(); // a teszt-folyamat kilépését nem tartja vissza
  LIVE.add(child);
  child.once('exit', () => LIVE.delete(child));
  await waitOpen(port);
  await waitOpen(ctrlPort);
  const stop = () => new Promise((resolve) => {
    if (child.exitCode !== null) { resolve(); return; }
    child.ref(); // a leállás megvárásáig az eseményhurok él
    child.once('exit', () => resolve());
    child.kill('SIGTERM');
  });
  return {
    port, ctrlPort, dir: stateDir, stop,
    /** Az állapotkönyvtár másolata (a „TPM” mentése; a leállított példányról pontos). */
    snapshot: () => { const to = mkdtempSync(join(tmpdir(), 'riftseal-swtpm-snap-')); cpSync(stateDir, to, { recursive: true }); return to; },
    remove: () => rmSync(stateDir, { recursive: true, force: true }),
  };
}
