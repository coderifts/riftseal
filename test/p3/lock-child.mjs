// audit-7-f2: one taker of the store's pid file in its own process (src/store-lock.js), for the parallel takeover test. Args: the
// directory, the go file (the start signal of every taker), the ready file to write, how long to hold (ms), and a pair of files or
// `-`: `<read>,<go2>` stops the taker at lock:after-read (the faults.at point after it read the dead holder) until go2 exists, with
// read written; provision-fix-1-f1: `rename:<signal>:<ms>:<release>` stops it at lock:before-rename (its temporary file written,
// before the rename onto the dead holder's file) for <ms>, with signal written first, and then until release exists. Prints one
// JSON line (a refusal with its message).
import { existsSync, writeFileSync } from 'node:fs';
const [dir, go, ready, holdMs, pause = '-'] = process.argv.slice(2);
const [readFile, go2] = pause.split(',');
const { holdPidFile, releasePidFile } = await import(new URL('../../src/store-lock.js', import.meta.url));
const nap = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
writeFileSync(ready, `${process.pid}\n`);
while (!existsSync(go)) nap(1);
let out;
try {
  const [mode, signal, ms, release] = pause.split(':');
  const at = pause === '-' ? null
    : mode === 'rename' ? (p) => { if (p === 'lock:before-rename') { writeFileSync(signal, ''); nap(Number(ms)); while (!existsSync(release)) nap(1); } }
      : (p) => { if (p === 'lock:after-read') { writeFileSync(readFile, ''); while (!existsSync(go2)) nap(1); } };
  const lock = holdPidFile(dir, { name: 'serve.pid', at, held: (pid, file) => Object.assign(new Error(`held by ${pid} (${file})`), { code: 'LEASE_HELD' }) });
  out = { pid: process.pid, won: true, tookOver: lock.tookOver };
  nap(Number(holdMs));
  releasePidFile(lock.file);
} catch (e) { out = { pid: process.pid, won: false, code: e.code ?? e.message, message: e.message }; }
process.stdout.write(`${JSON.stringify(out)}\n`);
