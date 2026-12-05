// audit-7-f2: the owner's `riftseal-provision book sign --runtime runtime` in its own process, for the store-lock tests. Args: the
// deployment's base directory, the clock (unix seconds), and a signal directory or `-`. With a signal directory the step stops at its
// failure point book-sign:before-write (the existing faults.at), writes `paused` there and waits until `go` exists. Prints one JSON
// line { code, out, err }.
import { existsSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const [baseDir, clock, signals] = process.argv.slice(2);
const { runProvisionCli } = await import(new URL('../../src/provision/cli.js', import.meta.url));
const nap = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const faults = signals === '-' ? null : {
  at: (p) => {
    if (p !== 'book-sign:before-write') return;
    writeFileSync(join(signals, 'paused'), `${process.pid}\n`);
    while (!existsSync(join(signals, 'go'))) nap(5);
  },
};
let out = ''; let err = '';
const code = await runProvisionCli(['book', 'sign', '--runtime', 'runtime'], {
  baseDir, env: {}, now: () => Number(clock), uid: process.getuid(), out: (t) => { out += t; }, err: (t) => { err += t; },
  ask: async (q) => { throw new Error(`unexpected question: ${q}`); }, faults,
});
process.stdout.write(`${JSON.stringify({ code, out, err })}\n`);
