// Covers: no CONF row; hygiene-2 (6): the exit of riftseal-selftest and riftseal-provision after their output has left the process
// (src/exit-after-output.js). A child writes 4 MiB to stdout (a pipe the parent reads slowly) and exits through exitAfterOutput: every
// byte arrives and the exit code is kept; the same write followed by process.exit loses what the pipe had not taken (measured on
// macOS, where a pipe write is asynchronous; on Linux a pipe write is synchronous and the control may lose nothing). The two bins
// exit only through exitAfterOutput.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { boundedAfter, trackChild } from './bounded-after.js';

const HELPER = new URL('../src/exit-after-output.js', import.meta.url).href;
const N = 4 << 20;

/** The child's stdout as a slow reader takes it: { received, exit }. */
const slowRead = (code) => new Promise((resolve) => {
  const c = trackChild(spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['ignore', 'pipe', 'inherit'] }));
  let received = 0;
  c.stdout.on('data', (b) => { received += b.length; c.stdout.pause(); setTimeout(() => c.stdout.resume(), 2); });
  c.on('close', (exit) => resolve({ received, exit }));
});

test('hygiene-2 (6) exitAfterOutput: 4 MiB written to a slowly read pipe all arrive before the exit, with the exit code; the bins riftseal-selftest and riftseal-provision exit only through it', async () => {
  const flushed = await slowRead(`import { exitAfterOutput } from '${HELPER}'; process.stdout.write('x'.repeat(${N})); exitAfterOutput(3);`);
  assert.deepEqual(flushed, { received: N, exit: 3 });
  // the first call decides: a signal path's exit and the return after it (riftseal-selftest) call it twice
  const twice = await slowRead(`import { exitAfterOutput } from '${HELPER}'; process.stdout.write('x'.repeat(${N})); exitAfterOutput(3); exitAfterOutput(5);`);
  assert.deepEqual(twice, { received: N, exit: 3 });
  const plain = await slowRead(`process.stdout.write('x'.repeat(${N})); process.exit(3);`);
  assert.equal(plain.exit, 3);
  if (process.platform === 'darwin') assert.ok(plain.received < N, `the control: process.exit at once lost bytes on macOS (${plain.received} of ${N})`);
  for (const bin of ['riftseal-selftest.js', 'riftseal-provision.js']) {
    const text = readFileSync(new URL(`../bin/${bin}`, import.meta.url), 'utf8');
    assert.match(text, /^import \{ exitAfterOutput \} from '\.\.\/src\/exit-after-output\.js';$/m, bin);
    assert.doesNotMatch(text, /process\.exit\(/, `${bin}: no process.exit`);
  }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
