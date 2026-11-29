// receipt-ref-2 (D10): the Python reference verifier on a bundle.cbor (python/riftseal_verifier, `--bundle-file`), for the self-test's
// check with both verifiers (MIP-VER-25). The interpreter is RIFTSEAL_PYTHON (default python3), with this repository's python/ on its
// PYTHONPATH; a run that prints no verifier output (no interpreter, a missing dependency) is "not run" with its reason, not a verdict.
// recovery-pin-1b (U-203): the pin is explicit: `pin` (the pin.json content, passed with --pin) or `trustBundlePin` (the bundle's own
// pin.json, for published test material); with neither the CLI refuses the run (exit 2, no output: "not run").
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const PYTHON_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'python');

/** @returns { ran: true, exitCode, json, stderr } | { ran: false, reason } */
export function pythonVerify(bytes, { python = process.env.RIFTSEAL_PYTHON ?? 'python3', timeoutMs = 60000, pin, trustBundlePin = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-pyverify-'));
  const file = join(dir, 'bundle.cbor');
  writeFileSync(file, bytes);
  const pinArgs = pin !== undefined ? ['--pin', join(dir, 'pin.json')] : trustBundlePin ? ['--trust-bundle-pin'] : [];
  if (pin !== undefined) writeFileSync(join(dir, 'pin.json'), `${JSON.stringify(pin, null, 2)}\n`);
  return new Promise((done) => {
    execFile(python, ['-m', 'riftseal_verifier.cli', '--bundle-file', file, ...pinArgs], { env: { PATH: process.env.PATH ?? '/usr/bin:/bin', PYTHONPATH: PYTHON_DIR }, timeout: timeoutMs, encoding: 'utf8' }, (err, stdout, stderr) => {
      rmSync(dir, { recursive: true, force: true });
      // hygiene-2 (5): a run a signal ended (the time limit's SIGTERM, or a signal of its own) has no exit code: whatever it printed
      // is not a verdict, so it is "not run" with the signal named (never "exit null"); a start error is "not run" below
      if (err?.signal) {
        done({ ran: false, reason: `${python}: stopped by ${err.signal}${err.killed ? ` at the ${timeoutMs} ms time limit` : ''}; its output is not a verdict` });
        return;
      }
      let json = null;
      try { json = stdout ? JSON.parse(stdout) && stdout : null; } catch { json = null; }
      if (json && (!err || Number.isInteger(err.code))) { done({ ran: true, exitCode: err ? err.code : 0, json, stderr }); return; }
      const last = (stderr || err?.message || 'no output').trim().split('\n').at(-1);
      done({ ran: false, reason: `${python}: ${last}` });
    });
  });
}
