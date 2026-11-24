// receipt-ref-2 (D10): the Python reference verifier on a bundle.cbor (python/riftseal_verifier, `--bundle-file`), for the self-test's
// check with both verifiers (MIP-VER-25). The interpreter is RIFTSEAL_PYTHON (default python3), with this repository's python/ on its
// PYTHONPATH; a run that prints no verifier output (no interpreter, a missing dependency) is "not run" with its reason, not a verdict.
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const PYTHON_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'python');

/** @returns { ran: true, exitCode, json } | { ran: false, reason } */
export function pythonVerify(bytes, { python = process.env.RIFTSEAL_PYTHON ?? 'python3', timeoutMs = 60000 } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-pyverify-'));
  const file = join(dir, 'bundle.cbor');
  writeFileSync(file, bytes);
  return new Promise((done) => {
    execFile(python, ['-m', 'riftseal_verifier.cli', '--bundle-file', file], { env: { PATH: process.env.PATH ?? '/usr/bin:/bin', PYTHONPATH: PYTHON_DIR }, timeout: timeoutMs, encoding: 'utf8' }, (err, stdout, stderr) => {
      rmSync(dir, { recursive: true, force: true });
      let json = null;
      try { json = stdout ? JSON.parse(stdout) && stdout : null; } catch { json = null; }
      if (json) { done({ ran: true, exitCode: err ? err.code : 0, json }); return; }
      const last = (stderr || err?.message || 'no output').trim().split('\n').at(-1);
      done({ ran: false, reason: `${python}: ${last}` });
    });
  });
}
