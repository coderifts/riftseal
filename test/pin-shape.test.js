// verifier-sweep-1 (MIP-VER-20, MIP-DEF-21): the shape of the pin's lists. log_checkpoints, when present, is a list of
// {log, tree_size, root} objects (a text, an integer from 0 to 2^53 − 1, 64 hex digits); mandate_history and key_status_snapshots,
// when present, are lists of hex strings of whole bytes. Another shape is E_PIN, MALFORMED, exit 2, and the reason names the field's
// path; before, a bad log_checkpoints crashed the JS CLI (exit 1) while the Python one judged the bundle, and a non-hex history or
// snapshot element was decoded to fewer bytes by the JS and refused by the Python. The Python verifier gives the same bytes
// (python/tests/test_pin_shape.py; here too through its CLI, when an interpreter with its dependency is there).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync, execFileSync } from 'node:child_process';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { verifyBundle } from '../src/verifier/index.js';
import { reasonsOf } from '../src/fixtures/expected-outputs.js';
import { PIN_SHAPE_CASES } from './pin-shape-cases.js';

const ROOT = new URL('../', import.meta.url);
const at = (p) => new URL(p, ROOT).pathname;

function capablePython() {
  for (const p of [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean)) {
    try { execFileSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }); return p; } catch { /* the next one */ }
  }
  return null;
}

test('verifier-sweep-1 a pin list of another shape is E_PIN with the field\'s path, MALFORMED, exit 2 (the JS CLI crashed with exit 1 on log_checkpoints before); the CLIs agree byte for byte', (t) => {
  const python = capablePython();
  const dir = mkdtempSync(join(tmpdir(), 'rs-pin-shape-'));
  try {
    for (const c of PIN_SHAPE_CASES) {
      const own = JSON.parse(readFileSync(at(`${c.bundle}/pin.json`), 'utf8'));
      const pin = c.pin(own);
      const r = verifyBundle({ ...loadBundleDir(at(c.bundle)), pin });
      assert.equal(r.exitCode, 2, c.name);
      assert.equal(r.output.receipt_verdict, 'MALFORMED', c.name);
      assert.deepEqual(reasonsOf(r).filter((x) => x.code === 'E_PIN'), [{ object: 'pin', code: 'E_PIN', message: c.message }], c.name);
      const p = join(dir, 'pin.json');
      writeFileSync(p, JSON.stringify(pin));
      const js = spawnSync(process.execPath, [at('bin/riftseal-verify.js'), '--bundle', at(c.bundle), '--pin', p], { encoding: 'utf8' });
      assert.deepEqual([js.status, js.stdout], [2, r.json], `${c.name} (JS CLI)`);
      if (python) {
        const py = spawnSync(python, ['-m', 'riftseal_verifier.cli', '--bundle', at(c.bundle), '--pin', p], { encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: at('python') } });
        assert.deepEqual([py.status, py.stdout, py.stderr], [js.status, js.stdout, js.stderr], `${c.name} (Python CLI)`);
      }
    }
    if (!python) t.diagnostic('no Python with the cryptography module here: the Python CLI comparison is not measured');
  } finally { rmSync(dir, { recursive: true, force: true }); }
  // the pin as the bundle carries it: the verdict unchanged
  for (const b of new Set(PIN_SHAPE_CASES.map((c) => c.bundle))) {
    const exp = JSON.parse(readFileSync(at(`conformance/expected-outputs/${b.split('/').at(-1)}.json`), 'utf8'));
    const r = verifyBundle(loadBundleDir(at(b)));
    assert.deepEqual([r.exitCode, r.json, reasonsOf(r)], [exp.exit_code, exp.output_jcs, exp.reasons], b);
  }
});

