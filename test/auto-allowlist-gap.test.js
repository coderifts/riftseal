// hotfix-011: the auto-allowlist gap; semakor-a-3b (MIP 1.2av, MIP-VER-33): closed for a Permit of table version 1.2av. Its `decision`
// and `auto_pattern` are read (src/verifier/decision.js, python/riftseal_verifier/verifier/decision.py): an automatic Permit whose
// auto_pattern the mandate's `scope.auto_permit_allowlist` does not name (the hotfix-011 bundle: the allowlist names a pattern the
// Permit does not, or is empty) is E_PERMIT_AUTO, invalid (exit 1), on the JavaScript and the Python verifier with the same output.
// A Permit of an earlier table version carries no decision and is checked as before (the auto branch of checkApprovals): that bundle
// still gives exit 0, the documented limit of MIP-VER-33 ("Permits of earlier table versions are checked as before"). No golden file is
// written here (conformance/bundles/auto-pattern-unlisted is the golden case).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { buildBundle } from '../src/fixtures/bundle-build.js';
import { toBundle } from '../src/fixtures/bundles.js';

const ROOT = new URL('../', import.meta.url).pathname;
const keys = loadKeys();
// the interpreter of the Python parity tests (test/mip12ap-verifier.test.js); RIFTSEAL_PYTHON overrides it
const PYTHON = process.env.RIFTSEAL_PYTHON ?? '/usr/bin/python3';
const PY = 'import sys, json; sys.path.insert(0, sys.argv[2]); from riftseal_verifier.verifier.bundle import load_bundle_dir; from riftseal_verifier.verifier.core import verify_bundle; r = verify_bundle(load_bundle_dir(sys.argv[1])); print(json.dumps({"exit": r["exit_code"], "json": r["json"]}))';

function both(files) {
  const dir = mkdtempSync(join(tmpdir(), 'rsv-auto-'));
  try {
    for (const [name, v] of Object.entries(files)) writeFileSync(join(dir, name), v instanceof Uint8Array ? v : JSON.stringify(v));
    const js = verifyBundle(loadBundleDir(dir));
    const py = JSON.parse(execFileSync(PYTHON, ['-c', PY, dir, join(ROOT, 'python')], { stdio: ['ignore', 'pipe', 'ignore'] }).toString('utf8'));
    return { js: { exit: js.exitCode, json: js.json }, py };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

const auto = (allowlist, spec = { permit: '1.2av' }) => buildBundle(keys, {
  spec,
  mandate: (m) => { const c = new Map(m); const scope = new Map(c.get('scope')); scope.set('auto_permit_allowlist', allowlist); c.set('scope', scope); return c; },
  approvals: () => [],
  permit: spec.permit ? (p) => new Map(p).set('approvals_satisfied', false).set('decision', 'auto').set('auto_pattern', 'ui-confirm') : (p) => p,
  receipt: (r) => new Map(r).set('decision', 'auto'),
}).files;

test('hotfix-011 gap closed for 1.2av (MIP-VER-33): decision auto with an auto_pattern the allowlist does not name, and with an empty allowlist, is E_PERMIT_AUTO, exit 1, on both verifiers', () => {
  for (const allowlist of [['pattern-not-bound-by-the-digests'], []]) {
    const r = both(auto(allowlist));
    assert.equal(r.js.exit, 1, `JS, allowlist ${JSON.stringify(allowlist)}: ${r.js.json}`);
    assert.equal(r.py.exit, 1, `Python, allowlist ${JSON.stringify(allowlist)}`);
    assert.equal(r.py.json, r.js.json, 'the two verifiers agree byte for byte');
    assert.equal(JSON.parse(r.js.json).signers.issuer, 'SIGNATURE_OR_PERMIT_INVALID');
    const codes = verifyBundle(toBundle(auto(allowlist))).detail.reasons.map((x) => x.code);
    assert.ok(codes.includes('E_PERMIT_AUTO'), JSON.stringify(codes));
  }
});

test('hotfix-011 a Permit of an earlier table version (no decision field) is checked as before: the same bundle is exit 0 on both verifiers (MIP-VER-33, the documented limit)', () => {
  const r = both(auto(['pattern-not-bound-by-the-digests'], {}));
  assert.equal(r.js.exit, 0, r.js.json);
  assert.equal(r.py.exit, 0);
  assert.equal(r.py.json, r.js.json);
});
