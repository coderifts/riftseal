// hotfix-011: the auto-allowlist gap, recorded as today's accepted behaviour (known gap, MIP-1.2au). A receipt with `decision: auto`
// and a Permit without approvals is judged without a look at the mandate's `scope.auto_permit_allowlist` (src/verifier/approvals.js
// checkApprovals: an auto decision only has to carry no assertion; python/riftseal_verifier/verifier/rules.py the same). So a bundle
// whose allowlist names a pattern the package and display digests do not bind, and one with an empty allowlist, are both exit 0 on
// the JavaScript and the Python verifier, with the same output. The fix needs a MIP release (the allowlist entry bound into the Permit
// or the receipt); when it lands, this test is the one that changes. No golden file is written.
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

const auto = (allowlist) => buildBundle(keys, {
  mandate: (m) => { const c = new Map(m); const scope = new Map(c.get('scope')); scope.set('auto_permit_allowlist', allowlist); c.set('scope', scope); return c; },
  approvals: () => [],
  receipt: (r) => new Map(r).set('decision', 'auto'),
}).files;

test('hotfix-011 known gap, MIP-1.2au: decision auto with an allowlist name the digests do not bind, and with an empty allowlist, is exit 0 on both verifiers (the allowlist is not checked)', () => {
  for (const allowlist of [['pattern-not-bound-by-the-digests'], []]) {
    const r = both(auto(allowlist));
    assert.equal(r.js.exit, 0, `JS, allowlist ${JSON.stringify(allowlist)}: ${r.js.json}`);
    assert.equal(r.py.exit, 0, `Python, allowlist ${JSON.stringify(allowlist)}`);
    assert.equal(r.py.json, r.js.json, 'the two verifiers agree byte for byte');
    assert.equal(JSON.parse(r.js.json).receipt_verdict, 'SIGNATURE_VALID');
  }
});
