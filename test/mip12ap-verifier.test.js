// Covers: MIP-CONF-763, MIP-CONF-838, MIP-CONF-839, MIP-CONF-840, MIP-CONF-841, MIP-CONF-842, MIP-CONF-849.
// MIP 1.2ap, the verifier changes of the decision table: U-117 (VER-16 (6) without an anchor is capped at `proves: request`),
// U-116 (the optional `consume-leaf` bundle element, VER-30, whose `store_root` must be the bundle's anchored root) and U-51 (E_PIN_UNSIGNED_KEY, OBJ-44). Each case is measured on the JS
// verifier and, for parity (MIP-VER-25), on the Python reference verifier over the same bundle bytes. The bundles are built in
// memory (or read from the three new conformance bundles); the 152 existing bundles are not touched.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadKeys } from '../src/fixtures/keys.js';
import { buildBundle } from '../src/fixtures/bundle-build.js';
import { toBundle } from '../src/fixtures/bundles.js';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { T0 } from '../src/fixtures/build.js';
import { encode as encodeCbor, decode as decodeCbor } from '../src/cbor.js';

const ROOT = new URL('../', import.meta.url).pathname;
const keys = loadKeys();
const set = (pairs) => (m) => { const c = new Map(m); for (const [k, v] of pairs) c.set(k, v); return c; };
const swap = (from, to) => (r) => set([['claims', r.get('claims').map((c) => (c === from ? to : c))]])(r);
const transition = (proves) => (r) => swap('REQUEST_DISPATCHED', 'TRANSITION_OBSERVED')(set([['outcome', 'TRANSITION_OBSERVED'], ['proves', proves]])(r));

/** The bundle on the JS and the Python verifier: { js: { exit, json, reasons }, py: { exit, json } }. */
function both(files) {
  const dir = mkdtempSync(join(tmpdir(), 'rsv-'));
  try {
    for (const [name, v] of Object.entries(files)) writeFileSync(join(dir, name), v instanceof Uint8Array ? v : JSON.stringify(v));
    const js = verifyBundle(loadBundleDir(dir));
    const py = JSON.parse(execFileSync('/usr/bin/python3', ['-c', 'import sys, json; sys.path.insert(0, sys.argv[2]); from riftseal_verifier.verifier.bundle import load_bundle_dir; from riftseal_verifier.verifier.core import verify_bundle; r = verify_bundle(load_bundle_dir(sys.argv[1])); print(json.dumps({"exit": r["exit_code"], "json": r["json"]}))', dir, join(ROOT, 'python')]).toString('utf8'));
    return { js: { exit: js.exitCode, json: js.json, reasons: js.detail?.reasons ?? [] }, py };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

const built = (o) => { const b = buildBundle(keys, o); return b.files ?? b; };
const codes = (r) => r.js.reasons.map((x) => x.code);

test('MIP-CONF-841: unanchored receipt with TRANSITION_OBSERVED and a trusted server statement: the ceiling is `proves: request` (MIP-OBJ-26), its own `proves: resource_transition` is MALFORMED; JS and Python are byte-identical', () => {
  const unanchored = { anchor: null, asOf: { value: T0 + 200, source: 'nts' } };
  const claimRt = both(built({ ...unanchored, receipt: transition('resource_transition'), serverStatements: [{}] }));
  assert.equal(claimRt.js.exit, 2);
  assert.ok(codes(claimRt).includes('E_PROVES_CEILING'), JSON.stringify(codes(claimRt)));
  assert.deepEqual([claimRt.py.exit, claimRt.py.json], [claimRt.js.exit, claimRt.js.json]);
  const claimReq = both(built({ ...unanchored, receipt: transition('request'), serverStatements: [{}] }));
  const out = JSON.parse(claimReq.js.json);
  assert.deepEqual([claimReq.js.exit, out.proves, out.proves_ceiling], [0, 'request', 'request_row']);
  assert.deepEqual([claimReq.py.exit, claimReq.py.json], [claimReq.js.exit, claimReq.js.json]);
  // with an anchor row (6) stays resource_transition
  const anchored = both(built({ receipt: transition('resource_transition'), serverStatements: [{}] }));
  assert.deepEqual([anchored.js.exit, JSON.parse(anchored.js.json).proves_ceiling], [0, 'resource_transition_row']);
  assert.equal(anchored.py.json, anchored.js.json);
});

test('MIP-CONF-842: an issuer key without a signed object among the owner key entries of the pin material (the mandate was signed by the owner); rejected, E_PIN_UNSIGNED_KEY, exit 1; JS and Python are identical', () => {
  const r = both(built({ pinOwners: ['owner', 'issuer'] }));
  const out = JSON.parse(r.js.json);
  assert.equal(r.js.exit, 1);
  assert.ok(codes(r).includes('E_PIN_UNSIGNED_KEY'), JSON.stringify(codes(r)));
  assert.equal(out.signers.issuer, 'SIGNATURE_OR_PERMIT_INVALID');
  assert.deepEqual([r.py.exit, r.py.json], [r.js.exit, r.js.json]);
  // the existing OBJ-44 path (the issuer key also signed the mandate) stays E_MANDATE_ISSUER_SIGNED
  const signed = both(built({ mandateSigner: 'issuer', pinOwners: ['owner', 'issuer'] }));
  assert.ok(codes(signed).includes('E_MANDATE_ISSUER_SIGNED') && !codes(signed).includes('E_PIN_UNSIGNED_KEY'));
});

const bundleDir = (name) => join(ROOT, 'conformance', 'bundles', name);
const expected = (name) => JSON.parse(readFileSync(join(ROOT, 'conformance', 'expected-outputs', `${name}.json`), 'utf8'));

test('MIP-CONF-838: the consume leaf of the bundle is REJECTED for the receipt jti, the receipt `outcome` is TRANSITION_OBSERVED; MALFORMED (E_CONSUME_LEAF_REJECTED), the expected output is the input of the Python parity', () => {
  const r = verifyBundle(loadBundleDir(bundleDir('consume-leaf-rejected-transition')));
  assert.equal(r.exitCode, 2);
  assert.ok(r.detail.reasons.some((x) => x.code === 'E_CONSUME_LEAF_REJECTED'));
  assert.deepEqual([r.exitCode, r.json], [expected('consume-leaf-rejected-transition').exit_code, expected('consume-leaf-rejected-transition').output_jcs]);
});

test('MIP-CONF-839: the consume leaf of the bundle is REJECTED, the receipt has `proves: resource_transition`; MALFORMED (E_CONSUME_LEAF_REJECTED)', () => {
  const r = verifyBundle(loadBundleDir(bundleDir('consume-leaf-rejected-rt')));
  assert.equal(r.exitCode, 2);
  assert.ok(r.detail.reasons.some((x) => x.code === 'E_CONSUME_LEAF_REJECTED'));
});

test('MIP-CONF-840: a COMMITTED consume leaf in the bundle; the verdict and `proves` equal those of the bundle without the leaf (valid-request.v1), `inputs` gains the consume leaf typ', () => {
  const withLeaf = JSON.parse(verifyBundle(loadBundleDir(bundleDir('consume-leaf-committed'))).json);
  const without = JSON.parse(verifyBundle(loadBundleDir(bundleDir('valid-request.v1'))).json);
  for (const k of ['signers', 'receipt_verdict', 'proves', 'proves_ceiling', 'countersign']) assert.deepEqual(withLeaf[k], without[k], k);
  assert.ok(withLeaf.inputs.some((i) => i.typ === 'application/vnd.riftseal.consume-leaf.v1+cbor'));
  assert.ok(!without.inputs.some((i) => i.typ === 'application/vnd.riftseal.consume-leaf.v1+cbor'));
});

test('MIP 1.2ap U-116: consume leaf errors (other store, wrong inclusion proof, malformed shape, wrong log path) are MALFORMED, JS and Python are identical', () => {
  const [encode, decode] = [encodeCbor, decodeCbor];
  const base = built({ consumeLeaf: { state: 'COMMITTED' } });
  const leaf = decode(new Uint8Array(base['consume-leaf.cbor']));
  const mutate = (k, v) => ({ ...base, 'consume-leaf.cbor': encode(new Map([...leaf, [k, v]])) });
  const cases = {
    E_CONSUME_LEAF_STORE: mutate('store_id', 'other-store'),
    E_CONSUME_LEAF_PROOF: mutate('store_root', new Uint8Array(32).fill(1)),
    E_CONSUME_LEAF_FORMAT: { ...base, 'consume-leaf.cbor': encode(new Map([['record', new Uint8Array([1])]])) },
    E_CONSUME_LEAF_ANCHOR: mutate('anchor_inclusion', [4, 3, [new Uint8Array(32), new Uint8Array(32)]]),
  };
  for (const [code, files] of Object.entries(cases)) {
    const r = both(Object.fromEntries(Object.entries(files).map(([k, v]) => [k, v instanceof Buffer ? new Uint8Array(v) : v])));
    assert.equal(r.js.exit, 2, code);
    assert.ok(codes(r).includes(code), `${code}: ${JSON.stringify(codes(r))}`);
    assert.deepEqual([r.py.exit, r.py.json], [r.js.exit, r.js.json], code);
  }
});

test('MIP-CONF-763: the receipt of an atomic write rejected by CAS, rejected for a diff mismatch or rolled back, with `proves: resource_transition` or `outcome: TRANSITION_OBSERVED`; rejected next to the REJECTED consume leaf of the bundle (MIP-VER-30), JS and Python are identical', () => {
  for (const reason of ['cas_conflict', 'diff_mismatch', 'predicate_mismatch']) {
    for (const [claim, o] of [['TRANSITION_OBSERVED', { receipt: transition('request'), serverStatements: [{}] }], ['resource_transition', { receipt: transition('resource_transition'), serverStatements: [{}] }]]) {
      const r = both(built({ ...o, consumeLeaf: { state: 'REJECTED', reason } }));
      assert.equal(r.js.exit, 2, `${reason} ${claim}`);
      assert.ok(codes(r).includes('E_CONSUME_LEAF_REJECTED'), `${reason} ${claim}: ${JSON.stringify(codes(r))}`);
      assert.deepEqual([r.py.exit, r.py.json], [r.js.exit, r.js.json]);
      // control: the same bundle without the leaf is accepted (without the leaf the verifier does not see the rejection)
      assert.equal(both(built(o)).js.exit, 0);
    }
  }
});

test('MIP-CONF-849: the `store_root` of the consume leaf is not the anchored root of the bundle; MALFORMED (E_CONSUME_LEAF_ANCHOR), the leaf is not evidence; JS and Python are identical', () => {
  const r = verifyBundle(loadBundleDir(bundleDir('consume-leaf-unanchored-root')));
  assert.deepEqual([r.exitCode, r.json], [expected('consume-leaf-unanchored-root').exit_code, expected('consume-leaf-unanchored-root').output_jcs]);
  assert.ok(r.detail.reasons.some((x) => x.code === 'E_CONSUME_LEAF_ANCHOR'));
  // the log does not contain the leaf, even with the same COMMITTED leaf: the leaf adds no evidence, and it is not accepted either
  const notLogged = both(built({ consumeLeaf: { state: 'COMMITTED', logged: false } }));
  assert.deepEqual([notLogged.js.exit, codes(notLogged).includes('E_CONSUME_LEAF_ANCHOR')], [2, true]);
  assert.deepEqual([notLogged.py.exit, notLogged.py.json], [notLogged.js.exit, notLogged.js.json]);
  // bundle without an anchor (no anchor element, as_of nts): the consume leaf is MALFORMED
  const unanchored = both(built({ anchor: null, asOf: { value: T0 + 200, source: 'nts' }, consumeLeaf: { state: 'COMMITTED' } }));
  assert.deepEqual([unanchored.js.exit, codes(unanchored).includes('E_CONSUME_LEAF_ANCHOR')], [2, true], JSON.stringify(codes(unanchored)));
  assert.deepEqual([unanchored.py.exit, unanchored.py.json], [unanchored.js.exit, unanchored.js.json]);
  // the same without the leaf is accepted (control)
  assert.equal(both(built({ anchor: null, asOf: { value: T0 + 200, source: 'nts' } })).js.exit, 0);
  // the correct log leaf, but a false anchor_inclusion path (another index): MALFORMED
  const files = built({ consumeLeaf: { state: 'COMMITTED' } });
  const leaf = decodeCbor(new Uint8Array(files['consume-leaf.cbor']));
  const [size, , path] = leaf.get('anchor_inclusion');
  const moved = both({ ...files, 'consume-leaf.cbor': encodeCbor(new Map([...leaf, ['anchor_inclusion', [size, 2, path]]])) });
  assert.deepEqual([moved.js.exit, codes(moved).includes('E_CONSUME_LEAF_ANCHOR')], [2, true]);
  assert.deepEqual([moved.py.exit, moved.py.json], [moved.js.exit, moved.js.json]);
  assert.equal(both(files).js.exit, 0);
});
