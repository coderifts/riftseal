// Covers: MIP-CONF-893 (mip-window-1, MIP 1.2at U-205): with the bundle's consume leaf (MIP-VER-30) the Permit window is measured on
// the consume record's attempted_at, and attempted_at <= the receipt iat (E_ATTEMPTED_AFTER_IAT); without a consume leaf on the iat.
// MIP-CONF-894 (U-206): merge_group_size is an integer or null (null: not measured); the verifier accepts null and raises no claim
// from it. The golden bundles carry the verdicts (parity with the Python verifier: python/tests/test_parity.py and
// python/tests/test_mip_window.py); here the exact reasons, and the window rule on its own. The hosted receipt with a null size is
// measured in test/hosted-sweep.test.js (hosted-sweep-1 (10), mip-window-1 U-206).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decode } from '../src/cbor.js';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { permitBindingIssues } from '../src/verifier/permit.js';

const ROOT = new URL('../', import.meta.url);
const bundle = (name) => loadBundleDir(new URL(`conformance/bundles/${name}/`, ROOT).pathname);
const verdict = (name) => {
  const v = verifyBundle(bundle(name));
  return [v.exitCode, v.output.receipt_verdict, v.detail.reasons.map((r) => `${r.object}:${r.code}`)];
};

test('MIP-CONF-893 the golden consume leaf bundles: the window on attempted_at (before and after it), attempted_at later than iat, and attempted_at inside the window with iat after it (valid)', () => {
  assert.deepEqual(verdict('consume-leaf-attempted-before-window'), [1, 'SIGNATURE_OR_PERMIT_INVALID', ['permit:E_PERMIT_NOT_YET']]);
  assert.deepEqual(verdict('consume-leaf-attempted-after-window'), [1, 'SIGNATURE_OR_PERMIT_INVALID', ['permit:E_PERMIT_EXPIRED']]);
  assert.deepEqual(verdict('consume-leaf-attempted-after-iat'), [1, 'SIGNATURE_OR_PERMIT_INVALID', ['permit:E_ATTEMPTED_AFTER_IAT']]);
  assert.deepEqual(verdict('consume-leaf-iat-after-window'), [0, 'SIGNATURE_VALID', []]);
  const r = verifyBundle(bundle('consume-leaf-attempted-after-iat')).detail.reasons[0];
  assert.equal(r.message, 'the consume record attempted_at is later than the receipt iat (MIP-OBJ-4)');
});

test('MIP-CONF-893 the window rule: without a consume leaf (attemptedAt null) the iat is measured, with one the attempted_at; the order needs attempted_at <= iat exactly (no leeway)', () => {
  const b = bundle('valid-request.v1');
  const permit = decode(decode(b.permit)[2]);
  const receipt = decode(decode(b.receipt)[2]);
  const codes = (r, at) => permitBindingIssues(permit, r, null, at).map((x) => x.code).filter((c) => c !== 'E_CNF');
  const nb = permit.get(5); const na = permit.get(4);
  const at = (iat) => new Map([...receipt, [6, iat]]);
  assert.deepEqual(codes(at(na + 31), null), ['E_PERMIT_EXPIRED'], 'no leaf: the iat');
  assert.deepEqual(codes(at(na + 31), na), [], 'with a leaf: the attempted_at decides');
  assert.deepEqual(codes(at(nb - 31), null), ['E_PERMIT_NOT_YET']);
  assert.deepEqual(codes(at(nb + 10), nb - 31), ['E_PERMIT_NOT_YET']);
  assert.deepEqual(codes(at(nb + 10), nb + 10), [], 'attempted_at = iat');
  assert.deepEqual(codes(at(nb + 10), nb + 11), ['E_ATTEMPTED_AFTER_IAT']);
});

test('MIP-CONF-894 merge_group_size: null on the hosted observe receipt is valid and raises no claim; a value that is neither an integer nor null, and an integer below 1, is a schema error', () => {
  assert.deepEqual(verdict('receipt-merge-group-size-null-observe'), [0, 'SIGNATURE_VALID', []]);
  assert.deepEqual(verdict('receipt-merge-group-size-text'), [2, 'MALFORMED', ['receipt:E_SCHEMA']]);
  // mip-window-1b (Grok 4): an integer below 1 is E_MERGE_GROUP_SIZE on an observe receipt too (null, or an integer not below 1)
  assert.deepEqual(verdict('receipt-merge-group-size-zero'), [2, 'MALFORMED', ['receipt:E_MERGE_GROUP_SIZE']]);
  const nullOut = verifyBundle(bundle('receipt-merge-group-size-null-observe')).output;
  const measured = verifyBundle(bundle('receipt-1.2as-observe')).output;
  const judged = (o) => Object.fromEntries(Object.entries(o).filter(([k]) => !['inputs', 'signers', 'as_of'].includes(k)));
  assert.equal(nullOut.proves, 'decision');
  assert.deepEqual(judged(nullOut), judged(measured), 'the same verdict, proves and ceiling as with a measured size (1)');
  assert.equal(decode(decode(bundle('receipt-merge-group-size-null-observe').receipt)[2]).get('merge_group_size'), null);
});
