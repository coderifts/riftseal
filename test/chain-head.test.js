// Covers: MIP-CONF-899…MIP-CONF-903 (semakor-a-2, MIP 1.2av, MIP-VER-32): the receipt placed against the receipt chain head of the
// verifier's pin. The golden bundles conformance/bundles/chain-head-* carry the verdicts (parity with the Python verifier in
// python/tests/test_parity.py and python/tests/test_chain_head.py); here the relation and membership of the 5.1 field, the reason of
// a contradiction, that as_of is not compared, that log_completeness does not change, and that a pin without the head reads as before.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';

const at = (p) => new URL(`../${p}`, import.meta.url).pathname;
const bundle = (name) => loadBundleDir(at(`conformance/bundles/${name}/`));
const expected = (name) => JSON.parse(readFileSync(at(`conformance/expected-outputs/${name}.json`), 'utf8'));
const withPin = (b, f) => ({ ...b, pin: f(b.pin) });
const codes = (r) => r.detail.reasons.map((x) => x.code);

test('MIP-CONF-899 a pin head that names the receipt_seq and the receipt-core digest of the receipt: at_head, membership proven; without the head the pin reads as before', () => {
  const b = bundle('chain-head-at-head');
  const r = verifyBundle(b);
  assert.equal(r.exitCode, 0, JSON.stringify(r.detail.reasons));
  assert.deepEqual(r.output.receipt_chain_head, { relation: 'at_head', membership: 'proven' });
  const { receipt_chain_head: head, ...rest } = b.pin;
  assert.ok(head);
  const before = verifyBundle({ ...b, pin: rest });
  assert.ok(!('receipt_chain_head' in before.output));
  const plain = expected('valid-request.v1');
  assert.deepEqual([before.exitCode, before.json], [plain.exit_code, plain.output_jcs], 'the same bundle as valid-request.v1 without the head');
  const withoutField = Object.fromEntries(Object.entries(r.output).filter(([k]) => k !== 'receipt_chain_head'));
  assert.equal(JSON.stringify(withoutField), JSON.stringify(before.output), 'the head adds only its own field; log_completeness and the verdict are unchanged');
});

test('MIP-CONF-900 a receipt_seq below the head: below_head, membership unproven; as_of is not compared', () => {
  const b = bundle('chain-head-below');
  const r = verifyBundle(b);
  assert.equal(r.exitCode, 0);
  assert.deepEqual(r.output.receipt_chain_head, { relation: 'below_head', membership: 'unproven' });
  const other = verifyBundle(withPin(b, (p) => ({ ...p, receipt_chain_head: { ...p.receipt_chain_head, as_of: 0 } })));
  assert.equal(other.json, r.json, 'another as_of gives the same output');
});

test('MIP-CONF-901 a receipt_seq beyond the head: beyond_head, membership unproven', () => {
  const r = verifyBundle(bundle('chain-head-beyond'));
  assert.equal(r.exitCode, 0);
  assert.deepEqual(r.output.receipt_chain_head, { relation: 'beyond_head', membership: 'unproven' });
});

test('MIP-CONF-902 the head names the receipt_seq of the receipt with another digest: E_RECEIPT_CHAIN_HEAD, the receipt is not acceptable (exit 1), no receipt_chain_head field', () => {
  const r = verifyBundle(bundle('chain-head-mismatch'));
  assert.equal(r.exitCode, 1);
  assert.equal(r.output.signers.executor, 'SIGNATURE_OR_PERMIT_INVALID');
  assert.ok(codes(r).includes('E_RECEIPT_CHAIN_HEAD'));
  assert.ok(!('receipt_chain_head' in r.output));
  const fixed = verifyBundle(withPin(bundle('chain-head-mismatch'), (p) => ({ ...p, receipt_chain_head: bundle('chain-head-at-head').pin.receipt_chain_head })));
  assert.equal(fixed.exitCode, 0, 'the same bundle with the right digest is at_head');
});

test('MIP-CONF-903 a head that does not decode is E_PIN: MALFORMED, exit 2', () => {
  const r = verifyBundle(bundle('chain-head-bad-shape'));
  assert.equal(r.exitCode, 2);
  assert.deepEqual(r.detail.reasons.filter((x) => x.code === 'E_PIN'), [{ object: 'pin', code: 'E_PIN', message: 'pin: receipt_chain_head.receipt_seq is not an integer from 0 to 2^53 − 1' }]);
  assert.ok(!('receipt_chain_head' in r.output));
});
