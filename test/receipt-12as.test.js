// Covers: MIP-CONF-869 (schema-3, D8, MIP 1.2as U-198): the receipt of table version 1.2as. The four fields of D8 are required and
// nullable (the closed 1.2as table); INVENTORY_CLEAN only with a writer count of 0; TRANSITION_OBSERVED on a git target only with the
// observed transition; the two observed fields together and only with TRANSITION_OBSERVED; the optional writer-baseline element against
// the digest. The golden bundles (conformance/bundles/receipt-1.2as-*) carry the verdicts (parity with the Python verifier in
// python/tests/test_parity.py); here: the exact reasons, a 1.2ar receipt with a 1.2as field, and what the producers write.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decode } from '../src/cbor.js';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { receiptIssues, isGitTarget } from '../src/verifier/receipt.js';
import { checkFields, SchemaError } from '../src/verifier/schema.js';
import { SCHEMA21_BY_VERSION } from '../src/verifier/schema21.js';
import { observeReceiptPayload, enforcedReceiptPayload } from '../src/executor/receipt.js';
import { hostedReceiptPayload } from '../src/executor/github-hook/receipt.js';
import { OBSERVED_VIA } from '../src/executor/github-hook/observer.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { buildBundle } from '../src/fixtures/bundle-build.js';
import { scenarios, bindKeys } from '../src/fixtures/scenarios.js';
import { toBundle } from '../src/fixtures/bundles.js';

const ROOT = new URL('../', import.meta.url);
const bundle = (name) => loadBundleDir(new URL(`conformance/bundles/${name}/`, ROOT).pathname);
const FIELDS = ['writers_outside_executor_at_consumption', 'observed_tip_oid', 'observed_via', 'writer_baseline_digest'];

test('MIP-CONF-869 the golden 1.2as bundles: the two valid forms pass with the four fields; each negative has exactly its one reason', () => {
  const cases = {
    'receipt-1.2as-enforce': [0, []], 'receipt-1.2as-observe': [0, []], 'receipt-1.2as-baseline-absent': [0, []],
    'receipt-1.2as-missing-field': [2, ['receipt:E_SCHEMA']],
    'receipt-1.2as-inventory-clean-writers': [2, ['receipt:E_CLAIM_BASIS']],
    'receipt-1.2as-inventory-clean-unread': [2, ['receipt:E_CLAIM_BASIS']],
    'receipt-1.2as-transition-null-tip': [2, ['receipt:E_CLAIM_BASIS']],
    'receipt-1.2as-observed-without-pair': [2, ['receipt:E_RECEIPT_FIELD']],
    'receipt-1.2as-baseline-digest-mismatch': [2, ['writer-baseline:E_WRITER_BASELINE_DIGEST']],
    'receipt-1.2as-observed-on-mcp-target': [2, ['receipt:E_RECEIPT_FIELD']],
    'receipt-1.2as-enforce-tip-mismatch': [2, ['receipt:E_RECEIPT_FIELD']],
  };
  for (const [name, [exit, reasons]] of Object.entries(cases)) {
    const b = bundle(name);
    const v = verifyBundle(b);
    assert.equal(v.exitCode, exit, name);
    assert.deepEqual(v.detail.reasons.map((r) => `${r.object}:${r.code}`), reasons, name);
    assert.equal(b.pin.spec_version, '1.2as', name);
    assert.equal(decode(decode(b.receipt)[0]).get('spec_version'), '1.2as', name);
  }
  const ok = decode(decode(bundle('receipt-1.2as-enforce').receipt)[2]);
  assert.deepEqual(FIELDS.map((f) => ok.has(f)), [true, true, true, true]);
  assert.ok(ok.get('claims').includes('INVENTORY_CLEAN') && ok.get('claims').includes('TRANSITION_OBSERVED'));
  // the 5.1 output names the writer-baseline element among its inputs, and only there where the bundle carries it
  const typs = (n) => verifyBundle(bundle(n)).output.inputs.map((i) => i.typ);
  assert.ok(typs('receipt-1.2as-enforce').includes('application/vnd.riftseal.writer-baseline.v1+cwt'));
  assert.ok(!typs('receipt-1.2as-baseline-absent').includes('application/vnd.riftseal.writer-baseline.v1+cwt'));
});

test('MIP-CONF-869 a receipt of table version 1.2ar keeps the 1.2ar table: a 1.2as field in it is a schema error, and the golden 1.2ar receipt keeps INVENTORY_CLEAN without a count', () => {
  const keys = loadKeys();
  bindKeys(keys);
  const base = scenarios().find((s) => s.name === 'valid-request.v1');
  const legacy = buildBundle(keys, { ...base.opts, receipt: (r) => new Map(r).set('writers_outside_executor_at_consumption', 0) });
  const v = verifyBundle(toBundle(legacy.files));
  assert.equal(v.exitCode, 2);
  assert.ok(v.detail.reasons.some((r) => r.code === 'E_SCHEMA'), JSON.stringify(v.detail.reasons));
  const golden = verifyBundle(bundle('valid-request.v1'));
  assert.equal(golden.exitCode, 0);
  assert.ok(decode(decode(bundle('valid-request.v1').receipt)[2]).get('claims').includes('INVENTORY_CLEAN'));
});

test('MIP-CONF-869 the git target is the Permit target_scope with ref (MIP-OBJ-40); off a git target TRANSITION_OBSERVED keeps the outcome basis with null observed fields', () => {
  const r = decode(decode(bundle('receipt-1.2as-enforce').receipt)[2]);
  const p = decode(decode(bundle('receipt-1.2as-enforce').permit)[2]);
  assert.equal(isGitTarget(p), true);
  const http = new Map(p).set('target_scope', new Map([['provider', 'github'], ['host', 'api.github.com'], ['route_template', '/x']]));
  assert.equal(isGitTarget(http), false);
  const nullTip = new Map(r).set('observed_tip_oid', null).set('observed_via', null);
  const codes = (x, permit) => receiptIssues(x, permit, { policy: null }).map((i) => i.code);
  assert.deepEqual(codes(nullTip, p), ['E_CLAIM_BASIS']);
  assert.deepEqual(codes(nullTip, http).filter((c) => c === 'E_CLAIM_BASIS'), [], 'an MCP/HTTP target: the outcome is the basis');
  assert.deepEqual(codes(new Map(r).set('observed_via', 'webhook'), p), ['E_RECEIPT_ENUM']);
  const noTransition = new Map(r).set('outcome', 'REQUEST_DISPATCHED').set('claims', r.get('claims').map((c) => (c === 'TRANSITION_OBSERVED' ? 'REQUEST_DISPATCHED' : c)));
  assert.deepEqual(codes(noTransition, p), ['E_RECEIPT_FIELD'], 'observed fields set without TRANSITION_OBSERVED');
  // schema-3b: off a git target (no ref, or no Permit) any set observed field is one E_RECEIPT_FIELD; the null pair stays clean
  for (const permit of [http, null]) {
    assert.deepEqual(codes(r, permit), ['E_RECEIPT_FIELD'], 'the filled pair off a git target');
    assert.deepEqual(codes(new Map(r).set('observed_tip_oid', null), permit), ['E_RECEIPT_FIELD'], 'only the signal set, off a git target: one reason');
  }
  // schema-3b: with both tips set they name the same tip
  assert.deepEqual(codes(new Map(r).set('new_tip_oid', new Uint8Array(20).fill(3)), p), ['E_RECEIPT_FIELD']);
  // schema-3b: a bool count is not zero (the schema refuses it as well, E_SCHEMA, before the rule; python/tests/test_receipt_12as.py)
  assert.deepEqual(codes(new Map(r).set('writers_outside_executor_at_consumption', false), p), ['E_CLAIM_BASIS']);
  assert.throws(() => checkFields('receipt', new Map(r).set('writers_outside_executor_at_consumption', false), SCHEMA21_BY_VERSION['1.2as'].receipt.fields), (e) => e instanceof SchemaError && e.code === 'E_SCHEMA');
});

test('MIP-CONF-869 the producers write the four fields: a path that does not count writers or observe a git transition writes null (no INVENTORY_CLEAN); the hosted path writes the measured count, the observed head and the signal', () => {
  const permit = decode(decode(bundle('receipt-1.2as-enforce').permit)[2]);
  const base = {
    permit, outcome: 'REQUEST_DISPATCHED', iat: 1, displayDigest: new Uint8Array(32), workloadId: 'w', keyStatusSnapshotId: 'k', storeId: 's', writerEpoch: 1,
    timeErrorBound: 120, maxTimeErrorBound: 500, inventoryAtConsumption: 'clean', receiptSeq: 0, previousCoreDigest: null, decision: 'approve',
  };
  const stub = observeReceiptPayload(base);
  assert.deepEqual(FIELDS.map((f) => stub.get(f)), [null, null, null, null]);
  assert.equal(stub.get('claims').includes('INVENTORY_CLEAN'), false, 'null is not zero');
  assert.ok(enforcedReceiptPayload({ ...base, writersOutsideExecutor: 0, attestationDigest: new Uint8Array(32) }).get('claims').includes('INVENTORY_CLEAN'));
  const head = new Uint8Array(20).fill(7);
  const hosted = hostedReceiptPayload({ ...base, outcome: 'TRANSITION_OBSERVED', enforcement: 'observe', newTipOid: head, prCount: 1, writersOutsideExecutor: 0, observedVia: 'push', writerBaselineDigest: new Uint8Array(32).fill(9) });
  assert.deepEqual([hosted.get('writers_outside_executor_at_consumption'), hosted.get('observed_tip_oid'), hosted.get('observed_via'), hosted.get('new_tip_oid')], [0, head, 'push', null]);
  assert.deepEqual(receiptIssues(hosted, permit, { policy: null }).map((i) => i.code), []);
  const dispatched = hostedReceiptPayload({ ...base, enforcement: 'observe', newTipOid: head, prCount: 1, observedVia: 'poll' });
  assert.deepEqual([dispatched.get('observed_tip_oid'), dispatched.get('observed_via')], [null, null], 'no transition observed: null twice');
  assert.deepEqual(OBSERVED_VIA, { readback: 'poll', poll: 'poll', push: 'push', 'merge_group.destroyed': 'merge_group_destroyed' });
});

test('schema-3c: the tip match is an enforce rule: on observe two different OIDs are one E_NEW_TIP_OID alone; on enforce one E_RECEIPT_FIELD; on enforce the same OID nothing', () => {
  const p = decode(decode(bundle('receipt-1.2as-enforce').permit)[2]);
  const enforce = decode(decode(bundle('receipt-1.2as-enforce').receipt)[2]);
  const observe = decode(decode(bundle('receipt-1.2as-observe').receipt)[2]);
  const other = new Uint8Array(20).fill(3);
  const codes = (x) => receiptIssues(x, p, { policy: null }).map((i) => i.code);
  assert.deepEqual(codes(new Map(observe).set('new_tip_oid', other)), ['E_NEW_TIP_OID']);
  assert.deepEqual(codes(new Map(enforce).set('new_tip_oid', other)), ['E_RECEIPT_FIELD']);
  assert.deepEqual(codes(enforce), []);
  assert.deepEqual(Buffer.compare(Buffer.from(enforce.get('new_tip_oid')), Buffer.from(enforce.get('observed_tip_oid'))), 0, 'the same OID');
});
