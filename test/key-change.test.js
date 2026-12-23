// Covers: MIP-CONF-871…MIP-CONF-881 (schema-4, MIP 1.2at U-200, MIP-DEF-22, MIP-OBJ-46): the owner key change chain in the verifier.
// The golden bundles conformance/bundles/rotation-* carry the verdicts (parity with the Python verifier in python/tests/test_parity.py
// and python/tests/test_key_change.py); here the reason codes of the chain, the position binding of the mandate history, the 1.2at
// table row (a key change of another table version is a schema error), and that a bundle without a key change is judged as before.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { SCHEMA21_BY_VERSION } from '../src/verifier/schema21.js';
import { SPEC_VERSIONS, defaultSpecVersion, KEY_CHANGE_TYP } from '../src/spec-version.js';

const bundle = (name) => loadBundleDir(new URL(`../conformance/bundles/${name}/`, import.meta.url).pathname);
const codes = (name) => { const r = verifyBundle(bundle(name)); return { exit: r.exitCode, codes: [...new Set(r.detail.reasons.map((x) => x.code))], r }; };
const chainCodes = (c) => c.codes.filter((x) => x.startsWith('E_KEY_CHANGE') || x === 'E_SCHEMA');

test('MIP-CONF-871 a planned key change: the successor signs the policy (same payload), the new mandate and its history element; a receipt of the earlier mandate stays valid; the key change is an input of the 5.1 output', () => {
  for (const name of ['rotation-planned-1', 'rotation-planned-old-receipt']) {
    const c = codes(name);
    assert.equal(c.exit, 0, `${name}: ${JSON.stringify(c.r.detail.reasons)}`);
    assert.deepEqual([c.r.output.signers.executor, c.r.output.signers.issuer], ['SIGNATURE_VALID', 'SIGNATURE_VALID']);
    assert.ok(c.r.output.inputs.some((i) => i.typ === KEY_CHANGE_TYP), name);
  }
});

test('MIP-CONF-872 two planned key changes, the second bound to the first by its 2.2 input digest: the mandate of the third key is accepted', () => {
  assert.equal(codes('rotation-planned-2').exit, 0);
});

test('MIP-CONF-873 a compromise key change signed with the pinned recovery key alone (recovery_keys, bundle format 1.2at): accepted', () => {
  assert.equal(codes('rotation-compromise').exit, 0);
});

test('MIP-CONF-874 a skipped generation: E_KEY_CHANGE_GENERATION, the chain ends at generation 0, and the mandate of a later key is E_MANDATE_SIGNER', () => {
  const c = codes('rotation-generation-skipped');
  assert.equal(c.exit, 1);
  assert.deepEqual(chainCodes(c), ['E_KEY_CHANGE_GENERATION']);
  assert.ok(c.codes.includes('E_MANDATE_SIGNER'));
});

test('MIP-CONF-875 a planned key change signed with a key that is neither the chain key nor the recovery key: E_KEY_CHANGE_SIGNER', () => {
  assert.deepEqual(chainCodes(codes('rotation-planned-foreign-signer')), ['E_KEY_CHANGE_SIGNER']);
});

test('MIP-CONF-876 the reason and the signer do not pair: compromise with the outgoing key, planned with the recovery key: E_KEY_CHANGE_REASON_SIGNER', () => {
  for (const name of ['rotation-compromise-old-owner', 'rotation-planned-recovery-signer']) assert.deepEqual(chainCodes(codes(name)), ['E_KEY_CHANGE_REASON_SIGNER'], name);
});

test('MIP-CONF-877 a broken chain digest, and generation 0 with a previous_change_digest: E_KEY_CHANGE_DIGEST', () => {
  for (const name of ['rotation-digest-break', 'rotation-generation-0-digest']) assert.deepEqual(chainCodes(codes(name)), ['E_KEY_CHANGE_DIGEST'], name);
});

test('MIP-CONF-878 a compromise key change without a pinned recovery key: E_KEY_CHANGE_RECOVERY_MISSING', () => {
  assert.deepEqual(chainCodes(codes('rotation-compromise-no-recovery')), ['E_KEY_CHANGE_RECOVERY_MISSING']);
});

test('MIP-CONF-879 the mandate history bound by position: an element after the head signed with the outgoing key is E_KEY_CHANGE_ERA (refused although it is dated before the as_of); a head naming no element is E_KEY_CHANGE_HEAD', () => {
  const after = codes('rotation-history-outgoing-after-head');
  assert.equal(after.exit, 1);
  assert.deepEqual(chainCodes(after), ['E_KEY_CHANGE_ERA']);
  assert.ok(chainCodes(codes('rotation-head-unknown')).includes('E_KEY_CHANGE_HEAD'));
});

test('MIP-CONF-880 another owner key without a key change: E_MANDATE_SIGNER, as before 1.2at (no chain code)', () => {
  const c = codes('rotation-new-key-without-change');
  assert.equal(c.exit, 1);
  assert.deepEqual(chainCodes(c), []);
  assert.ok(c.codes.includes('E_MANDATE_SIGNER'));
});

test('MIP-CONF-878, MIP-CONF-880 schema-4b: the pin of the bundle format 1.2at: two owner keys, or a recovery key that is the owner key, is E_PIN (exit 2, MALFORMED); owner_keys is the root with one key', () => {
  for (const name of ['rotation-pin-two-owner-keys', 'rotation-recovery-equals-owner']) {
    const c = codes(name);
    assert.equal(c.exit, 2, name);
    assert.deepEqual(c.codes, ['E_PIN'], name);
  }
  assert.match(codes('rotation-pin-two-owner-keys').r.detail.reasons[0].message, /^pin: owner_keys holds exactly one key, the root of the owner key chain, not 2/);
  assert.equal(codes('rotation-recovery-equals-owner').r.detail.reasons[0].message, 'pin: the recovery key is the owner key of owner_keys (MIP-DEF-22, MIP-OBJ-46)');
});

test('MIP-CONF-879 schema-4b: the pin holds only the newest mandate history element, both key changes in the bundle: the heads are not on the chain, E_KEY_CHANGE_HEAD (exit 1)', () => {
  const c = codes('rotation-history-tail');
  assert.equal(c.exit, 1);
  assert.ok(chainCodes(c).includes('E_KEY_CHANGE_HEAD'), JSON.stringify(c.codes));
});

test('MIP-CONF-881 a key change outside its 2.1 row (no spec version, or a reason outside the enum): E_SCHEMA, the chain ends before it; the row exists from table version 1.2at, and a producer writes the key change as 1.2at, the Permit and every other object as 1.2av (semakor-a-3b)', () => {
  for (const name of ['rotation-key-change-without-spec-version', 'rotation-key-change-reason-not-in-enum']) assert.deepEqual(chainCodes(codes(name)), ['E_SCHEMA'], name);
  assert.deepEqual(SPEC_VERSIONS, ['1.2ar', '1.2as', '1.2at', '1.2av']);
  assert.deepEqual(SPEC_VERSIONS.map((v) => Object.hasOwn(SCHEMA21_BY_VERSION[v], 'key-change')), [false, false, true, true]);
  assert.deepEqual(SCHEMA21_BY_VERSION['1.2at']['key-change'].fields.map((f) => f.path), ['iat', 'generation', 'previous_change_digest', 'successor_public_key', 'reason', 'mandate_history_head']);
  // the other rows of 1.2at are the 1.2as rows (the receipt keeps its 46 fields)
  for (const slug of Object.keys(SCHEMA21_BY_VERSION['1.2as'])) assert.deepEqual(SCHEMA21_BY_VERSION['1.2at'][slug], SCHEMA21_BY_VERSION['1.2as'][slug], slug);
  assert.equal(SCHEMA21_BY_VERSION['1.2at'].receipt.fields.length, 46);
  assert.equal(defaultSpecVersion(KEY_CHANGE_TYP), '1.2at');
  assert.equal(defaultSpecVersion('application/vnd.riftseal.mandate.v1+cwt'), '1.2av');
  assert.equal(defaultSpecVersion('application/vnd.riftseal.permit.v1+cwt'), '1.2av');
});
