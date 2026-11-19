// Covers: MIP-CONF-860 (MIP 1.2as U-186, MIP-OBJ-19); the attestation of a mandate entry follows its key_class at openMandate:
// key_class A carries the MIP-SOLO-1 allow list (packed, basic_full / attca), key_class B (a software key) carries none / none and
// no other value. In the solo profile every entry is checked, in the team profile the owner entry (MIP-OBJ-19, unchanged).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openMandate, MandateError } from '../src/issuer/mandate.js';
import { mandatePayload, policyPayload } from '../src/fixtures/build.js';
import { keys, signAs } from './p2a/world.js';

const K = keys();
const policy = policyPayload(K);

/** The fixture mandate with the approver1 entry (index 0) and the owner entry (index 2) rewritten. */
function mandate({ approver = {}, owner = {} } = {}) {
  const m = mandatePayload(K, new Uint8Array(32));
  const creds = m.get('credentials').map((c, i) => {
    const patch = i === 0 ? approver : c.get('role') === 'owner' ? owner : {};
    return new Map([...c, ...Object.entries(patch)]);
  });
  return signAs(K.owner, 'mandate', new Map([...m, ['credentials', creds]]));
}
const open = (bytes, profile = 'solo') => { try { openMandate(bytes, { ownerKey: K.owner.publicKey, policy, profile }); return null; } catch (e) { if (e instanceof MandateError) return e; throw e; } };
const B_NONE = { key_class: 'B', attestation_format: 'none', attestation_type: 'none' };

test('MIP-CONF-860: a key_class B entry with an attestation other than none / none, or a key_class A entry with none, does not open the mandate (E_CREDENTIAL_ATTESTATION); B with none / none and A with the allow list open it', () => {
  // accepted: the fixture (A, packed, basic_full), and a B approver with none / none
  assert.equal(open(mandate()), null);
  assert.equal(open(mandate({ approver: B_NONE })), null);
  assert.equal(open(mandate({ approver: { key_class: 'A', attestation_type: 'attca' } })), null);
  // rejected: B with packed (the P5c form before U-186), B with none / basic_full, A with none, an unknown key_class
  for (const [label, approver, re] of [
    ['B with packed / basic_full', { key_class: 'B' }, /key_class B\) \(packed, basic_full\) is not none \/ none, the only attestation of a key_class B \(software\) entry \(U-186\)/],
    ['B with none / basic_full', { key_class: 'B', attestation_format: 'none' }, /key_class B\) \(none, basic_full\) is not none \/ none/],
    ['A with none / none', { key_class: 'A', attestation_format: 'none', attestation_type: 'none' }, /key_class A\) \(none, none\) is outside the MIP-SOLO-1 allow list/],
    ['key_class C', { key_class: 'C' }, /of an entry whose key_class is not A or B \(C\)/],
  ]) {
    const e = open(mandate({ approver }));
    assert.equal(e?.code, 'E_CREDENTIAL_ATTESTATION', label);
    assert.match(e.message, re, label);
  }
  // team profile: only the owner entry is checked; a B owner entry follows the same rule
  assert.equal(open(mandate({ approver: { key_class: 'B' } }), 'team'), null, 'team: the approver entry is not checked (MIP-OBJ-19)');
  assert.equal(open(mandate({ owner: { key_class: 'B' } }), 'team')?.code, 'E_CREDENTIAL_ATTESTATION');
  assert.equal(open(mandate({ owner: B_NONE }), 'team'), null);
});
