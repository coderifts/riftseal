// P2a: four CONF ids of the verifier component that were not measurable from a bundle in P1 (pending), on the issuer and store side
// (src/fixtures/coverage.js P2A table): the positive case of head chain recomputation, the owner credential outside the mandate,
// the key_class A registration without attestation and the BE bit of the solo profile.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { makeWorld, seal, issue, consume, anchor, M } from './p2a/world.js';
import { jti, pkg, attempt } from './p2a/store-helpers.js';
import { assertionRecord, nextSignCount, RP_ID, ORIGIN } from '../src/fixtures/build.js';
import { p1363ToDer } from '../src/fixtures/ecdsa-p256.js';
import { encode } from '../src/cbor.js';
import { attestationFixture } from '../src/fixtures/webauthn-attestation.js';
import { checkRegistration } from '../src/issuer/attestation.js';

const sha256 = (b) => new Uint8Array(createHash('sha256').update(b).digest());

test('MIP-CONF-648: at anchoring every mutation triple in order: the recomputed head chain matches the attested E, the roots are consistent, no compromise', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) }); w.store.commit(jti(1), {}, w.lease);
  attempt(w, { jti: jti(2), pkg: pkg(2) });
  const first = anchor(w, w.store);
  assert.equal(first.accepted, true);
  w.store.reject(jti(2), { reason: 'cas_conflict' }, w.lease);
  attempt(w, { jti: jti(3), pkg: pkg(3) });
  const second = anchor(w, w.store);
  assert.equal(second.accepted, true);
  assert.equal(w.iss.stores.get('exec-store-1').compromised, false);
  assert.equal(w.iss.revokedWriterEpochs.length, 0);
  assert.deepEqual(w.iss.stores.get('exec-store-1').lastAnchor.chain, w.tpm.read().chain);
});

test('MIP-CONF-758: owner release_binding with a credential that is in the issuer key register but not in the mandate, or not in the owner role there: no effect', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  await consume(w, p, { effect: async () => ({ rejected: true, reason: 'cas_conflict' }) });
  anchor(w, w.store);
  w.iss.keyRegister.add(w.K.rogueWebauthn.kid, w.K.rogueWebauthn.coseKey); // it is in the issuer register
  const content = ['release_binding', p.payload.get(7), s.digest, 0, 'x'];
  for (const cred of ['rogueWebauthn', 'approver1']) {
    const n = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])).get('nonce');
    const r = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'release_binding'], ['record', assertionRecord(w.K[cred], content, { nonce: n, iat: w.now() })]]));
    assert.equal(r.get('applied'), false, cred);
    assert.equal(r.get('reason'), cred === 'rogueWebauthn' ? 'E_CREDENTIAL' : 'E_ROLE');
  }
  assert.ok(issue(w, s).rejection);
});

test('MIP-CONF-433: software key that would get a key_class A entry without verified attestation: the registration is rejected', () => {
  const self = attestationFixture({ label: 'softkey', aaguid: new Uint8Array(16).fill(0x33), self: true });
  assert.throws(() => checkRegistration(self.reg, { mds: self.mds, profile: 'owner' }), (e) => e.code === 'E_SELF_ATTESTATION');
  const none = attestationFixture({ label: 'none', aaguid: new Uint8Array(16).fill(0x34), fmt: 'none' });
  assert.throws(() => checkRegistration(none.reg, { mds: none.mds, profile: 'owner' }), (e) => e.code === 'E_ATTESTATION_FORMAT');
});

/** Assertion record with an arbitrary flag byte (modelled on the fixture assertionRecord). */
function assertionWithFlags(cred, content, { nonce, flags, iat }) {
  const challenge = sha256(Buffer.concat([Buffer.from(nonce), Buffer.from(encode(content))]));
  const cdj = new TextEncoder().encode(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge).toString('base64url'), origin: ORIGIN, crossOrigin: false }));
  const count = Buffer.alloc(4); count.writeUInt32BE(nextSignCount(cred), 0); // approver-2: the authenticator's increasing counter
  const ad = new Uint8Array(Buffer.concat([sha256(new TextEncoder().encode(RP_ID)), Buffer.from([flags]), count]));
  const sig = p1363ToDer(cred.signRaw(new Uint8Array(Buffer.concat([Buffer.from(ad), Buffer.from(sha256(cdj))]))));
  return M([['assertion', M([['authenticatorData', ad], ['clientDataJSON', cdj], ['signature', sig], ['credential_id', Buffer.from(cred.webauthn.credential_id_hex, 'hex')]])], ['nonce', nonce], ['content', content], ['iat', iat]]);
}

test('MIP-CONF-434: in the solo profile, the assertion of a backup-eligible (BE = 1, syncable) credential: rejected', async () => {
  const w = makeWorld({ config: { profile: 'solo' } });
  const s = seal(w);
  const p = issue(w, s);
  await consume(w, p, { effect: async () => ({ rejected: true, reason: 'cas_conflict' }) });
  anchor(w, w.store);
  const content = ['release_binding', p.payload.get(7), s.digest, 0, 'x'];
  const send = (flags) => {
    const n = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])).get('nonce');
    return w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'release_binding'], ['record', assertionWithFlags(w.K.ownerWebauthn, content, { nonce: n, flags, iat: w.now() })]]));
  };
  assert.equal(send(0x01 | 0x04 | 0x08).get('reason'), 'E_BACKUP_ELIGIBLE');
  assert.equal(send(0x01 | 0x04).get('applied'), true); // takes effect with BE = 0
});
