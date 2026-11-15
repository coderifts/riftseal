// P2a, issuer: the solo profile and break-glass (MIP-SOLO-1, MIP-SOLO-5, MIP-SOLO-6, MIP-SOLO-7, MIP-PROTO-35); the
// test names are the 12.2 CONF ids. The attestation is synthetic (src/fixtures/webauthn-attestation.js), no network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, signAs, keys, T0, M } from './p2a/world.js';
import { attestationFixture } from '../src/fixtures/webauthn-attestation.js';
import { checkRegistration, AttestationError } from '../src/issuer/attestation.js';
import { TimeLock, checkSampling, checkTemplate, SoloError } from '../src/issuer/solo.js';
import { assertionRecord, mandatePayload } from '../src/fixtures/build.js';

const AAGUID = new Uint8Array(16).fill(0x11);
const rejectsWith = (fn, code) => assert.throws(fn, (e) => e instanceof AttestationError && e.code === code);

test('MIP-SOLO-1 control: packed, basic_full, x5c chain up to the MDS3 root, hardware key: the registration is accepted', () => {
  const f = attestationFixture({ label: 'ok', aaguid: AAGUID });
  const r = checkRegistration(f.reg, { mds: f.mds, profile: 'solo' });
  assert.equal(r.attestationType, 'basic_full');
  assert.deepEqual(r.aaguid, AAGUID);
});

test('MIP-CONF-426: platform authenticator instead of a hardware security key (the AAGUID is not a hardware key): rejected', () => {
  const f = attestationFixture({ label: 'platform', aaguid: new Uint8Array(16).fill(0x22), hardware: false });
  rejectsWith(() => checkRegistration(f.reg, { mds: f.mds, profile: 'solo' }), 'E_NOT_HARDWARE_KEY');
  const unknown = attestationFixture({ label: 'unknown', aaguid: new Uint8Array(16).fill(0x23) });
  rejectsWith(() => checkRegistration(unknown.reg, { mds: [], profile: 'solo' }), 'E_UNKNOWN_AUTHENTICATOR');
});

test('MIP-CONF-475: basic_surrogate attestation (packed self-attestation, no x5c) or ecdaa: the registration is rejected', () => {
  const self = attestationFixture({ label: 'self', aaguid: AAGUID, self: true });
  rejectsWith(() => checkRegistration(self.reg, { mds: self.mds, profile: 'solo' }), 'E_SELF_ATTESTATION');
  const ecdaa = attestationFixture({ label: 'ecdaa', aaguid: AAGUID, ecdaa: true });
  rejectsWith(() => checkRegistration(ecdaa.reg, { mds: ecdaa.mds, profile: 'solo' }), 'E_ECDAA');
});

test('MIP-CONF-490: apple format (Anonymization CA) attestation in the solo profile: the registration is rejected', () => {
  const f = attestationFixture({ label: 'apple', aaguid: AAGUID, fmt: 'apple', attestationTypes: ['anonca'] });
  rejectsWith(() => checkRegistration(f.reg, { mds: f.mds, profile: 'solo' }), 'E_ATTESTATION_FORMAT');
  const anon = attestationFixture({ label: 'anonca', aaguid: AAGUID, attestationTypes: ['anonca'] });
  rejectsWith(() => checkRegistration(anon.reg, { mds: anon.mds, profile: 'solo' }), 'E_ATTESTATION_TYPE');
});

test('MIP-CONF-654: android-key (or android-safetynet) format, Basic type attestation in the solo profile: rejected', () => {
  for (const fmt of ['android-key', 'android-safetynet']) {
    const f = attestationFixture({ label: fmt, aaguid: AAGUID, fmt });
    rejectsWith(() => checkRegistration(f.reg, { mds: f.mds, profile: 'solo' }), 'E_ATTESTATION_FORMAT');
  }
});

test('MIP-CONF-674: tpm format, AttCA type attestation in the solo profile: rejected', () => {
  const f = attestationFixture({ label: 'tpm', aaguid: AAGUID, fmt: 'tpm', attestationTypes: ['attca'] });
  rejectsWith(() => checkRegistration(f.reg, { mds: f.mds, profile: 'solo' }), 'E_ATTESTATION_FORMAT');
});

test('MIP-CONF-740: fido-u2f format registration (in the solo profile or as the authenticator of the owner object): rejected', () => {
  const f = attestationFixture({ label: 'u2f', aaguid: AAGUID, fmt: 'fido-u2f' });
  rejectsWith(() => checkRegistration(f.reg, { mds: f.mds, profile: 'solo' }), 'E_ATTESTATION_FORMAT');
  rejectsWith(() => checkRegistration(f.reg, { mds: f.mds, profile: 'owner' }), 'E_ATTESTATION_FORMAT');
});

// ---- break-glass and time lock ----

function bgWorld(o = {}) {
  return makeWorld({
    config: { profile: o.profile ?? 'team', soloTimelock: 600 },
    policy: bgWorld.policy,
    mandate: bgWorld.mandate,
  });
}
bgWorld.policy = (p) => new Map([...p, ['classification_table', M([['github:pay', 'payment'], ['github:id', 'identity']])]]);
bgWorld.mandate = (m) => {
      // two credentials with the owner role (the two owner keys of break-glass, MIP-PROTO-35)
      const creds = m.get('credentials').map((c) => (Buffer.from(c.get('credential_id')).toString('hex') === keys().approver2.webauthn.credential_id_hex ? new Map([...c, ['role', 'owner']]) : c));
      m.set('credentials', creds);
      m.set('m_of_n', M([['m', 1], ['n', 1]]));
      return m;
};

function breakGlass(w, d, { creds = ['ownerWebauthn', 'approver2'], reason = 'incident', duration = 600 } = {}) {
  return M([['reason_code', reason], ['duration', duration], ['assertions', creds.map((c) => assertionRecord(w.K[c], ['break_glass', d, reason], { nonce: w.iss.nonces.issue('break_glass'), iat: w.now() }))]]);
}

test('MIP-CONF-170: break-glass with one key, for payment or identity, with an invalid reason code, under RECONCILING or PREPARED: all rejected', () => {
  const w = bgWorld();
  const ok = seal(w);
  assert.ok(issue(w, ok, { approvals: [], breakGlass: breakGlass(w, ok.digest) }).payload, 'control: can be issued with two keys');
  const one = seal(w, { domain: 'github:o/one' });
  assert.equal(issue(w, one, { approvals: [], breakGlass: breakGlass(w, one.digest, { creds: ['ownerWebauthn'] }) }).rejection?.code, 'E_PRECONDITION_FAILED');
  for (const domain of ['github:pay', 'github:id']) {
    const s = seal(w, { domain });
    const r = issue(w, s, { approvals: [], breakGlass: breakGlass(w, s.digest) });
    assert.match(r.rejection.hint, /forbidden/);
  }
  const bad = seal(w, { domain: 'github:o/reason' });
  assert.match(issue(w, bad, { approvals: [], breakGlass: breakGlass(w, bad.digest, { reason: 'because' }) }).rejection.hint, /reason code/);
  // PREPARED: a Permit already issued for the package
  assert.match(issue(w, ok, { approvals: [], breakGlass: breakGlass(w, ok.digest) }).rejection.hint, /live Permit|SEALED and WAITING/);
  // RECONCILING binding
  const rec = seal(w, { domain: 'github:o/rec' });
  const key = `${Buffer.from(rec.digest).toString('hex')}:0`;
  w.iss.bindings.set(key, { permits: [], committed: null, reconciling: true, reconcileReason: 'test', hold: null, released: false });
  assert.match(issue(w, rec, { approvals: [], breakGlass: breakGlass(w, rec.digest) }).rejection.hint, /RECONCILING/);
});

test('MIP-CONF-337: 16-minute break-glass: rejected; the validity of the issued break-glass Permit is the approved duration, at most 15 minutes', () => {
  const w = makeWorld({ config: { permitTtl: 3600 }, policy: bgWorld.policy, mandate: bgWorld.mandate });
  const s = seal(w, { expiresAt: w.now() + 7200 });
  assert.match(issue(w, s, { approvals: [], breakGlass: breakGlass(w, s.digest, { duration: 16 * 60 }) }).rejection.hint, /15 minutes/);
  assert.match(issue(w, s, { approvals: [], breakGlass: breakGlass(w, s.digest, { duration: 0 }) }).rejection.hint, /15 minutes/);
  const p = issue(w, s, { approvals: [], breakGlass: breakGlass(w, s.digest, { duration: 10 * 60 }) });
  assert.equal(p.payload.get(4) - p.payload.get(6), 10 * 60);
});

test('MIP-CONF-269: revocation or break-glass taking effect before the time lock expires: rejected', () => {
  const w = bgWorld({ profile: 'solo' });
  const s = seal(w);
  w.iss.timelock.request(`break_glass:${Buffer.from(s.digest).toString('hex')}`, 'break_glass');
  assert.match(issue(w, s, { approvals: [], breakGlass: breakGlass(w, s.digest) }).rejection.hint, /time lock/);
  w.clock.t += 600;
  assert.ok(issue(w, s, { approvals: [], breakGlass: breakGlass(w, s.digest) }).payload, 'takes effect after the time lock expires');
  let t = 0;
  const tl = new TimeLock({ now: () => t, timelock: 600 });
  tl.request('rev-1', 'revocation');
  assert.throws(() => tl.effective('rev-1'), (e) => e instanceof SoloError && e.code === 'E_TIMELOCK');
  t = 600;
  assert.equal(tl.effective('rev-1'), true);
  tl.request('bg-1', 'break_glass');
  t = 600 + 600 + 15 * 60 + 1;
  assert.throws(() => tl.effective('bg-1'), (e) => e.code === 'E_BREAK_GLASS_WINDOW');
});

// ---- sampling and template ----

function sampling(w, k, start, end, n) {
  return signAs(w.K[k], 'sampling-record', M([[6, end], ['period_start', start], ['period_end', end], ['sampling_rate', '0.01'],
    ['samples', Array.from({ length: n }, () => M([['package_digest', new Uint8Array(32)], ['receipt_core_digest', new Uint8Array(32)], ['result', 'consistent']]))]]));
}

test('MIP-CONF-377: the sampling post-check record is missing (rate below 1 % or a gap longer than 7 days), unsigned, or not signed by the owner signing key: error', () => {
  const w = makeWorld();
  const pol = w.iss.policy.payload;
  const day = 86400;
  const base = { ownerKey: w.K.owner.publicKey, policy: pol, from: T0, to: T0 + 14 * day, receiptCount: 100 };
  assert.equal(checkSampling({ ...base, records: [sampling(w, 'owner', T0, T0 + 7 * day, 1), sampling(w, 'owner', T0 + 7 * day, T0 + 14 * day, 1)] }), true);
  assert.throws(() => checkSampling({ ...base, to: T0 + 15 * day, records: [sampling(w, 'owner', T0, T0 + 7 * day, 1)] }), (e) => e.code === 'E_SAMPLING_GAP');
  assert.throws(() => checkSampling({ ...base, records: [sampling(w, 'owner', T0 + 8 * day, T0 + 14 * day, 1)] }), (e) => e.code === 'E_SAMPLING_GAP');
  assert.throws(() => checkSampling({ ...base, receiptCount: 1000, records: [sampling(w, 'owner', T0, T0 + 7 * day, 1), sampling(w, 'owner', T0 + 7 * day, T0 + 14 * day, 1)] }), (e) => e.code === 'E_SAMPLING_RATE');
  assert.throws(() => checkSampling({ ...base, records: [sampling(w, 'issuer', T0, T0 + 7 * day, 1), sampling(w, 'owner', T0 + 7 * day, T0 + 14 * day, 1)] }), (e) => e.code === 'E_SAMPLING_SIGNATURE');
  assert.throws(() => checkSampling({ ...base, records: [new Uint8Array([0x80])] }), (e) => e.code === 'E_SAMPLING_SIGNATURE');
  const low = new Map([...pol, ['sampling_rate', '0.005']]);
  assert.throws(() => checkSampling({ ...base, policy: low, records: [] }), (e) => e.code === 'E_SAMPLING_RATE');
});

test('MIP-CONF-378: the template has no pre-signed continuation mandate with a PR number parameter: error', () => {
  const w = makeWorld();
  const K = keys();
  const cont = signAs(K.owner, 'mandate', mandatePayload(K, w.iss.policy.digest, { validFrom: T0, exp: T0 + 86400 }));
  const o = { ownerKey: K.owner.publicKey, policy: w.iss.policy.payload };
  assert.equal(checkTemplate({ continuation: { mandate: cont, parameter: 'pr_number' } }, o), true);
  assert.throws(() => checkTemplate({}, o), (e) => e.code === 'E_NO_CONTINUATION');
  assert.throws(() => checkTemplate({ continuation: { mandate: cont, parameter: 'branch' } }, o), (e) => e.code === 'E_CONTINUATION_PARAMETER');
  const unsigned = signAs(K.issuer, 'mandate', mandatePayload(K, w.iss.policy.digest, { validFrom: T0, exp: T0 + 86400 }));
  assert.throws(() => checkTemplate({ continuation: { mandate: unsigned, parameter: 'pr_number' } }, o), (e) => e.code === 'E_CONTINUATION_SIGNATURE');
});
