// Covers: MIP-CONF-266, MIP-CONF-268, MIP-CONF-384, MIP-CONF-420, MIP-CONF-427, MIP-CONF-474.
// P12: the solo-operator profile (owner, approver and executor are one person) and its compensating controls in the issuer: the
// second hardware key as the substitute of the second person, never backup-eligible (MIP-SOLO-3) and always user-verified
// (MIP-SOLO-10, MIP-OBJ-18); the break-glass with two owner keys after the time lock (MIP-PROTO-35, MIP-SOLO-5, MIP-SOLO-8); the
// second device's own rendering bound by the signature (MIP-SOLO-4); the attestation allow-list on registration and on the
// mandate's credential entries (MIP-SOLO-1, MIP-OBJ-19); and no e-mail OTP approval channel (MIP-SOLO-9). MIP 1.2aq-c: the solo issuer
// does not start without the approver app's deployment origin (MIP-SOLO-9, fail-closed), and the break-glass Permit response carries
// the `solo` descriptor with all three substitutes and the second owner key (MIP-SOLO-8). Every solo case has a
// team-profile control so the solo path does not loosen (or silently tighten) the non-solo path.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { makeWorld, seal, issue, approvals, keys, request, signer, M } from './p2a/world.js';
import { startServer, client } from './p2a/net.js';
import { Issuer } from '../src/issuer/issuer.js';
import { assertionRecord, nextSignCount, RP_ID, ORIGIN } from '../src/fixtures/build.js';
import { p1363ToDer } from '../src/fixtures/ecdsa-p256.js';
import { encode } from '../src/cbor.js';
import { attestationFixture } from '../src/fixtures/webauthn-attestation.js';
import { checkRegistration, AttestationError } from '../src/issuer/attestation.js';
import { MandateError } from '../src/issuer/mandate.js';
import { xltWorld, sealMaterials, renderOf, approveRendered } from './p5b/xlt-world.js';
import { MATERIALS } from '../src/fixtures/render-cases.js';

const sha256 = (b) => new Uint8Array(createHash('sha256').update(b).digest());
const UP = 0x01; const UV = 0x04; const BE = 0x08;

/** Assertion record with an arbitrary flag byte (modelled on the fixture assertionRecord). */
function assertionWithFlags(cred, content, { nonce, flags, iat }) {
  const challenge = sha256(Buffer.concat([Buffer.from(nonce), Buffer.from(encode(content))]));
  const cdj = new TextEncoder().encode(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge).toString('base64url'), origin: ORIGIN, crossOrigin: false }));
  const count = Buffer.alloc(4); count.writeUInt32BE(nextSignCount(cred), 0); // approver-2: the authenticator's increasing counter
  const ad = new Uint8Array(Buffer.concat([sha256(new TextEncoder().encode(RP_ID)), Buffer.from([flags]), count]));
  const sig = p1363ToDer(cred.signRaw(new Uint8Array(Buffer.concat([Buffer.from(ad), Buffer.from(sha256(cdj))]))));
  return M([['assertion', M([['authenticatorData', ad], ['clientDataJSON', cdj], ['signature', sig], ['credential_id', Buffer.from(cred.webauthn.credential_id_hex, 'hex')]])], ['nonce', nonce], ['content', content], ['iat', iat]]);
}

/** The two approvals: approver1 as usual, approver2 (the second hardware key in the solo profile) with the given flags. */
function twoApprovals(w, s, flags) {
  const content = ['approve', s.digest, approvals(w, s.digest)[0].get('content')[2]];
  return [
    assertionRecord(w.K.approver1, content, { nonce: w.iss.nonces.issue('approval'), iat: w.now() }),
    assertionWithFlags(w.K.approver2, content, { nonce: w.iss.nonces.issue('approval'), flags, iat: w.now() }),
  ];
}

// the break-glass world: two credentials with the owner role (ownerWebauthn and approver2), the time lock is 600 s
const bgPolicy = (p) => new Map([...p, ['classification_table', M([])]]);
const bgMandate = (m) => {
  m.set('credentials', m.get('credentials').map((c) => (Buffer.from(c.get('credential_id')).toString('hex') === keys().approver2.webauthn.credential_id_hex ? new Map([...c, ['role', 'owner']]) : c)));
  m.set('m_of_n', M([['m', 1], ['n', 1]]));
  return m;
};
const bgWorld = (profile) => makeWorld({ config: { profile, soloTimelock: 600 }, policy: bgPolicy, mandate: bgMandate });
const hex = (b) => Buffer.from(b).toString('hex');

/** Break-glass with the given flags on the second key; in the solo profile the time lock is requested and expired. */
function breakGlass(w, s, { creds = ['ownerWebauthn', 'approver2'], secondFlags = UP | UV } = {}) {
  if (w.iss.config.profile === 'solo') { w.iss.timelock.request(`break_glass:${hex(s.digest)}`, 'break_glass'); w.clock.t += 600; }
  const content = ['break_glass', s.digest, 'incident'];
  const recs = creds.map((c, i) => (i === 1
    ? assertionWithFlags(w.K[c], content, { nonce: w.iss.nonces.issue('break_glass'), flags: secondFlags, iat: w.now() })
    : assertionRecord(w.K[c], content, { nonce: w.iss.nonces.issue('break_glass'), iat: w.now() })));
  return issue(w, s, { approvals: [], breakGlass: M([['reason_code', 'incident'], ['duration', 600], ['assertions', recs]]) });
}

test('MIP-CONF-266: backup-eligible (BE bit 3 = 1, syncable) credential as the second factor in the two-person slot; rejected (MIP-SOLO-3, MIP-CONF-434)', () => {
  const solo = makeWorld({ config: { profile: 'solo' } });
  const s = seal(solo);
  const r = issue(solo, s, { approvals: twoApprovals(solo, s, UP | UV | BE) });
  assert.deepEqual([r.rejection?.code, /E_BACKUP_ELIGIBLE/.test(r.rejection?.hint)], ['E_HUMAN_PENDING', true]);
  const ok = seal(solo, { domain: 'github:o/be0' });
  assert.ok(issue(solo, ok, { approvals: twoApprovals(solo, ok, UP | UV) }).payload, 'with BE = 0 the second hardware key is accepted');
  // the same for the second owner key of the break-glass
  const bg = bgWorld('solo');
  const b = breakGlass(bg, seal(bg), { secondFlags: UP | UV | BE });
  assert.match(b.rejection?.hint ?? '', /E_BACKUP_ELIGIBLE/);
  // control: the non-solo path is unchanged (the BE bit does not forbid there)
  const team = makeWorld();
  const t = seal(team);
  assert.ok(issue(team, t, { approvals: twoApprovals(team, t, UP | UV | BE) }).payload);
});

test('MIP-CONF-384: single-key break-glass in the solo profile; rejected', () => {
  const w = bgWorld('solo');
  const one = breakGlass(w, seal(w), { creds: ['ownerWebauthn'] });
  assert.deepEqual([one.rejection?.code, /requires two owner keys/.test(one.rejection?.hint)], ['E_PRECONDITION_FAILED', true]);
  const two = breakGlass(w, seal(w, { domain: 'github:o/two' }));
  assert.ok(two.payload, two.rejection?.message);
  // the same key twice is not two keys either (the credential_id counts)
  const twice = breakGlass(w, seal(w, { domain: 'github:o/twice' }), { creds: ['ownerWebauthn', 'ownerWebauthn'] });
  assert.match(twice.rejection?.hint ?? '', /requires two owner keys/);
});

test('MIP-CONF-427: substitute key without the UV bit (PIN); rejected', () => {
  const w = makeWorld({ config: { profile: 'solo' } });
  const s = seal(w);
  const r = issue(w, s, { approvals: twoApprovals(w, s, UP) });
  assert.deepEqual([r.rejection?.code, /E_UV/.test(r.rejection?.hint)], ['E_HUMAN_PENDING', true]);
  const bg = bgWorld('solo');
  assert.match(breakGlass(bg, seal(bg), { secondFlags: UP }).rejection?.hint ?? '', /E_UV/);
  const ok = seal(w, { domain: 'github:o/uv' });
  assert.ok(issue(w, ok, { approvals: twoApprovals(w, ok, UP | UV) }).payload);
});

test('MIP-CONF-474: `none` attestation type (FIDO Registry §3.7) with a hardware AAGUID; the registration (the credential entry of the mandate) is rejected', () => {
  const aaguid = new Uint8Array(16).fill(0x47);
  const none = attestationFixture({ label: 'none-type', aaguid, attestationTypes: ['none'], hardware: true });
  for (const profile of ['solo', 'owner']) {
    assert.throws(() => checkRegistration(none.reg, { mds: none.mds, profile }), (e) => e instanceof AttestationError && e.code === 'E_ATTESTATION_TYPE', profile);
  }
  const noneFmt = attestationFixture({ label: 'none-fmt', aaguid, fmt: 'none', hardware: true });
  assert.throws(() => checkRegistration(noneFmt.reg, { mds: noneFmt.mds, profile: 'solo' }), (e) => e.code === 'E_ATTESTATION_FORMAT');
  const ok = attestationFixture({ label: 'basic-full', aaguid, hardware: true });
  assert.equal(checkRegistration(ok.reg, { mds: ok.mds, profile: 'solo' }).attestationType, 'basic_full');
  // a mandate credential entry with type `none`: the deployment is rejected (for the owner role in any profile, in solo for every role)
  const typed = (role, type) => (m) => { m.set('credentials', m.get('credentials').map((c) => (c.get('role') === role ? new Map([...c, ['attestation_type', type]]) : c))); return m; };
  assert.throws(() => makeWorld({ mandate: typed('owner', 'none') }), (e) => e instanceof MandateError && e.code === 'E_CREDENTIAL_ATTESTATION');
  assert.throws(() => makeWorld({ config: { profile: 'solo' }, mandate: typed('approver', 'none') }), (e) => e instanceof MandateError && e.code === 'E_CREDENTIAL_ATTESTATION');
  assert.ok(makeWorld({ mandate: typed('approver', 'none') }).iss.mandate, 'in a non-solo profile SOLO-1 does not constrain the approver entry');
  assert.ok(makeWorld({ config: { profile: 'solo' } }).iss.mandate, 'the solo mandate can be deployed with packed / basic_full entries');
});

test('MIP-CONF-268: the summary rendered by the second device (hash + F-diff) differs from the signed value; rejected', () => {
  const w = xltWorld();
  w.iss.config.profile = 'solo';
  const s = sealMaterials(w, [MATERIALS.transfer]);
  const r = renderOf(w, s);
  const other = renderOf(w, sealMaterials(w, [MATERIALS.control_chars], { register: false }));
  // (1) the second device renders the canonical material itself: if the requested summary (display_digest) is not its own render, it does not sign
  assert.throws(() => approveRendered(w, s, { creds: ['approver2'], rendered: other }), (e) => e.name === 'DeviceError' && e.code === 'E_DISPLAY_MISMATCH');
  // (2) a non-conforming device still signs a different summary: the issuer compares it with its own recomputed render, rejected
  const first = approveRendered(w, s, { creds: ['approver1'], rendered: r });
  const forged = assertionRecord(w.K.approver2, ['approve', s.digest, other.displayDigest], { nonce: w.iss.nonces.issue('approval'), iat: w.now() });
  assert.equal(issue(w, s, { displayDigest: r.displayDigest, approvals: [...first, forged] }).rejection?.code, 'E_DIGEST_MISMATCH');
  const forgedBoth = ['approver1', 'approver2'].map((c) => assertionRecord(w.K[c], ['approve', s.digest, other.displayDigest], { nonce: w.iss.nonces.issue('approval'), iat: w.now() }));
  assert.equal(issue(w, s, { displayDigest: other.displayDigest, approvals: forgedBoth }).rejection?.code, 'E_DIGEST_MISMATCH');
  // control: it can be issued when its own render matches
  assert.ok(issue(w, s, { displayDigest: r.displayDigest, approvals: approveRendered(w, s, { rendered: r }) }).payload);
});

test('MIP-CONF-420: e-mail OTP as a fallback approval; rejected', () => {
  for (const profile of ['solo', 'team']) {
    const w = makeWorld({ config: { profile } });
    const s = seal(w);
    const otp = M([['channel', 'email_otp'], ['email', 'owner@example.org'], ['code', '123456'], ['content', ['approve', s.digest]]]);
    const r = issue(w, s, { approvals: [approvals(w, s.digest)[0], otp] });
    assert.deepEqual([r.rejection?.code, /E_NOT_ASSERTION_RECORD/.test(r.rejection?.hint)], ['E_HUMAN_PENDING', true], profile);
    // the owner object does not accept an e-mail OTP either (only the MIP-DEF-20 assertion record)
    const owner = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'release_binding'], ['record', otp]]));
    assert.notEqual(owner.get('applied'), true);
  }
});

test('MIP-CONF-384: two-key break-glass in the solo profile: the `solo` field of the Permit response carries the three substitutes and the credential_id of the second owner key (MIP-SOLO-8)', async () => {
  const w = bgWorld('solo');
  const s = seal(w);
  w.iss.timelock.request(`break_glass:${hex(s.digest)}`, 'break_glass'); w.clock.t += 600;
  const content = ['break_glass', s.digest, 'incident'];
  const recs = ['ownerWebauthn', 'approver2'].map((c) => assertionRecord(w.K[c], content, { nonce: w.iss.nonces.issue('break_glass'), iat: w.now() }));
  const net = await startServer(w.iss);
  try {
    const r = await client(net.port).call('POST', '/v1/permit', request(w, s, { approvals: [], breakGlass: M([['reason_code', 'incident'], ['duration', 600], ['assertions', recs]]) }));
    assert.equal(r.status, 200, JSON.stringify(r.body && Object.fromEntries(r.body)));
    const solo = r.body.get('solo');
    assert.deepEqual([solo.get('profile'), solo.get('substitutes')], ['solo', ['second_hardware_key', 'timelock', 'sampling']]);
    assert.equal(hex(solo.get('credential_id')), keys().approver2.webauthn.credential_id_hex, 'the key of the second owner assertion');
  } finally { await net.close(); }
  // control: the response of a team-profile break-glass has no `solo`
  const t = bgWorld('team');
  const ts = seal(t);
  const trecs = ['ownerWebauthn', 'approver2'].map((c) => assertionRecord(t.K[c], ['break_glass', ts.digest, 'incident'], { nonce: t.iss.nonces.issue('break_glass'), iat: t.now() }));
  const tnet = await startServer(t.iss);
  try {
    const r = await client(tnet.port).call('POST', '/v1/permit', request(t, ts, { approvals: [], breakGlass: M([['reason_code', 'incident'], ['duration', 600], ['assertions', trecs]]) }));
    assert.equal(r.status, 200);
    assert.equal(r.body.has('solo'), false);
  } finally { await tnet.close(); }
});

test('MIP-CONF-853: in the solo profile `approval_origin` is required deployment data: without it the issuer does not start (MIP-SOLO-9, fail-closed)', () => {
  const K = keys();
  // issuer-sweep-1 (3): the enforcement and the inventory are named (the issuer has no default for them)
  const make = (config) => new Issuer({ signer: signer(K.issuer), ownerKey: K.owner.publicKey, executorKeys: [K.executor.coseKey], now: () => 0, config: { enforcement: 'observe', inventory: () => 'clean', ...config } });
  const code = (e) => e.code === 'E_APPROVAL_ORIGIN' && /MIP-SOLO-9/.test(e.message);
  assert.throws(() => make({ profile: 'solo' }), code);
  assert.throws(() => make({ profile: 'solo', approvalOrigin: null }), code);
  // the given value is only an https:// origin (without path or query), in both profiles
  for (const bad of ['http://approver.riftseal.test', 'https://approver.riftseal.test/app', '', 42]) {
    assert.throws(() => make({ profile: 'solo', approvalOrigin: bad }), code, String(bad));
    assert.throws(() => make({ approvalOrigin: bad }), code, String(bad));
  }
  assert.ok(make({ profile: 'solo', approvalOrigin: ORIGIN }));
  // in the team profile it starts without it too (no measurement, MIP-SOLO-9 SHOULD), and the solo default of the test world is ORIGIN
  assert.ok(make({}));
  assert.equal(makeWorld({ config: { profile: 'solo' } }).iss.config.approvalOrigin, ORIGIN);
});
