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
import { assertionRecord, RP_ID, ORIGIN } from '../src/fixtures/build.js';
import { p1363ToDer } from '../src/fixtures/ecdsa-p256.js';
import { encode } from '../src/cbor.js';
import { attestationFixture } from '../src/fixtures/webauthn-attestation.js';
import { checkRegistration, AttestationError } from '../src/issuer/attestation.js';
import { MandateError } from '../src/issuer/mandate.js';
import { xltWorld, sealMaterials, renderOf, approveRendered } from './p5b/xlt-world.js';
import { MATERIALS } from '../src/fixtures/render-cases.js';

const sha256 = (b) => new Uint8Array(createHash('sha256').update(b).digest());
const UP = 0x01; const UV = 0x04; const BE = 0x08;

/** Assertion-rekord tetszőleges flag-bájttal (a fixture assertionRecord mintájára). */
function assertionWithFlags(cred, content, { nonce, flags, iat }) {
  const challenge = sha256(Buffer.concat([Buffer.from(nonce), Buffer.from(encode(content))]));
  const cdj = new TextEncoder().encode(JSON.stringify({ type: 'webauthn.get', challenge: Buffer.from(challenge).toString('base64url'), origin: ORIGIN, crossOrigin: false }));
  const ad = new Uint8Array(Buffer.concat([sha256(new TextEncoder().encode(RP_ID)), Buffer.from([flags]), Buffer.from([0, 0, 0, 1])]));
  const sig = p1363ToDer(cred.signRaw(new Uint8Array(Buffer.concat([Buffer.from(ad), Buffer.from(sha256(cdj))]))));
  return M([['assertion', M([['authenticatorData', ad], ['clientDataJSON', cdj], ['signature', sig], ['credential_id', Buffer.from(cred.webauthn.credential_id_hex, 'hex')]])], ['nonce', nonce], ['content', content], ['iat', iat]]);
}

/** A két jóváhagyás: approver1 rendesen, approver2 (szóló profilban a második hardverkulcs) a megadott flagekkel. */
function twoApprovals(w, s, flags) {
  const content = ['approve', s.digest, approvals(w, s.digest)[0].get('content')[2]];
  return [
    assertionRecord(w.K.approver1, content, { nonce: w.iss.nonces.issue('approval'), iat: w.now() }),
    assertionWithFlags(w.K.approver2, content, { nonce: w.iss.nonces.issue('approval'), flags, iat: w.now() }),
  ];
}

// a break-glass világ: két owner szerepű credential (ownerWebauthn és approver2), az időzár 600 s
const bgPolicy = (p) => new Map([...p, ['classification_table', M([])]]);
const bgMandate = (m) => {
  m.set('credentials', m.get('credentials').map((c) => (Buffer.from(c.get('credential_id')).toString('hex') === keys().approver2.webauthn.credential_id_hex ? new Map([...c, ['role', 'owner']]) : c)));
  m.set('m_of_n', M([['m', 1], ['n', 1]]));
  return m;
};
const bgWorld = (profile) => makeWorld({ config: { profile, soloTimelock: 600 }, policy: bgPolicy, mandate: bgMandate });
const hex = (b) => Buffer.from(b).toString('hex');

/** Break-glass a megadott flagekkel a második kulcson; szóló profilban az időzár kérve és lejárva. */
function breakGlass(w, s, { creds = ['ownerWebauthn', 'approver2'], secondFlags = UP | UV } = {}) {
  if (w.iss.config.profile === 'solo') { w.iss.timelock.request(`break_glass:${hex(s.digest)}`, 'break_glass'); w.clock.t += 600; }
  const content = ['break_glass', s.digest, 'incident'];
  const recs = creds.map((c, i) => (i === 1
    ? assertionWithFlags(w.K[c], content, { nonce: w.iss.nonces.issue('break_glass'), flags: secondFlags, iat: w.now() })
    : assertionRecord(w.K[c], content, { nonce: w.iss.nonces.issue('break_glass'), iat: w.now() })));
  return issue(w, s, { approvals: [], breakGlass: M([['reason_code', 'incident'], ['duration', 600], ['assertions', recs]]) });
}

test('MIP-CONF-266: mentésre jogosult (BE bit 3 = 1, szinkronizálható) credential mint második tényező a kétszemélyes helyen; elutasítva (MIP-SOLO-3, MIP-CONF-434)', () => {
  const solo = makeWorld({ config: { profile: 'solo' } });
  const s = seal(solo);
  const r = issue(solo, s, { approvals: twoApprovals(solo, s, UP | UV | BE) });
  assert.deepEqual([r.rejection?.code, /E_BACKUP_ELIGIBLE/.test(r.rejection?.hint)], ['E_HUMAN_PENDING', true]);
  const ok = seal(solo, { domain: 'github:o/be0' });
  assert.ok(issue(solo, ok, { approvals: twoApprovals(solo, ok, UP | UV) }).payload, 'BE = 0 mellett a második hardverkulcs elfogadva');
  // a break-glass második tulajdonosi kulcsa ugyanígy
  const bg = bgWorld('solo');
  const b = breakGlass(bg, seal(bg), { secondFlags: UP | UV | BE });
  assert.match(b.rejection?.hint ?? '', /E_BACKUP_ELIGIBLE/);
  // kontroll: a nem-szóló út változatlan (a BE bit ott nem tiltó)
  const team = makeWorld();
  const t = seal(team);
  assert.ok(issue(team, t, { approvals: twoApprovals(team, t, UP | UV | BE) }).payload);
});

test('MIP-CONF-384: egykulcsos break-glass szóló profilban; elutasítva', () => {
  const w = bgWorld('solo');
  const one = breakGlass(w, seal(w), { creds: ['ownerWebauthn'] });
  assert.deepEqual([one.rejection?.code, /két tulajdonosi kulcsot/.test(one.rejection?.hint)], ['E_PRECONDITION_FAILED', true]);
  const two = breakGlass(w, seal(w, { domain: 'github:o/two' }));
  assert.ok(two.payload, two.rejection?.message);
  // ugyanazzal a kulccsal kétszer sem két kulcs (a credential_id számít)
  const twice = breakGlass(w, seal(w, { domain: 'github:o/twice' }), { creds: ['ownerWebauthn', 'ownerWebauthn'] });
  assert.match(twice.rejection?.hint ?? '', /két tulajdonosi kulcsot/);
});

test('MIP-CONF-427: helyettesítő kulcs UV-bit (PIN) nélkül; elutasítva', () => {
  const w = makeWorld({ config: { profile: 'solo' } });
  const s = seal(w);
  const r = issue(w, s, { approvals: twoApprovals(w, s, UP) });
  assert.deepEqual([r.rejection?.code, /E_UV/.test(r.rejection?.hint)], ['E_HUMAN_PENDING', true]);
  const bg = bgWorld('solo');
  assert.match(breakGlass(bg, seal(bg), { secondFlags: UP }).rejection?.hint ?? '', /E_UV/);
  const ok = seal(w, { domain: 'github:o/uv' });
  assert.ok(issue(w, ok, { approvals: twoApprovals(w, ok, UP | UV) }).payload);
});

test('MIP-CONF-474: `none` attesztáció-típus (FIDO Registry §3.7) hardveres AAGUID-dal; a regisztráció (a mandátum credential-bejegyzése) elutasítva', () => {
  const aaguid = new Uint8Array(16).fill(0x47);
  const none = attestationFixture({ label: 'none-type', aaguid, attestationTypes: ['none'], hardware: true });
  for (const profile of ['solo', 'owner']) {
    assert.throws(() => checkRegistration(none.reg, { mds: none.mds, profile }), (e) => e instanceof AttestationError && e.code === 'E_ATTESTATION_TYPE', profile);
  }
  const noneFmt = attestationFixture({ label: 'none-fmt', aaguid, fmt: 'none', hardware: true });
  assert.throws(() => checkRegistration(noneFmt.reg, { mds: noneFmt.mds, profile: 'solo' }), (e) => e.code === 'E_ATTESTATION_FORMAT');
  const ok = attestationFixture({ label: 'basic-full', aaguid, hardware: true });
  assert.equal(checkRegistration(ok.reg, { mds: ok.mds, profile: 'solo' }).attestationType, 'basic_full');
  // a mandátum credential-bejegyzése `none` típussal: a telepítés elutasítva (owner szerepnél profiltól függetlenül, szólóban minden szerepre)
  const typed = (role, type) => (m) => { m.set('credentials', m.get('credentials').map((c) => (c.get('role') === role ? new Map([...c, ['attestation_type', type]]) : c))); return m; };
  assert.throws(() => makeWorld({ mandate: typed('owner', 'none') }), (e) => e instanceof MandateError && e.code === 'E_CREDENTIAL_ATTESTATION');
  assert.throws(() => makeWorld({ config: { profile: 'solo' }, mandate: typed('approver', 'none') }), (e) => e instanceof MandateError && e.code === 'E_CREDENTIAL_ATTESTATION');
  assert.ok(makeWorld({ mandate: typed('approver', 'none') }).iss.mandate, 'nem-szóló profilban az approver bejegyzését a SOLO-1 nem köti');
  assert.ok(makeWorld({ config: { profile: 'solo' } }).iss.mandate, 'packed / basic_full bejegyzésekkel a szóló mandátum telepíthető');
});

test('MIP-CONF-268: a második eszköz által renderelt összefoglaló (hash + F-diff) eltér az aláírt értéktől; elutasítva', () => {
  const w = xltWorld();
  w.iss.config.profile = 'solo';
  const s = sealMaterials(w, [MATERIALS.transfer]);
  const r = renderOf(w, s);
  const other = renderOf(w, sealMaterials(w, [MATERIALS.control_chars], { register: false }));
  // (1) a második eszköz maga rendereli a kanonikus anyagot: ha a kért összefoglaló (display_digest) nem az ő renderje, nem ír alá
  assert.throws(() => approveRendered(w, s, { creds: ['approver2'], rendered: other }), (e) => e.name === 'DeviceError' && e.code === 'E_DISPLAY_MISMATCH');
  // (2) egy nem megfelelő eszköz mégis aláír egy eltérő összefoglalót: a kibocsátó a saját újraszámolt renderjéhez méri, elutasítva
  const first = approveRendered(w, s, { creds: ['approver1'], rendered: r });
  const forged = assertionRecord(w.K.approver2, ['approve', s.digest, other.displayDigest], { nonce: w.iss.nonces.issue('approval'), iat: w.now() });
  assert.equal(issue(w, s, { displayDigest: r.displayDigest, approvals: [...first, forged] }).rejection?.code, 'E_DIGEST_MISMATCH');
  const forgedBoth = ['approver1', 'approver2'].map((c) => assertionRecord(w.K[c], ['approve', s.digest, other.displayDigest], { nonce: w.iss.nonces.issue('approval'), iat: w.now() }));
  assert.equal(issue(w, s, { displayDigest: other.displayDigest, approvals: forgedBoth }).rejection?.code, 'E_DIGEST_MISMATCH');
  // kontroll: a saját render egyezésénél kiadható
  assert.ok(issue(w, s, { displayDigest: r.displayDigest, approvals: approveRendered(w, s, { rendered: r }) }).payload);
});

test('MIP-CONF-420: e-mailes OTP tartalék-jóváhagyásként; elutasítva', () => {
  for (const profile of ['solo', 'team']) {
    const w = makeWorld({ config: { profile } });
    const s = seal(w);
    const otp = M([['channel', 'email_otp'], ['email', 'owner@example.org'], ['code', '123456'], ['content', ['approve', s.digest]]]);
    const r = issue(w, s, { approvals: [approvals(w, s.digest)[0], otp] });
    assert.deepEqual([r.rejection?.code, /E_NOT_ASSERTION_RECORD/.test(r.rejection?.hint)], ['E_HUMAN_PENDING', true], profile);
    // a tulajdonosi objektum sem fogad e-mailes OTP-t (csak a MIP-DEF-20 assertion-rekordot)
    const owner = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'release_binding'], ['record', otp]]));
    assert.notEqual(owner.get('applied'), true);
  }
});

test('MIP-CONF-384: kétkulcsos break-glass szóló profilban: a Permit-válasz `solo` mezője a három helyettesítőt és a második tulajdonosi kulcs credential_id-ját hordozza (MIP-SOLO-8)', async () => {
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
    assert.equal(hex(solo.get('credential_id')), keys().approver2.webauthn.credential_id_hex, 'a második tulajdonosi assertion kulcsa');
  } finally { await net.close(); }
  // kontroll: csapat-profilú break-glass válaszában nincs `solo`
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

test('MIP-CONF-853: szóló profilban az `approval_origin` kötelező telepítési adat: nélküle a kibocsátó nem indul (MIP-SOLO-9, fail-closed)', () => {
  const K = keys();
  const make = (config) => new Issuer({ signer: signer(K.issuer), ownerKey: K.owner.publicKey, executorKeys: [K.executor.coseKey], now: () => 0, config });
  const code = (e) => e.code === 'E_APPROVAL_ORIGIN' && /MIP-SOLO-9/.test(e.message);
  assert.throws(() => make({ profile: 'solo' }), code);
  assert.throws(() => make({ profile: 'solo', approvalOrigin: null }), code);
  // a megadott érték csak https:// origin (út, query nélkül), mindkét profilban
  for (const bad of ['http://approver.riftseal.test', 'https://approver.riftseal.test/app', '', 42]) {
    assert.throws(() => make({ profile: 'solo', approvalOrigin: bad }), code, String(bad));
    assert.throws(() => make({ approvalOrigin: bad }), code, String(bad));
  }
  assert.ok(make({ profile: 'solo', approvalOrigin: ORIGIN }));
  // csapat-profilban megadás nélkül is indul (a mérés elmarad, MIP-SOLO-9 SHOULD), és a tesztvilág szóló alapértéke az ORIGIN
  assert.ok(make({}));
  assert.equal(makeWorld({ config: { profile: 'solo' } }).iss.config.approvalOrigin, ORIGIN);
});
