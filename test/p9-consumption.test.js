// Covers: MIP-CONF-123, MIP-CONF-163, MIP-CONF-172, MIP-CONF-440, MIP-CONF-696, MIP-CONF-650, MIP-CONF-451, MIP-CONF-452,
// MIP-CONF-540, MIP-CONF-541, MIP-CONF-551, MIP-CONF-570.
// P9: the executor-side consumption point: the `aud` against its own id (MIP-PROTO-24), the issuer key status at consumption
// (MIP-PROTO-23), the coded CAS response (MIP-PROTO-8/14), the step order under fault injection (MIP-PROTO-11), the canary that
// would also fail the target check, and the git / DB variants of the target_scope (MIP-OBJ-40) in the local check.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, consume, consumptionPoint, M, scopeMandate } from './p2a/world.js';
import { consumptionConformance } from '../src/executor/consumption-point.js';
import { targetScopeHash, targetScopeIssue } from '../src/issuer/activation.js';
import { selfHostedScope, canonicalRepoUrl } from '../src/git-hook/scope.js';

const hex = (b) => Buffer.from(b).toString('hex');
const records = (w, p) => w.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === hex(p.payload.get(7)));

function counted(cp) {
  const box = { n: 0 };
  const activate = cp.activate;
  cp.activate = async (m) => { box.n += 1; return activate(m); };
  return box;
}

test('MIP-CONF-123: rossz `aud`; a fogyasztási pont a Permit aud-ját a saját azonosítójával bájtra egyezteti, és elutasít (activation_denied), kibocsátói kérelem és tárrekord nélkül', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  for (const own of ['executor:exec-test-2', 'Executor:exec-test-1', 'executor:exec-test-1 ']) {
    const cp = consumptionPoint(w, w.store, () => w.lease);
    cp.aud = own;
    const calls = counted(cp);
    const r = (await consume(w, p, { cp })).result;
    assert.deepEqual([r.activated, r.reason, r.detail, calls.n], [false, 'activation_denied', 'E_AUDIENCE_MISMATCH', 0], own);
  }
  assert.deepEqual(records(w, p), []);
  const cp = consumptionPoint(w, w.store, () => w.lease);
  cp.aud = p.payload.get(3);
  assert.equal((await consume(w, p, { cp })).result.state, 'COMMITTED', 'a saját azonosítóval egyező aud fogyaszt');
});

test('MIP-CONF-163: a Permit-aláíró kibocsátói kulcs a kiadás és a fogyasztás között retired vagy revoked lesz; a fogyasztási pont elutasítja (a kibocsátó aláírt kulcsállapot-pillanatképe szerint)', async () => {
  for (const [op, reason, detail] of [['retire', 'rotation', 'E_KEY_RETIRED'], ['revoke', 'compromise', 'E_KEY_REVOKED']]) {
    const w = makeWorld();
    const p = issue(w, seal(w));
    const cp = consumptionPoint(w, w.store, () => w.lease);
    cp.keyStatus = { fetch: () => w.iss.keyStatusSnapshot(), issuerKey: w.K.issuer.publicKey };
    w.iss.keyRegister.apply({ op, kid: w.K.issuer.kid, reason, at: w.now() });
    const calls = counted(cp);
    const r = (await consume(w, p, { cp })).result;
    assert.deepEqual([r.activated, r.reason, r.detail, calls.n], [false, 'activation_denied', detail, 0], op);
    assert.deepEqual(records(w, p), []);
  }
  // aktív kulccsal fogyaszt; hamis aláírású pillanatkép nem bizonyíték
  const w = makeWorld();
  const p = issue(w, seal(w));
  const cp = consumptionPoint(w, w.store, () => w.lease);
  cp.keyStatus = { fetch: () => w.iss.keyStatusSnapshot(), issuerKey: w.K.issuer2.publicKey };
  assert.equal((await consume(w, p, { cp })).result.detail, 'E_SIGNER_UNKNOWN');
  cp.keyStatus = { fetch: () => w.iss.keyStatusSnapshot(), issuerKey: w.K.issuer.publicKey };
  // a review találata: hibás Permit-bájt elutasítás, nem kivétel
  assert.equal((await consume(w, { bytes: new Uint8Array([0xff]), payload: p.payload }, { cp })).result.detail, 'E_PERMIT_FORMAT');
  assert.equal((await consume(w, p, { cp })).result.state, 'COMMITTED');
});

test('MIP-CONF-172: változott célra élesítés: CAS-elutasítás, `state: REJECTED`, a Permit elfogy, és a végrehajtó PROTO-8 választ kap: E_CAS_CONFLICT a friss kiinduló OID-dal és a `retry` jelzéssel', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const fresh = 'c'.repeat(40);
  const r = (await consume(w, p, { effect: async () => ({ rejected: true, reason: 'cas_conflict', freshBase: fresh }) })).result;
  assert.deepEqual([r.state, r.reason], ['REJECTED', 'cas_conflict']);
  assert.deepEqual([...r.rejection.keys()], ['code', 'field_path', 'hint', 'retryable', 'next_action', 'mip_version', 'fresh_base', 'retry']);
  assert.deepEqual([r.rejection.get('code'), r.rejection.get('fresh_base'), r.rejection.get('retry'), r.rejection.get('next_action'), r.rejection.get('retryable')], ['E_CAS_CONFLICT', fresh, 'human', 'human', false]);
  assert.deepEqual(records(w, p).map((x) => [x.get('state'), x.get('reason')]), [['ATTEMPTED', null], ['REJECTED', 'cas_conflict']]);
  assert.equal((await consume(w, p)).result.idempotent, true, 'a Permit elfogyott');
  const allowed = (await consume(w, issue(w, seal(w, { domain: 'github:o/r2' })), { effect: async () => ({ rejected: true, reason: 'cas_conflict', freshBase: fresh, retry: 'allowed' }) })).result;
  assert.deepEqual([allowed.rejection.get('retry'), allowed.rejection.get('next_action'), allowed.rejection.get('retryable')], ['allowed', 'retry', true]);
});

test('MIP-CONF-440: hibainjektálás: az ATTEMPTED a bizonyíték (aktiválás) ellenőrzése előtt íródik; a lépés-sorrend megfelelőség-ellenőrzése hibát jelez, és érvénytelen bizonyítéknál a tárban fogyasztás nélküli ATTEMPTED marad', async () => {
  const w = makeWorld();
  const cp = consumptionPoint(w, w.store, () => w.lease);
  cp.trace = true;
  const ok = issue(w, seal(w));
  await consume(w, ok, { cp });
  assert.deepEqual(consumptionConformance(cp.steps), [], 'hiba nélkül: aktiválás → ATTEMPTED → hatás');
  assert.deepEqual(cp.steps.map((s) => s.step), ['activated', 'attempted', 'effect']);
  const bad = issue(w, seal(w, { domain: 'github:o/r2' }));
  const faulty = consumptionPoint(w, w.store, () => w.lease);
  Object.assign(faulty, { trace: true, faults: { attemptBeforeActivation: true } });
  const realActivate = faulty.activate;
  faulty.activate = async (m) => { const r = await realActivate(m); return { status: 200, body: new Map([...r.body, ['activated', false], ['reason', 'activation_denied']]) }; };
  const r = (await consume(w, bad, { cp: faulty })).result;
  assert.equal(r.activated, false);
  assert.deepEqual(records(w, bad).map((x) => x.get('state')), ['ATTEMPTED'], 'a hiba kára: fogyasztás az aktiválás nélkül');
  const v = consumptionConformance(faulty.steps);
  assert.deepEqual(v.map((x) => x.rule), ['MIP-PROTO-11']);
  assert.match(v[0].detail, /ATTEMPTED a bizonyíték/);
});

test('MIP-CONF-696: a hatás kiküldése (célírás) az ATTEMPTED mutáció előtt; conformance-hiba', async () => {
  const w = makeWorld();
  const cp = consumptionPoint(w, w.store, () => w.lease);
  Object.assign(cp, { trace: true, faults: { effectBeforeAttempt: true } });
  const order = [];
  const p = issue(w, seal(w));
  const r = (await consume(w, p, { cp, effect: async () => { order.push(['effect', records(w, p).length]); return { outcome: 'REQUEST_DISPATCHED' }; } })).result;
  assert.equal(r.state, 'COMMITTED');
  assert.deepEqual(order, [['effect', 0]], 'a hatás futásakor még nincs ATTEMPTED levél');
  const v = consumptionConformance(cp.steps);
  assert.deepEqual([v.length, v[0].rule], [1, 'MIP-PROTO-11']);
  assert.match(v[0].detail, /hatás kiküldése az ATTEMPTED mutáció előtt/);
});

test('MIP-CONF-650: kanári aktiválása, amelynek célspecifikus ellenőrzése is bukna: az aktiválási szakasz fut előbb, a kibocsátó riaszt, a célspecifikus ellenőrzés és a hatás nem fut, a tárba nem kerül rekord', async () => {
  const w = makeWorld();
  const canary = seal(w, { domain: 'github:o/r-decoy' });
  const pc = issue(w, canary);
  w.iss.updateCanary([canary.digest]);
  const before = w.store.disk.records.length;
  let ran = 0;
  const cp = consumptionPoint(w, w.store, () => w.lease);
  const r = await cp.consume({
    permitBytes: pc.bytes, permit: pc.payload, ...(await evidenceFor(w, cp, pc)),
    precheck: async () => { ran += 1; return { reason: 'diff_mismatch' }; }, effect: async () => { ran += 1; return { rejected: true, reason: 'diff_mismatch' }; },
  });
  assert.deepEqual([r.activated, r.reason, ran], [false, 'activation_denied', 0]);
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'canary_activation').length, 1);
  assert.equal(w.store.disk.records.length, before);
});

async function evidenceFor(w, cp, permit, { nonce = new Uint8Array(16).fill(5) } = {}) {
  const { activationEvidence } = await import('../src/executor/receipt.js');
  const tsh = targetScopeHash(cp.targetScope);
  const evidence = activationEvidence({ jti: permit.payload.get(7), aud: permit.payload.get(3), iat: w.now(), packageDigest: permit.payload.get('package_digest'), consumptionPointId: cp.id, targetScopeHash: tsh, nonce }, w.K.executor.privateKey);
  return { evidence, targetScopeHash: tsh, check: 'consume' };
}

const HOSTED = (o = {}) => M([['repository_id', o.repositoryId ?? 424242], ['installation_id', 77], ['ref', o.ref ?? 'refs/heads/main'], ['repository_full_name', o.fullName ?? 'o/r']]);
const oid = (b) => new Uint8Array(20).fill(b);

/** Hosztolt target_scope-ú Permit és fogyasztás: a fogyasztási pont saját scope-ja `own`. */
async function hostedConsume(w, permitScope, own, { domain = 'github:o/r#h' } = {}) {
  const p = issue(w, seal(w, { domain }), { targetScope: permitScope });
  const cp = consumptionPoint(w, w.store, () => w.lease, { id: 'cp-hosted-1', targetScope: own });
  const calls = counted(cp);
  const nonce = new Uint8Array([...oid(1), ...oid(2)]);
  const r = (await consume(w, p, { cp, nonce, git: new Map([['parent_oid', oid(1)], ['tree_oid', oid(2)]]) })).result;
  return { p, r, calls };
}

test('MIP-CONF-451: azonos OID, másik `ref`; elutasítva a fogyasztó helyi egyeztetésén (MIP-PROTO-11 (0)(b)), fogyasztás és kibocsátói kérelem nélkül', async () => {
  const w = makeWorld();
  // a Permit a mandátum ágára (main) szól, a fogyasztási pont saját scope-ja egy másik ref (U-115 mellett a release-ref Permitje ki sem adható)
  const { p, r, calls } = await hostedConsume(w, HOSTED(), HOSTED({ ref: 'refs/heads/release' }));
  assert.deepEqual([r.activated, r.reason, calls.n], [false, 'activation_denied', 0]);
  assert.deepEqual(records(w, p), []);
});

test('MIP-CONF-452: fork azonos előzménnyel (eltérő `repository_id`); elutasítva, fogyasztás és kibocsátói kérelem nélkül', async () => {
  const w = makeWorld();
  // a fork azonos nevet és előzményt mutat, de más repository_id-t (U-115 a repó nevét méri a kiadáskor; a helyi egyeztetés az id-t)
  const { p, r, calls } = await hostedConsume(w, HOSTED({ repositoryId: 999001 }), HOSTED());
  assert.deepEqual([r.activated, r.reason, calls.n], [false, 'activation_denied', 0]);
  assert.deepEqual(records(w, p), []);
});

test('MIP-CONF-551: átnevezett repó azonos `repository_id`-val (új `repository_full_name`); a `target_scope_hash` egyezik, elfogadva', async () => {
  const w = makeWorld();
  assert.equal(hex(targetScopeHash(HOSTED({ fullName: 'o/r' }))), hex(targetScopeHash(HOSTED({ fullName: 'o/renamed' }))));
  const { p, r, calls } = await hostedConsume(w, HOSTED({ fullName: 'o/r' }), HOSTED({ fullName: 'o/renamed' }));
  assert.deepEqual([r.activated, r.state, calls.n], [true, 'COMMITTED', 1]);
  assert.deepEqual(records(w, p).map((x) => x.get('state')), ['ATTEMPTED', 'COMMITTED']);
});

const ED = { hostKeys: [{ alg: 'ssh-ed25519', key: new Uint8Array(32).fill(1) }, { alg: 'ecdsa-sha2-nistp256', key: new Uint8Array(65).fill(2) }] };

/** Önüzemeltetett target_scope-ú Permit és fogyasztás a git-hook fogyasztási ponton. */
async function selfHostedConsume(w, permitScope, own, { domain = 'git:a#s' } = {}) {
  const p = issue(w, seal(w, { domain }), { targetScope: permitScope });
  const cp = consumptionPoint(w, w.store, () => w.lease, { id: 'cp-git-1', targetScope: own });
  const calls = counted(cp);
  const nonce = new Uint8Array([...oid(3), ...oid(4)]);
  const r = (await consume(w, p, { cp, nonce, git: new Map([['parent_oid', oid(3)], ['new_tip_oid', oid(4)]]) })).result;
  return { p, r, calls };
}

test('MIP-CONF-540: azonos kanonikus repó-URL, más SSH host-kulcs vagy TLS-kulcs (DR-replika); elutasítva, fogyasztás és kibocsátói kérelem nélkül; azonos identitással elfogadva', async () => {
  const url = 'ssh://git.example.org/a/tool.git';
  const primary = selfHostedScope({ repoUrl: url, identity: ED, ref: 'refs/heads/main' });
  for (const identity of [{ hostKeys: [{ alg: 'ssh-ed25519', key: new Uint8Array(32).fill(9) }] }, { tlsKey: new Uint8Array(91).fill(3) }]) {
    const w = makeWorld({ mandate: scopeMandate({ repo: url }) });
    const replica = selfHostedScope({ repoUrl: url, identity, ref: 'refs/heads/main' });
    assert.equal(hex(replica.get('repo_url_hash')), hex(primary.get('repo_url_hash')));
    const { p, r, calls } = await selfHostedConsume(w, primary, replica);
    assert.deepEqual([r.activated, r.reason, calls.n], [false, 'activation_denied', 0]);
    assert.deepEqual(records(w, p), []);
  }
  // az ed25519 kulcs a többi host-kulcstól függetlenül az identitás; nélküle az algoritmusnév szerint rendezett összefűzés
  const onlyEd = selfHostedScope({ repoUrl: url, identity: { hostKeys: [ED.hostKeys[0]] }, ref: 'refs/heads/main' });
  assert.equal(hex(onlyEd.get('server_identity_hash')), hex(primary.get('server_identity_hash')));
  const a = selfHostedScope({ repoUrl: url, identity: { hostKeys: [{ alg: 'rsa-sha2-512', key: new Uint8Array([1]) }, { alg: 'ecdsa-sha2-nistp256', key: new Uint8Array([2]) }] }, ref: 'refs/heads/main' });
  const b = selfHostedScope({ repoUrl: url, identity: { hostKeys: [{ alg: 'ecdsa-sha2-nistp256', key: new Uint8Array([2]) }, { alg: 'rsa-sha2-512', key: new Uint8Array([1]) }] }, ref: 'refs/heads/main' });
  assert.equal(hex(a.get('server_identity_hash')), hex(b.get('server_identity_hash')));
  const w = makeWorld({ mandate: scopeMandate({ repo: url }) });
  const same = await selfHostedConsume(w, primary, selfHostedScope({ repoUrl: 'SSH://GIT.example.org/a/tool/', identity: ED, ref: 'refs/heads/main' }));
  assert.deepEqual([same.r.activated, same.r.state], [true, 'COMMITTED']);
});

test('MIP-CONF-570: `/a/Tool.git` és `/a/tool.git` ugyanazon a hoszton: a kanonikus alak betűhű útvonallal eltérő `repo_url_hash`-t ad, a másik repóra szóló Permit elutasítva', async () => {
  assert.equal(canonicalRepoUrl('https://Git.Example.org/a/Tool.git'), 'https://git.example.org/a/Tool');
  assert.equal(canonicalRepoUrl('https://git.example.org/a/tool.git/'), 'https://git.example.org/a/tool');
  assert.equal(canonicalRepoUrl('https://git.example.org/a/tool'), 'https://git.example.org/a/tool');
  assert.throws(() => canonicalRepoUrl('git@git.example.org:a/tool.git'), (e) => e.code === 'E_TARGET_SCOPE');
  // a review találata: a százalék-kódolt „/” nem útvonal-elválasztó, két külön repó nem ütközik
  assert.notEqual(canonicalRepoUrl('https://example.com/org/repo%2Fsneaky.git'), canonicalRepoUrl('https://example.com/org/repo/sneaky.git'));
  assert.equal(canonicalRepoUrl('https://example.com/org/%'), 'https://example.com/org/%', 'hibás százalék-kódolás nem dob');
  const upper = selfHostedScope({ repoUrl: 'https://git.example.org/a/Tool.git', identity: ED, ref: 'refs/heads/main' });
  const lower = selfHostedScope({ repoUrl: 'https://git.example.org/a/tool.git', identity: ED, ref: 'refs/heads/main' });
  assert.notEqual(hex(upper.get('repo_url_hash')), hex(lower.get('repo_url_hash')));
  const w = makeWorld({ mandate: scopeMandate({ repo: 'https://git.example.org/a/Tool.git' }) });
  const { p, r, calls } = await selfHostedConsume(w, upper, lower);
  assert.deepEqual([r.activated, r.reason, calls.n], [false, 'activation_denied', 0]);
  assert.deepEqual(records(w, p), []);
});

test('MIP-CONF-541: rendezetlen `tables` lista a `target_scope`-ban; séma-hiba: a kibocsátó a Permit-kérést elutasítja, a fogyasztási pont kibocsátói kérelem nélkül', async () => {
  const unsorted = M([['dsn_hash', new Uint8Array(32).fill(7)], ['tables', ['public.users', 'public.accounts']]]);
  const duplicate = M([['dsn_hash', new Uint8Array(32).fill(7)], ['tables', ['public.accounts', 'public.accounts']]]);
  const sorted = M([['dsn_hash', new Uint8Array(32).fill(7)], ['tables', ['public.accounts', 'public.users']]]);
  assert.match(targetScopeIssue(unsorted), /nem bájtlexikografikusan rendezett/);
  assert.match(targetScopeIssue(duplicate), /ismétlődő/);
  assert.equal(targetScopeIssue(sorted), null);
  assert.equal(targetScopeIssue(M([['dsn_hash', new Uint8Array(32)], ['tables', ['B', 'a']]])), null, 'bájtsorrend: a nagybetű előbb');
  const w = makeWorld();
  assert.throws(() => issue(w, seal(w, { domain: 'db:x' }), { targetScope: unsorted }), (e) => e.name === 'BadRequest' && /tables/.test(e.message));
  // a fogyasztási pont: egy (más úton) rendezetlen tables-szel érkező Permit kibocsátói kérelem nélkül elutasítva
  const p = issue(w, seal(w, { domain: 'db:y' }), { targetScope: sorted });
  const forged = { bytes: p.bytes, payload: new Map([...p.payload, ['target_scope', unsorted]]) };
  const cp = consumptionPoint(w, w.store, () => w.lease, { targetScope: unsorted });
  const calls = counted(cp);
  const r = (await consume(w, forged, { cp })).result;
  assert.deepEqual([r.activated, r.detail, calls.n], [false, 'E_TARGET_SCOPE_SCHEMA', 0]);
});
