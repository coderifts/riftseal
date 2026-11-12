// P2a, szoftveres Riftlock-tár (`store_backend: soft`): jti-egyszeriség, arany vektorok, mentés-visszaállítás, számláló,
// lease / epoch / replika (MIP-OBJ-26, MIP-PROTO-9, MIP-PROTO-10, MIP-PROTO-19). A tesztnevek a 12.2 CONF-azonosítói.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, consume, anchor, M } from './p2a/world.js';
import { jti, pkg, attempt, expectReconciling } from './p2a/store-helpers.js';
import { encode } from '../src/cbor.js';
import { mth } from '../src/store/soft/merkle.js';
import { validateRecord, RecordError, mutationId, seqBytes } from '../src/store/soft/record.js';
import { SoftTpm, E0, PROVISIONING_CONSTANT, extend, chainInput } from '../src/store/soft/soft-tpm.js';
import { SoftStore } from '../src/store/soft/store.js';
import { validateAdapterConfig, ConfigError } from '../src/store/soft/config.js';
import { signObject } from '../src/fixtures/bundle-build.js';
import { verifyBundle } from '../src/verifier/index.js';
import { observeBundle } from './p2a/bundle.js';

const hex = (b) => Buffer.from(b).toString('hex');

test('MIP-CONF-122: ugyanannak a jti-nek második fogyasztása: elutasítva', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  assert.equal((await consume(w, p)).result.state, 'COMMITTED');
  const n = w.store.records.length;
  assert.throws(() => attempt(w, { jti: p.payload.get(7), pkg: p.payload.get('package_digest') }), (e) => e.code === 'E_REPLAY');
  const again = await consume(w, p);
  assert.equal(again.result.idempotent, true);
  assert.equal(w.store.records.length, n);
});

test('MIP-CONF-155: két írható jti-tár ugyanarra az invariánsra: a konfiguráció elutasítva', () => {
  const s = (id, writable) => ({ id, invariant: 'jti', writable, backend: 'soft', mode: 'observe' });
  assert.throws(() => validateAdapterConfig({ adapter: 'git', stores: [s('a', true), s('b', true)] }), (e) => e instanceof ConfigError && e.code === 'E_TWO_WRITABLE_STORES');
  assert.equal(validateAdapterConfig({ adapter: 'git', stores: [s('a', true), s('mirror', false)] }), true);
  assert.throws(() => validateAdapterConfig({ adapter: 'git', stores: [{ ...s('a', true), mode: 'enforce' }] }), (e) => e.code === 'E_SOFT_STORE_MODE');
});

test('MIP-CONF-173: új Permit kérése RECONCILING alatt álló csomagra: elutasítva', async () => {
  const w = makeWorld();
  const s = seal(w, { n: 2 });
  const p0 = issue(w, s, { bindingIndex: 0 });
  attempt(w, { jti: p0.payload.get(7), pkg: s.digest });
  w.iss.markActivated(hex(p0.payload.get(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  w.store.reconcile(p0.payload.get(7), w.lease);
  assert.equal(anchor(w, w.store).accepted, true);
  const r = issue(w, s, { bindingIndex: 1 });
  assert.equal(r.rejection?.code, 'E_PRECONDITION_FAILED');
  assert.match(r.rejection.hint, /PROTO-12/);
});

test('MIP-CONF-471: ismeretlen reason (pop_failed, expired), vagy felsorolt okra írt other: séma-hiba', () => {
  const w = makeWorld();
  attempt(w);
  for (const bad of ['pop_failed', 'expired']) {
    const rec = new Map([...w.store.records[0]]);
    rec.set('id', mutationId(jti(1), 'REJECTED', 2)); rec.set('state', 'REJECTED'); rec.set('reason', bad);
    assert.throws(() => validateRecord(rec), RecordError, bad);
  }
  assert.throws(() => w.store.reject(jti(1), { reason: 'other', cause: 'cas_conflict' }, w.lease), RecordError);
  w.store.reject(jti(1), { reason: 'other', cause: 'operator_abort' }, w.lease);
  assert.equal(w.store.lastStateOf(jti(1)), 'REJECTED');
});

const g564 = () => [
  M([['id', ['jti-a', 'ATTEMPTED', seqBytes(1)]], ['state', 'ATTEMPTED']]),
  M([['id', ['jti-b', 'REJECTED', seqBytes(2)]], ['state', 'REJECTED'], ['reason', 'cas_conflict']]),
  M([['id', [null, 'CANARY_IMPORT', seqBytes(3)]], ['state', 'COMMITTED'], ['list_hash', new Uint8Array(32).fill(0xab)]]),
].map(encode);

test('MIP-CONF-564: arany store_root-vektor (három levél, a sorszám szerinti hozzáfűzés): a gyökér 66f17410…', () => {
  assert.equal(hex(mth(g564())), '66f174108031a9ab5e5ef880946f2118aff8daefe2b18eca2df8817afea1d8ad');
  assert.notEqual(hex(mth([...g564()].reverse())), '66f174108031a9ab5e5ef880946f2118aff8daefe2b18eca2df8817afea1d8ad');
});

test('MIP-CONF-615: arany store_root-vektor, négy levél: a sorszám szerinti sorrend gyökere e0a1ab74…, a kulcs szerinti (2, 4, 1, 3) 5bf68a5a… conformance-hiba', () => {
  const L = [
    M([['id', ['jti-d', 'ATTEMPTED', seqBytes(1)]], ['state', 'ATTEMPTED']]),
    M([['id', ['jti-a', 'ATTEMPTED', seqBytes(2)]], ['state', 'ATTEMPTED']]),
    M([['id', ['jti-d', 'COMMITTED', seqBytes(3)]], ['state', 'COMMITTED']]),
    M([['id', ['jti-c', 'REJECTED', seqBytes(4)]], ['state', 'REJECTED'], ['reason', 'cas_conflict']]),
  ].map(encode);
  assert.equal(hex(mth(L)), 'e0a1ab744c7e43d7d947085a336fc49649ceaddee038fa65f4377ce03902c1bb');
  assert.equal(hex(mth([L[1], L[3], L[0], L[2]])), '5bf68a5a24253376733e539fa96b052f701153be839254381e68304c4f45d6fa');
});

test('MIP-CONF-662: arany fejlánc-vektor: P, E_0 és a három mutáció E_k-ja; ettől eltérő E_3 conformance-hiba', () => {
  assert.equal(hex(PROVISIONING_CONSTANT), '43bc71c8966227e0acd19d4e5d38a5c6292f664ac7d175595ab5f6fec04d678a');
  assert.equal(hex(E0), '373fcd8bb048606f51b3b974b451bff2199f9f301beae9f5788ae54f1691d9a5');
  const L = g564();
  let e = E0;
  const out = [];
  for (let k = 1; k <= 3; k++) { e = extend(e, chainInput(mth(L.slice(0, k)), 1)); out.push(hex(e)); }
  assert.deepEqual(out, ['6ca397fa53bea5d1b6cd473a5f4e7be847f3046a62cf3593085f79d6175c475c', 'f6137bd98e1412cb9ae8ea092d923c91149ff74aa3f72cf38b18dc8cb7aa8960', 'fb6d16f08d3b34d442dbd8cd1e6b5386e70533b50725d0ceedf9305b67805e90']);
  // a szoftveres „TPM” provisioning utáni értéke E_0
  const t = new SoftTpm(new Uint8Array(32).fill(3)); t.provision();
  assert.equal(hex(t.read().chain), hex(E0));
});

test('MIP-CONF-655: két jti ugyanarra a kötésre, párhuzamos aktiválás azonos tárban: egy hatás, a második REJECTED store_conflict, a célra nem ír', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p1 = issue(w, s);
  w.clock.t = p1.payload.get(4) + 400; // a Permit lejárt: a kibocsátó új Permitet ad ugyanarra a kötésre
  const p2 = issue(w, s);
  let effects = 0;
  const effect = async () => { effects += 1; return { outcome: 'REQUEST_DISPATCHED' }; };
  attempt(w, { jti: p1.payload.get(7), pkg: s.digest }); // az első jti ATTEMPTED (függő hatás)
  const r2 = await consume(w, p2, { effect });
  assert.equal(r2.result.state, 'REJECTED');
  assert.equal(r2.result.reason, 'store_conflict');
  assert.equal(effects, 0);
  assert.equal(w.store.recordOf(p2.payload.get(7)).get('reason'), 'store_conflict');
});

test('MIP-CONF-673: a tartó jti-nek nincs rekordja, vagy REJECTED levele ellenőrzött bizonyítékot hordoz: az új jti ATTEMPTED-je foglal, nincs store_conflict', () => {
  const w = makeWorld();
  w.store.disk.bindings[`${hex(pkg(2))}:0`] = { holder: hex(jti(9)), heldUntil: w.now() + 9999, targetKind: 'provider', evidenceVerified: false, released: false };
  assert.equal(attempt(w, { jti: jti(3), pkg: pkg(2) }).state, 'ATTEMPTED');
  attempt(w, { jti: jti(4), pkg: pkg(5), kind: 'provider' });
  w.clock.t += 60;
  const st = signObject(w.K.def18, 'server-statement', M([[1, 'def18-test'], [6, w.now()], ['package_digest', pkg(5)], ['binding_index', 0], ['transition_observed', false]]));
  w.store.reject(jti(4), { reason: 'wire_mismatch', evidence: st }, w.lease);
  assert.equal(attempt(w, { jti: jti(6), pkg: pkg(5) }).state, 'ATTEMPTED');
});

// ---- mentés-visszaállítás és számláló ----

test('MIP-CONF-160: régi backupból visszaállított tár a visszaállítás előtti jti-t kapja: elutasítva', () => {
  const w = makeWorld();
  const backup = w.store.backup();
  attempt(w, { jti: jti(1) });
  w.store.commit(jti(1), {}, w.lease);
  w.store.restore(backup);
  expectReconciling(assert, () => attempt(w, { jti: jti(1) }));
  assert.equal(w.store.status, 'RECONCILING');
});

test('MIP-CONF-394: a tár, a fej és a tárral együtt mentett számlálóérték együtt visszaállítva: a független monoton számlálóval ütközik, elutasítva', () => {
  const w = makeWorld();
  const backup = w.store.backup(); // a lastSeenCounter és a fejek is a mentésben
  attempt(w, { jti: jti(1) });
  w.store.restore(backup);
  assert.equal(w.store.disk.lastSeenCounter < w.tpm.read().counter, true);
  expectReconciling(assert, () => w.store.check(w.lease));
});

test('MIP-CONF-448: új hoszt friss számlálóval (eltérő counter_id): RECONCILING, fogyasztás nincs', () => {
  const w = makeWorld();
  const fresh = new SoftTpm(new Uint8Array(32).fill(0x77)); fresh.provision();
  w.store.tpm = fresh;
  expectReconciling(assert, () => attempt(w));
  assert.equal(w.store.records.length, 0);
});

test('MIP-CONF-449: az utolsó számlálóléptetés utáni mentés visszaállítva: a számlálóval ütközik, elutasítva', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  const backup = w.store.backup();
  w.store.commit(jti(1), {}, w.lease);
  w.store.restore(backup);
  expectReconciling(assert, () => attempt(w, { jti: jti(2), pkg: pkg(2) }));
});

test('MIP-CONF-450: hibainjektálás — a számláló a futás alatt lép (nem csak indításkor): minden fogyasztás előtti újraolvasás észleli', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  w.tpm.increment(); // egy másik író a futás alatt léptet
  expectReconciling(assert, () => attempt(w, { jti: jti(2), pkg: pkg(2) }));
});

test('MIP-CONF-497: azonos counter_id mellett a számláló több mint eggyel előrébb, a fej counter_value-ja nagyobb a számlálónál, vagy a számláló kisebb az utoljára látottnál: RECONCILING', () => {
  const a = makeWorld(); a.tpm.increment(); a.tpm.increment();
  expectReconciling(assert, () => a.store.check(a.lease));
  const b = makeWorld(); attempt(b);
  b.store.tpm = Object.assign(Object.create(Object.getPrototypeOf(b.tpm)), b.tpm, { counter: b.tpm.counter - 1 });
  expectReconciling(assert, () => b.store.check(b.lease));
  const c = makeWorld(); attempt(c);
  c.store.disk.lastSeenCounter += 5;
  expectReconciling(assert, () => c.store.check(c.lease));
});

test('MIP-CONF-499: egy COMMITTED sor törölve a tárból: a tárból újraszámolt gyökér eltér a fej store_root-jától, RECONCILING', () => {
  const w = makeWorld();
  attempt(w); w.store.commit(jti(1), {}, w.lease);
  w.store.disk.records.splice(1, 1);
  expectReconciling(assert, () => w.store.check(w.lease));
});

test('MIP-CONF-523: a tár korábbi pillanatképre visszaállítva (a fej régebbi, in_flight áll, a fejlánc nem magyarázható): RECONCILING, automatikus feloldás nincs', () => {
  const w = makeWorld();
  assert.throws(() => attempt(w, { jti: jti(1), crashAt: 'after-record' }), (e) => e.name === 'CrashError');
  const snap = w.store.backup();
  w.store.recover(w.lease);
  attempt(w, { jti: jti(2), pkg: pkg(2) });
  w.store.restore(snap);
  expectReconciling(assert, () => w.store.recover(w.lease));
});

test('MIP-CONF-524: a fej eggyel lemaradva a számlálótól, in_flight nélkül: RECONCILING', () => {
  const w = makeWorld();
  attempt(w);
  w.tpm.increment();
  expectReconciling(assert, () => w.store.check(w.lease));
});

test('MIP-CONF-526: egy ATTEMPTED, REJECTED vagy RECONCILING sor törölve (állapotonként egy eset): RECONCILING', () => {
  for (const state of ['ATTEMPTED', 'REJECTED', 'RECONCILING']) {
    const w = makeWorld();
    attempt(w, { jti: jti(1) });
    if (state === 'REJECTED') w.store.reject(jti(1), { reason: 'cas_conflict' }, w.lease);
    if (state === 'RECONCILING') w.store.reconcile(jti(1), w.lease);
    const i = w.store.records.findIndex((r) => r.get('state') === state);
    w.store.disk.records.splice(i, 1);
    expectReconciling(assert, () => w.store.check(w.lease));
  }
});

// ---- lease, epoch, replika ----

test('MIP-CONF-397: hálózati partíció a replikák között: csak az egyetlen író oldal fogyaszthat, a másik elutasít', () => {
  const w = makeWorld();
  const replica = new SoftStore({ storeId: 'exec-store-1', tpm: w.tpm, signingKey: w.K.executor.privateKey, now: w.now, role: 'replica' });
  replica.restore(w.store.backup());
  assert.throws(() => replica.attempt({ jti: jti(1), packageDigest: pkg(1), bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 1, heldUntil: w.now() + 60 }, w.lease), (e) => e.code === 'E_REPLICA');
  assert.equal(attempt(w).state, 'ATTEMPTED');
});

test('MIP-CONF-460: a régi író a partíció után ír: elutasítva (régi writer_epoch)', () => {
  const w = makeWorld({ leaseSeconds: 60 });
  const old = w.lease;
  w.clock.t += 61;
  const fresh = w.controller.acquire('exec-store-1', 'writer-2', { store: w.store });
  assert.ok(fresh.epoch > old.epoch);
  assert.throws(() => attempt(w, { lease: { ...old, expiresAt: w.now() + 999 } }), (e) => e.code === 'E_STALE_EPOCH');
  assert.equal(attempt(w, { lease: fresh }).state, 'ATTEMPTED');
});

test('MIP-CONF-461: írás egy replikán: elutasítva', () => {
  const w = makeWorld();
  const replica = new SoftStore({ storeId: 'exec-store-1', tpm: w.tpm, signingKey: w.K.executor.privateKey, now: w.now, role: 'replica' });
  replica.restore(w.store.backup());
  assert.throws(() => replica.importCanary(new Uint8Array(32), w.lease), (e) => e.code === 'E_REPLICA');
});

test('MIP-CONF-495: partíció alatt a régi író lejárt lease-szel ugyanazt a jti-t fogyasztaná, amelyet az új író már fogyasztott: elutasítva, kettős fogyasztás nincs', () => {
  const w = makeWorld({ leaseSeconds: 60 });
  const old = w.lease;
  w.clock.t += 61;
  const fresh = w.controller.acquire('exec-store-1', 'writer-2', { store: w.store });
  attempt(w, { jti: jti(1), lease: fresh });
  assert.throws(() => attempt(w, { jti: jti(1), lease: old }), (e) => ['E_LEASE_EXPIRED', 'E_STALE_EPOCH'].includes(e.code));
  assert.equal(w.store.records.filter((r) => hex(r.get('jti')) === hex(jti(1))).length, 1);
});

test('MIP-CONF-528: az író még érvényes lease-szel ellenőriz, az írás a lejárat után érkezik, a tár epochja már nagyobb: a tár elutasítja', () => {
  const w = makeWorld({ leaseSeconds: 60 });
  const lease = w.lease;
  assert.ok(w.now() < lease.expiresAt); // az író ellenőrzése
  w.clock.t = lease.expiresAt + 1;
  w.controller.acquire('exec-store-1', 'writer-2', { store: w.store });
  assert.throws(() => attempt(w, { lease }), (e) => ['E_STALE_EPOCH', 'E_LEASE_EXPIRED'].includes(e.code));
});

test('MIP-CONF-529: lejárt lease-szel írt, máshol nem szereplő friss jti: elutasítva', () => {
  const w = makeWorld({ leaseSeconds: 60 });
  w.clock.t = w.lease.expiresAt;
  assert.throws(() => attempt(w, { jti: jti(42) }), (e) => e.code === 'E_LEASE_EXPIRED');
  assert.equal(w.store.records.length, 0);
});

test('MIP-CONF-633: aktiválás egy tárból, amelynek writer_epoch-ja a kibocsátó aláírt listáján visszavont: elutasítva, a jti nem fogy, a vezérlő a lease-t nem újítja', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  w.iss.revokeWriterEpoch('exec-store-1', w.lease.epoch);
  w.controller.revoke('exec-store-1', w.lease.epoch);
  const r = await consume(w, p);
  assert.equal(r.result.activated, false);
  assert.equal(w.store.records.length, 0);
  assert.throws(() => w.controller.acquire('exec-store-1', 'writer-exec-store-1', { store: w.store }), (e) => e.code === 'E_REATTESTATION_REQUIRED');
});

test('MIP-CONF-634: a visszavonás után a vezérlő új writer_epoch-ot ad a tulajdonos aláírt újraattesztálása nélkül: az új epochú írás és aktiválás elutasítva', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const old = w.lease.epoch;
  w.iss.revokeWriterEpoch('exec-store-1', old);
  w.store.revokeEpoch(old);
  // hibás vezérlő: új epochot ad újraattesztálás nélkül
  assert.throws(() => w.store.setEpoch(old + 1), (e) => e.code === 'E_REATTESTATION_REQUIRED');
  assert.throws(() => w.iss.allowEpoch('exec-store-1', old + 1), (e) => e.code === 'E_REATTESTATION');
  const forged = { ...w.lease, epoch: old + 1 };
  assert.throws(() => attempt(w, { lease: forged }), (e) => ['E_EPOCH_REVOKED', 'E_STALE_EPOCH'].includes(e.code));
  w.lease = forged;
  const r = await consume(w, p);
  assert.equal(r.result.activated, false);
  // újraattesztálással az új epoch elfogadható
  w.iss.allowEpoch('exec-store-1', old + 1, { reattestation: w.reatt });
  w.store.setEpoch(old + 1, { reattestation: w.reatt });
});

// ---- receipt, attesztáció ----

test('MIP-CONF-657: a receipt az újradefiniált (vagy TPM2_Clear utáni) tár és a régi folytonosságát állítja, vagy az enum ilyen kódot tartalmaz: séma-hiba', async () => {
  const { CLAIMS } = await import('../src/verifier/constants.js');
  assert.ok(!CLAIMS.some((c) => /CONTINU|SAME_STORE|STORE_CONTINUITY/.test(c)));
  const { rc, bundleWith } = await observeBundle();
  const payload = new Map(rc.payload); payload.set('claims', [...payload.get('claims'), 'STORE_CONTINUITY']);
  const v = verifyBundle(bundleWith(payload));
  assert.equal(v.exitCode, 2);
  assert.equal(v.output.receipt_verdict, 'MALFORMED');
});

test('MIP-CONF-661: a fej a végrehajtói szoftverkulccsal aláírt, TPM2_NV_Certify nélkül: attesztáló tárnál nem fogadható', () => {
  const w = makeWorld();
  w.iss.stores.get('exec-store-1').attesting = true; // a tár TPM-mel regisztrált
  attempt(w);
  const r = anchor(w, w.store);
  assert.equal(r.accepted, false);
  assert.match(r.reason, /TPM2_NV_Certify/);
});

test('MIP-CONF-791: a post-receive kimenete hiányzott (RECONCILING); a ref visszaolvasása frissült refet mutat: a tár írójának feloldó mutációja COMMITTED-levelet ír', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  w.store.reconcile(jti(1), w.lease);
  assert.throws(() => w.store.resolveReconciling(jti(1), { committed: true }, w.lease), (e) => e.code === 'E_HUMAN_REQUIRED');
  w.store.resolveReconciling(jti(1), { humanResolution: true, committed: true }, w.lease);
  assert.deepEqual(w.store.records.map((r) => r.get('state')), ['ATTEMPTED', 'RECONCILING', 'COMMITTED']);
  assert.equal(w.store.recordOf(jti(1)).get('outcome'), 'TRANSITION_OBSERVED');
});
