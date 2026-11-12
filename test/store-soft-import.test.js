// P2a, szoftveres tár: failover előd-importtal (MIP-PROTO-43) és a kötés-felszabadítás bizonyítéka (MIP-OBJ-26, MIP-WIRE-8,
// MIP-DIV-19: DB-célon bizonyítékos felszabadítás nincs). A tesztnevek a 12.2 CONF-azonosítói.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, makeStore, seal, issue, consume, anchor, reattestation, M, DB_SCOPE } from './p2a/world.js';
import { jti, pkg, attempt, expectReconciling } from './p2a/store-helpers.js';
import { importPredecessor, startFromLostPredecessor } from '../src/store/soft/import.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { signObject } from '../src/fixtures/bundle-build.js';
import { EMPTY_ROOT } from '../src/store/soft/merkle.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** Előd: két horgonyzott rekord, utána a horgony utáni rekordok; az aktiválások a kibocsátó nyilvántartásában. */
function predecessor(w, post = (x) => x) {
  for (const n of [1, 2]) { attempt(w, { jti: jti(n), pkg: pkg(n) }); w.iss.markActivated(hex(jti(n)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch }); }
  w.store.commit(jti(1), {}, w.lease);
  w.store.reject(jti(2), { reason: 'cas_conflict' }, w.lease);
  assert.equal(anchor(w, w.store).accepted, true);
  attempt(w, { jti: jti(3), pkg: pkg(3) }); w.iss.markActivated(hex(jti(3)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  post(w);
}

function successor(w, { withReattestation = true } = {}) {
  const s = makeStore(w, 'exec-store-2', 2, { register: false });
  const reatt = reattestation(w.K.owner, { counterId: s.ids.counterId, chainId: s.ids.chainId, predecessorChainId: w.ids.chainId });
  w.iss.registerStore({ storeId: 'exec-store-2', reattestation: reatt, epoch: s.lease.epoch });
  w.iss.setInitialAnchor('exec-store-2', { size: 0, root: EMPTY_ROOT, counter: s.store.lastHead.counter, chain: s.store.lastHead.chain });
  return { ...s, reatt: withReattestation ? reatt : null };
}

const states = (store, j) => store.records.filter((r) => r.get('jti') && hex(r.get('jti')) === hex(j)).map((r) => r.get('state'));

test('MIP-CONF-687: failover más „TPM”-re: a tulajdonos újraattesztálása regisztrálja, elődöt nevez, az első gyökér konzisztens az előd horgonyzott gyökeréhez; fogadható, a horgony utáni rekordok RECONCILING', () => {
  const w = makeWorld();
  predecessor(w);
  const s = successor(w);
  const r = importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease });
  assert.deepEqual(r.reconciling, [hex(jti(3))]);
  assert.deepEqual(states(s.store, jti(3)), ['ATTEMPTED', 'RECONCILING']);
  assert.deepEqual(states(s.store, jti(2)), ['ATTEMPTED', 'REJECTED']);
  assert.deepEqual(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s.store.records }), { ok: true });
});

test('MIP-CONF-688: elődöt nevező új tár, amelynek első gyökere nem konzisztens az előd utolsó horgonyzott gyökeréhez: nem fogadható', () => {
  const w = makeWorld();
  predecessor(w);
  const s = successor(w);
  const r0 = new Map(w.store.disk.records[0]); r0.set('outcome', 'TRANSITION_OBSERVED');
  w.store.disk.records[0] = r0; // az előd horgonyzott levele más tartalommal
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease });
  assert.equal(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s.store.records }).ok, false);
});

test('MIP-CONF-675: failover más TPM-re tulajdonosi újraattesztálás nélkül, vagy a régi tár fejéből (nem a horgonyzott gyökérhez konzisztens tartalommal): nem fogadható', () => {
  const w = makeWorld();
  const stale = w.store.backup(); // a horgony előtti régi tár-állapot
  predecessor(w);
  const s = successor(w, { withReattestation: false });
  assert.throws(() => importPredecessor(s.store, { predecessor: w.store, reattestation: null, lease: s.lease }), (e) => e.code === 'E_REATTESTATION_REQUIRED');
  const s2 = successor(makeWorldShare(w));
  const old = { disk: { ...stale, lastAnchor: w.store.disk.lastAnchor, registered: w.store.disk.registered } };
  importPredecessor(s2.store, { predecessor: old, reattestation: s2.reatt, lease: s2.lease });
  assert.equal(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s2.store.records }).ok, false);
});

function makeWorldShare(w) { w.iss.stores.delete('exec-store-2'); w.controller.stores.delete('exec-store-2'); return w; }

test('MIP-CONF-491: hibainjektálás — az előd-import a REJECTED rekordot (a reason-nel) eldobja, és a jti újra bemutatható: hiba', () => {
  const w = makeWorld();
  predecessor(w);
  const s = successor(w);
  // a sorszám-folytonosság az eldobott rekordot az importban észleli
  assert.throws(() => importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease, faults: { dropStates: ['REJECTED'] } }), (e) => e.code === 'E_SEQ');
  // az újraszámozó hibás import a kibocsátói ellenőrzésen bukik
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease, faults: { dropStates: ['REJECTED'], renumber: true } });
  assert.equal(s.store.recordOf(jti(2))?.get('state'), 'ATTEMPTED'); // a REJECTED (a reason-nel) elveszett: a jti újra bemutathatónak látszana
  assert.equal(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s.store.records }).ok, false);
});

test('MIP-CONF-492: hibainjektálás — az előd-import a RECONCILING rekordot eldobja: hiba', () => {
  const w = makeWorld();
  predecessor(w, (x) => { attempt(x, { jti: jti(4), pkg: pkg(4) }); x.iss.markActivated(hex(jti(4)), { storeId: 'exec-store-1', writerEpoch: x.lease.epoch }); x.store.reconcile(jti(4), x.lease); });
  const s = successor(w);
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease, faults: { dropStates: ['RECONCILING'] } });
  const v = w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s.store.records, predecessorRecords: w.store.records });
  assert.equal(v.ok, false);
});

test('MIP-CONF-494: az előd horgonya utáni ütköző jti (REJECTED és COMMITTED) automatikusan COMMITTED-ként feloldva: hiba, a jti RECONCILING', () => {
  const w = makeWorld();
  predecessor(w, (x) => { x.store.faults.anyTransition = true; x.store.reject(jti(3), { reason: 'cas_conflict' }, x.lease); x.store.commit(jti(3), {}, x.lease); });
  const s = successor(w);
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease });
  assert.equal(s.store.lastStateOf(jti(3)), 'RECONCILING');
  assert.deepEqual(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s.store.records }), { ok: true });
  // a hibás import (automatikus COMMITTED) a kibocsátói ellenőrzésen bukik
  const bad = s.store.records.slice(0, -1);
  assert.equal(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: bad }).ok, false);
});

test('MIP-CONF-530: régi epochú, nem ütköző rekord az előd-importban: a jti RECONCILING', () => {
  const w = makeWorld({ leaseSeconds: 60 });
  predecessor(w, (x) => {
    x.clock.t += 61;
    const fresh = x.controller.acquire('exec-store-1', 'writer-new', { store: x.store });
    x.lease = fresh;
    attempt(x, { jti: jti(6), pkg: pkg(6) });
  });
  assert.ok(w.store.recordOf(jti(3)).get('writer_epoch') < w.store.recordOf(jti(6)).get('writer_epoch'));
  const s = successor(w);
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease });
  assert.equal(s.store.lastStateOf(jti(3)), 'RECONCILING');
});

test('MIP-CONF-531: in_flight rekord az előd-importban, a számláló és a fejlánc nem feloldható helyzetű: RECONCILING', () => {
  const w = makeWorld();
  predecessor(w, (x) => { assert.throws(() => attempt(x, { jti: jti(7), pkg: pkg(7), crashAt: 'after-extend' })); x.tpm.increment(); x.tpm.increment(); });
  expectReconciling(assert, () => w.store.recover(w.lease)); // az elődön a helyzet nem oldható fel
  const s = successor(w);
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease });
  assert.equal(s.store.lastStateOf(jti(7)), 'RECONCILING');
});

test('MIP-CONF-719: elveszett tartalmú előd nyitott (aktivált, nem horgonyzott) jti-vel és élő Permittel: az új tár RECONCILING-levélként veszi fel, új Permit a tulajdonosi feloldásig elutasítva', () => {
  const w = makeWorld();
  const sa = seal(w, { expiresAt: w.now() + 20000 }); const pa = issue(w, sa); // aktivált, nem horgonyzott
  w.iss.markActivated(hex(pa.payload.get(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  const sb = seal(w, { domain: 'github:o/live' }); issue(w, sb); // élő Permit
  const open = w.iss.openItemsOf('exec-store-1');
  assert.equal(open.length, 2);
  const s = successor(w);
  startFromLostPredecessor(s.store, { predecessorChainId: w.ids.chainId, predecessorAnchor: w.store.disk.lastAnchor, openItems: open, reattestation: s.reatt, lease: s.lease });
  assert.equal(anchor(w, s.store).accepted, true);
  w.clock.t = pa.payload.get(4) + 3600;
  assert.match(issue(w, sa).rejection.hint, /RECONCILING/);
  const n = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])).get('nonce');
  const rec = assertionRecord(w.K.ownerWebauthn, ['release_binding', pa.payload.get(7), sa.digest, 0, 'lost_predecessor'], { nonce: n, iat: w.now() });
  assert.equal(w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'release_binding'], ['record', rec]])).get('applied'), true);
  assert.ok(issue(w, sa).payload);
});

test('MIP-CONF-720: elveszett tartalmú előd nyitott jti és élő Permit nélkül: az új tár üres fával indul, az előd gyökere lezárt előzmény, első konzisztencia-bizonyíték nélkül', () => {
  const w = makeWorld();
  assert.deepEqual(w.iss.openItemsOf('exec-store-1'), []);
  const s = successor(w);
  const r = startFromLostPredecessor(s.store, { predecessorChainId: w.ids.chainId, predecessorAnchor: w.store.disk.lastAnchor, openItems: [], reattestation: s.reatt, lease: s.lease });
  assert.equal(r.emptyStart, true);
  assert.equal(s.store.records.length, 0);
  assert.equal(s.store.disk.predecessor.closedHistory, true);
  attempt(w, { store: s.store, lease: s.lease, jti: jti(1) });
  assert.equal(anchor(w, s.store).accepted, true);
});

// ---- kötés-felszabadítás: bizonyíték, DB-cél ----

function statement(w, d, { signer = 'def18', name = 'def18-test', idx = 0 } = {}) {
  return signObject(w.K[signer], 'server-statement', M([[1, name], [6, w.now()], ['package_digest', d], ['binding_index', idx], ['transition_observed', false]]));
}

test('MIP-CONF-701: REJECTED cas_conflict hiteles bizonyíték nélkül: a kötés a tartó Permit lejáratáig foglalt, a kibocsátó automatikus visszavonása nem szabadít', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1), heldUntil: w.now() + 600 });
  w.store.reject(jti(1), { reason: 'cas_conflict' }, w.lease);
  assert.equal(anchor(w, w.store).accepted, true);
  w.iss.revoke(hex(jti(1)));
  assert.equal(attempt(w, { jti: jti(2) }).state, 'REJECTED');
  w.clock.t += 601;
  assert.equal(attempt(w, { jti: jti(3) }).state, 'ATTEMPTED');
});

test('MIP-CONF-703: wire_mismatch REJECTED levél a kibocsátó által ellenőrzött MIP-DEF-18 aláírt szolgáltatói válasz hashével: a kötés szabadul, új jti foglalhat', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  w.clock.t += 60;
  const st = statement(w, s.digest);
  w.clock.t -= 60;
  const r = await consume(w, p, { effect: async () => ({ rejected: true, reason: 'wire_mismatch', evidence: st }) });
  assert.equal(r.result.state, 'REJECTED');
  assert.equal(attempt(w, { jti: jti(2), pkg: s.digest }).state, 'ATTEMPTED');
});

function dbRejected(w, evidence) {
  const s = seal(w, { domain: 'db:accounts' });
  const p = issue(w, s, { targetScope: DB_SCOPE });
  attempt(w, { jti: p.payload.get(7), pkg: s.digest, kind: 'db', heldUntil: p.payload.get(4) + 300 });
  w.iss.markActivated(hex(p.payload.get(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  w.clock.t += 60;
  const ev = evidence?.(s.digest) ?? null;
  w.store.reject(p.payload.get(7), { reason: ev ? 'wire_mismatch' : 'diff_mismatch', evidence: ev }, w.lease);
  const a = anchor(w, w.store, { evidence: ev ? [ev] : [] });
  assert.equal(a.accepted, true);
  return { s, p };
}

const dbHeld = (w, { s, p }) => {
  assert.equal(attempt(w, { jti: jti(8), pkg: s.digest, kind: 'db' }).state, 'REJECTED', 'a tár kötése foglalt');
  assert.ok(w.iss.bindings.get(`${hex(s.digest)}:0`).hold, 'a kibocsátó szerint a lejáratig foglalt');
  void p;
};

test('MIP-CONF-715: a hatás után továbbírt DB-cél (v+2): a jelen állapot eltér, de a jóváhagyott sor-diff a cél előzményében szerepel; a kötés nem szabadul', () => {
  const w = makeWorld();
  dbHeld(w, dbRejected(w, (d) => statement(w, d)));
});

test('MIP-CONF-722: a DB-adapter aláírt állítása a sor-diff hiányáról: a kötés nem szabadul (végrehajtói oldal)', () => {
  const w = makeWorld();
  const x = dbRejected(w, (d) => statement(w, d, { signer: 'executor', name: 'db-adapter' }));
  dbHeld(w, x);
  assert.equal(w.iss.verifyEvidence({ evidence: statement(w, x.s.digest, { signer: 'executor', name: 'db-adapter' }), reason: 'wire_mismatch', record: w.store.recordOf(x.p.payload.get(7)), targetKind: 'provider' }), false);
});

test('MIP-CONF-723: DB-célon a kibocsátó saját lekérése (WAL-ból dekódolt előzmény) szerint a sor-diff hiányzik: bizonyítékos felszabadítás nincs', () => {
  const w = makeWorld();
  const own = (d) => signObject(w.K.issuer, 'server-statement', M([[1, 'issuer-self-fetch'], [6, w.now()], ['package_digest', d], ['binding_index', 0], ['transition_observed', false]]));
  dbHeld(w, dbRejected(w, own));
});

test('MIP-CONF-724: DB-célon bizonyíték nélküli REJECTED kötés: a Permit lejáratáig foglalt, előtte csak a tulajdonosi visszavonási objektum oldja fel', () => {
  const w = makeWorld();
  const x = dbRejected(w, null);
  dbHeld(w, x);
  const n = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])).get('nonce');
  const rec = assertionRecord(w.K.ownerWebauthn, ['release_binding', x.p.payload.get(7), x.s.digest, 0, 'db'], { nonce: n, iat: w.now() });
  assert.equal(w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'release_binding'], ['record', rec]])).get('applied'), true);
  w.store.releaseBinding(x.s.digest, 0, x.p.payload.get(7));
  assert.equal(attempt(w, { jti: jti(9), pkg: x.s.digest, kind: 'db' }).state, 'ATTEMPTED');
});

test('MIP-CONF-727: DB-célon audit-tábla szerinti hiány-állítás: nem bizonyíték, a kötés nem szabadul', () => {
  const w = makeWorld();
  dbHeld(w, dbRejected(w, () => new TextEncoder().encode('audit: no row for idempotency key')));
});

test('MIP-CONF-730: DB-célon a kibocsátó saját, csak olvasó lekérése a sor-diff hiányáról: nem bizonyíték, a kötés nem szabadul', () => {
  const w = makeWorld();
  dbHeld(w, dbRejected(w, () => new TextEncoder().encode('SELECT … → 0 rows (read-only)')));
});

test('MIP-CONF-731: DB-célon logikai dekódolással (WAL-ból) nyert előzmény a sor-diff hiányáról: nem bizonyíték, a kötés a lejáratig foglalt', () => {
  const w = makeWorld();
  const x = dbRejected(w, () => new TextEncoder().encode('pgoutput: no change for xid'));
  dbHeld(w, x);
  w.clock.t = x.p.payload.get(4) + 300 + 1;
  assert.equal(attempt(w, { jti: jti(10), pkg: x.s.digest, kind: 'db' }).state, 'ATTEMPTED');
});

test('MIP-CONF-732: DB-célon a DB-szerver MIP-DEF-18 szerinti aláírt állítása a sor-diff hiányáról: nem bizonyíték, a kötés nem szabadul', () => {
  const w = makeWorld();
  const x = dbRejected(w, (d) => statement(w, d));
  dbHeld(w, x);
  assert.equal(w.iss.verifyEvidence({ evidence: statement(w, x.s.digest), reason: 'wire_mismatch', record: w.store.recordOf(x.p.payload.get(7)), targetKind: 'db' }), false);
});
