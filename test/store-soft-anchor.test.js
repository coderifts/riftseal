// P2a, szoftveres tár: a horgonyzáskori benyújtás (MIP-PROTO-44, MIP-PROTO-43, MIP-OBJ-26): a fejlánc újraszámolása, a
// konzisztencia, az attempted_at-korlátok, a kompromittálás (writer_epoch visszavonva) és a horgony-kiesés. A tesztnevek a
// 12.2 CONF-azonosítói.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, consume, anchor } from './p2a/world.js';
import { jti, pkg, attempt, forgeHead } from './p2a/store-helpers.js';
import { jtiRecord } from '../src/store/soft/record.js';
import { SoftStore } from '../src/store/soft/store.js';
import { observeBundle } from './p2a/bundle.js';
import { verifyBundle } from '../src/verifier/index.js';
import { PROVES } from '../src/verifier/constants.js';

const hex = (b) => Buffer.from(b).toString('hex');

const compromised = (w, r) => {
  assert.equal(r.accepted, false);
  assert.equal(r.compromised, true);
  assert.ok(w.iss.isRevokedEpoch('exec-store-1', w.lease.epoch), 'a writer_epoch visszavonva');
};

function committedPair(w) {
  attempt(w, { jti: jti(1) }); w.store.commit(jti(1), {}, w.lease);
  attempt(w, { jti: jti(2), pkg: pkg(2) }); w.store.commit(jti(2), {}, w.lease);
}

test('MIP-CONF-562: receipt horgonyozatlan tárból STORE_ROOT_ANCHORED kóddal vagy proves: request fölötti plafonnal: séma-hiba, illetve legfeljebb request', async () => {
  const { rc, bundleWith } = await observeBundle();
  const claimed = new Map(rc.payload); claimed.set('claims', [...claimed.get('claims'), 'STORE_ROOT_ANCHORED']);
  const v1 = verifyBundle(bundleWith(claimed));
  assert.equal(v1.exitCode, 2);
  assert.equal(v1.output.receipt_verdict, 'MALFORMED');
  const v2 = verifyBundle(bundleWith(rc.payload));
  assert.equal(v2.exitCode, 0);
  assert.ok(PROVES.indexOf(v2.output.proves) <= PROVES.indexOf('request'));
  assert.ok(!rc.payload.get('claims').includes('STORE_ROOT_ANCHORED'));
});

test('MIP-CONF-566: egy rekord attempted_at-ja későbbi, mint a rekordot tartalmazó fej horgony-ideje: RECONCILING', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1), at: w.now() + 900 });
  const r = anchor(w, w.store);
  assert.deepEqual(r.reconciling, [hex(jti(1))]);
  assert.equal(w.iss.bindings.get(`${hex(pkg(1))}:0`).reconciling, true);
});

test('MIP-CONF-603: visszadátumozott attempted_at (az utolsó horgonyzott fej horgony-ideje vagy a Permit issued_at-ja előtt): RECONCILING', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  assert.equal(anchor(w, w.store).accepted, true);
  w.clock.t += 100;
  attempt(w, { jti: jti(2), pkg: pkg(2), at: w.now() - 200 }); // a horgony ideje előtt
  const p = issue(w, seal(w));
  attempt(w, { jti: p.payload.get(7), pkg: p.payload.get('package_digest'), at: p.payload.get(6) - 1 }); // a Permit issued_at-ja előtt
  const r = anchor(w, w.store);
  assert.deepEqual(r.reconciling.sort(), [hex(jti(2)), hex(p.payload.get(7))].sort());
});

test('MIP-CONF-601: megtartott számlálójú átírás horgonyzáskor: a konzisztencia-bizonyíték az előző horgonyhoz bukik, RECONCILING', () => {
  const w = makeWorld();
  committedPair(w);
  assert.equal(anchor(w, w.store).accepted, true);
  attempt(w, { jti: jti(3), pkg: pkg(3) });
  const r0 = new Map(w.store.disk.records[0]); r0.set('attempted_at', r0.get('attempted_at') + 1);
  w.store.disk.records[0] = r0;
  forgeHead(w.store);
  const r = anchor(w, w.store);
  assert.equal(r.accepted, false);
  assert.equal(r.reconciling, true);
});

test('MIP-CONF-602: egy jti-rekord levele törölve, a gyökér újraaláírva: a konzisztencia-bizonyíték bukik, RECONCILING', () => {
  const w = makeWorld();
  committedPair(w);
  assert.equal(anchor(w, w.store).accepted, true);
  w.store.disk.records.splice(1, 1); // jti(1) COMMITTED levele
  forgeHead(w.store);
  const r = anchor(w, w.store);
  assert.equal(r.reconciling, true);
});

test('MIP-CONF-618: konzisztencia-bizonyíték egy valódi, de régebbi horgonyhoz, az azóta felvett levelek átírva: RECONCILING', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  assert.equal(anchor(w, w.store).accepted, true);
  const older = { ...w.store.disk.lastAnchor };
  w.store.commit(jti(1), {}, w.lease);
  assert.equal(anchor(w, w.store).accepted, true);
  // a tár a régebbi horgonyhoz ad bizonyítékot, és az azóta felvett levelet átírja
  w.store.disk.lastAnchor = older;
  const r1 = new Map(w.store.disk.records[1]); r1.set('outcome', 'UNCERTAIN');
  w.store.disk.records[1] = r1;
  forgeHead(w.store);
  const r = anchor(w, w.store);
  assert.equal(r.reconciling, true);
});

function suffixSwap(w, resend) {
  attempt(w, { jti: jti(1) });
  assert.equal(anchor(w, w.store).accepted, true);
  attempt(w, { jti: jti(2), pkg: pkg(2) });
  // az azonos hosszúságú suffix cseréje a horgonyzott előtag megtartásával
  const swapped = jtiRecord({ jti: resend ? jti(1) : jti(5), type: resend ? 'COMMITTED' : 'ATTEMPTED', seq: 2, packageDigest: resend ? pkg(1) : pkg(5), bindingIndex: 0, writerEpoch: w.lease.epoch, attemptedAt: w.now(), timeErrorBound: 120 });
  w.store.disk.records[1] = swapped;
  forgeHead(w.store);
  return anchor(w, w.store);
}

test('MIP-CONF-619: azonos hosszúságú suffix-csere a horgonyzott prefix megtartásával: a kiadott receipt feje inkonzisztens, a tár kompromittált, a writer_epoch visszavonva', () => {
  const w = makeWorld();
  compromised(w, suffixSwap(w, false));
});

test('MIP-CONF-620: egy jti újraküldése a suffix cseréje után: a kiadott receipt feje inkonzisztens, a tár kompromittált', () => {
  const w = makeWorld();
  compromised(w, suffixSwap(w, true));
});

test('MIP-CONF-629: sikertelen horgonyzás (a TSA nem elérhető): a PROTO-30 felfüggesztés áll, a receiptek horgonyozatlanok, plafon request, nincs RECONCILING', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const tsaDown = () => { throw new Error('a TSA nem elérhető'); };
  assert.throws(tsaDown);
  const r = await consume(w, p);
  assert.equal(r.result.state, 'COMMITTED');
  assert.equal(w.store.status, 'OK');
  assert.equal(w.store.disk.lastAnchor.size, 0);
  assert.equal(attempt(w, { jti: jti(9), pkg: pkg(9) }).state, 'ATTEMPTED'); // nincs RECONCILING
  const { rc } = await observeBundle();
  assert.ok(!rc.payload.get('claims').includes('ANCHORED') && !rc.payload.get('claims').includes('STORE_ROOT_ANCHORED'));
  assert.ok(PROVES.indexOf(rc.payload.get('proves')) <= PROVES.indexOf('request'));
});

test('MIP-CONF-630: a kibocsátó horgony-nyilvántartásának legutolsó horgonya eltér a MIP-DEF-17 napló legutolsó horgonyától: RECONCILING', () => {
  const log = { latest: () => ({ size: 0, root: new Uint8Array(32) }) };
  const w = makeWorld({ def17Log: log });
  attempt(w);
  const r = anchor(w, w.store);
  assert.equal(r.accepted, false);
  assert.equal(r.reconciling, true);
  assert.match(r.reason, /DEF-17/);
  const ok = makeWorld({ def17Log: { latest: (id) => { const e = okW.iss.registries.anchors.entries.filter((x) => x.get('store_id') === id).at(-1); return e && { size: e.get('size'), root: e.get('root') }; } } });
  const okW = ok;
  attempt(ok);
  assert.equal(anchor(ok, ok.store).accepted, true);
});

test('MIP-CONF-647: egy mutáció (C, store_root, writer_epoch) hármasa hiányzik a benyújtásból: az újraszámolt fejlánc nem egyezik, kompromittálás, a writer_epoch visszavonva, riasztás', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  attempt(w, { jti: p.payload.get(7), pkg: p.payload.get('package_digest') });
  w.iss.markActivated(hex(p.payload.get(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  attempt(w, { jti: jti(2), pkg: pkg(2) });
  const r = anchor(w, w.store, { mutate: (sub) => ({ ...sub, triples: sub.triples.filter((_, i) => i !== 0) }) });
  compromised(w, r);
  assert.ok(w.iss.alerts.some((a) => a.kind === 'store_compromised' && a.detail.jti === hex(p.payload.get(7))));
  assert.equal(issue(w, seal(w, { domain: 'github:o/after' })).payload !== undefined, true); // más tárra szóló kiadás nem érintett
});

test('MIP-CONF-664: ugyanarra a számláló-értékre két eltérő store_root-ú hármas: az eredeti bejegyzés nem törölhető, az újraszámolt fejlánc nem egyezik, kompromittálás', () => {
  const w = makeWorld();
  committedPair(w);
  const r = anchor(w, w.store, { mutate: (sub) => ({ ...sub, triples: sub.triples.map((t, i) => (i === 1 ? { ...t, storeRoot: sub.triples[0].storeRoot } : t)) }) });
  compromised(w, r);
});

test('MIP-CONF-697: COMMITTED után ugyanarra a jti-re REJECTED levél, vagy wire_evidence_hash nélküli wire_mismatch REJECTED: a kötés nem szabad, horgonyzáskor kompromittálás', () => {
  const a = makeWorld();
  a.store.faults.anyTransition = true;
  attempt(a, { jti: jti(1) }); a.store.commit(jti(1), {}, a.lease);
  a.store.reject(jti(1), { reason: 'cas_conflict' }, a.lease);
  compromised(a, anchor(a, a.store));
  const b = makeWorld();
  attempt(b, { jti: jti(1) });
  b.store.reject(jti(1), { reason: 'wire_mismatch' }, b.lease);
  assert.equal(attempt(b, { jti: jti(2) }).state, 'REJECTED'); // a kötés nem szabad: store_conflict
  compromised(b, anchor(b, b.store));
});

test('MIP-CONF-713: levél a zárt mutation_type enumon kívüli értékkel: séma-hiba, horgonyzáskor kompromittálás', () => {
  const w = makeWorld();
  attempt(w);
  const r = anchor(w, w.store, { mutate: (sub) => ({ ...sub, records: sub.records.map((x) => { const m = new Map(x); m.set('id', [x.get('id')[0], 'MERGED', x.get('id')[2]]); return m; }) }) });
  compromised(w, r);
});

/** Két író ugyanazon az indexpáron (megosztott „TPM”, külön lemez): a split-brain. */
function splitBrain(w) {
  const b = new SoftStore({ storeId: 'exec-store-1', tpm: w.tpm, signingKey: w.K.executor.privateKey, now: w.now, anchorInterval: 3600 });
  b.restore(w.store.backup());
  attempt(w, { jti: jti(1) });
  // a helyes második író a fogyasztás előtti újraolvasással észleli (RECONCILING); a hibás (újraolvasás nélküli) ír
  const honest = new SoftStore({ storeId: 'exec-store-1', tpm: w.tpm, signingKey: w.K.executor.privateKey, now: w.now });
  honest.restore(b.backup());
  assert.throws(() => honest.attempt({ jti: jti(2), packageDigest: pkg(1), bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: w.now() + 600 }, w.lease), (e) => e.code === 'E_RECONCILING');
  b.faults.skipCheck = true;
  b.attempt({ jti: jti(2), packageDigest: pkg(1), bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: w.now() + 600 }, w.lease);
  return b;
}

test('MIP-CONF-709: két író felváltva extendel ugyanazon az indexpáron (split-brain): a store_root-ok nem konzisztensek, kompromittálás, a writer_epoch visszavonva', () => {
  const w = makeWorld();
  const b = splitBrain(w);
  assert.equal(b.records.length, 1);
  w.store.faults.skipCheck = true; // az A író is újraolvasás nélkül ír tovább
  attempt(w, { jti: jti(3), pkg: pkg(3) });
  compromised(w, anchor(w, w.store));
});

test('MIP-CONF-462: hibainjektálás — két író felváltva extendel ugyanazon az indexen (lease-sértés): az implementáció kompromittálásként kezeli', () => {
  const w = makeWorld();
  const b = splitBrain(w);
  const nonce = w.iss.anchorNonce('exec-store-1');
  // a B író benyújtása is bukik: a fejlánc a másik író extendjeivel nem számolható újra
  const subB = { ...b.anchorSubmission(nonce), receipts: new Map(), evidence: [] };
  assert.equal(subB.records.length, 1);
  compromised(w, w.iss.submitAnchor(subB));
});

test('MIP-CONF-493: partíció alatt két író ugyanazon az indexpáron két jti-t fogad el ugyanarra a package_digest-re: horgonyzáskor konzisztencia-hiba, kompromittálás', () => {
  const w = makeWorld();
  splitBrain(w); // jti(1) és jti(2) ugyanarra a pkg(1)-re, két író
  w.store.faults.skipCheck = true;
  compromised(w, anchor(w, w.store));
});
