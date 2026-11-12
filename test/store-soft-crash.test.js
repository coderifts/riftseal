// P2a, szoftveres tár: a mutációs sorrend (1)–(5) összeomlásai és a feloldás (MIP-PROTO-19 (a)–(d), MIP-PROTO-44 (i)–(v)).
// Az összeomlás a tár `crashAt` hibainjektáló pontján (src/store/soft/store.js CRASH_POINTS). A tesztnevek a 12.2
// CONF-azonosítói.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, consume, anchor } from './p2a/world.js';
import { jti, pkg, attempt, expectReconciling } from './p2a/store-helpers.js';
import { mutationId } from '../src/store/soft/record.js';
import { jtiRecord } from '../src/store/soft/record.js';

const crash = (fn, point) => assert.throws(fn, (e) => e.name === 'CrashError' && e.point === point);

test('MIP-CONF-498: összeomlás a TPM2_NV_Extend (2) és a TPM2_NV_Increment (3) között: a léptetés pótlása, majd a fej és az in_flight törlése feloldja, a fogyasztás folytatódik', () => {
  const w = makeWorld();
  const c0 = w.tpm.read().counter;
  crash(() => attempt(w, { crashAt: 'after-extend' }), 'after-extend');
  assert.equal(w.tpm.read().counter, c0);
  assert.deepEqual(w.store.recover(w.lease), { resolved: 'a' });
  assert.equal(w.tpm.read().counter, c0 + 1);
  assert.equal(w.store.disk.inFlight, null);
  assert.equal(attempt(w, { jti: jti(2), pkg: pkg(2) }).state, 'ATTEMPTED');
});

test('MIP-CONF-563: összeomlás a TPM2_NV_Increment (3) után: a fej-attesztáció hiányzik (b), vagy megvan, de az in_flight áll (d); a pótlás feloldja', () => {
  const b = makeWorld();
  crash(() => attempt(b, { crashAt: 'after-increment' }), 'after-increment');
  assert.deepEqual(b.store.recover(b.lease), { resolved: 'b' });
  assert.equal(b.store.lastHead.counter, b.tpm.read().counter);
  const d = makeWorld();
  crash(() => attempt(d, { crashAt: 'after-head' }), 'after-head');
  assert.notEqual(d.store.disk.inFlight, null);
  assert.deepEqual(d.store.recover(d.lease), { resolved: 'd' });
  assert.equal(d.store.disk.inFlight, null);
  assert.deepEqual(d.store.check(d.lease), { resolved: null });
});

test('MIP-CONF-663: összeomlás az (1) után, a TPM2_NV_Extend (2) előtt, ATTEMPTED mutációnál: a TPM-en nincs teendő, hatás nem ment ki, a mutáció a (2) lépéstől folytatódik', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const before = w.tpm.read();
  let effects = 0;
  await assert.rejects(consume(w, p, { crashAt: 'after-record', effect: async () => { effects += 1; return { outcome: 'REQUEST_DISPATCHED' }; } }), (e) => e.name === 'CrashError');
  assert.equal(effects, 0);
  assert.deepEqual(w.tpm.read().chain, before.chain);
  assert.equal(w.tpm.read().counter, before.counter);
  assert.deepEqual(w.store.recover(w.lease), { resolved: 'c' });
  assert.equal(w.store.lastStateOf(p.payload.get(7)), 'ATTEMPTED');
  assert.equal(w.tpm.read().counter, before.counter + 1);
});

test('MIP-CONF-775: összeomlás az (1) után, a (2) előtt, COMMITTED mutációnál: a kimenet az in_flight rekordban áll, a mutáció a (2)-től folytatódik, a hatás nem ismétlődik', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  let effects = 0;
  const effect = async () => { effects += 1; return { outcome: 'TRANSITION_OBSERVED' }; };
  await assert.rejects(consume(w, p, { effect, commitCrashAt: 'after-record' }), (e) => e.name === 'CrashError' && e.point === 'after-record');
  assert.equal(effects, 1);
  assert.equal(w.store.disk.records.at(-1).get('outcome'), 'TRANSITION_OBSERVED'); // a kimenet az in_flight rekordban
  w.store.recover(w.lease);
  assert.equal(w.store.lastStateOf(p.payload.get(7)), 'COMMITTED');
  assert.equal(w.store.recordOf(p.payload.get(7)).get('outcome'), 'TRANSITION_OBSERVED');
  const again = await consume(w, p, { effect });
  assert.equal(again.result.idempotent, true);
  assert.equal(effects, 1);
});

test('MIP-CONF-782: összeomlás az (1) után, a (2) előtt, store_conflict REJECTED mutációnál: hatás nincs, a rekord REJECTED marad, a mutáció a (2)-től folytatódik', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  crash(() => attempt(w, { jti: jti(2), crashAt: 'after-record' }), 'after-record');
  w.store.recover(w.lease);
  assert.equal(w.store.lastStateOf(jti(2)), 'REJECTED');
  assert.equal(w.store.recordOf(jti(2)).get('reason'), 'store_conflict');
  assert.equal(w.store.lastStateOf(jti(1)), 'ATTEMPTED');
});

test('MIP-CONF-557: az in_flight mutáció-azonosítója hibás (ismeretlen mutation_type, nem 8 bájtos sorszám, vagy más mutációt nevez): RECONCILING', () => {
  const bads = [
    (id) => [id[0], 'UNKNOWN', id[2]],
    (id) => [id[0], id[1], new Uint8Array(4)],
    () => mutationId(jti(9), 'ATTEMPTED', 1),
  ];
  for (const mutate of bads) {
    const w = makeWorld();
    crash(() => attempt(w, { crashAt: 'after-record' }), 'after-record');
    w.store.disk.inFlight = mutate(w.store.disk.inFlight);
    expectReconciling(assert, () => w.store.recover(w.lease));
  }
});

test('MIP-CONF-559: automatikus feloldási kísérlet olyan tárban, amelynek feje a horgony-intervallumon belül nincs horgonyozva: RECONCILING', () => {
  const w = makeWorld();
  crash(() => attempt(w, { crashAt: 'after-extend' }), 'after-extend');
  w.clock.t += w.store.anchorInterval + 1;
  expectReconciling(assert, () => w.store.recover(w.lease));
});

test('MIP-CONF-560: régi writer_epoch-ú fej feloldási kísérlete, vagy a feloldást nem az aktuális epoch írója végzi: RECONCILING', () => {
  const a = makeWorld({ leaseSeconds: 60 });
  crash(() => attempt(a, { crashAt: 'after-extend' }), 'after-extend');
  a.clock.t += 61;
  a.controller.acquire('exec-store-1', 'writer-2', { store: a.store }); // új epoch: a függő mutáció régi epochú
  expectReconciling(assert, () => a.store.recover());
  const b = makeWorld();
  crash(() => attempt(b, { crashAt: 'after-extend' }), 'after-extend');
  expectReconciling(assert, () => b.store.recover({ ...b.lease, epoch: b.lease.epoch - 1 }));
});

test('MIP-CONF-561: az utolsó tanúsított fej és az új gyökér közti különbség nem pontosan az in_flight levél (hiányzó, többlet vagy más rekord): RECONCILING', () => {
  const extra = jtiRecord({ jti: jti(7), type: 'ATTEMPTED', seq: 99, packageDigest: pkg(7), bindingIndex: 0, writerEpoch: 1, attemptedAt: 0, timeErrorBound: 0 });
  for (const tamper of [(d) => d.records.push(extra), (d) => d.records.splice(0, 0, extra), (d) => d.records.splice(-1, 1, extra)]) {
    const w = makeWorld();
    crash(() => attempt(w, { crashAt: 'after-record' }), 'after-record');
    tamper(w.store.disk);
    expectReconciling(assert, () => w.store.recover(w.lease));
  }
});

test('MIP-CONF-595: a tárban lévő utolsó tanúsított fej counter_value-ja kisebb az utolsó horgonyzott fejénél: RECONCILING', () => {
  const w = makeWorld();
  crash(() => attempt(w, { crashAt: 'after-extend' }), 'after-extend');
  w.store.disk.lastAnchor = { ...w.store.disk.lastAnchor, counter: w.store.lastHead.counter + 1 };
  expectReconciling(assert, () => w.store.recover(w.lease));
});

function anchoredThenCrash(point) {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  w.store.commit(jti(1), {}, w.lease);
  assert.equal(anchor(w, w.store).accepted, true);
  crash(() => attempt(w, { jti: jti(2), pkg: pkg(2), crashAt: point }), point);
  // megtartott számlálójú átírás: egy horgonyzott levél módosítva, a számláló nem lép vissza
  const r = new Map(w.store.disk.records[1]); r.set('outcome', 'TRANSITION_OBSERVED');
  w.store.disk.records[1] = r;
  return w;
}

test('MIP-CONF-599: megtartott számlálójú átírás az (a) feloldási ágon: a konzisztencia-bizonyíték bukik, RECONCILING', () => {
  const w = anchoredThenCrash('after-extend');
  expectReconciling(assert, () => w.store.recover(w.lease));
});

test('MIP-CONF-600: megtartott számlálójú átírás a (b) feloldási ágon: a konzisztencia-bizonyíték bukik, RECONCILING', () => {
  const w = anchoredThenCrash('after-increment');
  expectReconciling(assert, () => w.store.recover(w.lease));
});

test('MIP-CONF-695: a függő (in_flight) levél átírva az extend (2) után, a léptetés (3) előtt: a feloldás a tárból újraszámolt gyökérrel nem kapja meg az extendelt E_k-t, RECONCILING', () => {
  const w = makeWorld();
  crash(() => attempt(w, { crashAt: 'after-extend' }), 'after-extend');
  const r = new Map(w.store.disk.records.at(-1)); r.set('attempted_at', r.get('attempted_at') + 1);
  w.store.disk.records[w.store.disk.records.length - 1] = r;
  expectReconciling(assert, () => w.store.recover(w.lease));
});
