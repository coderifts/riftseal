// P2a, software store: crashes in the mutation order (1)–(5) and their resolution (MIP-PROTO-19 (a)–(d), MIP-PROTO-44 (i)–(v)).
// The crash happens at the `crashAt` fault-injection point of the store (src/store/soft/store.js CRASH_POINTS). The test names
// are the 12.2 CONF ids.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, consume, anchor } from './p2a/world.js';
import { jti, pkg, attempt, expectReconciling } from './p2a/store-helpers.js';
import { mutationId } from '../src/store/soft/record.js';
import { jtiRecord } from '../src/store/soft/record.js';

const crash = (fn, point) => assert.throws(fn, (e) => e.name === 'CrashError' && e.point === point);

test('MIP-CONF-498: crash between TPM2_NV_Extend (2) and TPM2_NV_Increment (3): completing the increment, then the head and clearing in_flight resolve it, consumption continues', () => {
  const w = makeWorld();
  const c0 = w.tpm.read().counter;
  crash(() => attempt(w, { crashAt: 'after-extend' }), 'after-extend');
  assert.equal(w.tpm.read().counter, c0);
  assert.deepEqual(w.store.recover(w.lease), { resolved: 'a' });
  assert.equal(w.tpm.read().counter, c0 + 1);
  assert.equal(w.store.disk.inFlight, null);
  assert.equal(attempt(w, { jti: jti(2), pkg: pkg(2) }).state, 'ATTEMPTED');
});

test('MIP-CONF-563: crash after TPM2_NV_Increment (3): the head attestation is missing (b), or present but in_flight remains (d); completion resolves it', () => {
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

test('MIP-CONF-663: crash after (1), before TPM2_NV_Extend (2), on an ATTEMPTED mutation: nothing to do on the TPM, no effect was sent, the mutation continues from step (2)', async () => {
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

test('MIP-CONF-775: crash after (1), before (2), on a COMMITTED mutation: the outcome is in the in_flight record, the mutation continues from (2), the effect is not repeated', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  let effects = 0;
  const effect = async () => { effects += 1; return { outcome: 'TRANSITION_OBSERVED' }; };
  await assert.rejects(consume(w, p, { effect, commitCrashAt: 'after-record' }), (e) => e.name === 'CrashError' && e.point === 'after-record');
  assert.equal(effects, 1);
  assert.equal(w.store.disk.records.at(-1).get('outcome'), 'TRANSITION_OBSERVED'); // the outcome is in the in_flight record
  w.store.recover(w.lease);
  assert.equal(w.store.lastStateOf(p.payload.get(7)), 'COMMITTED');
  assert.equal(w.store.recordOf(p.payload.get(7)).get('outcome'), 'TRANSITION_OBSERVED');
  const again = await consume(w, p, { effect });
  assert.equal(again.result.idempotent, true);
  assert.equal(effects, 1);
});

test('MIP-CONF-782: crash after (1), before (2), on a store_conflict REJECTED mutation: no effect, the record stays REJECTED, the mutation continues from (2)', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  crash(() => attempt(w, { jti: jti(2), crashAt: 'after-record' }), 'after-record');
  w.store.recover(w.lease);
  assert.equal(w.store.lastStateOf(jti(2)), 'REJECTED');
  assert.equal(w.store.recordOf(jti(2)).get('reason'), 'store_conflict');
  assert.equal(w.store.lastStateOf(jti(1)), 'ATTEMPTED');
});

test('MIP-CONF-557: the in_flight mutation id is invalid (unknown mutation_type, sequence number not 8 bytes, or it names another mutation): RECONCILING', () => {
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

test('MIP-CONF-559: automatic resolution attempt in a store whose head is not anchored within the anchor interval: RECONCILING', () => {
  const w = makeWorld();
  crash(() => attempt(w, { crashAt: 'after-extend' }), 'after-extend');
  w.clock.t += w.store.anchorInterval + 1;
  expectReconciling(assert, () => w.store.recover(w.lease));
});

test('MIP-CONF-560: resolution attempt of a head with an old writer_epoch, or the resolution is not done by the writer of the current epoch: RECONCILING', () => {
  const a = makeWorld({ leaseSeconds: 60 });
  crash(() => attempt(a, { crashAt: 'after-extend' }), 'after-extend');
  a.clock.t += 61;
  a.controller.acquire('exec-store-1', 'writer-2', { store: a.store }); // new epoch: the pending mutation has the old epoch
  expectReconciling(assert, () => a.store.recover());
  const b = makeWorld();
  crash(() => attempt(b, { crashAt: 'after-extend' }), 'after-extend');
  expectReconciling(assert, () => b.store.recover({ ...b.lease, epoch: b.lease.epoch - 1 }));
});

test('MIP-CONF-561: the difference between the last attested head and the new root is not exactly the in_flight leaf (missing, extra or other record): RECONCILING', () => {
  const extra = jtiRecord({ jti: jti(7), type: 'ATTEMPTED', seq: 99, packageDigest: pkg(7), bindingIndex: 0, writerEpoch: 1, attemptedAt: 0, timeErrorBound: 0 });
  for (const tamper of [(d) => d.records.push(extra), (d) => d.records.splice(0, 0, extra), (d) => d.records.splice(-1, 1, extra)]) {
    const w = makeWorld();
    crash(() => attempt(w, { crashAt: 'after-record' }), 'after-record');
    tamper(w.store.disk);
    expectReconciling(assert, () => w.store.recover(w.lease));
  }
});

test('MIP-CONF-595: the counter_value of the last attested head in the store is lower than that of the last anchored head: RECONCILING', () => {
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
  // rewrite with a kept counter: an anchored leaf modified, the counter does not go back
  const r = new Map(w.store.disk.records[1]); r.set('outcome', 'TRANSITION_OBSERVED');
  w.store.disk.records[1] = r;
  return w;
}

test('MIP-CONF-599: rewrite with a kept counter on resolution branch (a): the consistency proof fails, RECONCILING', () => {
  const w = anchoredThenCrash('after-extend');
  expectReconciling(assert, () => w.store.recover(w.lease));
});

test('MIP-CONF-600: rewrite with a kept counter on resolution branch (b): the consistency proof fails, RECONCILING', () => {
  const w = anchoredThenCrash('after-increment');
  expectReconciling(assert, () => w.store.recover(w.lease));
});

test('MIP-CONF-695: the pending (in_flight) leaf rewritten after the extend (2), before the increment (3): resolution with the root recomputed from the store does not get the extended E_k, RECONCILING', () => {
  const w = makeWorld();
  crash(() => attempt(w, { crashAt: 'after-extend' }), 'after-extend');
  const r = new Map(w.store.disk.records.at(-1)); r.set('attempted_at', r.get('attempted_at') + 1);
  w.store.disk.records[w.store.disk.records.length - 1] = r;
  expectReconciling(assert, () => w.store.recover(w.lease));
});
