// P2a, software Riftlock store (`store_backend: soft`): jti single use, golden vectors, backup restore, counter,
// lease / epoch / replica (MIP-OBJ-26, MIP-PROTO-9, MIP-PROTO-10, MIP-PROTO-19). The test names are the 12.2 CONF ids.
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

test('MIP-CONF-122: second consumption of the same jti: rejected', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  assert.equal((await consume(w, p)).result.state, 'COMMITTED');
  const n = w.store.records.length;
  assert.throws(() => attempt(w, { jti: p.payload.get(7), pkg: p.payload.get('package_digest') }), (e) => e.code === 'E_REPLAY');
  const again = await consume(w, p);
  assert.equal(again.result.idempotent, true);
  assert.equal(w.store.records.length, n);
});

test('MIP-CONF-155: two writable jti stores for the same invariant: the configuration is rejected', () => {
  const s = (id, writable) => ({ id, invariant: 'jti', writable, backend: 'soft', mode: 'observe' });
  assert.throws(() => validateAdapterConfig({ adapter: 'git', stores: [s('a', true), s('b', true)] }), (e) => e instanceof ConfigError && e.code === 'E_TWO_WRITABLE_STORES');
  assert.equal(validateAdapterConfig({ adapter: 'git', stores: [s('a', true), s('mirror', false)] }), true);
  assert.throws(() => validateAdapterConfig({ adapter: 'git', stores: [{ ...s('a', true), mode: 'enforce' }] }), (e) => e.code === 'E_SOFT_STORE_MODE');
});

test('issuer-sweep-1 (10) validateAdapterConfig: a configuration without stores is a named ConfigError (E_STORE_COUNT), not a TypeError', () => {
  for (const cfg of [{ adapter: 'git' }, { adapter: 'git', stores: null }, { adapter: 'git', stores: 'a' }]) {
    assert.throws(() => validateAdapterConfig(cfg), (e) => e instanceof ConfigError && e.code === 'E_STORE_COUNT' && /names no stores list/.test(e.message), JSON.stringify(cfg));
  }
});

test('issuer-sweep-1 (10) validateAdapterConfig: a store without a backend (or with an unknown one) is a named ConfigError (E_SOFT_STORE_MODE: it is not shown to be other than a software store), not true', () => {
  for (const backend of [undefined, 'disk']) {
    const store = { id: 'a', invariant: 'consume', writable: true, mode: 'enforce', ...(backend ? { backend } : {}) };
    assert.throws(() => validateAdapterConfig({ adapter: 'git', stores: [store] }), (e) => e instanceof ConfigError && e.code === 'E_SOFT_STORE_MODE' && /the store a names no backend of soft or tpm/.test(e.message), String(backend));
  }
  assert.equal(validateAdapterConfig({ adapter: 'git', stores: [{ id: 'a', invariant: 'consume', writable: true, backend: 'tpm', mode: 'enforce' }] }), true);
});

test('MIP-CONF-173: requesting a new Permit for a package in RECONCILING: rejected', async () => {
  const w = makeWorld();
  const s = seal(w, { n: 2 });
  const p0 = issue(w, s, { bindingIndex: 0 });
  attempt(w, { jti: p0.payload.get(7), pkg: s.digest });
  w.iss.markActivated(hex(p0.payload.get(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  w.store.reconcile(p0.payload.get(7), w.lease);
  assert.equal(anchor(w, w.store).accepted, true);
  const r = issue(w, s, { bindingIndex: 1 });
  assert.equal(r.rejection?.code, 'E_BINDING_HELD');
  assert.match(r.rejection.hint, /PROTO-12/);
});

test('MIP-CONF-471: unknown reason (pop_failed, expired), or other written for a listed reason: schema error', () => {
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

test('MIP-CONF-564: golden store_root vector (three leaves, appended in sequence order): the root is 66f17410…', () => {
  assert.equal(hex(mth(g564())), '66f174108031a9ab5e5ef880946f2118aff8daefe2b18eca2df8817afea1d8ad');
  assert.notEqual(hex(mth([...g564()].reverse())), '66f174108031a9ab5e5ef880946f2118aff8daefe2b18eca2df8817afea1d8ad');
});

test('MIP-CONF-615: golden store_root vector, four leaves: the root in sequence order is e0a1ab74…, the key order (2, 4, 1, 3) 5bf68a5a… is a conformance failure', () => {
  const L = [
    M([['id', ['jti-d', 'ATTEMPTED', seqBytes(1)]], ['state', 'ATTEMPTED']]),
    M([['id', ['jti-a', 'ATTEMPTED', seqBytes(2)]], ['state', 'ATTEMPTED']]),
    M([['id', ['jti-d', 'COMMITTED', seqBytes(3)]], ['state', 'COMMITTED']]),
    M([['id', ['jti-c', 'REJECTED', seqBytes(4)]], ['state', 'REJECTED'], ['reason', 'cas_conflict']]),
  ].map(encode);
  assert.equal(hex(mth(L)), 'e0a1ab744c7e43d7d947085a336fc49649ceaddee038fa65f4377ce03902c1bb');
  assert.equal(hex(mth([L[1], L[3], L[0], L[2]])), '5bf68a5a24253376733e539fa96b052f701153be839254381e68304c4f45d6fa');
});

test('MIP-CONF-662: golden head chain vector: P, E_0 and the E_k of the three mutations; a different E_3 is a conformance failure', () => {
  assert.equal(hex(PROVISIONING_CONSTANT), '43bc71c8966227e0acd19d4e5d38a5c6292f664ac7d175595ab5f6fec04d678a');
  assert.equal(hex(E0), '373fcd8bb048606f51b3b974b451bff2199f9f301beae9f5788ae54f1691d9a5');
  const L = g564();
  let e = E0;
  const out = [];
  for (let k = 1; k <= 3; k++) { e = extend(e, chainInput(mth(L.slice(0, k)), 1)); out.push(hex(e)); }
  assert.deepEqual(out, ['6ca397fa53bea5d1b6cd473a5f4e7be847f3046a62cf3593085f79d6175c475c', 'f6137bd98e1412cb9ae8ea092d923c91149ff74aa3f72cf38b18dc8cb7aa8960', 'fb6d16f08d3b34d442dbd8cd1e6b5386e70533b50725d0ceedf9305b67805e90']);
  // the value of the software "TPM" after provisioning is E_0
  const t = new SoftTpm(new Uint8Array(32).fill(3)); t.provision();
  assert.equal(hex(t.read().chain), hex(E0));
});

test('MIP-CONF-655: two jtis for the same binding, parallel activation in the same store: one effect, the second is REJECTED store_conflict and does not write to the target', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p1 = issue(w, s);
  w.clock.t = p1.payload.get(4) + 400; // the Permit has expired: the issuer issues a new Permit for the same binding
  const p2 = issue(w, s);
  let effects = 0;
  const effect = async () => { effects += 1; return { outcome: 'REQUEST_DISPATCHED' }; };
  attempt(w, { jti: p1.payload.get(7), pkg: s.digest }); // the first jti is ATTEMPTED (pending effect)
  const r2 = await consume(w, p2, { effect });
  assert.equal(r2.result.state, 'REJECTED');
  assert.equal(r2.result.reason, 'store_conflict');
  assert.equal(effects, 0);
  assert.equal(w.store.recordOf(p2.payload.get(7)).get('reason'), 'store_conflict');
});

test('MIP-CONF-673: the holding jti has no record, or its REJECTED leaf carries verified evidence: the ATTEMPTED of the new jti occupies the binding, no store_conflict', () => {
  const w = makeWorld();
  w.store.disk.bindings[`${hex(pkg(2))}:0`] = { holder: hex(jti(9)), heldUntil: w.now() + 9999, targetKind: 'provider', evidenceVerified: false, released: false };
  assert.equal(attempt(w, { jti: jti(3), pkg: pkg(2) }).state, 'ATTEMPTED');
  attempt(w, { jti: jti(4), pkg: pkg(5), kind: 'provider' });
  w.clock.t += 60;
  const st = signObject(w.K.def18, 'server-statement', M([[1, 'def18-test'], [6, w.now()], ['package_digest', pkg(5)], ['binding_index', 0], ['transition_observed', false]]));
  w.store.reject(jti(4), { reason: 'wire_mismatch', evidence: st }, w.lease);
  assert.equal(attempt(w, { jti: jti(6), pkg: pkg(5) }).state, 'ATTEMPTED');
});

// ---- backup restore and counter ----

test('MIP-CONF-160: a store restored from an old backup receives a jti from before the restore: rejected', () => {
  const w = makeWorld();
  const backup = w.store.backup();
  attempt(w, { jti: jti(1) });
  w.store.commit(jti(1), {}, w.lease);
  w.store.restore(backup);
  expectReconciling(assert, () => attempt(w, { jti: jti(1) }));
  assert.equal(w.store.status, 'RECONCILING');
});

test('MIP-CONF-394: the store, the head and the counter value saved with the store restored together: conflicts with the independent monotonic counter, rejected', () => {
  const w = makeWorld();
  const backup = w.store.backup(); // the lastSeenCounter and the heads are in the backup too
  attempt(w, { jti: jti(1) });
  w.store.restore(backup);
  assert.equal(w.store.disk.lastSeenCounter < w.tpm.read().counter, true);
  expectReconciling(assert, () => w.store.check(w.lease));
});

test('MIP-CONF-448: new host with a fresh counter (different counter_id): RECONCILING, no consumption', () => {
  const w = makeWorld();
  const fresh = new SoftTpm(new Uint8Array(32).fill(0x77)); fresh.provision();
  w.store.tpm = fresh;
  expectReconciling(assert, () => attempt(w));
  assert.equal(w.store.records.length, 0);
});

test('MIP-CONF-449: a backup taken after the last counter step is restored: conflicts with the counter, rejected', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  const backup = w.store.backup();
  w.store.commit(jti(1), {}, w.lease);
  w.store.restore(backup);
  expectReconciling(assert, () => attempt(w, { jti: jti(2), pkg: pkg(2) }));
});

test('MIP-CONF-450: fault injection: the counter steps during the run (not only at startup): the re-read before every consumption detects it', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  w.tpm.increment(); // another writer steps it during the run
  expectReconciling(assert, () => attempt(w, { jti: jti(2), pkg: pkg(2) }));
});

test('MIP-CONF-497: with the same counter_id the counter is more than one ahead, the head counter_value is greater than the counter, or the counter is less than the last seen: RECONCILING', () => {
  const a = makeWorld(); a.tpm.increment(); a.tpm.increment();
  expectReconciling(assert, () => a.store.check(a.lease));
  const b = makeWorld(); attempt(b);
  b.store.tpm = Object.assign(Object.create(Object.getPrototypeOf(b.tpm)), b.tpm, { counter: b.tpm.counter - 1 });
  expectReconciling(assert, () => b.store.check(b.lease));
  const c = makeWorld(); attempt(c);
  c.store.disk.lastSeenCounter += 5;
  expectReconciling(assert, () => c.store.check(c.lease));
});

test('MIP-CONF-499: a COMMITTED row deleted from the store: the root recomputed from the store differs from the head store_root, RECONCILING', () => {
  const w = makeWorld();
  attempt(w); w.store.commit(jti(1), {}, w.lease);
  w.store.disk.records.splice(1, 1);
  expectReconciling(assert, () => w.store.check(w.lease));
});

test('MIP-CONF-523: the store restored to an earlier snapshot (the head is older, in_flight is set, the head chain cannot be explained): RECONCILING, no automatic resolution', () => {
  const w = makeWorld();
  assert.throws(() => attempt(w, { jti: jti(1), crashAt: 'after-record' }), (e) => e.name === 'CrashError');
  const snap = w.store.backup();
  w.store.recover(w.lease);
  attempt(w, { jti: jti(2), pkg: pkg(2) });
  w.store.restore(snap);
  expectReconciling(assert, () => w.store.recover(w.lease));
});

test('MIP-CONF-524: the head one behind the counter, without in_flight: RECONCILING', () => {
  const w = makeWorld();
  attempt(w);
  w.tpm.increment();
  expectReconciling(assert, () => w.store.check(w.lease));
});

test('MIP-CONF-526: an ATTEMPTED, REJECTED or RECONCILING row deleted (one case per state): RECONCILING', () => {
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

// ---- lease, epoch, replica ----

test('MIP-CONF-397: network partition between the replicas: only the single writer side can consume, the other rejects', () => {
  const w = makeWorld();
  const replica = new SoftStore({ storeId: 'exec-store-1', tpm: w.tpm, signingKey: w.K.executor.privateKey, now: w.now, role: 'replica' });
  replica.restore(w.store.backup());
  assert.throws(() => replica.attempt({ jti: jti(1), packageDigest: pkg(1), bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 1, heldUntil: w.now() + 60 }, w.lease), (e) => e.code === 'E_REPLICA');
  assert.equal(attempt(w).state, 'ATTEMPTED');
});

test('MIP-CONF-460: the old writer writes after the partition: rejected (old writer_epoch)', () => {
  const w = makeWorld({ leaseSeconds: 60 });
  const old = w.lease;
  w.clock.t += 61;
  const fresh = w.controller.acquire('exec-store-1', 'writer-2', { store: w.store });
  assert.ok(fresh.epoch > old.epoch);
  assert.throws(() => attempt(w, { lease: { ...old, expiresAt: w.now() + 999 } }), (e) => e.code === 'E_STALE_EPOCH');
  assert.equal(attempt(w, { lease: fresh }).state, 'ATTEMPTED');
});

test('MIP-CONF-461: write on a replica: rejected', () => {
  const w = makeWorld();
  const replica = new SoftStore({ storeId: 'exec-store-1', tpm: w.tpm, signingKey: w.K.executor.privateKey, now: w.now, role: 'replica' });
  replica.restore(w.store.backup());
  assert.throws(() => replica.importCanary(new Uint8Array(32), w.lease), (e) => e.code === 'E_REPLICA');
});

test('MIP-CONF-495: during a partition the old writer with an expired lease would consume the same jti the new writer already consumed: rejected, no double consumption', () => {
  const w = makeWorld({ leaseSeconds: 60 });
  const old = w.lease;
  w.clock.t += 61;
  const fresh = w.controller.acquire('exec-store-1', 'writer-2', { store: w.store });
  attempt(w, { jti: jti(1), lease: fresh });
  assert.throws(() => attempt(w, { jti: jti(1), lease: old }), (e) => ['E_LEASE_EXPIRED', 'E_STALE_EPOCH'].includes(e.code));
  assert.equal(w.store.records.filter((r) => hex(r.get('jti')) === hex(jti(1))).length, 1);
});

test('MIP-CONF-528: the writer checks with a still valid lease, the write arrives after expiry, the store epoch is already greater: the store rejects', () => {
  const w = makeWorld({ leaseSeconds: 60 });
  const lease = w.lease;
  assert.ok(w.now() < lease.expiresAt); // the writer check
  w.clock.t = lease.expiresAt + 1;
  w.controller.acquire('exec-store-1', 'writer-2', { store: w.store });
  assert.throws(() => attempt(w, { lease }), (e) => ['E_STALE_EPOCH', 'E_LEASE_EXPIRED'].includes(e.code));
});

test('MIP-CONF-529: fresh jti, not present elsewhere, written with an expired lease: rejected', () => {
  const w = makeWorld({ leaseSeconds: 60 });
  w.clock.t = w.lease.expiresAt;
  assert.throws(() => attempt(w, { jti: jti(42) }), (e) => e.code === 'E_LEASE_EXPIRED');
  assert.equal(w.store.records.length, 0);
});

test('MIP-CONF-633: activation from a store whose writer_epoch is revoked on the signed issuer list: rejected, the jti is not consumed, the controller does not renew the lease', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  w.iss.revokeWriterEpoch('exec-store-1', w.lease.epoch);
  w.controller.revoke('exec-store-1', w.lease.epoch);
  const r = await consume(w, p);
  assert.equal(r.result.activated, false);
  assert.equal(w.store.records.length, 0);
  assert.throws(() => w.controller.acquire('exec-store-1', 'writer-exec-store-1', { store: w.store }), (e) => e.code === 'E_REATTESTATION_REQUIRED');
});

test('MIP-CONF-634: after the revocation the controller issues a new writer_epoch without the signed owner reattestation: the write and activation with the new epoch are rejected', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const old = w.lease.epoch;
  w.iss.revokeWriterEpoch('exec-store-1', old);
  w.store.revokeEpoch(old);
  // faulty controller: issues a new epoch without reattestation
  assert.throws(() => w.store.setEpoch(old + 1), (e) => e.code === 'E_REATTESTATION_REQUIRED');
  assert.throws(() => w.iss.allowEpoch('exec-store-1', old + 1), (e) => e.code === 'E_REATTESTATION');
  const forged = { ...w.lease, epoch: old + 1 };
  assert.throws(() => attempt(w, { lease: forged }), (e) => ['E_EPOCH_REVOKED', 'E_STALE_EPOCH'].includes(e.code));
  w.lease = forged;
  const r = await consume(w, p);
  assert.equal(r.result.activated, false);
  // with reattestation the new epoch is acceptable
  w.iss.allowEpoch('exec-store-1', old + 1, { reattestation: w.reatt });
  w.store.setEpoch(old + 1, { reattestation: w.reatt });
});

// ---- receipt, attestation ----

test('MIP-CONF-657: the receipt claims continuity between the redefined (or post-TPM2_Clear) store and the old one, or the enum contains such a code: schema error', async () => {
  const { CLAIMS } = await import('../src/verifier/constants.js');
  assert.ok(!CLAIMS.some((c) => /CONTINU|SAME_STORE|STORE_CONTINUITY/.test(c)));
  const { rc, bundleWith } = await observeBundle();
  const payload = new Map(rc.payload); payload.set('claims', [...payload.get('claims'), 'STORE_CONTINUITY']);
  const v = verifyBundle(bundleWith(payload));
  assert.equal(v.exitCode, 2);
  assert.equal(v.output.receipt_verdict, 'MALFORMED');
});

test('MIP-CONF-661: the head signed with the executor software key, without TPM2_NV_Certify: not acceptable for an attesting store', () => {
  const w = makeWorld();
  w.iss.stores.get('exec-store-1').attesting = true; // the store is registered with a TPM
  attempt(w);
  const r = anchor(w, w.store);
  assert.equal(r.accepted, false);
  assert.match(r.reason, /TPM2_NV_Certify/);
});

test('MIP-CONF-791: the post-receive output was missing (RECONCILING); reading back the ref shows an updated ref: the resolving mutation of the store writer writes a COMMITTED leaf', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  w.store.reconcile(jti(1), w.lease);
  assert.throws(() => w.store.resolveReconciling(jti(1), { committed: true }, w.lease), (e) => e.code === 'E_HUMAN_REQUIRED');
  w.store.resolveReconciling(jti(1), { humanResolution: true, committed: true }, w.lease);
  assert.deepEqual(w.store.records.map((r) => r.get('state')), ['ATTEMPTED', 'RECONCILING', 'COMMITTED']);
  assert.equal(w.store.recordOf(jti(1)).get('outcome'), 'TRANSITION_OBSERVED');
});
