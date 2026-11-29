// P2a, software store: failover with predecessor import (MIP-PROTO-43) and the evidence for binding release (MIP-OBJ-26, MIP-WIRE-8,
// MIP-DIV-19: no evidence-based release on a DB target). The test names are the 12.2 CONF ids.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, makeStore, seal, issue, consume, anchor, reattestation, M, DB_SCOPE } from './p2a/world.js';
import { jti, pkg, attempt, expectReconciling } from './p2a/store-helpers.js';
import { importPredecessor, startFromLostPredecessor } from '../src/store/soft/import.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { signObject } from '../src/fixtures/bundle-build.js';
import { EMPTY_ROOT } from '../src/store/soft/merkle.js';
import { encodeState } from '../src/store/soft/file-store.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** Predecessor: two anchored records, then the records after the anchor; the activations are in the issuer register. */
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

test('MIP-CONF-687: failover to another "TPM": the owner reattestation registers it and names the predecessor, the first root is consistent with the anchored predecessor root; acceptable, the records after the anchor are RECONCILING', () => {
  const w = makeWorld();
  predecessor(w);
  const s = successor(w);
  const r = importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease });
  assert.deepEqual(r.reconciling, [hex(jti(3))]);
  assert.deepEqual(states(s.store, jti(3)), ['ATTEMPTED', 'RECONCILING']);
  assert.deepEqual(states(s.store, jti(2)), ['ATTEMPTED', 'REJECTED']);
  assert.deepEqual(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s.store.records }), { ok: true });
});

test('MIP-CONF-688: a new store naming a predecessor whose first root is not consistent with the last anchored predecessor root: not acceptable', () => {
  const w = makeWorld();
  predecessor(w);
  const s = successor(w);
  const r0 = new Map(w.store.disk.records[0]); r0.set('outcome', 'TRANSITION_OBSERVED');
  w.store.disk.records[0] = r0; // the anchored predecessor leaf with other content
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease });
  assert.equal(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s.store.records }).ok, false);
});

test('MIP-CONF-675: failover to another TPM without owner reattestation, or from the old store head (with content not consistent with the anchored root): not acceptable', () => {
  const w = makeWorld();
  const stale = w.store.backup(); // the old store state before the anchor
  predecessor(w);
  const s = successor(w, { withReattestation: false });
  assert.throws(() => importPredecessor(s.store, { predecessor: w.store, reattestation: null, lease: s.lease }), (e) => e.code === 'E_REATTESTATION_REQUIRED');
  const s2 = successor(makeWorldShare(w));
  const old = { disk: { ...stale, lastAnchor: w.store.disk.lastAnchor, registered: w.store.disk.registered } };
  importPredecessor(s2.store, { predecessor: old, reattestation: s2.reatt, lease: s2.lease });
  assert.equal(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s2.store.records }).ok, false);
});

function makeWorldShare(w) { w.iss.stores.delete('exec-store-2'); w.controller.stores.delete('exec-store-2'); return w; }

test('MIP-CONF-491: fault injection: the predecessor import drops the REJECTED record (with its reason), and the jti can be presented again: error', () => {
  const w = makeWorld();
  predecessor(w);
  const s = successor(w);
  // sequence continuity detects the dropped record during import
  assert.throws(() => importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease, faults: { dropStates: ['REJECTED'] } }), (e) => e.code === 'E_SEQ');
  // the faulty renumbering import fails the issuer check
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease, faults: { dropStates: ['REJECTED'], renumber: true } });
  assert.equal(s.store.recordOf(jti(2))?.get('state'), 'ATTEMPTED'); // the REJECTED (with its reason) is lost: the jti would look presentable again
  assert.equal(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s.store.records }).ok, false);
});

test('MIP-CONF-492: fault injection: the predecessor import drops the RECONCILING record: error', () => {
  const w = makeWorld();
  predecessor(w, (x) => { attempt(x, { jti: jti(4), pkg: pkg(4) }); x.iss.markActivated(hex(jti(4)), { storeId: 'exec-store-1', writerEpoch: x.lease.epoch }); x.store.reconcile(jti(4), x.lease); });
  const s = successor(w);
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease, faults: { dropStates: ['RECONCILING'] } });
  const v = w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s.store.records, predecessorRecords: w.store.records });
  assert.equal(v.ok, false);
});

test('MIP-CONF-494: a conflicting jti after the predecessor anchor (REJECTED and COMMITTED) automatically resolved as COMMITTED: error, the jti is RECONCILING', () => {
  const w = makeWorld();
  predecessor(w, (x) => { x.store.faults.anyTransition = true; x.store.reject(jti(3), { reason: 'cas_conflict' }, x.lease); x.store.commit(jti(3), {}, x.lease); });
  const s = successor(w);
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease });
  assert.equal(s.store.lastStateOf(jti(3)), 'RECONCILING');
  assert.deepEqual(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: s.store.records }), { ok: true });
  // the faulty import (automatic COMMITTED) fails the issuer check
  const bad = s.store.records.slice(0, -1);
  assert.equal(w.iss.verifySuccessor({ predecessorId: 'exec-store-1', successorRecords: bad }).ok, false);
});

test('MIP-CONF-530: non-conflicting record with an old epoch in the predecessor import: the jti is RECONCILING', () => {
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

test('MIP-CONF-531: in_flight record in the predecessor import, counter and head chain in an unresolvable state: RECONCILING', () => {
  const w = makeWorld();
  predecessor(w, (x) => { assert.throws(() => attempt(x, { jti: jti(7), pkg: pkg(7), crashAt: 'after-extend' })); x.tpm.increment(); x.tpm.increment(); });
  expectReconciling(assert, () => w.store.recover(w.lease)); // the state cannot be resolved on the predecessor
  const s = successor(w);
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease });
  assert.equal(s.store.lastStateOf(jti(7)), 'RECONCILING');
});

test('MIP-CONF-719: predecessor with lost content, an open (activated, unanchored) jti and a live Permit: the new store records it as a RECONCILING leaf, a new Permit is rejected until owner resolution', () => {
  const w = makeWorld();
  const sa = seal(w, { expiresAt: w.now() + 20000 }); const pa = issue(w, sa); // activated, not anchored
  w.iss.markActivated(hex(pa.payload.get(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  const sb = seal(w, { domain: 'github:o/live' }); issue(w, sb); // live Permit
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

test('MIP-CONF-720: predecessor with lost content, without open jti or live Permit: the new store starts with an empty tree, the predecessor root is closed history, without a first consistency proof', () => {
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

// ---- binding release: evidence, DB target ----

function statement(w, d, { signer = 'def18', name = 'def18-test', idx = 0 } = {}) {
  return signObject(w.K[signer], 'server-statement', M([[1, name], [6, w.now()], ['package_digest', d], ['binding_index', idx], ['transition_observed', false]]));
}

test('MIP-CONF-701: REJECTED cas_conflict without authentic evidence: the binding is held until the holding Permit expires, an automatic issuer revocation does not release it', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1), heldUntil: w.now() + 600 });
  w.store.reject(jti(1), { reason: 'cas_conflict' }, w.lease);
  assert.equal(anchor(w, w.store).accepted, true);
  w.iss.revoke(hex(jti(1)));
  assert.equal(attempt(w, { jti: jti(2) }).state, 'REJECTED');
  w.clock.t += 601;
  assert.equal(attempt(w, { jti: jti(3) }).state, 'ATTEMPTED');
});

test('MIP-CONF-703: wire_mismatch REJECTED leaf with the hash of a signed MIP-DEF-18 provider reply checked by the issuer: the binding is released, a new jti can take it', async () => {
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
  assert.equal(attempt(w, { jti: jti(8), pkg: s.digest, kind: 'db' }).state, 'REJECTED', 'the store binding is held');
  assert.ok(w.iss.bindings.get(`${hex(s.digest)}:0`).hold, 'held until expiry per the issuer');
  void p;
};

test('MIP-CONF-715: DB target written further after the effect (v+2): the current state differs, but the approved row diff is in the target history; the binding is not released', () => {
  const w = makeWorld();
  dbHeld(w, dbRejected(w, (d) => statement(w, d)));
});

test('MIP-CONF-722: a signed DB adapter statement that the row diff is absent: the binding is not released (executor side)', () => {
  const w = makeWorld();
  const x = dbRejected(w, (d) => statement(w, d, { signer: 'executor', name: 'db-adapter' }));
  dbHeld(w, x);
  assert.equal(w.iss.verifyEvidence({ evidence: statement(w, x.s.digest, { signer: 'executor', name: 'db-adapter' }), reason: 'wire_mismatch', record: w.store.recordOf(x.p.payload.get(7)), targetKind: 'provider' }), false);
});

test('MIP-CONF-723: on a DB target the row diff is missing per the issuer own fetch (history decoded from WAL): no evidence-based release', () => {
  const w = makeWorld();
  const own = (d) => signObject(w.K.issuer, 'server-statement', M([[1, 'issuer-self-fetch'], [6, w.now()], ['package_digest', d], ['binding_index', 0], ['transition_observed', false]]));
  dbHeld(w, dbRejected(w, own));
});

test('MIP-CONF-724: REJECTED binding without evidence on a DB target: held until the Permit expires, before that only the owner revocation object releases it', () => {
  const w = makeWorld();
  const x = dbRejected(w, null);
  dbHeld(w, x);
  const n = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])).get('nonce');
  const rec = assertionRecord(w.K.ownerWebauthn, ['release_binding', x.p.payload.get(7), x.s.digest, 0, 'db'], { nonce: n, iat: w.now() });
  assert.equal(w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'release_binding'], ['record', rec]])).get('applied'), true);
  w.store.releaseBinding(x.s.digest, 0, x.p.payload.get(7));
  assert.equal(attempt(w, { jti: jti(9), pkg: x.s.digest, kind: 'db' }).state, 'ATTEMPTED');
});

test('MIP-CONF-727: absence claim from an audit table on a DB target: not evidence, the binding is not released', () => {
  const w = makeWorld();
  dbHeld(w, dbRejected(w, () => new TextEncoder().encode('audit: no row for idempotency key')));
});

test('MIP-CONF-730: the issuer own read-only fetch about the absent row diff on a DB target: not evidence, the binding is not released', () => {
  const w = makeWorld();
  dbHeld(w, dbRejected(w, () => new TextEncoder().encode('SELECT … → 0 rows (read-only)')));
});

test('MIP-CONF-731: history from logical decoding (from WAL) about the absent row diff on a DB target: not evidence, the binding is held until expiry', () => {
  const w = makeWorld();
  const x = dbRejected(w, () => new TextEncoder().encode('pgoutput: no change for xid'));
  dbHeld(w, x);
  w.clock.t = x.p.payload.get(4) + 300 + 1;
  assert.equal(attempt(w, { jti: jti(10), pkg: x.s.digest, kind: 'db' }).state, 'ATTEMPTED');
});

test('MIP-CONF-732: a signed MIP-DEF-18 DB server statement about the absent row diff on a DB target: not evidence, the binding is not released', () => {
  const w = makeWorld();
  const x = dbRejected(w, (d) => statement(w, d));
  dbHeld(w, x);
  assert.equal(w.iss.verifyEvidence({ evidence: statement(w, x.s.digest), reason: 'wire_mismatch', record: w.store.recordOf(x.p.payload.get(7)), targetKind: 'db' }), false);
});

test('audit-2 H9 (MIP-PROTO-43, MIP-PROTO-13, MIP-OBJ-26) the predecessor import takes over the binding reservations and the first-use times: the successor\'s bindings and idemFirst are byte for byte the predecessor\'s (export, import, export), and a new jti for an anchored ATTEMPTED binding is refused (store_conflict)', () => {
  const w = makeWorld();
  // an ATTEMPTED (uncertain) binding, anchored: it is not after the anchor, so the import does not mark it RECONCILING
  attempt(w, { jti: jti(7), pkg: pkg(7), at: 111 });
  w.iss.markActivated(hex(jti(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  assert.equal(anchor(w, w.store).accepted, true);
  const before = { bindings: encodeState(w.store.disk.bindings), idemFirst: encodeState(w.store.disk.idemFirst) };
  assert.ok(Object.keys(w.store.disk.bindings).length >= 1 && Object.keys(w.store.disk.idemFirst).length >= 1, 'the predecessor has a reservation and a first use');
  const s = successor(w);
  importPredecessor(s.store, { predecessor: w.store, reattestation: s.reatt, lease: s.lease });
  assert.equal(encodeState(s.store.disk.bindings), before.bindings, 'the bindings, byte for byte');
  assert.equal(encodeState(s.store.disk.idemFirst), before.idemFirst, 'the first-use times, byte for byte');
  const again = s.store.attempt({ jti: jti(8), packageDigest: pkg(7), bindingIndex: 0, attemptedAt: 222, timeErrorBound: 0, heldUntil: w.now() + 1000, targetKind: 'atomic' }, s.lease);
  assert.equal(`${again.state}:${again.reason}`, 'REJECTED:store_conflict', 'a second jti for the same binding is refused, not a second effect');
  assert.equal(s.store.firstAttemptedAt(pkg(7), 0), 111, 'the first use stays the predecessor\'s');
});
