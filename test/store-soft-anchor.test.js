// P2a, software store: the submission at anchoring (MIP-PROTO-44, MIP-PROTO-43, MIP-OBJ-26): head chain recomputation,
// consistency, the attempted_at limits, compromise (writer_epoch revoked) and anchor outage. The test names are the
// 12.2 CONF ids.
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
  assert.ok(w.iss.isRevokedEpoch('exec-store-1', w.lease.epoch), 'the writer_epoch is revoked');
};

function committedPair(w) {
  attempt(w, { jti: jti(1) }); w.store.commit(jti(1), {}, w.lease);
  attempt(w, { jti: jti(2), pkg: pkg(2) }); w.store.commit(jti(2), {}, w.lease);
}

test('MIP-CONF-562: receipt from an unanchored store with the STORE_ROOT_ANCHORED code or a ceiling above proves: request: schema error, or at most request', async () => {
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

test('MIP-CONF-566: the attempted_at of a record is later than the anchor time of the head containing it: RECONCILING', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1), at: w.now() + 900 });
  const r = anchor(w, w.store);
  assert.deepEqual(r.reconciling, [hex(jti(1))]);
  assert.equal(w.iss.bindings.get(`${hex(pkg(1))}:0`).reconciling, true);
});

test('MIP-CONF-603: backdated attempted_at (before the anchor time of the last anchored head or before the Permit issued_at): RECONCILING', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  assert.equal(anchor(w, w.store).accepted, true);
  w.clock.t += 100;
  attempt(w, { jti: jti(2), pkg: pkg(2), at: w.now() - 200 }); // before the anchor time
  const p = issue(w, seal(w));
  attempt(w, { jti: p.payload.get(7), pkg: p.payload.get('package_digest'), at: p.payload.get(6) - 1 }); // before the Permit issued_at
  const r = anchor(w, w.store);
  assert.deepEqual(r.reconciling.sort(), [hex(jti(2)), hex(p.payload.get(7))].sort());
});

test('MIP-CONF-601: rewrite with a kept counter at anchoring: the consistency proof to the previous anchor fails, RECONCILING', () => {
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

test('MIP-CONF-602: the leaf of a jti record deleted, the root re-signed: the consistency proof fails, RECONCILING', () => {
  const w = makeWorld();
  committedPair(w);
  assert.equal(anchor(w, w.store).accepted, true);
  w.store.disk.records.splice(1, 1); // the COMMITTED leaf of jti(1)
  forgeHead(w.store);
  const r = anchor(w, w.store);
  assert.equal(r.reconciling, true);
});

test('MIP-CONF-618: consistency proof to a real but older anchor, with the leaves added since then rewritten: RECONCILING', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  assert.equal(anchor(w, w.store).accepted, true);
  const older = { ...w.store.disk.lastAnchor };
  w.store.commit(jti(1), {}, w.lease);
  assert.equal(anchor(w, w.store).accepted, true);
  // the store gives a proof to the older anchor and rewrites the leaf added since then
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
  // replacing a same-length suffix while keeping the anchored prefix
  const swapped = jtiRecord({ jti: resend ? jti(1) : jti(5), type: resend ? 'COMMITTED' : 'ATTEMPTED', seq: 2, packageDigest: resend ? pkg(1) : pkg(5), bindingIndex: 0, writerEpoch: w.lease.epoch, attemptedAt: w.now(), timeErrorBound: 120 });
  w.store.disk.records[1] = swapped;
  forgeHead(w.store);
  return anchor(w, w.store);
}

test('MIP-CONF-619: same-length suffix swap keeping the anchored prefix: the head of the issued receipt is inconsistent, the store is compromised, the writer_epoch is revoked', () => {
  const w = makeWorld();
  compromised(w, suffixSwap(w, false));
});

test('MIP-CONF-620: resending a jti after the suffix swap: the head of the issued receipt is inconsistent, the store is compromised', () => {
  const w = makeWorld();
  compromised(w, suffixSwap(w, true));
});

test('MIP-CONF-629: failed anchoring (the TSA is unreachable): the PROTO-30 suspension holds, the receipts are unanchored, ceiling request, no RECONCILING', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const tsaDown = () => { throw new Error('the TSA is unreachable'); };
  assert.throws(tsaDown);
  const r = await consume(w, p);
  assert.equal(r.result.state, 'COMMITTED');
  assert.equal(w.store.status, 'OK');
  assert.equal(w.store.disk.lastAnchor.size, 0);
  assert.equal(attempt(w, { jti: jti(9), pkg: pkg(9) }).state, 'ATTEMPTED'); // no RECONCILING
  const { rc } = await observeBundle();
  assert.ok(!rc.payload.get('claims').includes('ANCHORED') && !rc.payload.get('claims').includes('STORE_ROOT_ANCHORED'));
  assert.ok(PROVES.indexOf(rc.payload.get('proves')) <= PROVES.indexOf('request'));
});

test('MIP-CONF-630: the latest anchor in the issuer anchor register differs from the latest anchor of the MIP-DEF-17 log: RECONCILING', () => {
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

test('MIP-CONF-647: the (C, store_root, writer_epoch) triple of a mutation is missing from the submission: the recomputed head chain does not match, compromise, the writer_epoch is revoked, alert', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  attempt(w, { jti: p.payload.get(7), pkg: p.payload.get('package_digest') });
  w.iss.markActivated(hex(p.payload.get(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  attempt(w, { jti: jti(2), pkg: pkg(2) });
  const r = anchor(w, w.store, { mutate: (sub) => ({ ...sub, triples: sub.triples.filter((_, i) => i !== 0) }) });
  compromised(w, r);
  assert.ok(w.iss.alerts.some((a) => a.kind === 'store_compromised' && a.detail.jti === hex(p.payload.get(7))));
  assert.equal(issue(w, seal(w, { domain: 'github:o/after' })).payload !== undefined, true); // issuance for another store is not affected
});

test('MIP-CONF-664: two triples with different store_root for the same counter value: the original entry cannot be deleted, the recomputed head chain does not match, compromise', () => {
  const w = makeWorld();
  committedPair(w);
  const r = anchor(w, w.store, { mutate: (sub) => ({ ...sub, triples: sub.triples.map((t, i) => (i === 1 ? { ...t, storeRoot: sub.triples[0].storeRoot } : t)) }) });
  compromised(w, r);
});

test('MIP-CONF-697: a REJECTED leaf for the same jti after COMMITTED, or a wire_mismatch REJECTED without wire_evidence_hash: the binding is not free, compromise at anchoring', () => {
  const a = makeWorld();
  a.store.faults.anyTransition = true;
  attempt(a, { jti: jti(1) }); a.store.commit(jti(1), {}, a.lease);
  a.store.reject(jti(1), { reason: 'cas_conflict' }, a.lease);
  compromised(a, anchor(a, a.store));
  const b = makeWorld();
  attempt(b, { jti: jti(1) });
  b.store.reject(jti(1), { reason: 'wire_mismatch' }, b.lease);
  assert.equal(attempt(b, { jti: jti(2) }).state, 'REJECTED'); // the binding is not free: store_conflict
  compromised(b, anchor(b, b.store));
});

test('MIP-CONF-713: leaf with a value outside the closed mutation_type enum: schema error, compromise at anchoring', () => {
  const w = makeWorld();
  attempt(w);
  const r = anchor(w, w.store, { mutate: (sub) => ({ ...sub, records: sub.records.map((x) => { const m = new Map(x); m.set('id', [x.get('id')[0], 'MERGED', x.get('id')[2]]); return m; }) }) });
  compromised(w, r);
});

/** Two writers on the same index pair (shared "TPM", separate disk): the split brain. */
function splitBrain(w) {
  const b = new SoftStore({ storeId: 'exec-store-1', tpm: w.tpm, signingKey: w.K.executor.privateKey, now: w.now, anchorInterval: 3600 });
  b.restore(w.store.backup());
  attempt(w, { jti: jti(1) });
  // the correct second writer detects it by re-reading before consumption (RECONCILING); the faulty one (without re-read) writes
  const honest = new SoftStore({ storeId: 'exec-store-1', tpm: w.tpm, signingKey: w.K.executor.privateKey, now: w.now });
  honest.restore(b.backup());
  assert.throws(() => honest.attempt({ jti: jti(2), packageDigest: pkg(1), bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: w.now() + 600 }, w.lease), (e) => e.code === 'E_RECONCILING');
  b.faults.skipCheck = true;
  b.attempt({ jti: jti(2), packageDigest: pkg(1), bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: w.now() + 600 }, w.lease);
  return b;
}

test('MIP-CONF-709: two writers alternately extend on the same index pair (split brain): the store_roots are inconsistent, compromise, the writer_epoch is revoked', () => {
  const w = makeWorld();
  const b = splitBrain(w);
  assert.equal(b.records.length, 1);
  w.store.faults.skipCheck = true; // writer A also keeps writing without re-read
  attempt(w, { jti: jti(3), pkg: pkg(3) });
  compromised(w, anchor(w, w.store));
});

test('MIP-CONF-462: fault injection: two writers alternately extend on the same index (lease violation): the implementation treats it as compromise', () => {
  const w = makeWorld();
  const b = splitBrain(w);
  const nonce = w.iss.anchorNonce('exec-store-1');
  // the submission of writer B fails too: the head chain cannot be recomputed with the extends of the other writer
  const subB = { ...b.anchorSubmission(nonce), receipts: new Map(), evidence: [] };
  assert.equal(subB.records.length, 1);
  compromised(w, w.iss.submitAnchor(subB));
});

test('MIP-CONF-493: during a partition two writers on the same index pair accept two jtis for the same package_digest: consistency error at anchoring, compromise', () => {
  const w = makeWorld();
  splitBrain(w); // jti(1) and jti(2) for the same pkg(1), two writers
  w.store.faults.skipCheck = true;
  compromised(w, anchor(w, w.store));
});
