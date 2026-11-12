// P2a, kibocsátó soft tárral: a horgonyzáskor benyújtott fej-levelek, a COMMITTED-nyilvántartás (MIP-PROTO-13), a
// kanári a tárban (MIP-PROTO-15, -16), és a delete_committed_entry (MIP-OBJ-27, MIP-OBJ-33). A tesztnevek a 12.2
// CONF-azonosítói.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, makeStore, seal, issue, consume, anchor, M } from './p2a/world.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { signObject } from '../src/fixtures/bundle-build.js';
import { writeReceipt } from '../src/executor/stub.js';
import { validateRecord, RecordError, mutationId } from '../src/store/soft/record.js';
import { importPredecessor } from '../src/store/soft/import.js';
import { AnchorSink } from '../src/issuer/registries.js';
import { reattestation } from './p2a/world.js';
import { encode } from '../src/cbor.js';

const hex = (b) => Buffer.from(b).toString('hex');

function receipt(w, p, { outcome = 'REQUEST_DISPATCHED', key } = {}) {
  return writeReceipt({ permit: p, outcome, now: w.now, displayDigest: new Uint8Array(32), workloadId: 'x', keyStatusSnapshotId: 'kss-1', store: w.store, lease: w.lease, timeErrorBound: 120, executorKey: key ?? w.K.executor.privateKey, decision: 'approve' }).bytes;
}

async function committed(w, s, { bindingIndex = 0, outcome = 'REQUEST_DISPATCHED' } = {}) {
  const p = issue(w, s, { bindingIndex });
  assert.ok(p.payload, p.rejection?.message);
  const r = await consume(w, p, { outcome });
  assert.equal(r.result.state, 'COMMITTED');
  return p;
}

const ownerSend = (w, kind, content) => {
  const n = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])).get('nonce');
  return w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', kind], ['record', assertionRecord(w.K.ownerWebauthn, content, { nonce: n, iat: w.now() })]]));
};

test('MIP-CONF-622: a végrehajtó a tár leveleiből a kanárit azonosítani próbálja: nem tudja (a CANARY_IMPORT levél csak az import tényét és a list_hash-t hordozza)', async () => {
  const w = makeWorld();
  const canary = seal(w, { domain: 'github:o/decoy' });
  const pc = issue(w, canary);
  const { listHash } = w.iss.updateCanary([canary.digest]);
  w.store.importCanary(listHash, w.lease);
  await consume(w, pc);
  const leaves = w.store.records;
  assert.equal(leaves.length, 1);
  assert.deepEqual([...leaves[0].keys()].sort(), ['id', 'list_hash', 'state']);
  const bytes = Buffer.concat(leaves.map((r) => Buffer.from(encode(r))));
  assert.equal(bytes.indexOf(Buffer.from(canary.digest)), -1);
  for (const e of w.iss.canary.entries) assert.equal(bytes.indexOf(Buffer.from(e)), -1);
  assert.equal(bytes.indexOf(Buffer.from(pc.payload.get(7))), -1);
});


test('MIP-CONF-623: nyers blokklista-bejegyzés-hash a CANARY_IMPORT levélben: séma-hiba', () => {
  const rec = new Map([['id', mutationId(null, 'CANARY_IMPORT', 1)], ['state', 'COMMITTED'], ['list_hash', new Uint8Array(32)], ['entry_hash', new Uint8Array(32)]]);
  assert.throws(() => validateRecord(rec), RecordError);
  const w = makeWorld();
  const r = anchor(w, w.store, { mutate: (sub) => ({ ...sub, records: [rec] }) });
  assert.equal(r.accepted, false);
});

test('MIP-CONF-651: kanári és nem-kanári aktiválási elutasítás: azonos ok, és azonos tárállapot (nincs új levél, nincs fejléptetés, azonos store_root)', async () => {
  let inv = 'clean';
  const w = makeWorld({ config: { inventory: () => inv } });
  const canary = seal(w, { domain: 'github:o/decoy' }); const other = seal(w);
  const pc = issue(w, canary); const po = issue(w, other);
  w.iss.updateCanary([canary.digest]);
  const h0 = w.store.lastHead; const root0 = hex(w.store.root);
  const a = await consume(w, pc);
  const h1 = w.store.lastHead;
  inv = 'tainted';
  const b = await consume(w, po);
  assert.deepEqual(a.result, b.result);
  assert.equal(w.store.lastHead, h0); assert.equal(h1, h0);
  assert.equal(hex(w.store.root), root0);
  assert.equal(w.store.records.length, 0);
});

test('MIP-CONF-733: COMMITTED fogyasztás után a Permit a horgonyzás előtt lejár: új Permit-kérés ugyanarra a kötésre elutasítva, amíg a jti nincs horgonyozva', async () => {
  const w = makeWorld();
  const s = seal(w, { expiresAt: w.now() + 7200 });
  const p = await committed(w, s);
  w.clock.t = p.payload.get(4) + w.iss.policy.payload.get('anchor_grace') + 1;
  const r = issue(w, s);
  assert.equal(r.rejection?.code, 'E_PRECONDITION_FAILED');
  assert.match(r.rejection.hint, /nem horgonyzott/);
});

test('MIP-CONF-734: érvénytelen ellenjegyzésű receipthez tartozó COMMITTED fej-levél, érvényes aláírással és aktivált jti-vel: a kötés a COMMITTED-nyilvántartásba kerül, új Permit üres új tárból is elutasítva', async () => {
  const w = makeWorld();
  const s = seal(w, { expiresAt: w.now() + 7200 });
  const p = await committed(w, s);
  const a = anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), receipt(w, p)]]) });
  assert.deepEqual(a.committed.map((c) => c.entry), [true]);
  const fresh = makeStore(w, 'exec-store-2', 2);
  assert.equal(fresh.store.records.length, 0);
  w.clock.t = p.payload.get(4) + 3600;
  assert.match(issue(w, s).rejection.hint, /COMMITTED/);
});

test('MIP-CONF-737: COMMITTED fej-levél hamis aláírású receipttel, vagy nem a regisztrált fogyasztási pont tárából: nincs bejegyzés', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = await committed(w, s);
  const forged = receipt(w, p, { key: w.K.approver1.privateKey });
  const a = anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), forged]]) });
  assert.equal(a.accepted, true);
  assert.deepEqual(a.committed.map((c) => c.entry), [false]);
  const w2 = makeWorld();
  const s2 = seal(w2);
  const p2 = await committed(w2, s2);
  const b = anchor(w2, w2.store, { receipts: new Map([[hex(p2.payload.get(7)), receipt(w2, p2)]]), mutate: (sub) => ({ ...sub, counterId: new Uint8Array(32).fill(9) }) });
  assert.equal(b.accepted, false);
  assert.equal(w2.iss.bindings.get(`${hex(s2.digest)}:0`).committed, null);
});

test('MIP-CONF-738: COMMITTED fej-levél saját, aktivált jti-vel, de idegen package_digest-sel (vagy binding_index-szel): nincs bejegyzés', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  w.iss.markActivated(hex(p.payload.get(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  const foreign = new Uint8Array(32).fill(0x42);
  w.store.attempt({ jti: p.payload.get(7), packageDigest: foreign, bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: w.now() + 600 }, w.lease);
  w.store.commit(p.payload.get(7), {}, w.lease);
  const a = anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), receipt(w, p)]]) });
  assert.deepEqual(a.committed.map((c) => c.entry), [false]);
  assert.equal(w.iss.bindings.get(`${hex(s.digest)}:0`).committed, null);
});

test('MIP-CONF-739: többkötéses csomag: az egyik kötés COMMITTED, a másik a MIP-OBJ-26 szerinti bizonyítékkal szabad: a másikra új Permit kiadható', async () => {
  const w = makeWorld();
  const s = seal(w, { n: 2, expiresAt: w.now() + 7200 });
  const p0 = await committed(w, s, { bindingIndex: 0 });
  const p1 = issue(w, s, { bindingIndex: 1 });
  w.clock.t += 60;
  const statement = signObject(w.K.def18, 'server-statement', M([[1, 'def18-test'], [6, w.now()], ['package_digest', s.digest], ['binding_index', 1], ['transition_observed', false]]));
  w.clock.t -= 60;
  const r1 = await consume(w, p1, { effect: async () => ({ rejected: true, reason: 'wire_mismatch', evidence: statement }) });
  assert.equal(r1.result.state, 'REJECTED');
  w.clock.t += 60;
  const a = anchor(w, w.store, { receipts: new Map([[hex(p0.payload.get(7)), receipt(w, p0)]]), evidence: [statement] });
  assert.equal(a.accepted, true);
  assert.match(issue(w, s, { bindingIndex: 0 }).rejection.hint, /COMMITTED/);
  assert.ok(issue(w, s, { bindingIndex: 1 }).payload, 'a bizonyítékkal szabadult kötésre új Permit');
});

test('MIP-CONF-750: érvényes aláírású COMMITTED fej-levél, amelynek jti-je az aktiválási nyilvántartásban nem szerepel: a kötés RECONCILING, új Permit nincs, riasztás', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  w.store.attempt({ jti: p.payload.get(7), packageDigest: s.digest, bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: w.now() + 600 }, w.lease);
  w.store.commit(p.payload.get(7), {}, w.lease);
  const a = anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), receipt(w, p)]]) });
  assert.equal(a.accepted, true);
  assert.equal(a.committed[0].entry, false);
  assert.equal(w.iss.bindings.get(`${hex(s.digest)}:0`).reconciling, true);
  assert.equal(w.iss.alerts.filter((x) => x.kind === 'committed_without_activation').length, 1);
  assert.match(issue(w, s).rejection.hint, /RECONCILING/);
});

test('MIP-CONF-751: a kibocsátói COMMITTED-nyilvántartás régebbi állapotra visszaállítva: a saját horgonyzás szerinti horgony eltér, a visszaállítás észlelt', async () => {
  const w = makeWorld();
  const sink = new AnchorSink();
  const before = w.iss.registries.committed.snapshot();
  const s = seal(w);
  const p = await committed(w, s);
  anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), receipt(w, p)]]) });
  w.iss.registries.committed.anchor(sink);
  assert.equal(w.iss.registries.committed.verifyAgainst(sink).ok, true);
  w.iss.registries.committed.restore(before);
  const v = w.iss.registries.committed.verifyAgainst(sink);
  assert.equal(v.ok, false);
  assert.match(v.reason, /visszaállítás/);
});

test('MIP-CONF-752: outcome UNCERTAIN receipthez tartozó benyújtott fej-levél: nincs COMMITTED-bejegyzés, a jti RECONCILING', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = await committed(w, s, { outcome: 'UNCERTAIN' });
  const a = anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), receipt(w, p, { outcome: 'UNCERTAIN' })]]) });
  assert.equal(a.committed[0].entry, false);
  const b = w.iss.bindings.get(`${hex(s.digest)}:0`);
  assert.equal(b.committed, null);
  assert.equal(b.reconciling, true);
});

async function committedAndAnchored(w, s) {
  const p = await committed(w, s);
  const a = anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), receipt(w, p)]]) });
  assert.equal(a.committed[0].entry, true);
  return p;
}

const delContent = (p, basis) => ['delete_committed_entry', p.payload.get(7), p.payload.get('package_digest'), p.payload.get('binding_index'), basis];

test('MIP-CONF-759: delete_committed_entry érvényes, horgonyzott, nem kompromittált tárból való levél bejegyzésére: hatástalan, riasztás, új Permit elutasítva', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = await committedAndAnchored(w, s);
  const r = ownerSend(w, 'delete_committed_entry', delContent(p, 'compromised_store'));
  assert.equal(r.get('applied'), false);
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'delete_committed_entry_ineffective').length, 1);
  assert.match(issue(w, s).rejection.hint, /COMMITTED/);
});

/** A forrás-tár utólagos kompromittálása: hiányzó hármas a következő benyújtásban (MIP-PROTO-44). */
async function compromiseStore(w) {
  const extra = seal(w, { domain: 'github:o/extra' });
  await committed(w, extra);
  const r = anchor(w, w.store, { mutate: (sub) => ({ ...sub, triples: sub.triples.slice(1) }) });
  assert.equal(r.compromised, true);
}

test('MIP-CONF-760: delete_committed_entry utóbb kompromittáltnak minősített tárból való forrás-levél bejegyzésére, szabad utód-kötéssel: a bejegyzés törölve, új Permit kiadható', async () => {
  const w = makeWorld();
  const s = seal(w, { expiresAt: w.now() + 7200 });
  const p = await committedAndAnchored(w, s);
  await compromiseStore(w);
  makeStore(w, 'exec-store-2', 2); // utód tár, a kötésre rekord nélkül
  const r = ownerSend(w, 'delete_committed_entry', delContent(p, 'compromised_store'));
  assert.equal(r.get('applied'), true);
  w.clock.t = p.payload.get(4) + 3600;
  assert.ok(issue(w, s).payload);
});

test('MIP-CONF-773: delete_committed_entry a (b) címen, miközben a kibocsátó horgony-nyilvántartása szerint a levél horgonyzott fejben áll: hatástalan, riasztás', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = await committedAndAnchored(w, s);
  const r = ownerSend(w, 'delete_committed_entry', delContent(p, 'not_anchored'));
  assert.equal(r.get('applied'), false);
  assert.ok(w.iss.alerts.some((a) => a.kind === 'delete_committed_entry_ineffective'));
  assert.ok(w.iss.bindings.get(`${hex(s.digest)}:0`).committed);
});

test('MIP-CONF-774: delete_committed_entry kompromittált tárból való forrás-levélre, foglalt utód-kötés mellett: a bejegyzés törölve, a kötés RECONCILING, új Permit release_binding nélkül elutasítva', async () => {
  const w = makeWorld();
  const s = seal(w, { expiresAt: w.now() + 7200 });
  const p = await committedAndAnchored(w, s);
  // utód tár előd-importtal: a kötést a COMMITTED levél foglalja
  const succ = makeStore(w, 'exec-store-2', 2, { register: false });
  const reatt = reattestation(w.K.owner, { counterId: succ.ids.counterId, chainId: succ.ids.chainId, predecessorChainId: w.ids.chainId });
  w.iss.registerStore({ storeId: 'exec-store-2', reattestation: reatt, epoch: succ.lease.epoch });
  w.iss.setInitialAnchor('exec-store-2', { size: 0, root: new Uint8Array(32), counter: succ.store.lastHead.counter, chain: succ.store.lastHead.chain });
  importPredecessor(succ.store, { predecessor: w.store, reattestation: reatt, lease: succ.lease });
  w.iss.stores.get('exec-store-2').leafRecords = [...succ.store.records];
  await compromiseStore(w);
  const r = ownerSend(w, 'delete_committed_entry', delContent(p, 'compromised_store'));
  assert.equal(r.get('applied'), true);
  const b = w.iss.bindings.get(`${hex(s.digest)}:0`);
  assert.equal(b.committed, null);
  assert.equal(b.reconciling, true);
  w.clock.t = p.payload.get(4) + 3600;
  assert.match(issue(w, s).rejection.hint, /RECONCILING/);
  const rel = ownerSend(w, 'release_binding', ['release_binding', p.payload.get(7), s.digest, 0, 'owner_resolution']);
  assert.equal(rel.get('applied'), true);
  assert.ok(issue(w, s).payload);
});
