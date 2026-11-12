// P2a, kibocsátó: a tulajdonosi objektumok (MIP-OBJ-27, MIP-DEF-20) és a kötés-felszabadítás (MIP-PROTO-13 (4), MIP-OBJ-26),
// valamint a RECONCILING / COMMITTED kötésre adott új Permit (MIP-PROTO-13). A tesztnevek a 12.2 CONF-azonosítói.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { makeWorld, seal, issue, consume, anchor, keys, signAs, M } from './p2a/world.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { encode } from '../src/cbor.js';
import { writeReceipt } from '../src/executor/stub.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** REJECTED, bizonyíték nélküli kötés horgonyzva (a kibocsátó szerint a Permit lejáratáig foglalt). */
async function rejectedBinding(w, { reason = 'cas_conflict' } = {}) {
  const s = seal(w);
  const p = issue(w, s);
  const r = await consume(w, p, { effect: async () => ({ rejected: true, reason }) });
  assert.equal(r.result.state, 'REJECTED');
  assert.equal(anchor(w, w.store).accepted, true);
  return { s, p };
}

function ownerRecord(w, content, { cred = 'ownerWebauthn', nonce, iat = w.now(), extra } = {}) {
  const n = nonce ?? w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])).get('nonce');
  const rec = assertionRecord(w.K[cred], content, { nonce: n, iat });
  if (extra) extra(rec);
  return rec;
}

const send = (w, kind, record) => w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', kind], ['record', record]]));
const releaseContent = (p, jti = p.payload.get(7)) => ['release_binding', jti, p.payload.get('package_digest'), p.payload.get('binding_index'), 'owner_resolution'];

test('MIP-CONF-712: hiteles bizonyíték nélküli REJECTED kötés: a tulajdonosi visszavonási objektum után a kötés szabad, új Permit kiadható', async () => {
  const w = makeWorld();
  const { s, p } = await rejectedBinding(w);
  assert.equal(issue(w, s).rejection?.code, 'E_PRECONDITION_FAILED');
  const r = send(w, 'release_binding', ownerRecord(w, releaseContent(p)));
  assert.equal(r.get('applied'), true);
  assert.ok(issue(w, s).payload);
});

test('MIP-CONF-718: a kibocsátói pillanatkép a jti-t visszavontként sorolja, de tulajdonosi objektum nincs: a bizonyíték nélküli REJECTED kötés nem szabadul', async () => {
  const w = makeWorld();
  const { s, p } = await rejectedBinding(w);
  w.iss.revoke(hex(p.payload.get(7)));
  const r = issue(w, s);
  assert.equal(r.rejection?.code, 'E_PRECONDITION_FAILED');
  assert.match(r.rejection.hint, /bizonyíték nélküli REJECTED/);
});

test('MIP-CONF-728: COSE_Sign1 alakú „tulajdonosi” visszavonási objektum (nem WebAuthn-assertion): nem fogadható, a kötés nem szabadul', async () => {
  const w = makeWorld();
  const { s, p } = await rejectedBinding(w);
  const cose = signAs(w.K.owner, 'policy', M([[6, w.now()], ['content', releaseContent(p)]]));
  const r = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'release_binding'], ['object', cose]]));
  assert.equal(r.get('applied'), false);
  assert.ok(issue(w, s).rejection);
});

test('MIP-CONF-729: a challenge nem SHA-256(nonce ‖ a content determinisztikus CBOR-tömbje): nem fogadható', async () => {
  const w = makeWorld();
  const { s, p } = await rejectedBinding(w);
  const rec = ownerRecord(w, ['release_binding', new Uint8Array(16), p.payload.get('package_digest'), 0, 'x']);
  rec.set('content', releaseContent(p)); // a content más, mint amire a challenge szól
  assert.equal(send(w, 'release_binding', rec).get('reason'), 'E_CHALLENGE');
  assert.ok(issue(w, s).rejection);
});

test('MIP-CONF-735: tulajdonosi visszavonási assertion key_class B (szoftverkulcs) mandátum-bejegyzésű autentikátorral: nem fogadható', async () => {
  const w = makeWorld({ mandate: (m) => { for (const c of m.get('credentials')) if (c.get('role') === 'owner') c.set('key_class', 'B'); return m; } });
  const { s, p } = await rejectedBinding(w);
  assert.equal(send(w, 'release_binding', ownerRecord(w, releaseContent(p))).get('reason'), 'E_KEY_CLASS');
  assert.ok(issue(w, s).rejection);
});

test('MIP-CONF-755: a mandátumban key_class B bejegyzésű credential tulajdonosi objektuma (a rekord maga key_class-t nem hordoz): nem hat', async () => {
  const w = makeWorld({ mandate: (m) => { for (const c of m.get('credentials')) if (c.get('role') === 'owner') c.set('key_class', 'B'); return m; } });
  const { p } = await rejectedBinding(w);
  const rec = ownerRecord(w, releaseContent(p));
  assert.equal(rec.has('key_class'), false);
  assert.equal(send(w, 'release_binding', rec).get('applied'), false);
});

test('MIP-CONF-736: a content nem kanonikus CBOR-tömb, más mezősorrendű, vagy a challenge base64 a base64url helyett: nem fogadható', async () => {
  const w = makeWorld();
  const { p } = await rejectedBinding(w);
  const c = releaseContent(p);
  const reordered = [c[1], c[0], c[2], c[3], c[4]];
  assert.equal(send(w, 'release_binding', ownerRecord(w, reordered)).get('applied'), false);
  const asMap = ownerRecord(w, c); asMap.set('content', new Map(c.map((x, i) => [i, x])));
  assert.equal(send(w, 'release_binding', asMap).get('applied'), false);
  const b64 = ownerRecord(w, c, { extra: (rec) => {
    const a = rec.get('assertion');
    const cd = JSON.parse(Buffer.from(a.get('clientDataJSON')).toString());
    cd.challenge = Buffer.from(cd.challenge, 'base64url').toString('base64');
    a.set('clientDataJSON', new TextEncoder().encode(JSON.stringify(cd)));
  } });
  const r = send(w, 'release_binding', b64);
  assert.equal(r.get('applied'), false);
  assert.ok(['E_CHALLENGE_ENCODING', 'E_CHALLENGE', 'E_SIGNATURE'].includes(r.get('reason')));
});

test('MIP-CONF-741: tulajdonosi assertion-rekord kibocsátói nonce nélkül, 15 bájtos nonce-szal, vagy elhasznált nonce-szal: nem fogadható', async () => {
  const w = makeWorld();
  const { s, p } = await rejectedBinding(w);
  assert.equal(send(w, 'release_binding', ownerRecord(w, releaseContent(p), { nonce: new Uint8Array(16).fill(5) })).get('applied'), false); // nem a kibocsátóé
  assert.equal(send(w, 'release_binding', ownerRecord(w, releaseContent(p), { nonce: new Uint8Array(15).fill(5) })).get('reason'), 'E_NONCE');
  const noNonce = ownerRecord(w, releaseContent(p)); noNonce.delete('nonce');
  assert.equal(send(w, 'release_binding', noNonce).get('applied'), false);
  const n = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])).get('nonce');
  assert.equal(send(w, 'release_binding', ownerRecord(w, releaseContent(p), { nonce: n })).get('applied'), true);
  assert.equal(send(w, 'release_binding', ownerRecord(w, releaseContent(p), { nonce: n })).get('reason'), 'E_NONCE_REUSED');
  assert.ok(issue(w, s).payload);
});

test('MIP-CONF-742: a content-ben más kötés (package_digest vagy binding_index) áll, mint a felszabadítandó: nem hat', async () => {
  const w = makeWorld();
  const { s, p } = await rejectedBinding(w);
  const c = releaseContent(p);
  assert.equal(send(w, 'release_binding', ownerRecord(w, [c[0], c[1], new Uint8Array(32).fill(1), c[3], c[4]])).get('applied'), false);
  assert.equal(send(w, 'release_binding', ownerRecord(w, [c[0], c[1], c[2], 1, c[4]])).get('applied'), false);
  assert.ok(issue(w, s).rejection);
});

test('MIP-CONF-747: régi, fel nem használt release_binding objektum a jti-A-ra, miközben a kötést jti-B zárja: nem old fel', async () => {
  const w = makeWorld();
  const { s, p } = await rejectedBinding(w);
  const old = ownerRecord(w, releaseContent(p)); // jti-A-ra, még nem beküldve
  assert.equal(send(w, 'release_binding', ownerRecord(w, releaseContent(p))).get('applied'), true);
  const pB = issue(w, s);
  assert.ok(pB.payload);
  const rB = await consume(w, pB, { effect: async () => ({ rejected: true, reason: 'cas_conflict' }) });
  assert.equal(rB.result.state, 'REJECTED');
  assert.equal(anchor(w, w.store).accepted, true);
  assert.equal(send(w, 'release_binding', old).get('applied'), false);
  assert.ok(issue(w, s).rejection);
});

test('MIP-CONF-748: release_binding op-ú objektummal kísérelt COMMITTED-bejegyzés-törlés (vagy fordítva): nem hat', async () => {
  const w = makeWorld();
  const { p } = await rejectedBinding(w);
  assert.equal(send(w, 'delete_committed_entry', ownerRecord(w, releaseContent(p))).get('reason'), 'E_OP');
  const del = ['delete_committed_entry', ...releaseContent(p).slice(1)];
  assert.equal(send(w, 'release_binding', ownerRecord(w, del)).get('reason'), 'E_OP');
});

test('MIP-CONF-756: tulajdonosi objektum, amely a content-ben és a rekord szintjén is (eltérő) iat-ot hordoz: séma-hiba', async () => {
  const w = makeWorld();
  const { p } = await rejectedBinding(w);
  assert.equal(send(w, 'release_binding', ownerRecord(w, [...releaseContent(p), w.now() - 5])).get('reason'), 'E_CONTENT_SCHEMA');
});

test('MIP-CONF-511: outcome UNCERTAIN / state RECONCILING után automatikus újraaktiválás emberi feloldás nélkül: elutasítva', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  w.store.attempt({ jti: p.payload.get(7), packageDigest: p.payload.get('package_digest'), bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: p.payload.get(4) + 300 }, w.lease);
  w.iss.markActivated(hex(p.payload.get(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  w.store.reconcile(p.payload.get(7), w.lease);
  assert.equal(anchor(w, w.store).accepted, true);
  const again = issue(w, s);
  assert.equal(again.rejection?.code, 'E_PRECONDITION_FAILED');
  assert.match(again.rejection.hint, /RECONCILING/);
});

test('MIP-CONF-537: RECONCILING rekord, a Permit lejárata (not_after + anchor_grace) után automatikus új Permit: elutasítva', async () => {
  const w = makeWorld();
  const s = seal(w, { expiresAt: w.now() + 7200 });
  const p = issue(w, s);
  w.store.attempt({ jti: p.payload.get(7), packageDigest: p.payload.get('package_digest'), bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: p.payload.get(4) + 300 }, w.lease);
  w.iss.markActivated(hex(p.payload.get(7)), { storeId: 'exec-store-1', writerEpoch: w.lease.epoch });
  w.store.reconcile(p.payload.get(7), w.lease);
  assert.equal(anchor(w, w.store).accepted, true);
  w.clock.t = p.payload.get(4) + w.iss.policy.payload.get('anchor_grace') + 60;
  assert.equal(issue(w, s).rejection?.code, 'E_PRECONDITION_FAILED');
});

test('MIP-CONF-536: kanári package_digest-re a Permit lejárata (not_after + anchor_grace) után új Permit: elutasítva', () => {
  const w = makeWorld();
  const s = seal(w, { expiresAt: w.now() + 7200 });
  const p = issue(w, s);
  w.iss.updateCanary([s.digest]);
  w.clock.t = p.payload.get(4) + w.iss.policy.payload.get('anchor_grace') + 1;
  assert.equal(issue(w, s).rejection?.code, 'E_PRECONDITION_FAILED');
  assert.ok(w.iss.alerts.some((a) => a.kind === 'canary_permit_request'));
});

test('MIP-CONF-671: COMMITTED kötésre új Permit-kérés: elutasítva', async () => {
  const w = makeWorld();
  const s = seal(w, { expiresAt: w.now() + 7200 });
  const p = issue(w, s);
  const r = await consume(w, p);
  assert.equal(r.result.state, 'COMMITTED');
  const rc = writeReceipt({ permit: p, outcome: 'REQUEST_DISPATCHED', now: w.now, displayDigest: new Uint8Array(32), workloadId: 'x', keyStatusSnapshotId: 'kss-1', store: w.store, lease: w.lease, timeErrorBound: 120, executorKey: w.K.executor.privateKey, decision: 'approve' });
  const a = anchor(w, w.store, { receipts: new Map([[hex(p.payload.get(7)), rc.bytes]]) });
  assert.equal(a.accepted, true);
  assert.equal(a.committed[0].entry, true);
  w.clock.t = p.payload.get(4) + 3600;
  const again = issue(w, s);
  assert.equal(again.rejection?.code, 'E_PRECONDITION_FAILED');
  assert.match(again.rejection.hint, /COMMITTED/);
});

export { keys, encode, createHash };
