// P5a broker (src/broker/): MIP-WIRE-4…12 és a brokerre szóló MIP-DIV-1, a 12.9 CONF-azonosítóival. A cél egy mock szerver a
// teszt-CA alatt, amely a beérkezett bájtot naplózza; a „nincs küldés” mérése a cél-útvonalra érkezett keretek száma.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { brokerWorld, dispatch, bindingRequest, statement, transformMap, SECRET, HOST, PATH0 } from './p5a/broker-world.js';
import { json } from './p5a/mock-server.js';
import { seal, issue, anchor, M, makeWorld, SPIFFE, DISPLAY, signAs, __buildUncheckedPackageForTests } from './p2a/world.js';
import { observeBundle } from './p2a/bundle.js';
import { httpBinding } from '../src/executor/package.js';
import { wireDigest } from '../src/broker/wire.js';
import { nonDispatchDecision } from '../src/broker/non-dispatch.js';
import { brokerReceiptPayload, assertNoSecrets } from '../src/broker/receipt-guard.js';
import { observeReceiptPayload } from '../src/executor/receipt.js';
import { sign as coseSign, ALG } from '../src/cose.js';
import { encode, decode } from '../src/cbor.js';
import { digest } from '../src/digest.js';
import { BadRequest } from '../src/issuer/rejection.js';
import { verifyBundle } from '../src/verifier/index.js';
import { RECEIPT_TYP } from '../src/executor/receipt.js';
import { Outbox } from '../src/broker/outbox.js';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const utf8 = (b) => Buffer.from(b).toString('utf8');
const effectFrames = (bw) => bw.executed.length;
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
/** Nem deklarált bájt változik: a küldő réteg a törzs egy bájtját átírja. */
const flipBody = (bytes) => { const b = Buffer.from(bytes); b[b.length - 2] = 0x31; return new Uint8Array(b); };

async function withBroker(o, fn) {
  const bw = await brokerWorld(o);
  try { return await fn(bw); } finally { await bw.close(); }
}

test('MIP-CONF-104: a broker a deklarált transzformációt alkalmazza, a kimenő bájt újraszámolva egyezik; küldés, a wire_digest a receiptben (és MIP-DIV-1: wire_digest ≠ action_digest)', async () => {
  await withBroker({}, async (bw) => {
    const r = await dispatch(bw);
    assert.equal(r.result.state, 'COMMITTED');
    assert.equal(effectFrames(bw), 1);
    const raw = bw.mock.log[0].raw;
    assert.ok(same(raw, r.prep.expected), 'a vezetéken az újraszámolt bájt');
    assert.ok(same(wireDigest(raw), r.prep.wireDigest));
    assert.match(utf8(raw), /\r\nauthorization: Bearer /, 'a deklarált titok-fejléc kitöltve');
    assert.ok(!same(r.prep.wireDigest, r.s.pkg.get('bindings')[0].get('action_digest')), 'MIP-DIV-1: a wire_digest nem az action_digest');
    const base = observeReceiptPayload({ permit: r.p.payload, outcome: 'REQUEST_DISPATCHED', iat: bw.w.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: 'kss-1', storeId: bw.w.store.storeId, writerEpoch: bw.w.lease.epoch, timeErrorBound: 120, inventoryAtConsumption: 'clean', receiptSeq: 0, previousCoreDigest: null, decision: 'approve' });
    const rc = brokerReceiptPayload(base, { wireDigest: r.result.detail.wireDigest, secretValues: [SECRET] });
    assert.ok(same(rc.get('wire_digest'), wireDigest(raw)));
  });
});

test('MIP-CONF-138: nem deklarált bájt változik, a broker nem küld, egyik kötés sem COMMITTED, a megbízható szolgáltató dedup-ablakon belüli válasza bizonyít: a jti elfogy, REJECTED wire_mismatch, APPROVED_REQUEST, a kötés szabadul (PREPARED → SEALED)', async () => {
  await withBroker({ broker: { frameHook: flipBody }, statement: (req, bw) => statement(bw.w, bw.lastPkg) }, async (bw) => {
    const s = seal(bw.w);
    bw.lastPkg = s.digest;
    const r = await dispatch(bw, { sealed: s });
    assert.equal(effectFrames(bw), 0, 'nincs küldés a célra');
    assert.equal(r.result.state, 'REJECTED');
    assert.equal(r.result.reason, 'wire_mismatch');
    const rec = bw.w.store.recordOf(r.p.payload.get(7));
    assert.equal(rec.get('outcome'), 'APPROVED_REQUEST');
    assert.ok(same(rec.get('wire_evidence_hash'), digest('input', r.result.detail.evidence)), 'a wire_evidence_hash a bizonyíték változatlan COSE-bájtjáé');
    assert.throws(() => bw.w.store.attempt({ jti: r.p.payload.get(7), packageDigest: s.digest, bindingIndex: 0, attemptedAt: bw.w.now(), timeErrorBound: 120, heldUntil: bw.w.now() + 60 }, bw.w.lease), /E_REPLAY/, 'a jti elfogyott');
    assert.equal(anchor(bw.w, bw.w.store, { evidence: [r.result.detail.evidence] }).accepted, true);
    const again = issue(bw.w, s);
    assert.ok(again.payload, `új Permit a kötésre: ${again.rejection?.message}`);
  });
});

test('MIP-CONF-139: a broker a kliens nyers keretét továbbítaná a strukturált szerializálás helyett; küldés nincs', async () => {
  const rawClient = new TextEncoder().encode(`PATCH ${PATH0} HTTP/1.1\r\nHost: api.github.com\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{"sha": "0"}`);
  await withBroker({ broker: { frameHook: (b, ctx) => ctx.clientFrame } }, async (bw) => {
    const r = await dispatch(bw, { prepare: { clientFrame: rawClient } });
    assert.equal(effectFrames(bw), 0);
    assert.equal(r.prep.mismatch, 'wire_bytes');
    assert.notEqual(r.result.state, 'COMMITTED');
  });
});

test('MIP-CONF-140: a normalizálás csak a hashben történik, a vezetéken az eredeti keret menne; elutasítva', async () => {
  // a hash a kanonikus (JCS) törzsön, a küldő réteg az eredeti törzs-szöveget tenné a vezetékre
  const original = (b) => new TextEncoder().encode(utf8(b).replace('{"sha":"0"}', '{ "sha" : "0" }').replace('content-length: 11', 'content-length: 15'));
  await withBroker({ broker: { frameHook: original } }, async (bw) => {
    const r = await dispatch(bw);
    assert.equal(effectFrames(bw), 0);
    assert.equal(r.prep.mismatch, 'wire_bytes');
    assert.equal(r.result.state, 'RECONCILING', 'bizonyíték nélkül nincs visszalépés');
  });
});

test('MIP-CONF-142: T34: `100.0` a kérésben; a kanonikus bájt `100`, a vezetéken a strukturált szerializálás `100`-at visz, a nyers `100.0` továbbítása negatív eset', async () => {
  const clientJson = '{"amount":100.0}';
  const body = JSON.parse(clientJson);
  const bindings = [httpBinding({ host: HOST, method: 'PATCH', path: PATH0, body: '{"amount":100}', domain: 'github:o/r' })];
  const req = { ...bindingRequest(), body };
  await withBroker({}, async (bw) => {
    const r = await dispatch(bw, { sealed: seal(bw.w, { bindings }), request: req });
    assert.equal(r.result.state, 'COMMITTED');
    assert.match(utf8(bw.mock.log[0].raw), /\r\n\r\n\{"amount":100\}$/);
    assert.ok(!utf8(bw.mock.log[0].raw).includes('100.0'));
  });
  await withBroker({ broker: { frameHook: (b) => new TextEncoder().encode(utf8(b).replace('{"amount":100}', clientJson).replace('content-length: 14', 'content-length: 16')) } }, async (bw) => {
    const r = await dispatch(bw, { sealed: seal(bw.w, { bindings }), request: req });
    assert.equal(effectFrames(bw), 0, 'a nyers 100.0 nem megy ki');
    assert.equal(r.prep.mismatch, 'wire_bytes');
  });
});

test('MIP-CONF-147: T34: a szolgáltató a kapott bájtot normalizálja; a wire_digest a ténylegesen küldött bájtra szól, és a szolgáltatói normalizálás nem írja felül', async () => {
  const routes = (req) => {
    if (req.target !== PATH0) return undefined;
    const normalized = new TextEncoder().encode(`${req.method} ${req.target}\n${req.headers.map(([n, v]) => `${n}:${v}`).sort().reverse().join('\n')}\n${utf8(req.body)}`);
    return json(200, { provider_digest: Buffer.from(digest('wire-digest', normalized)).toString('hex') });
  };
  await withBroker({ routes }, async (bw) => {
    const r = await dispatch(bw);
    assert.equal(r.result.state, 'COMMITTED');
    const sent = bw.mock.log.find((e) => e.req.target === PATH0).raw;
    const provider = JSON.parse(utf8(r.result.detail.response.body)).provider_digest;
    assert.ok(same(r.result.detail.wireDigest, wireDigest(sent)), 'a wire_digest a küldött bájté');
    assert.notEqual(Buffer.from(r.result.detail.wireDigest).toString('hex'), provider, 'a szolgáltatói normalizálás nem írja felül');
  });
});

test('MIP-CONF-148: a broker a deklarált mezőkön túl ír; küldés nincs (és a nem deklarált titok-mező a vezetékre nem kerül)', async () => {
  await withBroker({ broker: { frameHook: (b) => new TextEncoder().encode(utf8(b).replace('connection: close\r\n', 'connection: close\r\nx-api-key: leaked\r\n')) } }, async (bw) => {
    const r = await dispatch(bw);
    assert.equal(effectFrames(bw), 0);
    assert.equal(r.prep.mismatch, 'wire_bytes');
  });
  await withBroker({}, async (bw) => {
    await dispatch(bw);
    const raw = utf8(bw.mock.log[0].raw);
    assert.ok(!raw.includes('x-api-key'), 'csak a transzformáció secret_header_fields mezője (authorization) töltődik');
    assert.equal(transformMap().get('secret_header_fields').join(), 'authorization');
  });
});

test('MIP-CONF-149: titok-érték a nyílt receiptben; a receipt-író elutasítja', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const base = observeReceiptPayload({ permit: p.payload, outcome: 'REQUEST_DISPATCHED', iat: w.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: 'kss-1', storeId: 'exec-store-1', writerEpoch: 1, timeErrorBound: 120, inventoryAtConsumption: 'clean', receiptSeq: 0, previousCoreDigest: null, decision: 'approve' });
  assert.throws(() => brokerReceiptPayload(new Map([...base, ['workload_id', `wl ${SECRET}`]]), { wireDigest: new Uint8Array(32), secretValues: [SECRET] }), /E_SECRET_IN_RECEIPT/);
  assert.throws(() => assertNoSecrets(new Map([...base, ['display_digest', new TextEncoder().encode(SECRET)]]), [SECRET]), /E_SECRET_IN_RECEIPT/);
  assert.ok(brokerReceiptPayload(base, { wireDigest: new Uint8Array(32), secretValues: [SECRET] }));
});

test('MIP-CONF-405: Permit kötött wire_digest mezővel; séma-elutasítás', () => {
  const w = makeWorld();
  const b = httpBinding({ host: HOST, method: 'PATCH', path: PATH0, body: '{"sha":"0"}', domain: 'github:o/r' });
  const bound = new Map([...b, ['wire_digest', new Uint8Array(32).fill(1)]]);
  // a lezáró már lezáráskor elutasítja (MIP-OBJ-13); a kibocsátó saját séma-elutasítása a lezáró ellenőrzése nélkül mérve
  assert.throws(() => seal(w, { bindings: [bound] }), (e) => e.rule === 'MIP-OBJ-13' && e.fieldPath === '$.bindings[0].wire_digest');
  assert.throws(() => issue(w, __buildUncheckedPackageForTests(w, { bindings: [bound] })), (e) => e instanceof BadRequest && /wire_digest/.test(e.message));
  assert.ok(issue(w, seal(w, { bindings: [b] })).payload, 'null wire_digest-tel kiadható');
});

test('MIP-CONF-406: receipt, amelyben a wire_digest nem a végrehajtó aláírt állításai közt áll; elutasítva', async () => {
  const { rc, bundleWith, w } = await observeBundle();
  const payload = new Map([...rc.payload, ['wire_digest', null]]);
  // a wire_digest az aláíratlan unprotected fejlécben (a COSE-író ilyet nem ad ki, ezért a keret utólag szerkesztett)
  const cose = decode(coseSign({ alg: ALG.ESP256, typ: RECEIPT_TYP, payload: encode(payload) }, w.K.executor.privateKey));
  const unprotected = encode([cose[0], new Map([['wire_digest', new Uint8Array(32).fill(9)]]), cose[2], cose[3]]);
  const b1 = { ...bundleWith(payload), receipt: unprotected };
  assert.notEqual(verifyBundle(b1).exitCode, 0, 'unprotected fejlécben álló wire_digest');
  const missing = new Map([...rc.payload]);
  missing.delete('wire_digest');
  assert.notEqual(verifyBundle(bundleWith(missing)).exitCode, 0, 'a receipt-magból hiányzó wire_digest');
  assert.equal(verifyBundle(bundleWith(new Map([...rc.payload, ['wire_digest', new Uint8Array(32).fill(9)]]))).exitCode, 0, 'a végrehajtó aláírt mezőjeként elfogadva');
});

test('MIP-CONF-468: hazug `reason: wire_mismatch` nem atomi, idempotencia-kulcs nélküli HTTP-célon; nincs visszalépés, RECONCILING, UNCERTAIN', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'p5a-outbox-'));
  try {
    await withBroker({ kind: 'nonatomic', idempotency: false, target: { readbackPath: '/readback' }, broker: { frameHook: flipBody, outbox: new Outbox(join(dir, 'outbox.json')) }, statement: (req, bw) => statement(bw.w, bw.lastPkg) }, async (bw) => {
      const s = seal(bw.w);
      bw.lastPkg = s.digest;
      const r = await dispatch(bw, { sealed: s });
      assert.equal(effectFrames(bw), 0);
      assert.equal(r.result.state, 'RECONCILING');
      assert.equal(r.result.outcome, 'UNCERTAIN');
      assert.equal(bw.w.store.lastStateOf(r.p.payload.get(7)), 'RECONCILING');
      assert.ok(!bw.mock.log.some((e) => e.req.target.startsWith('/.well-known')), 'nem atomi, kulcs nélküli célon a nem-kiküldés nem kérdezhető');
    });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('MIP-CONF-469: több kötés, egy COMMITTED; nincs újraaktiválás (a másik kötés eltérése RECONCILING)', async () => {
  await withBroker({ statement: (req, bw) => statement(bw.w, bw.lastPkg, { bindingIndex: 1 }) }, async (bw) => {
    const s = seal(bw.w, { n: 2 });
    bw.lastPkg = s.digest;
    const r0 = await dispatch(bw, { sealed: s });
    assert.equal(r0.result.state, 'COMMITTED');
    bw.broker.frameHook = flipBody;
    const r1 = await dispatch(bw, { sealed: s, permit: issue(bw.w, s, { bindingIndex: 1 }), request: bindingRequest(1) });
    assert.equal(r1.result.state, 'RECONCILING');
    assert.match(r1.result.detail.why, /\(a\)/);
    assert.equal(effectFrames(bw), 1);
  });
});

/** A WIRE-8 végponttól végpontig: a mock a megadott állítást adja; @returns a fogyasztás eredménye */
async function mismatchWith(stmt, o = {}) {
  return withBroker({ broker: { frameHook: flipBody }, statement: (req, bw) => stmt(bw), ...o }, async (bw) => {
    const s = seal(bw.w);
    bw.lastPkg = s.digest;
    const r = await dispatch(bw, { sealed: s });
    assert.equal(effectFrames(bw), 0);
    return { r, bw };
  });
}

test('MIP-CONF-509: a szolgáltató a dedup-ablak lejárta után „nem ismer kérést”; nincs visszalépés, RECONCILING, UNCERTAIN', async () => {
  const { r } = await mismatchWith((bw) => statement(bw.w, bw.lastPkg, { iat: bw.w.now() + bw.w.iss.policy.payload.get('dedup_window') + 10 }));
  assert.equal(r.result.state, 'RECONCILING');
  assert.equal(r.result.outcome, 'UNCERTAIN');
  assert.match(r.result.detail.why, /dedup-ablak lejárta/);
});

test('MIP-CONF-510: nem megbízható (a policy-ban nem felsorolt) szolgáltató „nem ismer kérést” válasza; nincs visszalépés', async () => {
  const { r } = await mismatchWith((bw) => statement(bw.w, bw.lastPkg, { signer: 'executor', name: 'rogue-provider' }));
  assert.equal(r.result.state, 'RECONCILING');
  assert.match(r.result.detail.why, /megbízható/);
});

test('MIP-CONF-535: a dedup-ablak a broker átvételi idejével vagy futásidejű deklarált hosszal mérve; a (c) feltétel nem teljesül, nincs visszalépés', async () => {
  // (1) futásidejű deklarált hossz: a szolgáltató hosszabb ablakot hirdet, a broker a policy-ét használja
  const routes = (req, bw) => (req.target.startsWith('/.well-known') ? { status: 200, headers: [['content-type', 'application/cose'], ['x-dedup-window', '99999999']], body: Buffer.from(statement(bw.w, bw.lastPkg, { iat: bw.w.now() + bw.w.iss.policy.payload.get('dedup_window') + 100 })) } : undefined);
  const { r } = await mismatchWith(() => null, { routes });
  assert.equal(r.result.state, 'RECONCILING');
  // (2) a broker átvételi ideje: az ablak a kötés ELSŐ attempted_at-jától, nem a broker későbbi átvételétől
  const w = makeWorld();
  const s = seal(w);
  const first = w.now();
  const policy = w.iss.policy.payload;
  const st = statement(w, s.digest, { iat: first + policy.get('dedup_window') + 50 });
  const base = { policy, target: { kind: 'provider', idempotency: true, trustedServer: 'def18-test' }, statement: st, packageDigest: s.digest, bindingIndex: 0, packageCommitted: false, priorDispatched: false };
  assert.equal(nonDispatchDecision({ ...base, firstAttemptedAt: first }).state, 'RECONCILING');
  assert.equal(nonDispatchDecision({ ...base, firstAttemptedAt: first + 100 }).state, 'REJECTED', 'kontroll: a broker átvételi idejével mérve az ablakon belül lenne');
});

test('MIP-CONF-565: a kötésre a jti1 kiküldött, a jti2 wire_mismatch-csel a jti1 első attempted_at-jától számolt ablak lejárta után; nincs visszalépés', () => {
  const w = makeWorld();
  const s = seal(w);
  const policy = w.iss.policy.payload;
  const jti1First = w.now() - policy.get('dedup_window') - 100;
  const st = statement(w, s.digest, { iat: w.now() + 60 });
  const base = { policy, target: { kind: 'provider', idempotency: true, trustedServer: 'def18-test' }, statement: st, packageDigest: s.digest, bindingIndex: 0, packageCommitted: false };
  assert.equal(nonDispatchDecision({ ...base, firstAttemptedAt: jti1First, priorDispatched: true }).state, 'RECONCILING');
  assert.equal(nonDispatchDecision({ ...base, firstAttemptedAt: jti1First, priorDispatched: false }).state, 'RECONCILING', 'az ablak a jti1 első attempted_at-jától');
  assert.equal(nonDispatchDecision({ ...base, firstAttemptedAt: w.now(), priorDispatched: false }).state, 'REJECTED', 'kontroll');
});

test('MIP-CONF-604: a szolgáltató aláírt „nem ismer kérést” válasza a kérés előtt készült (saját ideje < első attempted_at + delivery_bound); nincs visszalépés', async () => {
  const { r } = await mismatchWith((bw) => statement(bw.w, bw.lastPkg, { iat: bw.w.now() + bw.w.iss.policy.payload.get('delivery_bound') - 1 }));
  assert.equal(r.result.state, 'RECONCILING');
  assert.match(r.result.detail.why, /delivery_bound/);
});

test('MIP-CONF-702: tetszőleges wire_evidence_hash a REJECTED levélben, preimage nélkül (vagy az (a)–(c) feltételeket nem teljesítő preimage-dzsel); a kötés nem szabadul', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  const good = statement(w, s.digest);
  const rec = new Map([['state', 'REJECTED'], ['reason', 'wire_mismatch'], ['package_digest', s.digest], ['binding_index', 0], ['attempted_at', w.now()], ['wire_evidence_hash', new Uint8Array(32).fill(0x5a)]]);
  assert.equal(w.iss.verifyEvidence({ evidence: good, reason: 'wire_mismatch', record: rec, targetKind: 'provider' }), false, 'a hash preimage-e nem a bemutatott bizonyíték');
  const observed = statement(w, s.digest, { observed: true });
  const r = await (await import('./p2a/world.js')).consume(w, p, { effect: async () => ({ rejected: true, reason: 'wire_mismatch', evidence: observed }) });
  assert.equal(r.result.state, 'REJECTED');
  const att = w.store.attempt({ jti: new Uint8Array(16).fill(0x77), packageDigest: s.digest, bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: w.now() + 60 }, w.lease);
  assert.equal(att.state, 'REJECTED', 'a (b)-t nem teljesítő preimage nem szabadít');
  assert.equal(att.reason, 'store_conflict');
});

test('MIP-CONF-717: előfeltétel nélküli célon a kibocsátó saját lekérése a jelen állapotról; a kötés nem szabadul (csak MIP-DEF-18 válasz szabadíthat)', async () => {
  const bindings = [httpBinding({ host: HOST, method: 'PATCH', path: PATH0, body: '{"sha":"0"}', domain: 'github:o/r', precondition: 'none' })];
  const ownFetch = (bw) => signAs(bw.w.K.issuer, 'server-statement', M([[1, 'riftseal-issuer'], [6, bw.w.now() + 60], ['package_digest', bw.lastPkg], ['binding_index', 0], ['transition_observed', false]]));
  await withBroker({ kind: 'atomic', broker: { frameHook: flipBody }, statement: (req, bw) => ownFetch(bw) }, async (bw) => {
    const s = seal(bw.w, { bindings });
    bw.lastPkg = s.digest;
    const r = await dispatch(bw, { sealed: s });
    assert.equal(r.result.state, 'RECONCILING');
    assert.equal(bw.w.iss.verifyEvidence({ evidence: ownFetch(bw), reason: 'wire_mismatch', record: new Map([['package_digest', s.digest], ['binding_index', 0], ['attempted_at', bw.w.now()], ['wire_evidence_hash', digest('input', ownFetch(bw))]]), targetKind: 'atomic' }), false);
  });
});
