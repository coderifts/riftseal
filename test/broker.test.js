// P5a broker (src/broker/): MIP-WIRE-4…12 and the broker part of MIP-DIV-1, with the 12.9 CONF ids. The target is a mock server
// under the test CA that logs the received bytes; "no send" is measured as the number of frames received on the target route.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { brokerWorld, dispatch, statement, transformMap, SECRET, HOST, PATH0 } from './p5a/broker-world.js';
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
/** An undeclared byte changes: the sending layer rewrites one body byte. */
const flipBody = (bytes) => { const b = Buffer.from(bytes); b[b.length - 2] = 0x31; return new Uint8Array(b); };

async function withBroker(o, fn) {
  const bw = await brokerWorld(o);
  try { return await fn(bw); } finally { await bw.close(); }
}

test('MIP-CONF-104: the broker applies the declared transformation, the recomputed outgoing bytes match; sent, the wire_digest is in the receipt (and MIP-DIV-1: wire_digest ≠ action_digest)', async () => {
  await withBroker({}, async (bw) => {
    const r = await dispatch(bw);
    assert.equal(r.result.state, 'COMMITTED');
    assert.equal(effectFrames(bw), 1);
    const raw = bw.mock.log[0].raw;
    // audit-4 (M14): the prepare result carries no outgoing bytes (they hold the secret); the wire digest is the measure
    assert.equal(r.prep.expected, undefined, 'no outgoing bytes in the prepare result');
    assert.ok(same(wireDigest(raw), r.prep.wireDigest));
    assert.match(utf8(raw), /\r\nauthorization: Bearer /, 'the declared secret header is filled');
    assert.ok(!same(r.prep.wireDigest, r.s.pkg.get('bindings')[0].get('action_digest')), 'MIP-DIV-1: the wire_digest is not the action_digest');
    const base = observeReceiptPayload({ permit: r.p.payload, outcome: 'REQUEST_DISPATCHED', iat: bw.w.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: 'kss-1', storeId: bw.w.store.storeId, writerEpoch: bw.w.lease.epoch, timeErrorBound: 120, inventoryAtConsumption: 'clean', receiptSeq: 0, previousCoreDigest: null, decision: 'approve' });
    const rc = brokerReceiptPayload(base, { wireDigest: r.result.detail.wireDigest, secretValues: [SECRET] });
    assert.ok(same(rc.get('wire_digest'), wireDigest(raw)));
  });
});

test('MIP-CONF-138: an undeclared byte changes, the broker does not send, no binding is COMMITTED, the trusted provider reply within the dedup window is evidence: the jti is consumed, REJECTED wire_mismatch, APPROVED_REQUEST, the binding is released (PREPARED → SEALED), the REJECTED leaf records the step-back and its reason', async () => {
  await withBroker({ broker: { frameHook: flipBody }, statement: (req, bw) => statement(bw.w, bw.lastPkg) }, async (bw) => {
    const s = seal(bw.w);
    bw.lastPkg = s.digest;
    const r = await dispatch(bw, { sealed: s });
    assert.equal(effectFrames(bw), 0, 'no send to the target');
    assert.equal(r.result.state, 'REJECTED');
    assert.equal(r.result.reason, 'wire_mismatch');
    const rec = bw.w.store.recordOf(r.p.payload.get(7));
    assert.equal(rec.get('state'), 'REJECTED', 'the step-back is recorded by the REJECTED leaf of the store, not by the receipt core (MIP-WIRE-8)');
    assert.equal(rec.get('reason'), 'wire_mismatch', 'the leaf records the reason of the step-back');
    assert.equal(rec.get('outcome'), 'APPROVED_REQUEST');
    assert.ok(same(rec.get('wire_evidence_hash'), digest('input', r.result.detail.evidence)), 'the wire_evidence_hash is that of the unchanged COSE bytes of the evidence');
    assert.throws(() => bw.w.store.attempt({ jti: r.p.payload.get(7), packageDigest: s.digest, bindingIndex: 0, attemptedAt: bw.w.now(), timeErrorBound: 120, heldUntil: bw.w.now() + 60 }, bw.w.lease), /E_REPLAY/, 'the jti is consumed');
    assert.equal(anchor(bw.w, bw.w.store, { evidence: [r.result.detail.evidence] }).accepted, true);
    const again = issue(bw.w, s);
    assert.ok(again.payload, `new Permit for the binding: ${again.rejection?.message}`);
  });
});

test('MIP-CONF-139: the broker would forward the raw client frame instead of the structured serialization; no send', async () => {
  const rawClient = new TextEncoder().encode(`PATCH ${PATH0} HTTP/1.1\r\nHost: api.github.com\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{"sha": "0"}`);
  await withBroker({ broker: { frameHook: (b, ctx) => ctx.clientFrame } }, async (bw) => {
    const r = await dispatch(bw, { prepare: { clientFrame: rawClient } });
    assert.equal(effectFrames(bw), 0);
    assert.equal(r.prep.mismatch, 'wire_bytes');
    assert.notEqual(r.result.state, 'COMMITTED');
  });
});

test('MIP-CONF-140: normalization happens only in the hash, the original frame would go on the wire; rejected', async () => {
  // the hash is over the canonical (JCS) body, the sending layer would put the original body text on the wire
  const original = (b) => new TextEncoder().encode(utf8(b).replace('{"sha":"0"}', '{ "sha" : "0" }').replace('content-length: 11', 'content-length: 15'));
  await withBroker({ broker: { frameHook: original } }, async (bw) => {
    const r = await dispatch(bw);
    assert.equal(effectFrames(bw), 0);
    assert.equal(r.prep.mismatch, 'wire_bytes');
    assert.equal(r.result.state, 'RECONCILING', 'no step back without evidence');
  });
});

test('MIP-CONF-142: T34: `100.0` in the request; the canonical bytes are `100`, the structured serialization carries `100` on the wire, forwarding the raw `100.0` is the negative case', async () => {
  const clientJson = '{"amount":100.0}';
  const body = JSON.parse(clientJson);
  // audit-8 (3): the binding and the request name the port of the world's target
  const bindings = (bw) => [httpBinding({ host: bw.w.httpAuthority, method: 'PATCH', path: PATH0, body: '{"amount":100}', domain: 'github:o/r' })];
  const req = (bw) => ({ ...bw.request(), body });
  await withBroker({}, async (bw) => {
    const r = await dispatch(bw, { sealed: seal(bw.w, { bindings: bindings(bw) }), request: req(bw) });
    assert.equal(r.result.state, 'COMMITTED');
    assert.match(utf8(bw.mock.log[0].raw), /\r\n\r\n\{"amount":100\}$/);
    assert.ok(!utf8(bw.mock.log[0].raw).includes('100.0'));
  });
  await withBroker({ broker: { frameHook: (b) => new TextEncoder().encode(utf8(b).replace('{"amount":100}', clientJson).replace('content-length: 14', 'content-length: 16')) } }, async (bw) => {
    const r = await dispatch(bw, { sealed: seal(bw.w, { bindings: bindings(bw) }), request: req(bw) });
    assert.equal(effectFrames(bw), 0, 'the raw 100.0 is not sent');
    assert.equal(r.prep.mismatch, 'wire_bytes');
  });
});

test('MIP-CONF-147: T34: the provider normalizes the received bytes; the wire_digest covers the bytes actually sent, and the provider normalization does not override it', async () => {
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
    assert.ok(same(r.result.detail.wireDigest, wireDigest(sent)), 'the wire_digest is that of the sent bytes');
    assert.notEqual(Buffer.from(r.result.detail.wireDigest).toString('hex'), provider, 'the provider normalization does not override it');
  });
});

test('MIP-CONF-148: the broker writes beyond the declared fields; no send (and the undeclared secret field does not reach the wire)', async () => {
  await withBroker({ broker: { frameHook: (b) => new TextEncoder().encode(utf8(b).replace('connection: close\r\n', 'connection: close\r\nx-api-key: leaked\r\n')) } }, async (bw) => {
    const r = await dispatch(bw);
    assert.equal(effectFrames(bw), 0);
    assert.equal(r.prep.mismatch, 'wire_bytes');
  });
  await withBroker({}, async (bw) => {
    await dispatch(bw);
    const raw = utf8(bw.mock.log[0].raw);
    assert.ok(!raw.includes('x-api-key'), 'only the secret_header_fields field of the transformation (authorization) is filled');
    assert.equal(transformMap().get('secret_header_fields').join(), 'authorization');
  });
});

test('MIP-CONF-149: a secret value in the plain receipt; the receipt writer rejects it', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const base = observeReceiptPayload({ permit: p.payload, outcome: 'REQUEST_DISPATCHED', iat: w.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: 'kss-1', storeId: 'exec-store-1', writerEpoch: 1, timeErrorBound: 120, inventoryAtConsumption: 'clean', receiptSeq: 0, previousCoreDigest: null, decision: 'approve' });
  assert.throws(() => brokerReceiptPayload(new Map([...base, ['workload_id', `wl ${SECRET}`]]), { wireDigest: new Uint8Array(32), secretValues: [SECRET] }), /E_SECRET_IN_RECEIPT/);
  assert.throws(() => assertNoSecrets(new Map([...base, ['display_digest', new TextEncoder().encode(SECRET)]]), [SECRET]), /E_SECRET_IN_RECEIPT/);
  assert.ok(brokerReceiptPayload(base, { wireDigest: new Uint8Array(32), secretValues: [SECRET] }));
});

test('MIP-CONF-405: Permit with a bound wire_digest field; schema rejection', () => {
  const w = makeWorld();
  const b = httpBinding({ host: HOST, method: 'PATCH', path: PATH0, body: '{"sha":"0"}', domain: 'github:o/r' });
  const bound = new Map([...b, ['wire_digest', new Uint8Array(32).fill(1)]]);
  // the sealer already rejects it at sealing (MIP-OBJ-13); the issuer schema rejection is measured without the sealer check
  assert.throws(() => seal(w, { bindings: [bound] }), (e) => e.rule === 'MIP-OBJ-13' && e.fieldPath === '$.bindings[0].wire_digest');
  assert.throws(() => issue(w, __buildUncheckedPackageForTests(w, { bindings: [bound] })), (e) => e instanceof BadRequest && /wire_digest/.test(e.message));
  assert.ok(issue(w, seal(w, { bindings: [b] })).payload, 'issuable with a null wire_digest');
});

test('MIP-CONF-406: a receipt in which the wire_digest is not among the signed executor statements; rejected', async () => {
  const { rc, bundleWith, w } = await observeBundle();
  const payload = new Map([...rc.payload, ['wire_digest', null]]);
  // the wire_digest in the unsigned unprotected header (the COSE writer never emits this, so the frame is edited afterwards)
  const cose = decode(coseSign({ alg: ALG.ESP256, typ: RECEIPT_TYP, payload: encode(payload) }, w.K.executor.privateKey));
  const unprotected = encode([cose[0], new Map([['wire_digest', new Uint8Array(32).fill(9)]]), cose[2], cose[3]]);
  const b1 = { ...bundleWith(payload), receipt: unprotected };
  assert.notEqual(verifyBundle(b1).exitCode, 0, 'wire_digest in the unprotected header');
  const missing = new Map([...rc.payload]);
  missing.delete('wire_digest');
  assert.notEqual(verifyBundle(bundleWith(missing)).exitCode, 0, 'wire_digest missing from the receipt core');
  assert.equal(verifyBundle(bundleWith(new Map([...rc.payload, ['wire_digest', new Uint8Array(32).fill(9)]]))).exitCode, 0, 'accepted as a signed executor field');
});

test('MIP-CONF-468: a false `reason: wire_mismatch` on a non-atomic HTTP target without idempotency key; no step back, RECONCILING, UNCERTAIN', async () => {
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
      assert.ok(!bw.mock.log.some((e) => e.req.target.startsWith('/.well-known')), 'on a non-atomic target without key the non-dispatch cannot be queried');
    });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('MIP-CONF-469: several bindings, one COMMITTED; no reactivation (the mismatch of the other binding is RECONCILING)', async () => {
  await withBroker({ statement: (req, bw) => statement(bw.w, bw.lastPkg, { bindingIndex: 1 }) }, async (bw) => {
    const s = seal(bw.w, { n: 2 });
    bw.lastPkg = s.digest;
    const r0 = await dispatch(bw, { sealed: s });
    assert.equal(r0.result.state, 'COMMITTED');
    bw.broker.frameHook = flipBody;
    const r1 = await dispatch(bw, { sealed: s, permit: issue(bw.w, s, { bindingIndex: 1 }), request: bw.request(1) });
    assert.equal(r1.result.state, 'RECONCILING');
    assert.match(r1.result.detail.why, /\(a\)/);
    assert.equal(effectFrames(bw), 1);
  });
});

/** WIRE-8 end to end: the mock returns the given statement; @returns the consumption result */
async function mismatchWith(stmt, o = {}) {
  return withBroker({ broker: { frameHook: flipBody }, statement: (req, bw) => stmt(bw), ...o }, async (bw) => {
    const s = seal(bw.w);
    bw.lastPkg = s.digest;
    const r = await dispatch(bw, { sealed: s });
    assert.equal(effectFrames(bw), 0);
    return { r, bw };
  });
}

test('MIP-CONF-509: the provider says "unknown request" after the dedup window expired; no step back, RECONCILING, UNCERTAIN', async () => {
  const { r } = await mismatchWith((bw) => statement(bw.w, bw.lastPkg, { iat: bw.w.now() + bw.w.iss.policy.payload.get('dedup_window') + 10 }));
  assert.equal(r.result.state, 'RECONCILING');
  assert.equal(r.result.outcome, 'UNCERTAIN');
  assert.match(r.result.detail.why, /dedup window expired/);
});

test('MIP-CONF-510: "unknown request" reply of an untrusted provider (not listed in the policy); no step back', async () => {
  const { r } = await mismatchWith((bw) => statement(bw.w, bw.lastPkg, { signer: 'executor', name: 'rogue-provider' }));
  assert.equal(r.result.state, 'RECONCILING');
  assert.match(r.result.detail.why, /trusted/);
});

test('MIP-CONF-535: the dedup window measured from the broker receive time or with a runtime declared length; condition (c) is not met, no step back', async () => {
  // (1) runtime declared length: the provider advertises a longer window, the broker uses the policy one
  const routes = (req, bw) => (req.target.startsWith('/.well-known') ? { status: 200, headers: [['content-type', 'application/cose'], ['x-dedup-window', '99999999']], body: Buffer.from(statement(bw.w, bw.lastPkg, { iat: bw.w.now() + bw.w.iss.policy.payload.get('dedup_window') + 100 })) } : undefined);
  const { r } = await mismatchWith(() => null, { routes });
  assert.equal(r.result.state, 'RECONCILING');
  // (2) broker receive time: the window runs from the FIRST attempted_at of the binding, not from the later broker receive
  const w = makeWorld();
  const s = seal(w);
  const first = w.now();
  const policy = w.iss.policy.payload;
  const st = statement(w, s.digest, { iat: first + policy.get('dedup_window') + 50 });
  const base = { policy, target: { kind: 'provider', idempotency: true, trustedServer: 'def18-test' }, statement: st, packageDigest: s.digest, bindingIndex: 0, packageCommitted: false, priorDispatched: false };
  assert.equal(nonDispatchDecision({ ...base, firstAttemptedAt: first }).state, 'RECONCILING');
  assert.equal(nonDispatchDecision({ ...base, firstAttemptedAt: first + 100 }).state, 'REJECTED', 'control: measured from the broker receive time it would be within the window');
});

test('MIP-CONF-565: jti1 was dispatched for the binding, jti2 with wire_mismatch after the window counted from the first attempted_at of jti1 expired; no step back', () => {
  const w = makeWorld();
  const s = seal(w);
  const policy = w.iss.policy.payload;
  const jti1First = w.now() - policy.get('dedup_window') - 100;
  const st = statement(w, s.digest, { iat: w.now() + 60 });
  const base = { policy, target: { kind: 'provider', idempotency: true, trustedServer: 'def18-test' }, statement: st, packageDigest: s.digest, bindingIndex: 0, packageCommitted: false };
  assert.equal(nonDispatchDecision({ ...base, firstAttemptedAt: jti1First, priorDispatched: true }).state, 'RECONCILING');
  assert.equal(nonDispatchDecision({ ...base, firstAttemptedAt: jti1First, priorDispatched: false }).state, 'RECONCILING', 'the window runs from the first attempted_at of jti1');
  assert.equal(nonDispatchDecision({ ...base, firstAttemptedAt: w.now(), priorDispatched: false }).state, 'REJECTED', 'control');
});

test('MIP-CONF-604: the signed "unknown request" reply of the provider was made before the request (its own time < first attempted_at + delivery_bound); no step back', async () => {
  const { r } = await mismatchWith((bw) => statement(bw.w, bw.lastPkg, { iat: bw.w.now() + bw.w.iss.policy.payload.get('delivery_bound') - 1 }));
  assert.equal(r.result.state, 'RECONCILING');
  assert.match(r.result.detail.why, /delivery_bound/);
});

test('MIP-CONF-702: an arbitrary wire_evidence_hash in the REJECTED leaf, without preimage (or with a preimage not meeting conditions (a)–(c)); the binding is not released', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  const good = statement(w, s.digest);
  const rec = new Map([['state', 'REJECTED'], ['reason', 'wire_mismatch'], ['package_digest', s.digest], ['binding_index', 0], ['attempted_at', w.now()], ['wire_evidence_hash', new Uint8Array(32).fill(0x5a)]]);
  assert.equal(w.iss.verifyEvidence({ evidence: good, reason: 'wire_mismatch', record: rec, targetKind: 'provider' }), false, 'the preimage of the hash is not the presented evidence');
  const observed = statement(w, s.digest, { observed: true });
  const r = await (await import('./p2a/world.js')).consume(w, p, { effect: async () => ({ rejected: true, reason: 'wire_mismatch', evidence: observed }) });
  assert.equal(r.result.state, 'REJECTED');
  const att = w.store.attempt({ jti: new Uint8Array(16).fill(0x77), packageDigest: s.digest, bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: w.now() + 60 }, w.lease);
  assert.equal(att.state, 'REJECTED', 'a preimage not meeting (b) does not release');
  assert.equal(att.reason, 'store_conflict');
});

test('MIP-CONF-717: on a target without precondition the issuer own fetch of the current state; the binding is not released (only a MIP-DEF-18 reply can release)', async () => {
  // audit-8 (3): the binding names the port of the world's target
  const bindings = (bw) => [httpBinding({ host: bw.w.httpAuthority, method: 'PATCH', path: PATH0, body: '{"sha":"0"}', domain: 'github:o/r', precondition: 'none' })];
  const ownFetch = (bw) => signAs(bw.w.K.issuer, 'server-statement', M([[1, 'riftseal-issuer'], [6, bw.w.now() + 60], ['package_digest', bw.lastPkg], ['binding_index', 0], ['transition_observed', false]]));
  await withBroker({ kind: 'atomic', broker: { frameHook: flipBody }, statement: (req, bw) => ownFetch(bw) }, async (bw) => {
    const s = seal(bw.w, { bindings: bindings(bw) });
    bw.lastPkg = s.digest;
    const r = await dispatch(bw, { sealed: s });
    assert.equal(r.result.state, 'RECONCILING');
    assert.equal(bw.w.iss.verifyEvidence({ evidence: ownFetch(bw), reason: 'wire_mismatch', record: new Map([['package_digest', s.digest], ['binding_index', 0], ['attempted_at', bw.w.now()], ['wire_evidence_hash', digest('input', ownFetch(bw))]]), targetKind: 'atomic' }), false);
  });
});
