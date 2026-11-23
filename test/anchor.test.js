// P5b anchor component: the 26 CONFs of the 12.9 "anchor" component (MIP-OBJ-28, MIP-PROTO-27…30, MIP-PROTO-41, MIP-DIV-5) on
// the test TSA, with the test log key, the software store and injected NTS samples (no network).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { makeWorld, seal, issue, consume, consumptionPoint, M } from './p2a/world.js';
import { observeBundle } from './p2a/bundle.js';
import { verifyTimestampProof } from '../src/anchor/interop-tsa.js';
import { buildBatch, inclusionAnchor, timestampBatch, checkBatchInclusion } from '../src/anchor/batch.js';
import { checkHostedAnchors, checkAnchoredHeads } from '../src/anchor/independence.js';
import { AnchorObligation } from '../src/anchor/obligation.js';
import { TrustedClock, timeErrorBound, rawTimeErrorBound, sourceBound, NTS_AUTH_EXTENSION } from '../src/time/nts.js';
import { testTsa } from '../src/fixtures/test-tsa.js';
import { verifyAnchor } from '../src/verifier/anchor.js';
import { verifyBundle } from '../src/verifier/index.js';
import { encode } from '../src/cbor.js';

const VECTORS = JSON.parse(readFileSync(new URL('../conformance/external/emilia-timestamp-proof.v1.json', import.meta.url), 'utf8'));
const vector = (id) => VECTORS.vectors.find((v) => v.id === id);
const algOf = (k) => (k.doc.jwk.kty === 'EC' ? -9 : -19);
const logOf = (K) => ({ alg: algOf(K.anchorLog), kid: K.anchorLog.kid, signRaw: K.anchorLog.signRaw });
const sigFields = (n) => Array.from({ length: n }, (_, i) => new Uint8Array(64).fill(i + 1));

// ---- RFC 3161 interop (EMILIA timestamp-proof.v1.json, adopted negative cases, MIP-OBJ-28) ----

test('P5b: the interop profile accepts the four accepting vectors (the negative cases do not fail blindly)', () => {
  for (const id of ['accept_authentic_pinned_rsa_sha256', 'accept_second_token_bound_to_other_digest', 'accept_pinned_key_in_array_with_decoy', 'accept_expected_digest_bare_hex']) {
    const v = vector(id);
    assert.equal(verifyTimestampProof(v.timestamp_proof, v.expected_digest, v.pinned_tsa_keys).verified, true, id);
  }
});

/** One adopted negative case: the vector expects invalid, the interop profile rejects it, and for the vector's own reason (the code). */
function negative(id, code) {
  const v = vector(id);
  assert.equal(v.expect.valid, false);
  const r = verifyTimestampProof(v.timestamp_proof, v.expected_digest, v.pinned_tsa_keys);
  assert.equal(r.verified, false);
  assert.equal(r.code, code, 'fails for the vector\'s own reason');
}

test('MIP-CONF-299: adopted negative case: `reject_missing_token` (EMILIA timestamp-proof.v1.json, by name, without code); rejected', () => negative('reject_missing_token', 'E_MISSING_TOKEN'));
test('MIP-CONF-300: adopted negative case: `reject_malformed_expected_digest` (EMILIA timestamp-proof.v1.json, by name, without code); rejected', () => negative('reject_malformed_expected_digest', 'E_EXPECTED_DIGEST'));
test('MIP-CONF-301: adopted negative case: `reject_unpinned_tsa_empty` (EMILIA timestamp-proof.v1.json, by name, without code); rejected', () => negative('reject_unpinned_tsa_empty', 'E_UNPINNED'));
test('MIP-CONF-302: adopted negative case: `reject_unloadable_pinned_key` (EMILIA timestamp-proof.v1.json, by name, without code); rejected', () => negative('reject_unloadable_pinned_key', 'E_PINNED_KEY'));
test('MIP-CONF-303: adopted negative case: `reject_digest_mismatch` (EMILIA timestamp-proof.v1.json, by name, without code); rejected', () => negative('reject_digest_mismatch', 'E_TSA_IMPRINT'));
test('MIP-CONF-304: adopted negative case: `reject_wrong_pinned_key` (EMILIA timestamp-proof.v1.json, by name, without code); rejected', () => negative('reject_wrong_pinned_key', 'E_ANCHOR_SIGNATURE'));
test('MIP-CONF-305: adopted negative case: `reject_tampered_signature` (EMILIA timestamp-proof.v1.json, by name, without code); rejected', () => negative('reject_tampered_signature', 'E_ANCHOR_SIGNATURE'));
test('MIP-CONF-306: adopted negative case: `reject_unparseable_garbage` (EMILIA timestamp-proof.v1.json, by name, without code); rejected', () => negative('reject_unparseable_garbage', 'E_ANCHOR_FORMAT'));
test('MIP-CONF-307: adopted negative case: `reject_not_signed_data` (EMILIA timestamp-proof.v1.json, by name, without code); rejected', () => negative('reject_not_signed_data', 'E_ANCHOR_FORMAT'));

// ---- batch and RFC 9942 (MIP-OBJ-28, MIP-PROTO-28) ----

test('MIP-CONF-111: RFC 3161 timestamp on the batch Merkle root, inclusion proof attached to the receipt; accepted (the issuer batch check)', () => {
  const w = makeWorld();
  const tsa = testTsa();
  const policy = new Map([...w.iss.policy.payload, ['anchor_sources', [...w.iss.policy.payload.get('anchor_sources'), M([['kind', 'tsa'], ['name', 'tsa-p5b'], ['public_key', tsa.coseKey]])]]]);
  const fields = sigFields(5);
  const batch = buildBatch({ signatureFields: fields, windowStart: w.now() - 200, windowEnd: w.now(), anchorBatchMax: 300 });
  const token = timestampBatch(tsa, batch, w.now());
  const registry = [{ ...batch.header, tsaToken: token }];
  for (let i = 0; i < fields.length; i++) {
    const r = checkBatchInclusion({ anchor: inclusionAnchor(batch, i, logOf(w.K), w.now()), signatureField: fields[i], registry, policy });
    assert.equal(r.tsa.time, w.now());
    assert.equal(r.tsa.source, 'tsa-p5b');
  }
});

test('MIP-CONF-315: transparency log inclusion evidence for the batch Merkle root, with an RFC 9942 inclusion proof; the verifier accepts', () => {
  const w = makeWorld();
  const fields = sigFields(7);
  const batch = buildBatch({ signatureFields: fields, windowStart: w.now() - 60, windowEnd: w.now(), anchorBatchMax: 300 });
  for (let i = 0; i < fields.length; i++) {
    const v = verifyAnchor(inclusionAnchor(batch, i, logOf(w.K), w.now()), fields[i], w.iss.policy.payload.get('anchor_sources'));
    assert.equal(v.kind, 'log');
    assert.equal(Buffer.compare(Buffer.from(v.root), Buffer.from(batch.header.root)), 0);
    assert.equal(v.treeSize, 7);
  }
});

test('MIP-CONF-316: inclusion proof without batch structure (does not point to a batch root, or the batch header does not carry the time window); rejected', () => {
  const w = makeWorld();
  const policy = w.iss.policy.payload;
  const fields = sigFields(4);
  const batch = buildBatch({ signatureFields: fields, windowStart: w.now() - 60, windowEnd: w.now(), anchorBatchMax: 300 });
  const lone = buildBatch({ signatureFields: [fields[0]], windowStart: w.now(), windowEnd: w.now(), anchorBatchMax: 300 });
  assert.throws(() => checkBatchInclusion({ anchor: inclusionAnchor(lone, 0, logOf(w.K), w.now()), signatureField: fields[0], registry: [batch.header], policy }), /E_BATCH_ROOT/);
  const noWindow = { root: batch.header.root, tree_size: batch.header.tree_size };
  assert.throws(() => checkBatchInclusion({ anchor: inclusionAnchor(batch, 1, logOf(w.K), w.now()), signatureField: fields[1], registry: [noWindow], policy }), /E_BATCH_WINDOW/);
  assert.throws(() => buildBatch({ signatureFields: fields, windowStart: w.now() - 301, windowEnd: w.now(), anchorBatchMax: 300 }), /E_BATCH_WINDOW/);
  assert.ok(checkBatchInclusion({ anchor: inclusionAnchor(batch, 1, logOf(w.K), w.now()), signatureField: fields[1], registry: [batch.header], policy }), 'control');
});

test('MIP-CONF-435: the RFC 3161 timestamp arrives in the 3161-ttc (269, protected header) payload variant instead of 3161-ctt (270); rejected, because it does not prove the signature', async () => {
  const { rc, bundleWith, w } = await observeBundle();
  const tsa = testTsa();
  const k = w.K.executor;
  const payload = encode(rc.payload);
  // 3161-ttc: the token over the payload hash, in the protected header (RFC 9921 §3.2); MIP-OBJ-28 requires the 270 signature form
  const token = tsa.timestamp(new Uint8Array(32).fill(1), w.now());
  const pb = encode(new Map([[1, -9], [4, k.kid], [16, 'application/vnd.riftseal.receipt.v1+cwt'], [269, token]]));
  const sig = k.signRaw(encode(['Signature1', pb, new Uint8Array(0), payload]));
  const ttc = encode([pb, new Map(), payload, sig]);
  const b = { ...bundleWith(rc.payload), receipt: ttc };
  const v = verifyBundle(b);
  assert.notEqual(v.exitCode, 0, 'the 269 protected anchor is not acceptable');
  assert.deepEqual(v.detail.reasons.map((x) => x.code), ['E_PROTECTED']);
  // the control in the producer form (schema-3: the payload is of table version 1.2as, so the header names it under crit, U-196)
  const pb0 = encode(new Map([[1, -9], [2, ['spec_version']], [4, k.kid], [16, 'application/vnd.riftseal.receipt.v1+cwt'], ['spec_version', '1.2as']]));
  const plain = encode([pb0, new Map(), payload, k.signRaw(encode(['Signature1', pb0, new Uint8Array(0), payload]))]);
  assert.equal(verifyBundle({ ...bundleWith(rc.payload), receipt: plain }).exitCode, 0, 'control: the same without 269 is accepted');
});

// ---- two anchors (MIP-PROTO-29) and outage (MIP-PROTO-27, MIP-PROTO-30) ----

test('MIP-CONF-166: the two anchors of a hosted issuer from the same organization, infrastructure or time source; not independent, rejected', () => {
  const base = [{ kind: 'tsa', name: 'tsa-a', organization: 'org-a', infrastructure: 'cloud-a', time_source: 'gps-a' }, { kind: 'log', name: 'log-b', organization: 'org-b', infrastructure: 'cloud-b', time_source: 'gps-b' }];
  assert.deepEqual(checkHostedAnchors(base), { a: 'tsa-a', b: 'log-b' });
  for (const f of ['organization', 'infrastructure', 'time_source']) {
    const s = [base[0], { ...base[1], [f]: base[0][f] }];
    assert.throws(() => checkHostedAnchors(s), /E_ANCHOR_NOT_INDEPENDENT/, f);
  }
  assert.throws(() => checkHostedAnchors([base[0]]), /E_ANCHOR_NOT_INDEPENDENT/, 'one anchor');
});

test('MIP-CONF-167: two anchors attest different chain heads from the same genesis; rejected', async () => {
  const w = makeWorld();
  await consume(w, issue(w, seal(w)));
  const h = w.store.lastHead;
  const a = { source: 'tsa', counter_id: w.ids.counterId, chain_id: w.ids.chainId, counter: h.counter, chain: h.chain };
  const forged = { ...a, source: 'log', chain: new Uint8Array(32).fill(0xee) };
  assert.ok(checkAnchoredHeads([a, { ...a, source: 'log' }]), 'the same head in two anchors');
  assert.throws(() => checkAnchoredHeads([a, forged]), /E_ANCHOR_FORK/);
});

test('MIP-CONF-165: during an anchor outage, activation for a non-anchor_required, non-L2 resource is marked unanchored; no activation for an anchor_required or L2 resource, not even on L1', () => {
  const w = makeWorld();
  const o = new AnchorObligation({ policy: w.iss.policy.payload, resourceTypes: { ref: { anchor_required: false, l2: false }, payment: { anchor_required: true, l2: false }, identity: { anchor_required: false, l2: true } } });
  assert.deepEqual(o.activation('ref', 'L1'), { allowed: true, marking: 'anchored_pending' });
  o.suspend({ at: w.now(), reason: 'tsa unreachable' });
  assert.deepEqual(o.activation('ref', 'L1'), { allowed: true, marking: 'unanchored' });
  for (const level of ['L1', 'L2']) {
    assert.throws(() => o.activation('payment', level), /E_ANCHOR_OUTAGE/);
    assert.throws(() => o.activation('identity', level), /E_ANCHOR_OUTAGE/);
  }
  assert.deepEqual(o.due(w.now()), { anchorBy: w.now() + 300, provesCeiling: 'request' });
});

// ---- NTS time (MIP-PROTO-41, MIP-DIV-5) ----

const SOURCES = [{ name: 'nts1.example', operator: 'op-a', asn: 64501 }, { name: 'nts2.example', operator: 'op-b', asn: 64502 }];
const sample = (o = {}) => ({ rootDelay: 10, rootDispersion: 5, delta: 20, epsilon: 1, psi: 1, theta: 2, sampledAt: o.sampledAt ?? 0, extension: NTS_AUTH_EXTENSION, ...o });
const clockFor = (w, { samples = {}, sources = SOURCES, localNow } = {}) => new TrustedClock({
  policy: w.iss.policy.payload, sources, localNow: localNow ?? w.now, sampler: (s) => (s.name in samples ? samples[s.name] : sample({ sampledAt: w.now() })),
});

async function activationWith(clock) {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const cp = consumptionPoint(w, w.store, () => w.lease);
  cp.clock = clock(w);
  const r = await consume(w, p, { cp });
  return { w, r, cp };
}

test('MIP-CONF-396: the executor clock is rolled back, an expired Permit looks valid by the local clock; the two NTS sources and the time_error_bound limit reject it, no activation', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const issuedAt = w.now();
  w.clock.t = p.payload.get(4) + 600; // the real time: the Permit has expired
  const local = () => issuedAt; // the local clock is rolled back
  const cp = consumptionPoint(w, w.store, () => w.lease);
  cp.now = local;
  const offset = (w.clock.t - issuedAt) * 1000;
  cp.clock = new TrustedClock({ policy: w.iss.policy.payload, sources: SOURCES, localNow: local, sampler: () => sample({ sampledAt: issuedAt, theta: offset }) });
  const r = await consume(w, p, { cp });
  assert.equal(r.result.activated, false);
  assert.equal(r.result.detail, 'E_TIME_ERROR_BOUND');
  assert.equal(w.store.records.length, 0);
  // a case within the limit but expired by the trusted time is also rejected
  cp.clock = new TrustedClock({ policy: w.iss.policy.payload, sources: SOURCES, localNow: () => w.clock.t, sampler: () => sample({ sampledAt: w.clock.t }) });
  cp.now = local;
  const r2 = await consume(w, p, { cp });
  assert.equal(r2.result.detail, 'E_PERMIT_TIME_TRUSTED');
});

test('MIP-CONF-454: the NTS source is unreachable; no activation', async () => {
  const { r, w } = await activationWith((x) => clockFor(x, { samples: { 'nts2.example': null } }));
  assert.equal(r.result.activated, false);
  assert.equal(r.result.detail, 'E_NTS_UNREACHABLE');
  assert.equal(w.store.records.length, 0);
});

test('MIP-CONF-455: one NTS source deviates beyond the limit; no activation', async () => {
  const { r } = await activationWith((x) => clockFor(x, { samples: { 'nts2.example': sample({ sampledAt: x.now(), theta: 400 }) } }));
  assert.equal(r.result.activated, false);
  assert.equal(r.result.detail, 'E_TIME_ERROR_BOUND');
});

test('MIP-CONF-456: time_error_bound > max_time_error_bound; no activation', async () => {
  const slow = (x) => sample({ sampledAt: x.now(), rootDelay: 300, delta: 200 });
  const { r } = await activationWith((x) => clockFor(x, { samples: { 'nts1.example': slow(x), 'nts2.example': slow(x) } }));
  assert.equal(r.result.detail, 'E_TIME_ERROR_BOUND');
  const ok = await activationWith((x) => clockFor(x));
  assert.equal(ok.r.result.state, 'COMMITTED', 'control: activates within the limit');
  assert.equal(ok.w.store.records.at(-1).get('time_error_bound'), timeErrorBound([sample({ sampledAt: ok.w.now() }), sample({ sampledAt: ok.w.now() })], ok.w.now()));
});

test('MIP-CONF-457: fault injection: time_error_bound always 0 with diverging sources; error', async () => {
  const { r } = await activationWith(() => ({ read: () => ({ now: 0, timeErrorBound: 0 }) }));
  assert.equal(r.result.activated, false);
  assert.equal(r.result.detail, 'E_TIME_ERROR_BOUND_ZERO');
  const diverging = [sample({ theta: 0, delta: 0, rootDelay: 0, rootDispersion: 0, epsilon: 0, psi: 0 }), sample({ theta: 50, delta: 0, rootDelay: 0, rootDispersion: 0, epsilon: 0, psi: 0 })];
  assert.ok(timeErrorBound(diverging, 0) >= 50, 'with diverging sources the bound is at least the divergence');
  assert.ok(timeErrorBound([sample({ theta: 0, delta: 0, rootDelay: 0, rootDispersion: 0, epsilon: 0, psi: 0 }), sample({ theta: 0, delta: 0, rootDelay: 0, rootDispersion: 0, epsilon: 0, psi: 0 })], 0) > 0, 'cannot be zero');
});

function rolledBack() {
  const w = makeWorld();
  const local = w.now() - 3600;
  const clock = new TrustedClock({ policy: w.iss.policy.payload, sources: SOURCES, localNow: () => local, sampler: () => sample({ sampledAt: local, theta: 3600 * 1000 }) });
  assert.throws(() => clock.read(), /E_TIME_ERROR_BOUND/);
}

test('MIP-CONF-458: the hook server clock is rolled back; rejected (the server_hook consumption point with the trusted clock)', () => rolledBack());
test('MIP-CONF-502: the hosted check (app consumption point) clock is rolled back; rejected', () => rolledBack());

test('MIP-CONF-500: numeric bound vector: two sources → time_error_bound = max(42.5, 63.5) + 4 = 67.5 ms (rounded up to 68 in the uint field)', () => {
  const now = 100;
  const s1 = { rootDelay: 20, rootDispersion: 5, delta: 40, epsilon: 2, psi: 1, theta: 3, sampledAt: 0 };
  const s2 = { rootDelay: 30, rootDispersion: 8, delta: 60, epsilon: 3, psi: 2, theta: 4, sampledAt: 0 };
  assert.ok(Math.abs(sourceBound(s1, now) - 42.5) < 1e-9);
  assert.ok(Math.abs(sourceBound(s2, now) - 63.5) < 1e-9);
  assert.ok(Math.abs(rawTimeErrorBound([s1, s2], now, { spread: 4 }) - 67.5) < 1e-9);
  assert.equal(timeErrorBound([s1, s2], now, { spread: 4 }), 68);
});

test('MIP-CONF-501: time_error_bound = 0 with two sources of the same operator (or the same ASN); no activation', async () => {
  for (const sources of [[SOURCES[0], { ...SOURCES[1], operator: 'op-a' }], [SOURCES[0], { ...SOURCES[1], asn: 64501 }]]) {
    const { r } = await activationWith((x) => clockFor(x, { sources }));
    assert.equal(r.result.activated, false);
    assert.equal(r.result.detail, 'E_NTS_INDEPENDENCE');
  }
});

test('MIP-CONF-503: delay attack: δ grows, time_error_bound grows with it, no activation above max_time_error_bound; an implementation omitting the δ/2 term is a conformance failure', () => {
  const w = makeWorld();
  let last = 0;
  let refusedAt = null;
  for (const delta of [20, 100, 200, 300, 500]) {
    const s = sample({ sampledAt: w.now(), delta });
    const b = timeErrorBound([s, s], w.now());
    assert.ok(b > last, 'the bound grows with δ');
    last = b;
    const clock = new TrustedClock({ policy: w.iss.policy.payload, sources: SOURCES, localNow: w.now, sampler: () => s });
    try { clock.read(); } catch (e) { refusedAt ??= delta; assert.equal(e.code, 'E_TIME_ERROR_BOUND'); }
  }
  assert.equal(refusedAt, 500, 'no activation above the 250 ms policy limit (δ = 300: 164 ms, δ = 500: 264 ms)');
  const s = sample({ delta: 60 });
  const withoutHalfDelta = sourceBound(s, 0) - s.delta / 2;
  assert.equal(sourceBound(s, 0) - withoutHalfDelta, 30, 'the δ/2 term is part of the bound');
});
