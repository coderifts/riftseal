// P2a, issuer: the activation phase (MIP-PROTO-42, MIP-PROTO-16, MIP-PROTO-17, MIP-PROTO-13); the test names are the 12.2
// CONF ids. The consumption point is part of the executor stub (src/executor/consumption-point.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { makeWorld, seal, issue, consume, consumptionPoint, M, TARGET_SCOPE, DB_SCOPE } from './p2a/world.js';
import { activationEvidence } from '../src/executor/receipt.js';
import { targetScopeHash } from '../src/issuer/activation.js';
import { encode, decode } from '../src/cbor.js';
import { verify as coseVerify } from '../src/cose.js';
import { BadRequest } from '../src/issuer/rejection.js';

const hex = (b) => Buffer.from(b).toString('hex');

function evidence(w, p, o = {}) {
  return activationEvidence({
    jti: p.payload.get(7), aud: p.payload.get(3), iat: w.now(), packageDigest: o.packageDigest ?? p.payload.get('package_digest'),
    consumptionPointId: o.cp ?? 'cp-broker-1', targetScopeHash: o.tsh ?? targetScopeHash(p.payload.get('target_scope')), nonce: o.nonce ?? new Uint8Array(randomBytes(16)),
  }, w.K.executor.privateKey);
}

function activation(w, p, o = {}) {
  return M([
    ['mip_version', 'riftseal-mip/1.0'], ['permit', p.bytes], ['evidence', o.evidence ?? evidence(w, p, o)], ['package_digest', o.reqPackageDigest ?? p.payload.get('package_digest')],
    ['store_id', o.storeId ?? 'exec-store-1'], ['writer_epoch', o.epoch ?? w.lease.epoch], ['check', o.check ?? 'consume'], ['run_id', o.runId ?? null], ['git', o.git ?? null],
  ]);
}

const denied = (r, retry) => {
  assert.equal(r.get('activated'), false);
  assert.equal(r.get('reason'), 'activation_denied');
  if (retry) assert.equal(r.get('retry'), retry);
};

test('MIP-CONF-439: activation evidence without a nonce, or with a nonce that is not parent_oid ‖ new_tip_oid on the git path or not parent_oid ‖ tree_oid on the hosted path: rejected', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const ev = evidence(w, p, { nonce: new Uint8Array(15) });
  assert.throws(() => w.iss.activate(activation(w, p, { evidence: ev })), BadRequest);
  const parent = new Uint8Array(20).fill(1); const tip = new Uint8Array(20).fill(2); const tree = new Uint8Array(20).fill(3); // raw 20-byte OIDs (MIP 1.2an 2.2)
  const git = M([['parent_oid', parent], ['new_tip_oid', tip]]);
  denied(w.iss.activate(activation(w, p, { cp: 'cp-git-1', git, nonce: new Uint8Array(randomBytes(40)) })), 'none');
  const hosted = M([['parent_oid', parent], ['tree_oid', tree]]);
  denied(w.iss.activate(activation(w, p, { cp: 'cp-hosted-1', git: hosted, nonce: new Uint8Array(Buffer.concat([parent, tip])) })), 'none');
  assert.equal(w.iss.permits.get(hex(p.payload.get(7))).activated, false);
  assert.throws(() => w.iss.activate(activation(w, p, { cp: 'cp-git-1', git: M([['parent_oid', parent]]) })), BadRequest); // missing new_tip_oid: 400, not an exception
  // with the correct derived nonce the activation succeeds (the negatives are not blind)
  const ok = w.iss.activate(activation(w, p, { cp: 'cp-git-1', git, nonce: new Uint8Array(Buffer.concat([parent, tip])) }));
  assert.equal(ok.get('activated'), true);
});

test('MIP-CONF-514: the broker and the DB adapter give a fresh nonce of at least 128 bits that differs per jti: the evidence is accepted, the nonces differ', () => {
  const w = makeWorld();
  const a = issue(w, seal(w)); const b = issue(w, seal(w, { domain: 'db:accounts' }), { targetScope: DB_SCOPE });
  const na = new Uint8Array(randomBytes(16)); const nb = new Uint8Array(randomBytes(16));
  assert.notDeepEqual(na, nb);
  assert.equal(w.iss.activate(activation(w, a, { nonce: na })).get('activated'), true);
  assert.equal(w.iss.activate(activation(w, b, { cp: 'cp-db-1', nonce: nb })).get('activated'), true);
  // the same nonce on another jti is no longer fresh
  const c = issue(w, seal(w, { n: 2 }));
  denied(w.iss.activate(activation(w, c, { nonce: na })), 'none');
});

test('MIP-CONF-515: the target_scope_hash of the evidence differs from the consumer one in an MCP/HTTP or DB field: rejected', async () => {
  for (const [scope, field, value, cpId] of [[TARGET_SCOPE, 'host', 'evil.example', 'cp-broker-1'], [TARGET_SCOPE, 'route_template', '/x', 'cp-broker-1'], [TARGET_SCOPE, 'provider', 'gitlab', 'cp-broker-1'], [DB_SCOPE, 'tables', ['public.other'], 'cp-db-1'], [DB_SCOPE, 'dsn_hash', new Uint8Array(32)]]) {
    const w = makeWorld();
    const p = issue(w, seal(w), { targetScope: scope });
    const other = new Map(scope); other.set(field, value);
    // the local match of the consumer (MIP-PROTO-11 (0)(b)): without consumption and without an issuer request
    const cp = consumptionPoint(w, w.store, () => w.lease, { id: cpId ?? 'cp-db-1', targetScope: other });
    const r = await consume(w, p, { cp });
    assert.equal(r.result.activated, false, field);
    assert.equal(w.store.records.length, 0);
    // the issuer measures against the target_scope of the Permit: final rejection and revocation
    denied(w.iss.activate(activation(w, p, { cp: cpId ?? 'cp-db-1', tsh: targetScopeHash(other) })), 'none');
    assert.ok(w.iss.revokedJtis.has(hex(p.payload.get(7))), field);
  }
});

test('MIP-CONF-547: the required check on the same evidence for pull_request, merge_group and a rerun: one consumption, the rest are idempotent reads', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const ev = evidence(w, p);
  assert.equal(w.iss.activate(activation(w, p, { evidence: ev, check: 'read', runId: 'run-1' })).get('activated'), true);
  assert.equal(w.iss.permits.get(hex(p.payload.get(7))).activated, false);
  let effects = 0;
  const effect = async () => { effects += 1; return { outcome: 'REQUEST_DISPATCHED' }; };
  const first = await consume(w, p, { effect });
  assert.equal(first.result.state, 'COMMITTED');
  const rerun = await consume(w, p, { effect });
  assert.equal(rerun.result.idempotent, true);
  assert.equal(effects, 1);
  assert.equal(w.store.records.filter((r) => r.get('jti') && hex(r.get('jti')) === hex(p.payload.get(7))).length, 2); // ATTEMPTED + COMMITTED
});

test('MIP-CONF-653: repeating the reader (pull_request) check on the same evidence within the same run: the first decision, no alert', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const ev = evidence(w, p);
  const a = w.iss.activate(activation(w, p, { evidence: ev, check: 'read', runId: 'run-7' }));
  const b = w.iss.activate(activation(w, p, { evidence: ev, check: 'read', runId: 'run-7' }));
  assert.deepEqual(encode(a), encode(b));
  assert.equal(w.iss.alerts.length, 0);
});

test('MIP-CONF-652: a second activation request for the same jti with other evidence: activation_denied, alert to the owner', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  assert.equal(w.iss.activate(activation(w, p)).get('activated'), true);
  denied(w.iss.activate(activation(w, p)), 'none');
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'second_activation').length, 1);
});

test('MIP-CONF-668: the Permit is revoked and the same evidence is presented again: rejected, the cached first decision does not apply', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const ev = evidence(w, p);
  assert.equal(w.iss.activate(activation(w, p, { evidence: ev, check: 'read', runId: 'r' })).get('activated'), true);
  w.iss.revoke(hex(p.payload.get(7)));
  denied(w.iss.activate(activation(w, p, { evidence: ev })), 'none');
});

test('MIP-CONF-665: transient activation rejection (inventory unknown): activation_denied, retry: allowed, the jti is not revoked, it succeeds once clean', () => {
  let inv = 'unknown';
  const w = makeWorld({ config: { inventory: () => inv } });
  inv = 'clean';
  const p = issue(w, seal(w));
  inv = 'unknown';
  denied(w.iss.activate(activation(w, p)), 'allowed');
  assert.equal(w.iss.revokedJtis.has(hex(p.payload.get(7))), false);
  inv = 'clean';
  assert.equal(w.iss.activate(activation(w, p)).get('activated'), true);
});

test('MIP-CONF-666: final activation rejection (tainted inventory): retry: none, the jti is revoked, a repeated activation is rejected, a new Permit can be requested for the binding', () => {
  let inv = 'clean';
  const w = makeWorld({ config: { inventory: () => inv } });
  const s = seal(w);
  const p = issue(w, s);
  inv = 'tainted';
  denied(w.iss.activate(activation(w, p)), 'none');
  assert.ok(w.iss.revokedJtis.has(hex(p.payload.get(7))));
  inv = 'clean';
  denied(w.iss.activate(activation(w, p)), 'none');
  assert.ok(issue(w, s).payload, 'new Permit for the binding');
});

test('MIP-CONF-632: the issuer does not answer the canary match: no activation, the jti is not consumed', async () => {
  const w = makeWorld({ canaryCheck: () => { throw new Error('the canary service does not answer'); } });
  const p = issue(w, seal(w));
  const r = await consume(w, p);
  assert.equal(r.result.activated, false);
  assert.equal(w.cp.audit.at(-1).reason, 'issuer_unreachable');
  assert.equal(w.store.records.length, 0);
  assert.equal(w.iss.permits.get(hex(p.payload.get(7))).activated, false);
});

test('MIP-CONF-635: a hash query for the canary match without jti and activation evidence: the issuer does not answer', () => {
  const w = makeWorld();
  const canary = seal(w); const p = issue(w, canary);
  w.iss.updateCanary([canary.digest]);
  const noEvidence = activation(w, p); noEvidence.delete('evidence');
  assert.throws(() => w.iss.activate(noEvidence), BadRequest);
  const bogus = activation(w, p, { evidence: new Uint8Array([0x84, 0x40, 0xa0, 0x40, 0x40]) });
  assert.throws(() => w.iss.activate(bogus), BadRequest);
  assert.equal(w.iss.alerts.length, 0);
  assert.equal(w.iss.revokedJtis.size, 0);
});

test('MIP-CONF-636: a complete activation request, but the package_digest of the evidence differs from the one signed in the Permit: activation_denied, alert about the attempt', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  denied(w.iss.activate(activation(w, p, { packageDigest: new Uint8Array(32).fill(9) })), 'none');
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'package_digest_mismatch').length, 1);
});

function canaryWorld() {
  const w = makeWorld();
  const real = seal(w); const canary = seal(w, { domain: 'github:o/r-decoy' }); // decoy target in the policy namespace
  const pr = issue(w, real); const pc = issue(w, canary);
  w.iss.updateCanary([canary.digest]); // the list is updated after the canary Permit is issued
  return { w, real, canary, pr, pc };
}

test('MIP-CONF-637, MIP-CONF-649: activating a Permit for a canary issued before the list update: revocation, alert receipt, activation_denied, no store record, the alert is not the consumption point one', async () => {
  const { w, pc } = canaryWorld();
  const before = w.store.backup();
  const r = await consume(w, pc);
  assert.equal(r.result.activated, false);
  assert.equal(r.result.reason, 'activation_denied');
  assert.ok(w.iss.revokedJtis.has(hex(pc.payload.get(7))));
  assert.equal(w.iss.alertReceipts.length, 1);
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'canary_activation').length, 1);
  assert.deepEqual(w.store.backup().records, before.records);
  // the audit record of the consumption point does not carry the canary, and it cannot suppress the alert
  assert.deepEqual(Object.keys(w.cp.audit.at(-1)).sort(), ['at', 'jti', 'package_digest', 'reason', 'retry']);
  w.cp.audit.length = 0;
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'canary_activation').length, 1);
});

test('MIP-CONF-631: activation with a canary package_digest: the HMAC match of the issuer rejects it, the executor sees activation_denied and gets no block list, HMAC key or check component', () => {
  const { w, pc } = canaryWorld();
  const r = w.iss.activate(activation(w, pc));
  denied(r, 'none');
  assert.deepEqual([...r.keys()].sort(), ['activated', 'mip_version', 'reason', 'retry']);
  const bytes = Buffer.from(encode(r));
  assert.equal(bytes.indexOf(Buffer.from(w.iss.canary.hmacKey)), -1);
  for (const e of w.iss.canary.entries) assert.equal(bytes.indexOf(Buffer.from(e)), -1);
});

test('MIP-CONF-645: canary hit and non-canary activation rejection: the reason given to the executor is byte-identical (activation_denied)', () => {
  let inv = 'clean';
  const { w, pc } = canaryWorld();
  const canary = w.iss.activate(activation(w, pc));
  const w2 = makeWorld({ config: { inventory: () => inv } });
  const p2 = issue(w2, seal(w2));
  inv = 'tainted';
  const other = w2.iss.activate(activation(w2, p2));
  assert.deepEqual(encode(canary), encode(other));
});

test('MIP-CONF-669: revocation for a canary and for another final reason: the snapshot entry has a byte-identical shape (carries no reason), both retry: none', () => {
  let inv = 'clean';
  const w = makeWorld({ config: { inventory: () => inv } });
  const canary = seal(w); const other = seal(w, { domain: 'github:o/other' });
  const pc = issue(w, canary); const po = issue(w, other);
  w.iss.updateCanary([canary.digest]);
  const a = w.iss.activate(activation(w, pc));
  inv = 'tainted';
  const b = w.iss.activate(activation(w, po));
  assert.equal(a.get('retry'), 'none'); assert.equal(b.get('retry'), 'none');
  const snap = decode(coseVerify(w.iss.revocationSnapshot(), w.K.issuer.publicKey).payload);
  const entries = snap.get('revoked_jtis');
  assert.deepEqual(entries.map(hex).sort(), [hex(pc.payload.get(7)), hex(po.payload.get(7))].sort());
  // the entry is the 16-byte jti itself: the same CBOR shape, no reason; the snapshot field set is the 2.1 row
  assert.ok(entries.every((e) => e instanceof Uint8Array && e.length === 16));
  assert.deepEqual([...snap.keys()].map(String).sort(), ['1', '6', 'mandate_epoch', 'policy_epoch', 'revoked_jtis', 'revoked_writer_epochs']);
});

test('MIP-CONF-281: the canary (a mutation of the real package with a decoy target) and the real package are indistinguishable on the consumer side', async () => {
  const { w, pr, pc } = canaryWorld();
  const shape = (p) => [...p.payload.keys()].map(String).sort();
  assert.deepEqual(shape(pr), shape(pc));
  assert.equal(pc.payload.get('enforcement'), pr.payload.get('enforcement'));
  let inv = 'clean';
  const w2 = makeWorld({ config: { inventory: () => inv } });
  const p2 = issue(w2, seal(w2));
  inv = 'tainted';
  const real = await consume(w2, p2);
  const can = await consume(w, pc);
  assert.deepEqual(real.result, can.result);
  assert.equal(w.store.records.length, w2.store.records.length);
});
