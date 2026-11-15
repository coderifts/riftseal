// Covers: MIP-CONF-159, MIP-CONF-525, MIP-CONF-278, MIP-CONF-419, MIP-CONF-429, MIP-CONF-430, MIP-CONF-612, MIP-CONF-710.
// P9: the soft store's head-assertion and canary-import restore cases (MIP-PROTO-19, MIP-PROTO-15), the issuer's deterministic
// decision replay, the WebAuthn foreign-RP rejection (MIP-SOLO-9), the canonical tree encoding for mode-only and symlink-target
// changes (MIP-GIT-9), the unanchored receipt of a fresh record (MIP-PROTO-27; measured with an in-memory bundle, no new
// conformance bundle), and an executor-composed state as REJECTED-leaf evidence (MIP-OBJ-26, MIP-PROTO-14).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { encode } from '../src/cbor.js';
import { digest } from '../src/digest.js';
import { makeWorld, seal, issue, consume, anchor, request, approvals, signAs, M } from './p2a/world.js';
import { jti, pkg, attempt, expectReconciling } from './p2a/store-helpers.js';
import { treeSha256 } from '../src/executor/github-hook/tree.js';
import { verifyAssertionRecord } from '../src/issuer/webauthn.js';
import { assertionRecord, T0 } from '../src/fixtures/build.js';
import { p1363ToDer } from '../src/fixtures/ecdsa-p256.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { buildBundle } from '../src/fixtures/bundle-build.js';
import { toBundle } from '../src/fixtures/bundles.js';
import { verifyBundle } from '../src/verifier/index.js';
import { Rejection } from '../src/issuer/rejection.js';
import { bindingBlocker } from '../src/issuer/bindings.js';

const hex = (b) => Buffer.from(b).toString('hex');
const sha256 = (b) => new Uint8Array(createHash('sha256').update(b).digest());

test('MIP-CONF-159: the head assertion of the consume store is older than the counter, without in_flight, or outside the MIP-PROTO-19 (a)–(d) situations; no consumption (the effect does not run, no new leaf)', async () => {
  // (1) the counter stepped after the head, without in_flight
  let w = makeWorld();
  let p = issue(w, seal(w));
  w.tpm.increment();
  let ran = 0;
  const before = w.store.disk.records.length;
  await assert.rejects(consume(w, p, { effect: async () => { ran += 1; return { outcome: 'REQUEST_DISPATCHED' }; } }), (e) => e.code === 'E_RECONCILING');
  assert.deepEqual([ran, w.store.disk.records.length, w.store.disk.status], [0, before, 'RECONCILING']);
  // (2) in_flight is set, but none of (a)–(d) explains the head chain (the head chain stepped twice)
  w = makeWorld();
  p = issue(w, seal(w));
  assert.throws(() => attempt(w, { jti: jti(9), pkg: pkg(9), crashAt: 'after-extend' }), (e) => e.name === 'CrashError');
  w.tpm.extend(new Uint8Array(32).fill(1));
  await assert.rejects(consume(w, p, { effect: async () => { ran += 1; return { outcome: 'REQUEST_DISPATCHED' }; } }), (e) => e.code === 'E_RECONCILING');
  assert.equal(ran, 0);
  assert.equal(w.store.recordOf(p.payload.get(7)), null);
});

test('MIP-CONF-525: the snapshot from before the canary import is restored after the import stepped the counter; counter mismatch, `state: RECONCILING`', () => {
  const w = makeWorld();
  attempt(w, { jti: jti(1) });
  const snap = w.store.backup();
  const counter = w.tpm.read().counter;
  w.store.importCanary(new Uint8Array(32).fill(0xab), w.lease);
  assert.equal(w.tpm.read().counter, counter + 1, 'the import stepped the counter');
  w.store.restore(snap);
  expectReconciling(assert, () => w.store.check(w.lease));
  assert.equal(w.store.disk.status, 'RECONCILING');
  assert.throws(() => attempt(w, { jti: jti(2), pkg: pkg(2) }), (e) => e.code === 'E_RECONCILING');
});

/** Two independent issuers with the same input: deterministic jti and nonce (the issuer's own injection points). */
function replayWorld() {
  let j = 0; let n = 0;
  const w = makeWorld({ config: { newJti: () => new Uint8Array(16).fill(++j) } });
  w.iss.nonces.issue = (purpose) => { const x = new Uint8Array(16).fill(0x40 + (++n)); w.iss.nonces.issued.set(hex(x), { purpose, used: false }); return x; };
  return w;
}

test('MIP-CONF-278: deterministic decision replay: the same policy, mandate and package give a byte-identical Permit on two issuers, and on rejection a byte-identical error code and rejection map', () => {
  const a = replayWorld(); const b = replayWorld();
  assert.equal(hex(a.iss.policy.digest), hex(b.iss.policy.digest));
  assert.equal(hex(a.iss.mandate.digest), hex(b.iss.mandate.digest));
  const sealed = seal(a);
  const req = request(a, sealed, { taskId: 'task-replay', approvals: approvals(a, sealed.digest) });
  approvals(b, sealed.digest); // the same (deterministic) nonces are issued in b too
  const pa = a.iss.requestPermit(req, { workloadId: 'spiffe://riftseal.test/workload/wl-test-1' });
  const pb = b.iss.requestPermit(req, { workloadId: 'spiffe://riftseal.test/workload/wl-test-1' });
  assert.equal(hex(pa), hex(pb), 'byte-identical Permit');
  // rejection: a request for a canary on both issuers
  const decoy = seal(a, { domain: 'github:o/r-decoy' });
  a.iss.updateCanary([decoy.digest]); b.iss.updateCanary([decoy.digest]);
  const reqD = request(a, decoy, { taskId: 'task-decoy', approvals: approvals(a, decoy.digest) });
  approvals(b, decoy.digest);
  const deny = (w) => { try { w.iss.requestPermit(reqD, { workloadId: 'spiffe://riftseal.test/workload/wl-test-1' }); return null; } catch (e) { assert.ok(e instanceof Rejection); return e; } };
  const [ra, rb] = [deny(a), deny(b)];
  assert.equal(ra.code, rb.code);
  assert.equal(hex(encode(ra.toMap())), hex(encode(rb.toMap())), 'byte-identical rejection map');
});

test('MIP-CONF-419: WebAuthn assertion from a foreign RP domain (the rpIdHash is of another domain); no assertion (E_RP_ID), and the Permit request is rejected', () => {
  const w = makeWorld();
  const s = seal(w);
  const good = approvals(w, s.digest);
  const cred = w.K.approver2;
  const nonce = w.iss.nonces.issue('approval');
  const rec = assertionRecord(cred, ['approve', s.digest, good[0].get('content')[2]], { nonce, iat: w.now() });
  // the same record with the rpIdHash of a foreign RP domain, re-signed with the authenticator
  const a = rec.get('assertion');
  const ad = new Uint8Array([...sha256(new TextEncoder().encode('approver.evil.example')), ...a.get('authenticatorData').subarray(32)]);
  const sig = p1363ToDer(cred.signRaw(new Uint8Array([...ad, ...sha256(a.get('clientDataJSON'))])));
  const foreign = new Map([...rec, ['assertion', new Map([...a, ['authenticatorData', ad], ['signature', sig]])]]);
  assert.throws(() => verifyAssertionRecord(foreign, { mandate: w.iss.mandate.payload, role: 'approver', nonces: null, purpose: 'approval', rpIdHash: w.iss.rpIdHash }), (e) => e.code === 'E_RP_ID');
  const r = issue(w, s, { approvals: [good[0], foreign] });
  assert.ok(r.rejection, 'no Permit');
  assert.equal(r.payload, undefined);
});

const blob = (path, content, mode = '100644') => ({ path, mode, content: new TextEncoder().encode(content) });

test('MIP-CONF-429: file mode change only (100644 → 100755); the canonical tree encoding gives another tree_sha256', () => {
  const base = [blob('README.md', 'x\n'), blob('run.sh', 'echo\n')];
  const exec = [blob('README.md', 'x\n'), blob('run.sh', 'echo\n', '100755')];
  assert.notEqual(hex(treeSha256(base)), hex(treeSha256(exec)));
  assert.equal(hex(treeSha256(base)), hex(treeSha256([...base].reverse())), 'the order does not matter (sorted by path)');
  assert.throws(() => treeSha256([blob('a', 'x', '100664')]), /git mode not encodable in a tree/);
});

test('MIP-CONF-430: symlink target change only; the canonical tree encoding gives another tree_sha256', () => {
  const link = (target) => [blob('README.md', 'x\n'), { path: 'current', mode: '120000', target }];
  assert.notEqual(hex(treeSha256(link('releases/v1'))), hex(treeSha256(link('releases/v2'))));
  // the symlink differs from a blob containing the text of its target
  assert.notEqual(hex(treeSha256(link('releases/v1'))), hex(treeSha256([blob('README.md', 'x\n'), blob('current', 'releases/v1')])));
});

test('MIP-CONF-612: fresh record before the next anchoring: the receipt is unanchored, the verifier gives at most `proves: request`, and neither the store nor the issuer is RECONCILING', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  assert.equal((await consume(w, p)).result.state, 'COMMITTED');
  assert.equal(w.store.disk.status === 'RECONCILING', false);
  assert.equal(w.store.check(w.lease).resolved, null, 'before anchoring the store check is fine');
  const b = bindingBlocker(w.iss, s.digest, 0);
  assert.ok(!/RECONCILING/.test(b ?? ''), 'the issuer is not RECONCILING');
  // the verifier per its existing behavior (in-memory bundle, the conformance suite is unchanged)
  const keys = loadKeys();
  const built = buildBundle(keys, { anchor: null, asOf: { value: T0 + 200, source: 'nts' } });
  const v = verifyBundle(toBundle(built.files ?? built));
  assert.deepEqual([v.exitCode, v.output.proves, v.output.proves_ceiling], [0, 'request', 'request_row']);
  const r = anchor(w, w.store);
  assert.deepEqual([r.accepted, r.reconciling ?? []], [true, []], 'the next anchoring accepts it, without RECONCILING');
});

test('MIP-CONF-710: the wire_evidence_hash of the REJECTED leaf points to a target state composed by the executor (not the signed MIP-DEF-18 server statement and not an issuer fetch); the binding is not released', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  // a "target state" in server statement form, signed with the executor's own key
  const composed = signAs(w.K.executor, 'server-statement', M([[1, 'riftseal-test-server'], [6, w.now() + 600], ['package_digest', s.digest], ['binding_index', 0], ['transition_observed', false]]));
  const rec = new Map([['state', 'REJECTED'], ['reason', 'wire_mismatch'], ['package_digest', s.digest], ['binding_index', 0], ['attempted_at', w.now()], ['wire_evidence_hash', digest('input', composed)]]);
  assert.equal(w.iss.verifyEvidence({ evidence: composed, reason: 'wire_mismatch', record: rec, targetKind: 'provider' }), false);
  const r = await consume(w, p, { effect: async () => ({ rejected: true, reason: 'wire_mismatch', evidence: composed }) });
  assert.equal(r.result.state, 'REJECTED');
  const att = w.store.attempt({ jti: new Uint8Array(16).fill(0x71), packageDigest: s.digest, bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: w.now() + 60 }, w.lease);
  assert.deepEqual([att.state, att.reason], ['REJECTED', 'store_conflict'], 'the store binding stays held');
  assert.equal(anchor(w, w.store).accepted, true);
  assert.match(bindingBlocker(w.iss, s.digest, 0), /REJECTED without evidence/, 'held at the issuer too');
});
