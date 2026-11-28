// Covers: MIP-CONF-438, MIP-CONF-832, MIP-CONF-833, MIP-CONF-834.
// P5c 2.4: jti reuse at the consumption point and the issuer: the same jti twice, the same jti under another issuer key, and a
// jti after expiry; each is rejected with the existing MIP outcome (MIP-OBJ-42 activation_denied, the store E_REPLAY), and none
// reaches the target. MIP-CONF-438 is the hosted variant: activation evidence made for another jti.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, consume, signer, M } from './p2a/world.js';
import { signWith } from '../src/cose.js';
import { encode, decode } from '../src/cbor.js';
import { TYP, LEEWAY } from '../src/issuer/constants.js';
import { activationEvidence } from '../src/executor/receipt.js';
import { targetScopeHash } from '../src/issuer/activation.js';
import { githubWorld, openPr, mergeGroup, deliverMergeGroup, lastResult } from './p3/github-world.js';
import { boundedAfter } from './bounded-after.js';

const hex = (b) => Buffer.from(b).toString('hex');

test('MIP-CONF-834: the same jti twice: the target is touched once; the consumption point returns the stored record, the issuer rejects the second activation, the store rejects the second ATTEMPTED (E_REPLAY)', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  let effects = 0;
  const effect = async () => { effects += 1; return { outcome: 'REQUEST_DISPATCHED' }; };
  const first = await consume(w, p, { effect });
  assert.equal(first.result.state, 'COMMITTED');
  const second = await consume(w, p, { effect });
  assert.deepEqual([second.result.activated, second.result.idempotent, effects], [false, true, 1]);
  // straight to the issuer: a second activation request for the same jti
  const ev = activationEvidence({ jti: p.payload.get(7), aud: p.payload.get(3), iat: w.now(), packageDigest: p.payload.get('package_digest'), consumptionPointId: w.cp.id, targetScopeHash: targetScopeHash(w.cp.targetScope), nonce: new Uint8Array(16).fill(3) }, w.K.executor.privateKey);
  const again = w.iss.activate(M([['mip_version', 'riftseal-mip/1.0'], ['permit', p.bytes], ['evidence', ev], ['package_digest', p.payload.get('package_digest')], ['store_id', w.store.storeId], ['writer_epoch', w.lease.epoch], ['check', 'consume'], ['run_id', null], ['git', null]]));
  assert.deepEqual([again.get('activated'), again.get('reason')], [false, 'activation_denied']);
  assert.throws(() => w.store.attempt({ jti: p.payload.get(7), packageDigest: p.payload.get('package_digest'), bindingIndex: 0, attemptedAt: w.now(), timeErrorBound: 120, heldUntil: w.now() + 60 }, w.lease), (e) => e.code === 'E_REPLAY');
});

test('MIP-CONF-832: the same jti under another issuer key (the second pinned issuer key, not the signer of this issuer): no activation, no store record', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const other = signer(w.K.issuer2);
  const forged = signWith({ alg: other.alg, kid: other.kid, typ: TYP.permit, payload: encode(p.payload) }, other.signRaw);
  assert.equal(hex(decode(decode(forged)[2]).get(7)), hex(p.payload.get(7)), 'same jti');
  let effects = 0;
  const r = await consume(w, { bytes: forged, payload: p.payload }, { effect: async () => { effects += 1; return { outcome: 'REQUEST_DISPATCHED' }; } });
  assert.deepEqual([r.result.activated, r.result.reason, effects], [false, 'activation_denied', 0]);
  assert.equal(w.store.recordOf(p.payload.get(7)), null);
  // the genuine Permit with the same jti still activates once
  assert.equal((await consume(w, p)).result.state, 'COMMITTED');
});

test('MIP-CONF-833: jti after expiry at the executor consumption point (not_after + leeway): no activation, no store record', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  w.clock.t = p.payload.get(4) + LEEWAY + 1;
  const r = await consume(w, p);
  assert.deepEqual([r.result.activated, r.result.reason], [false, 'activation_denied']);
  assert.equal(w.store.recordOf(p.payload.get(7)), null);
  assert.match(w.iss.audit.at(-1).detail, /expired/);
});

test('MIP-CONF-438: activation evidence made for another jti on the hosted consuming check: rejected, no store record, no merge', async () => {
  const gw = await githubWorld({});
  try {
    const other = openPr(gw, { number: 2, domain: 'github:o/r#pr2' });
    // the PR head of PR 1 carries the evidence of PR 2's jti (same nonce shape: parent_oid ‖ tree_oid)
    const pr = openPr(gw, { number: 1, proofOverride: activationEvidence({ jti: other.permit.payload.get(7), aud: other.permit.payload.get(3), iat: gw.now(), packageDigest: other.sealed.digest, consumptionPointId: 'cp-hosted-1', targetScopeHash: targetScopeHash(gw.targetScope), nonce: new Uint8Array(Buffer.concat([Buffer.from(other.parent, 'hex'), Buffer.from(other.treeOid, 'hex')])) }, gw.K.executor.privateKey) });
    const head = mergeGroup(gw, pr);
    await deliverMergeGroup(gw, head, pr.parent);
    assert.equal(lastResult(gw, 'merge_group').ok, false);
    assert.equal(gw.store.recordOf(pr.permit.payload.get(7)), null);
    assert.equal(gw.store.recordOf(other.permit.payload.get(7)), null);
    assert.equal(gw.mock.ref('refs/heads/main'), pr.parent);
  } finally { await gw.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
