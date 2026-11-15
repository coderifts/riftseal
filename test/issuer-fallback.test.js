// P2b, issuer: the fallback revocation of MIP-PROTO-42 (the MIP 1.2an MIP-DEF-24 deferral ended in 1.2ao; the CONF rows
// MIP-CONF-806 and -807).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { decode } from '../src/cbor.js';
import { verify as coseVerify } from '../src/cose.js';
import { makeWorld, seal, issue, consume, anchor, M } from './p2a/world.js';
import { activationEvidence } from '../src/executor/receipt.js';
import { targetScopeHash } from '../src/issuer/activation.js';

const hex = (b) => Buffer.from(b).toString('hex');

function activateOnly(w, p) {
  const ev = activationEvidence({ jti: p.payload.get(7), aud: p.payload.get(3), iat: w.now(), packageDigest: p.payload.get('package_digest'), consumptionPointId: 'cp-broker-1', targetScopeHash: targetScopeHash(p.payload.get('target_scope')), nonce: new Uint8Array(randomBytes(16)) }, w.K.executor.privateKey);
  const r = w.iss.activate(M([['mip_version', 'riftseal-mip/1.0'], ['permit', p.bytes], ['evidence', ev], ['package_digest', p.payload.get('package_digest')], ['store_id', 'exec-store-1'], ['writer_epoch', w.lease.epoch], ['check', 'consume'], ['run_id', null], ['git', null]]));
  assert.equal(r.get('activated'), true);
}

test('MIP-CONF-806: a jti activated by a consuming activation but still headless at the second anchoring after the activation is revoked, with an alert; a jti anchored with a leaf is not', async () => {
  const w = makeWorld();
  const headless = issue(w, seal(w));
  activateOnly(w, headless); // activated, no leaf reaches the store (the consumption point did not write)
  const ok = issue(w, seal(w, { domain: 'github:o/ok' }));
  assert.equal((await consume(w, ok)).result.state, 'COMMITTED');
  assert.equal(anchor(w, w.store).accepted, true); // first anchoring after the activation
  assert.equal(w.iss.revokedJtis.has(hex(headless.payload.get(7))), false);
  w.clock.t += 60;
  assert.equal(anchor(w, w.store).accepted, true); // second anchoring: the fallback applies
  assert.ok(w.iss.revokedJtis.has(hex(headless.payload.get(7))));
  assert.equal(w.iss.revokedJtis.has(hex(ok.payload.get(7))), false);
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'fallback_revocation' && a.detail.jti === hex(headless.payload.get(7))).length, 1);
  const snap = decode(coseVerify(w.iss.revocationSnapshot(), w.K.issuer.publicKey).payload);
  assert.ok(snap.get('revoked_jtis').some((j) => hex(j) === hex(headless.payload.get(7))));
  // for the binding of the revoked headless jti a new Permit can be requested (after expiry)
  w.clock.t = headless.payload.get(4) + w.iss.policy.payload.get('anchor_grace') + 1;
  assert.ok(issue(w, seal(w, { expiresAt: w.now() + 3600 })).payload);
});

test('MIP-CONF-807: the activation of the reading (pull_request) check does not consume and is not subject to the fallback', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const ev = activationEvidence({ jti: p.payload.get(7), aud: p.payload.get(3), iat: w.now(), packageDigest: p.payload.get('package_digest'), consumptionPointId: 'cp-broker-1', targetScopeHash: targetScopeHash(p.payload.get('target_scope')), nonce: new Uint8Array(randomBytes(16)) }, w.K.executor.privateKey);
  assert.equal(w.iss.activate(M([['mip_version', 'riftseal-mip/1.0'], ['permit', p.bytes], ['evidence', ev], ['package_digest', p.payload.get('package_digest')], ['store_id', 'exec-store-1'], ['writer_epoch', w.lease.epoch], ['check', 'read'], ['run_id', 'r1'], ['git', null]])).get('activated'), true);
  anchor(w, w.store); anchor(w, w.store); anchor(w, w.store);
  assert.equal(w.iss.revokedJtis.has(hex(p.payload.get(7))), false);
});
