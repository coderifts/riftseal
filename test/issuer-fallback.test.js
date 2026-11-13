// P2b, kibocsátó: a MIP-PROTO-42 tartalék-visszavonása (a MIP 1.2an MIP-DEF-24 halasztásának megszűnése; a CONF-sor az
// 1.2ao-ba kerül, itt a tesztnév „PROTO-42 tartalék”).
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

test('PROTO-42 tartalék: a fogyasztó aktiválással aktivált, de az aktiválást követő második horgonyzásig fej nélkül maradt jti visszavonva, riasztás; a levéllel horgonyzott jti nem', async () => {
  const w = makeWorld();
  const headless = issue(w, seal(w));
  activateOnly(w, headless); // aktivált, a tárba nem kerül levél (a fogyasztási pont nem írt)
  const ok = issue(w, seal(w, { domain: 'github:o/ok' }));
  assert.equal((await consume(w, ok)).result.state, 'COMMITTED');
  assert.equal(anchor(w, w.store).accepted, true); // első horgonyzás az aktiválás után
  assert.equal(w.iss.revokedJtis.has(hex(headless.payload.get(7))), false);
  w.clock.t += 60;
  assert.equal(anchor(w, w.store).accepted, true); // második horgonyzás: a tartalék lép
  assert.ok(w.iss.revokedJtis.has(hex(headless.payload.get(7))));
  assert.equal(w.iss.revokedJtis.has(hex(ok.payload.get(7))), false);
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'fallback_revocation' && a.detail.jti === hex(headless.payload.get(7))).length, 1);
  const snap = decode(coseVerify(w.iss.revocationSnapshot(), w.K.issuer.publicKey).payload);
  assert.ok(snap.get('revoked_jtis').some((j) => hex(j) === hex(headless.payload.get(7))));
  // a visszavont, fej nélküli jti kötésére (a lejárat után) új Permit kérhető
  w.clock.t = headless.payload.get(4) + w.iss.policy.payload.get('anchor_grace') + 1;
  assert.ok(issue(w, seal(w, { expiresAt: w.now() + 3600 })).payload);
});

test('PROTO-42 tartalék: az olvasó (pull_request) check aktiválása nem fogyaszt, és nem tárgya a tartaléknak', () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const ev = activationEvidence({ jti: p.payload.get(7), aud: p.payload.get(3), iat: w.now(), packageDigest: p.payload.get('package_digest'), consumptionPointId: 'cp-broker-1', targetScopeHash: targetScopeHash(p.payload.get('target_scope')), nonce: new Uint8Array(randomBytes(16)) }, w.K.executor.privateKey);
  assert.equal(w.iss.activate(M([['mip_version', 'riftseal-mip/1.0'], ['permit', p.bytes], ['evidence', ev], ['package_digest', p.payload.get('package_digest')], ['store_id', 'exec-store-1'], ['writer_epoch', w.lease.epoch], ['check', 'read'], ['run_id', 'r1'], ['git', null]])).get('activated'), true);
  anchor(w, w.store); anchor(w, w.store); anchor(w, w.store);
  assert.equal(w.iss.revokedJtis.has(hex(p.payload.get(7))), false);
});
