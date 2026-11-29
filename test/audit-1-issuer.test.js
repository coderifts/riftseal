// Covers: no new CONF row; audit-1-issuer (the audit of f4a486a, H5, M1, M4, with the scenarios of the independent reproduction):
// the break-glass decision is the one request's (MIP-PROTO-35: one package, at most 15 minutes, the other bindings of the package
// go through the approvals); the store_id and writer_epoch of an activation are the consumption point's registered store (or its
// registered successor) and a non-revoked epoch of it, and a mismatch does not revoke the jti (MIP-PROTO-9); a cached reading
// decision ends with the Permit's window and with its revocation, and the cache is bounded (MIP-PROTO-42).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, makeStore, seal, issue, approvals, keys, M } from './p2a/world.js';
import * as activationModule from '../src/issuer/activation.js';
import { activationEvidence } from '../src/executor/receipt.js';
import { assertionRecord } from '../src/fixtures/build.js';

const { activateInProcess, targetScopeHash } = activationModule;
// the cache bound (a module without it, as before audit-1, has none: the size check below then fails by name)
const READ_DECISIONS_MAX = activationModule.READ_DECISIONS_MAX ?? 1024;
const hex = (b) => Buffer.from(b).toString('hex');
const MIN = 60;

// ---- H5: break-glass ----

const bgPolicy = (p) => new Map([...p, ['classification_table', M([])]]);
const bgMandate = (m) => {
  m.set('credentials', m.get('credentials').map((c) => (hex(c.get('credential_id')) === keys().approver2.webauthn.credential_id_hex ? new Map([...c, ['role', 'owner']]) : c)));
  m.set('m_of_n', M([['m', 1], ['n', 1]]));
  return m;
};
const bgWorld = (profile) => makeWorld({ config: { profile, soloTimelock: 600, vetoWindow: 0, permitTtl: 3600 }, policy: bgPolicy, mandate: bgMandate });
const breakGlass = (w, d) => M([['reason_code', 'incident'], ['duration', 600], ['assertions', ['ownerWebauthn', 'approver2'].map((c) => assertionRecord(w.K[c], ['break_glass', d, 'incident'], { nonce: w.iss.nonces.issue('break_glass'), iat: w.now() }))]]);

test('audit-1 H5 (MIP-PROTO-35) a break-glass Permit for binding 0 does not carry the package: at +30 and +50 minutes a request without break_glass and without approvals for bindings 1 and 2 is refused (E_HUMAN_PENDING); with the approvals it is issued with the normal TTL', () => {
  const w = bgWorld('team');
  const s = seal(w, { n: 3 });
  const first = issue(w, s, { bindingIndex: 0, approvals: [], breakGlass: breakGlass(w, s.digest) });
  assert.ok(first.payload, first.rejection?.message);
  assert.equal(first.payload.get(4) - first.payload.get(6), 600, 'the break-glass Permit: min(TTL, duration, 900)');
  w.clock.t += 30 * MIN;
  const at30 = issue(w, s, { bindingIndex: 1, approvals: [] });
  assert.equal(at30.rejection?.code, 'E_HUMAN_PENDING', at30.payload ? 'issued' : at30.rejection?.message);
  w.clock.t += 20 * MIN;
  const at50 = issue(w, s, { bindingIndex: 2, approvals: [] });
  assert.equal(at50.rejection?.code, 'E_HUMAN_PENDING', at50.payload ? 'issued' : at50.rejection?.message);
  // the normal path is unchanged: with the approvals of the mandate the binding is issued, with the issuer's own TTL
  const approved = issue(w, s, { bindingIndex: 2, approvals: approvals(w, s.digest, { creds: ['approver1'] }) }); // m = 1; approver2 holds the owner role here
  assert.ok(approved.payload, approved.rejection?.message);
  assert.equal(approved.payload.get(4) - approved.payload.get(6), 3600);
  assert.equal(approved.payload.get('approvals').some((a) => a.get('content')[0] === 'break_glass'), false, 'no break-glass assertion in a normally approved Permit');
});

test('audit-1 H5 (MIP-PROTO-35, MIP-SOLO-5) solo profile: after the time lock a break-glass Permit for binding 0; 50 minutes later a request without break_glass and without approvals for binding 1 is refused, the time lock is not carried either', () => {
  const w = bgWorld('solo');
  const s = seal(w, { n: 2, expiresAt: w.now() + 4 * 3600 });
  w.iss.timelock.request(`break_glass:${hex(s.digest)}`, 'break_glass');
  w.clock.t += 600;
  const first = issue(w, s, { bindingIndex: 0, approvals: [], breakGlass: breakGlass(w, s.digest) });
  assert.ok(first.payload, first.rejection?.message);
  w.clock.t += 50 * MIN;
  const later = issue(w, s, { bindingIndex: 1, approvals: [] });
  assert.equal(later.rejection?.code, 'E_HUMAN_PENDING', later.payload ? 'issued' : later.rejection?.message);
});

// ---- M1: the store of an activation ----

/** A Permit of binding `i` and its consume activation body for the given store and epoch (the evidence of cp-broker-1). */
function activation(w, s, i, nonceByte) {
  const permit = issue(w, s, { bindingIndex: i });
  assert.ok(permit.payload, permit.rejection?.message);
  const evidence = activationEvidence({
    jti: permit.payload.get(7), aud: permit.payload.get(3), iat: w.now(), packageDigest: permit.payload.get('package_digest'),
    consumptionPointId: 'cp-broker-1', targetScopeHash: targetScopeHash(permit.payload.get('target_scope')), nonce: new Uint8Array(16).fill(nonceByte),
  }, w.K.executor.privateKey);
  const body = (storeId, epoch, check = 'consume', runId = null) => new Map([
    ['mip_version', permit.payload.get('mip_version')], ['permit', permit.bytes], ['evidence', evidence],
    ['package_digest', permit.payload.get('package_digest')], ['store_id', storeId], ['writer_epoch', epoch],
    ['check', check], ['run_id', runId], ['git', null],
  ]);
  return { permit, jti: hex(permit.payload.get(7)), body };
}

test('audit-1 M1 (MIP-PROTO-9) an activation names the consumption point\'s registered store: an unknown store_id, another registered store and a revoked epoch of the right store are refused without revoking the jti; the right store and a non-revoked epoch activate', () => {
  const w = makeWorld({ config: { inventory: () => 'clean', enforcement: 'observe', vetoWindow: 0 } });
  const s = seal(w, { n: 4 });
  // an unknown store_id: refused, not final (the jti stays usable)
  const a = activation(w, s, 0, 9);
  const fake = activateInProcess(w.iss, a.body('no-such-store', 1));
  assert.equal(fake.body.get('activated'), false);
  assert.match(fake.hint, /not the store of the consumption point cp-broker-1/);
  assert.equal(w.iss.revokedJtis.has(a.jti), false, 'a store_id the request names does not revoke the jti');
  assert.equal(activateInProcess(w.iss, a.body(w.store.storeId, w.lease.epoch)).body.get('activated'), true, 'the right store still activates it');
  // another registered store (not a successor of the consumption point's store): refused
  const other = makeStore(w, 'exec-store-9', 9);
  const b = activation(w, s, 1, 8);
  const otherStore = activateInProcess(w.iss, b.body(other.store.storeId, other.lease.epoch));
  assert.equal(otherStore.body.get('activated'), false);
  assert.match(otherStore.hint, /exec-store-9 is not the store of the consumption point cp-broker-1/);
  assert.equal(w.iss.revokedJtis.has(b.jti), false);
  // the consumption point's own store with its epoch revoked: refused, not final
  w.iss.revokeWriterEpoch(w.store.storeId, w.lease.epoch);
  const c = activation(w, s, 2, 6);
  const revoked = activateInProcess(w.iss, c.body(w.store.storeId, w.lease.epoch));
  assert.equal(revoked.body.get('activated'), false);
  assert.match(revoked.hint, /writer_epoch is revoked or not registered \(MIP-PROTO-9\)/);
  assert.equal(w.iss.revokedJtis.has(c.jti), false, 'an unsigned writer_epoch does not revoke the jti');
});

test('audit-1 M1 (MIP-PROTO-9, MIP-PROTO-43) a registered successor of the consumption point\'s store is its store after the failover: the activation with the successor\'s epoch is accepted', () => {
  const w = makeWorld({ config: { inventory: () => 'clean', enforcement: 'observe', vetoWindow: 0 } });
  const s = seal(w, { n: 1 });
  const next = makeStore(w, 'exec-store-2', 2, { register: false });
  w.iss.registerStore({ storeId: 'exec-store-2', reattestation: next.reatt, epoch: next.lease.epoch, predecessor: w.store.storeId });
  const a = activation(w, s, 0, 5);
  assert.equal(activateInProcess(w.iss, a.body('exec-store-2', next.lease.epoch)).body.get('activated'), true);
});

// ---- M4: the reading-check cache ----

test('audit-1 M4 (MIP-PROTO-42) a cached positive reading decision is not returned after the jti is revoked or after the Permit\'s window, and the cache is bounded', () => {
  const w = makeWorld({ config: { inventory: () => 'clean', enforcement: 'observe', vetoWindow: 0 } });
  const s = seal(w, { n: 2 });
  const a = activation(w, s, 0, 4);
  const read = () => activateInProcess(w.iss, a.body(w.store.storeId, w.lease.epoch, 'read', 'run-1')).body.get('activated');
  assert.equal(read(), true);
  assert.equal(read(), true, 'the cached decision');
  w.iss.revoke(a.jti);
  assert.equal(read(), false, 'after the revocation the cached decision is not returned');
  const b = activation(w, s, 1, 3);
  const readB = () => activateInProcess(w.iss, b.body(w.store.storeId, w.lease.epoch, 'read', 'run-2')).body.get('activated');
  assert.equal(readB(), true);
  w.clock.t = b.permit.payload.get(4) + 31;
  assert.equal(readB(), false, 'after not_after + leeway the cached decision is not returned');
  // bounded: more distinct reads than READ_DECISIONS_MAX keep the cache at the bound
  w.clock.t = b.permit.payload.get(6);
  const c = activation(w, seal(w, { n: 1, domain: 'github:o/cache' }), 0, 2);
  for (let i = 0; i < READ_DECISIONS_MAX + 5; i += 1) activateInProcess(w.iss, c.body(w.store.storeId, w.lease.epoch, 'read', `run-${i}`));
  assert.ok(w.iss.readDecisions.size <= READ_DECISIONS_MAX, `${w.iss.readDecisions.size} entries`);
});
