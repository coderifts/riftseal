// Covers: no CONF row; what the approver assertion is bound to (MIP-OBJ-17, MIP-DEF-20): the content [decision, package_digest,
// display_digest] under the issuer's single-use nonce. Measured against the class of defect a published system reported (the
// approval bound to the attempt, not to the proposal, so a second declaration under an open approval counted): (i) the same
// approval with a request for another package, (ii) the same approval twice for the same package, (iii) an approval for another
// display_digest, (iv) a request field outside the approval content (target_scope) changed under the same approval.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, request, approvals, issue, scopeMandate, TARGET_SCOPE, SPIFFE, M } from './p2a/world.js';
import { Rejection } from '../src/issuer/rejection.js';

const ask = (w, req) => { try { return { bytes: w.iss.requestPermit(req, { workloadId: SPIFFE }) }; } catch (e) { if (e instanceof Rejection) return { rejection: e }; throw e; } };

test('approval binding (i): the approvals for one package do not issue a Permit for another package (E_DIGEST_MISMATCH)', () => {
  const w = makeWorld();
  const a = seal(w, { domain: 'github:o/r#a' });
  const b = seal(w, { domain: 'github:o/r#b' });
  assert.notDeepEqual(a.digest, b.digest);
  const recs = approvals(w, a.digest);
  const r = ask(w, request(w, b, { approvals: recs }));
  assert.equal(r.rejection?.code, 'E_DIGEST_MISMATCH');
  assert.equal(r.rejection.fieldPath, 'approvals');
  // issuer-sweep-1 (6): the nonce is used once before the decision, on purpose (MIP-OBJ-27): verifyAssertionRecord consumes it
  // before the package digest is compared, so a record shown with a wrong package is spent and cannot be replayed afterwards.
  // Resent for its own package, the spent records give no Permit: the first one is named E_NONCE_REUSED
  const again = ask(w, request(w, a, { approvals: recs }));
  assert.equal(again.bytes, undefined, 'no Permit from the spent records');
  assert.deepEqual([again.rejection?.code, again.rejection?.fieldPath], ['E_HUMAN_PENDING', 'approvals']);
  assert.match(again.rejection.hint, /^invalid approval \(E_NONCE_REUSED\)$/);
  assert.equal(ask(w, request(w, a, { approvals: approvals(w, a.digest) })).bytes instanceof Uint8Array, true, 'fresh approvals for package a still work');
});

test('approval binding (ii): the decision is per package (MIP-OBJ-33 APPROVAL_DECIDED): the same binding again is E_BINDING_HELD; another binding of the package is issued without the approvals being read again, and the Permit carries the records of the one decision', () => {
  const w = makeWorld();
  const s = seal(w);
  const aps = approvals(w, s.digest);
  assert.ok(issue(w, s, { approvals: aps }).payload, 'the first request issues the Permit');
  assert.equal(issue(w, s, { approvals: aps }).rejection?.code, 'E_BINDING_HELD', 'the same binding: MIP-PROTO-13 rejects before the approvals are read');
  // a two-binding package: one decision covers the package; binding 1 needs no second decision (MIP-PROTO-13 new Permit, same package)
  const w2 = makeWorld();
  const two = seal(w2, { n: 2 });
  const aps2 = approvals(w2, two.digest);
  const p0 = issue(w2, two, { approvals: aps2, bindingIndex: 0 }).payload;
  const p1 = issue(w2, two, { approvals: [], bindingIndex: 1 }).payload;
  assert.ok(p0 && p1, 'binding 1 is issued with an empty approvals field: the package was decided');
  assert.deepEqual(p1.get('approvals'), p0.get('approvals'), 'both Permits carry the records of the one decision');
  // the records are verified once, at the decision: a second package with the same records fails on the consumed nonce
  const w3 = makeWorld();
  const a = seal(w3, { domain: 'github:o/r#x' });
  const recs = approvals(w3, a.digest);
  assert.ok(issue(w3, a, { approvals: recs }).payload);
  const b = seal(w3, { domain: 'github:o/r#y' });
  const reused = issue(w3, b, { approvals: recs });
  assert.equal(reused.rejection?.code, 'E_HUMAN_PENDING');
  assert.match(reused.rejection.hint, /E_NONCE_REUSED/, 'the nonce is single-use: the records do not open a second decision');
});

test('approval binding (iii): an approval for another display_digest of the same package is rejected (E_DIGEST_MISMATCH)', () => {
  const w = makeWorld();
  const s = seal(w);
  const other = new Uint8Array(32).fill(9);
  const r = issue(w, s, { approvals: approvals(w, s.digest, { display: other }) });
  assert.equal(r.rejection?.code, 'E_DIGEST_MISMATCH');
  assert.equal(r.rejection.fieldPath, 'approvals');
});

test('approval binding (iv): target_scope is not in the approval content; under the same approval the issuer checks it against the mandate scope only (MIP-PROTO-46)', () => {
  // a route_template the mandate does not constrain: the Permit is issued with the changed target_scope
  const w1 = makeWorld();
  const s1 = seal(w1);
  const changedRoute = M([...TARGET_SCOPE, ['route_template', '/repos/{owner}/{repo}/contents/{path}']]);
  const r1 = issue(w1, s1, { targetScope: changedRoute });
  assert.ok(r1.payload, 'issued: the approval does not bind target_scope');
  assert.deepEqual(r1.payload.get('target_scope'), changedRoute, 'the Permit carries the changed target_scope');
  // a host inside the mandate scope.hosts but not the host of the package binding: issued as well
  const w2 = makeWorld({ mandate: scopeMandate({ hosts: ['api.github.com', 'other.example'] }) });
  const s2 = seal(w2);
  const otherHost = M([...TARGET_SCOPE, ['host', 'other.example']]);
  const r2 = issue(w2, s2, { targetScope: otherHost });
  assert.ok(r2.payload, 'issued: neither the approval nor the issuer binds the target_scope host to the binding host');
  // a host outside the mandate: E_MANDATE_SCOPE
  const w3 = makeWorld();
  const r3 = issue(w3, seal(w3), { targetScope: M([...TARGET_SCOPE, ['host', 'other.example']]) });
  assert.equal(r3.rejection?.code, 'E_MANDATE_SCOPE');
});
