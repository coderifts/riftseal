// Covers: MIP-CONF-689, MIP-CONF-690, MIP-CONF-698, MIP-CONF-704, MIP-CONF-705, MIP-CONF-706, MIP-CONF-716.
// P9: the issuer-side life of the hosted check's failure report (MIP-GIT-17, MIP-PROTO-42, MIP-PROTO-44): the headless activated
// jti without a report, the report without leaves (revoked, binding free after the next anchoring), the report together with an
// ATTEMPTED leaf in either order (RECONCILING until anchoring, then compromise and writer_epoch revocation), and the git
// cas_conflict release when the Permit's target value is an ancestor of the ref (MIP-PROTO-14). Hosted mock GitHub world.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { targetScopeHash } from '../src/issuer/activation.js';
import { activationEvidence } from '../src/executor/receipt.js';
import { failureReportPayload, signFailureReport } from '../src/executor/github-hook/failure-report.js';
import { permitRequest } from '../src/executor/stub.js';
import { bindingBlocker } from '../src/issuer/bindings.js';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, lastResult } from './p3/github-world.js';
import { anchor, approvals, DISPLAY, SPIFFE, M } from './p2a/world.js';
import { boundedAfter } from './bounded-after.js';

const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { return await fn(gw); } finally { await gw.close(); }
}

/** The proof of the PR head commit (nonce parent_oid ‖ tree_oid), for the hosted consumption point. */
function evidenceOf(gw, pr) {
  return activationEvidence({ jti: pr.permit.payload.get(7), aud: pr.permit.payload.get(3), iat: gw.now(), packageDigest: pr.sealed.digest, consumptionPointId: 'cp-hosted-1', targetScopeHash: targetScopeHash(gw.targetScope), nonce: new Uint8Array(Buffer.concat([raw(pr.parent), raw(pr.treeOid)])) }, gw.K.executor.privateKey);
}

/** Consumption by the hosted consuming check (without HostedCheck, the effect is in the test). */
/**
 * audit-9 (4a): the check stops inside its effect, after the ATTEMPTED leaf: the effect never returns (a stopped process runs nothing
 * after it). A throwing effect no longer models a stop: the consumption point writes RECONCILING for it (MIP-PROTO-12).
 * @returns a promise that resolves when the effect began (the ATTEMPTED leaf is written)
 */
function stoppedConsume(gw, pr, before = () => {}) {
  let began;
  const reached = new Promise((ok) => { began = ok; });
  hostedConsume(gw, pr, () => { before(); began(); return new Promise(() => {}); });
  return reached;
}

function hostedConsume(gw, pr, effect) {
  return gw.cp.consume({
    permitBytes: pr.permit.bytes, permit: pr.permit.payload, evidence: evidenceOf(gw, pr), targetScopeHash: targetScopeHash(gw.targetScope), check: 'consume',
    git: new Map([['parent_oid', raw(pr.parent)], ['tree_oid', raw(pr.treeOid)]]), targetKind: 'git', effect,
  });
}

/** A failure report for the PR signed with the registered key of the consumption point. */
function report(gw, pr) {
  const bytes = signFailureReport(failureReportPayload({
    jti: pr.permit.payload.get(7), iat: gw.now(), parentOid: raw(pr.parent), measuredHeadOid: raw(pr.prHead), reason: 'the merge result tree is not the Permit-Proof tree_oid',
    packageDigest: pr.sealed.digest, parents: [raw(pr.parent)], expectedTreeSha256: null, observedTreeSha256: null, checkRunId: 1,
  }), gw.K.executor.privateKey);
  const r = gw.integ.recordFailureReport(bytes);
  assert.equal(r.accepted, true, r.reason);
  return r;
}

/** A new Permit request for the same binding (same package and binding index). */
function requestAgain(gw, pr) {
  const req = permitRequest({ pkg: pr.sealed.pkg, aud: gw.iss.config.aud, executorKid: gw.K.executor.kid, targetScope: gw.targetScope, approvals: approvals(gw, pr.sealed.digest), displayDigest: DISPLAY, taskId: `task-${randomBytes(4).toString('hex')}` });
  try { gw.iss.requestPermit(req, { workloadId: SPIFFE }); return null; } catch (e) { return e; }
}

const states = (gw, pr) => gw.store.disk.records.filter((r) => r.get('jti') && hex(r.get('jti')) === pr.jti).map((r) => r.get('state'));

test('MIP-CONF-689: the failure report of the hosted consuming check is missing: at the second anchoring after activation the activated headless jti is revoked, alert', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    // the activation succeeds at the issuer, then the check writes neither a leaf nor a failure report
    const body = gw.iss.activate(M([['mip_version', 'riftseal-mip/1.0'], ['permit', pr.permit.bytes], ['evidence', evidenceOf(gw, pr)], ['package_digest', pr.sealed.digest], ['store_id', gw.store.storeId], ['writer_epoch', gw.lease().epoch], ['check', 'consume'], ['run_id', null], ['git', new Map([['parent_oid', raw(pr.parent)], ['tree_oid', raw(pr.treeOid)]])]]));
    assert.equal(body.get('activated'), true);
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    assert.equal(gw.iss.revokedJtis.has(pr.jti), false, 'not yet after the first anchoring');
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    assert.equal(gw.iss.revokedJtis.has(pr.jti), true);
    assert.deepEqual(gw.iss.alerts.filter((a) => a.kind === 'fallback_revocation').map((a) => a.detail.jti), [pr.jti]);
    assert.equal(gw.integ.failureReports.has(pr.jti), false, 'no failure report arrived');
  });
});

test('MIP-CONF-690: the signed failure report of the hosted check arrives without an ATTEMPTED or REJECTED leaf: the issuer revokes the jti, and the binding is free after the anchoring that follows the report, if it shows no ATTEMPTED leaf', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    report(gw, pr);
    assert.equal(gw.iss.revokedJtis.has(pr.jti), true);
    assert.match(bindingBlocker(gw.iss, pr.sealed.digest, 0), /failure report/);
    assert.deepEqual(states(gw, pr), []);
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    assert.equal(bindingBlocker(gw.iss, pr.sealed.digest, 0), null, 'the anchoring shows no ATTEMPTED leaf: the binding is free');
    assert.equal(gw.iss.stores.get(gw.store.storeId).compromised, false);
  });
});

test('MIP-CONF-705: after a failure report, before the next anchoring, a new Permit request for the same binding; rejected (E_BINDING_HELD), the binding is free only after anchoring', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    report(gw, pr);
    const e = requestAgain(gw, pr);
    assert.deepEqual([e?.code, /failure report/.test(e?.hint ?? '')], ['E_BINDING_HELD', true]);
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    const after = requestAgain(gw, pr);
    assert.notEqual(after?.code, 'E_BINDING_HELD', `after anchoring the binding is free (${after?.code ?? 'issued'})`);
  });
});

test('MIP-CONF-706: failure report for an already ATTEMPTED jti: until anchoring the jti is RECONCILING, the binding is held (the transitional state)', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    await stoppedConsume(gw, pr);
    assert.deepEqual(states(gw, pr), ['ATTEMPTED']);
    report(gw, pr);
    const b = bindingBlocker(gw.iss, pr.sealed.digest, 0);
    assert.match(b, /RECONCILING/);
    assert.match(b, /failure report for an activated jti/);
    assert.equal(requestAgain(gw, pr)?.code, 'E_BINDING_HELD');
  });
});

test('MIP-CONF-704: ATTEMPTED leaf, then a failure report for the same jti before anchoring; compromise at anchoring, the writer_epoch revoked (the final outcome at anchoring)', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    await stoppedConsume(gw, pr, () => report(gw, pr));
    assert.deepEqual(states(gw, pr), ['ATTEMPTED']);
    const epoch = gw.lease().epoch;
    const r = anchor(gw.w, gw.store);
    assert.deepEqual([r.accepted, r.compromised], [false, true]);
    assert.match(r.reason, /failure report and ATTEMPTED leaf/);
    assert.equal(gw.iss.isRevokedEpoch(gw.store.storeId, epoch), true);
    assert.ok(gw.iss.alerts.some((a) => a.kind === 'store_compromised' && a.detail.jti === pr.jti));
  });
});

test('MIP-CONF-698: failure report after a successful tree, then ATTEMPTED for the same jti; compromise at anchoring, the writer_epoch revoked', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    // the report arrives after activation, before ATTEMPTED; then the check writes ATTEMPTED and the tree matches (COMMITTED)
    const activate = gw.cp.activate;
    gw.cp.activate = async (m) => { const res = await activate(m); report(gw, pr); return res; };
    const r = await hostedConsume(gw, pr, async () => ({ outcome: 'TRANSITION_OBSERVED' }));
    assert.equal(r.state, 'COMMITTED');
    assert.deepEqual(states(gw, pr), ['ATTEMPTED', 'COMMITTED']);
    const epoch = gw.lease().epoch;
    const a = anchor(gw.w, gw.store);
    assert.deepEqual([a.accepted, a.compromised], [false, true]);
    assert.equal(gw.iss.isRevokedEpoch(gw.store.storeId, epoch), true);
  });
});

test('P9 (MIP-GIT-17): at a compromised anchoring no other binding with a failure report is released either (review finding: a decision without side effects)', async () => {
  await withGw({}, async (gw) => {
    const quiet = openPr(gw, { number: 1, domain: 'github:o/r#pr1' });
    const bad = openPr(gw, { number: 2, domain: 'github:o/r#pr2' });
    report(gw, quiet);
    await assert.rejects(hostedConsume(gw, bad, async () => { report(gw, bad); throw new Error('stop'); }));
    const a = anchor(gw.w, gw.store);
    assert.equal(a.compromised, true);
    assert.match(bindingBlocker(gw.iss, quiet.sealed.digest, 0), /failure report/, 'the rejected submission released nothing');
  });
});

test('P9 (MIP-GIT-17): a REJECTED leaf together with a failure report (a failed target check) is not a compromise: the binding is held per the rule of the REJECTED leaf', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    const r = await hostedConsume(gw, pr, async () => { report(gw, pr); return { rejected: true, reason: 'diff_mismatch' }; });
    assert.equal(r.state, 'REJECTED');
    const a = anchor(gw.w, gw.store);
    assert.deepEqual([a.accepted, a.compromised ?? false], [true, false]);
    assert.match(bindingBlocker(gw.iss, pr.sealed.digest, 0), /REJECTED without evidence/);
  });
});

test('MIP-CONF-716: on git the new_tip_oid (the merge result) is an ancestor of the ref: the effect happened, the ref has moved on since; the observer (U-190) writes COMMITTED (the group head is among the ref\'s ancestors), and the fetch of the issuer itself does not release the binding', async () => {
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    gw.mock.afterMerge = (g) => {
      const next = gw.mock.addCommit({ parents: [g.headSha], files: [{ path: 'README.md', content: 'later\n' }], message: 'later push' });
      gw.mock.setRef('refs/heads/main', next);
    };
    assert.equal((await deliverMergeGroup(gw, head, pr.parent)).status, 200);
    const r = lastResult(gw, 'merge_group');
    // MIP 1.2as U-190: a ref past the group head, with the head among its ancestors, is an observed transition (before: cas_conflict)
    assert.deepEqual([r.state, r.outcome, r.observedBy], ['COMMITTED', 'TRANSITION_OBSERVED', 'poll']);
    const tip = gw.mock.ref('refs/heads/main');
    assert.notEqual(tip, head);
    const c = await gw.gh.check.call('GET', `/repos/o/r/git/commits/${tip}`);
    assert.deepEqual(c.body.parents.map((x) => x.sha), [head], 'the merge result is a (direct) ancestor of the ref');
    assert.equal(anchor(gw.w, gw.store).accepted, true);
    const rec = gw.store.recordOf(pr.permit.payload.get(7));
    const out = await gw.integ.releaseCasConflict(pr.jti, { attemptedAt: rec.get('attempted_at') });
    // a COMMITTED record is not a cas_conflict REJECTED leaf: the release path refuses it before the fetch
    assert.deepEqual(out, { released: false, reason: 'the binding is not held by this REJECTED leaf' });
    assert.ok(bindingBlocker(gw.iss, pr.sealed.digest, 0));
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
