// P5b UI minimum (src/ui/) and the issuer display reconciliation: MIP-UI-1…8, MIP-OBJ-17/20/27, MIP-XLT-10 with the 12.9 CONF ids,
// and the end-to-end path (real render → approval → Permit → store → receipt → verifier; the veto branch is VETOED).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { xltWorld, sealMaterials, renderOf, approveRendered, issueRendered, PATTERN } from './p5b/xlt-world.js';
import { MATERIALS } from '../src/fixtures/render-cases.js';
import { approvalRequest, vetoRequest, ownerOperation, displayText, challengeOf } from '../src/ui/approval.js';
import { TestAuthenticator } from '../src/ui/test-authenticator.js';
import { commentAllowed, receiptOutcome, paymentPlan, syncHeld } from '../src/ui/interactive.js';
import { issue, consume, M, SPIFFE } from './p2a/world.js';
import { writeReceipt, assembleBundle } from '../src/executor/stub.js';
import { signObject } from '../src/fixtures/bundle-build.js';
import { verifyBundle } from '../src/verifier/index.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { BadRequest } from '../src/issuer/rejection.js';
import { httpBinding } from '../src/executor/package.js';
import { seal, makeWorld, __buildUncheckedPackageForTests } from './p2a/world.js';
import { SCHEMAS } from '../src/fixtures/render-cases.js';

const hex = (b) => Buffer.from(b).toString('hex');
const VECTORS = JSON.parse(readFileSync(new URL('../conformance/vectors/render.v1.vectors.json', import.meta.url), 'utf8'));

function bundleFor(w, p, { outcome = 'REQUEST_DISPATCHED', displayDigest, decision = 'approve' }) {
  const kss = w.iss.latestKeyStatus();
  const rc = writeReceipt({ permit: p, outcome, now: w.now, displayDigest, workloadId: SPIFFE, keyStatusSnapshotId: 'kss-1', store: w.store, lease: w.lease, timeErrorBound: 120, maxTimeErrorBound: 250, executorKey: w.K.executor.privateKey, decision });
  const m = w.iss.mandate.payload;
  const hist = signObject(w.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', 1], ['mandate_digest', w.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  return { rc, bundle: assembleBundle({ receipt: rc.bytes, permit: p.bytes, mandateBytes: w.mandateBytes, policyBytes: w.policyBytes, register: w.iss.keyRegisterObject(), revocation: w.iss.revocationSnapshot(), keyStatus: [kss], countersignature: undefined, owner: w.K.owner, issuer: w.K.issuer, mandateHistory: [hist], asOf: { value: w.now(), source: 'nts' } }) };
}

test('P5b e2e: approver assertion with a real render (display_digest) → Permit → store → receipt → verifier exit 0', async () => {
  const w = xltWorld();
  const s = sealMaterials(w, [MATERIALS.transfer]);
  const p = issueRendered(w, s);
  assert.ok(p.payload, p.rejection?.message);
  assert.equal(hex(p.payload.get('approvals')[0].get('content')[2]), hex(p.rendered.displayDigest));
  const r = await consume(w, p);
  assert.equal(r.result.state, 'COMMITTED');
  const { bundle, rc } = bundleFor(w, p, { displayDigest: p.rendered.displayDigest });
  assert.equal(hex(rc.payload.get('display_digest')), hex(p.rendered.displayDigest));
  const v = verifyBundle(bundle);
  assert.equal(v.exitCode, 0, JSON.stringify(v.detail?.reasons));
  assert.equal(v.output.proves, 'decision');
});

test('P5b e2e: the veto branch (veto assertion with its own nonce for the real render): the package is VETOED, no Permit', () => {
  const w = xltWorld();
  const s = sealMaterials(w, [MATERIALS.transfer]);
  const veto = approveRendered(w, s, { decision: 'veto', creds: ['approver1'] });
  const r = issueRendered(w, s, { approvals: veto });
  assert.equal(r.rejection?.code, 'E_PRECONDITION_FAILED');
  assert.equal(w.iss.packages.get(hex(s.digest))?.state ?? [...w.iss.packages.values()].at(-1).state, 'VETOED');
  assert.ok(issueRendered(w, s).rejection, 'no Permit for a VETOED package later either');
});

test('P5b: the issuer recomputes the render from the canonical material; a different display_digest is E_DIGEST_MISMATCH, missing material or a non-approvable render is E_NO_TRANSLATOR', () => {
  const w = xltWorld();
  const s = sealMaterials(w, [MATERIALS.transfer]);
  const wrong = renderOf(w, sealMaterials(w, [MATERIALS.control_chars], { register: false }));
  const r1 = issue(w, s, { displayDigest: wrong.displayDigest, approvals: approveRendered(w, s) });
  assert.equal(r1.rejection?.code, 'E_DIGEST_MISMATCH');
  const s2 = sealMaterials(w, [MATERIALS.transfer], { domain: 'github:o/r2', register: false });
  assert.equal(issueRendered(w, s2).rejection?.code, 'E_NO_TRANSLATOR', 'no material');
  const s3 = sealMaterials(w, [{ kind: 'http-api', form: 'request', body: { operation: 'upload', request: { scheme: 'https', host: 'api.bank.test', method: 'POST', path: '/v1/upload', query: [], contentType: 'application/json', body: { binary: Buffer.from('x').toString('base64'), rendered_sha256: '00'.repeat(32) } } } }], { domain: 'github:o/r3' });
  assert.equal(issueRendered(w, s3).rejection?.code, 'E_NO_TRANSLATOR', 'F0: not approvable');
});

test('P5b: the CLI-style text display reproduces the render vector byte for byte; the veto is an assertion with its own nonce and another challenge', () => {
  const w = xltWorld();
  const s = sealMaterials(w, [MATERIALS.transfer]);
  const rendered = renderOf(w, s);
  const nonce = w.iss.nonces.issue('approval');
  const a = approvalRequest({ packageDigest: s.digest, bindingIndex: 0, rendered, nonce, interactive: { pattern: 'ui-confirm', kind: 'dialog' } });
  for (const golden of VECTORS.cases) {
    const req = approvalRequest({ packageDigest: s.digest, bindingIndex: 0, rendered: { ...rendered, render: golden.render }, nonce });
    assert.equal(Buffer.from(displayText(req)).toString('utf8'), golden.text, golden.name);
  }
  assert.ok(Buffer.from(displayText(a)).toString('utf8').startsWith(`${rendered.render.summary}\n`));
  assert.deepEqual([...a.get('interactive')], [['pattern', 'ui-confirm'], ['kind', 'dialog']]);
  const v = vetoRequest({ packageDigest: s.digest, bindingIndex: 0, rendered, nonce: w.iss.nonces.issue('approval') });
  assert.deepEqual(v.get('content')[0], 'veto');
  assert.notEqual(v.get('challenge'), a.get('challenge'));
  assert.equal(a.get('challenge'), challengeOf(nonce, a.get('content')));
});

test('P5b: the request form of the owner operations (release_binding, delete_committed_entry) on the issuer POST /v1/owner endpoint', () => {
  const w = makeWorld(); // P2a package, without translator register
  const s = seal(w);
  const p = issue(w, s);
  const n = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])).get('nonce');
  const op = ownerOperation({ kind: 'release_binding', jti: p.payload.get(7), packageDigest: s.digest, bindingIndex: 0, reason: 'stuck', nonce: n });
  const rec = assertionRecord(w.K.ownerWebauthn, op.get('content'), { nonce: n, iat: w.now() });
  const r = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', op.get('kind')], ['record', rec]]));
  assert.equal(r.get('applied'), true, r.get('reason'));
  const n2 = w.iss.ownerObject(M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']])).get('nonce');
  const del = ownerOperation({ kind: 'delete_committed_entry', jti: p.payload.get(7), packageDigest: s.digest, bindingIndex: 0, reason: 'not_anchored', nonce: n2 });
  assert.deepEqual(del.get('content').slice(0, 1), ['delete_committed_entry']);
  assert.throws(() => ownerOperation({ kind: 'rotate', jti: p.payload.get(7), packageDigest: s.digest, bindingIndex: 0, reason: 'x', nonce: n2 }));
});

test('MIP-CONF-253: the hash of the device recomputed display differs from the display_digest; no assertion', () => {
  const w = xltWorld();
  const s = sealMaterials(w, [MATERIALS.transfer]);
  const shown = renderOf(w, sealMaterials(w, [MATERIALS.agent_summary], { register: false }));
  const req = approvalRequest({ packageDigest: s.digest, bindingIndex: 0, rendered: shown, nonce: w.iss.nonces.issue('approval') });
  const dev = new TestAuthenticator({ cred: w.K.approver1, registry: w.registry, schemas: SCHEMAS, now: w.now });
  assert.throws(() => dev.sign(req, { pkg: s.pkg, material: s.materials[0] }), /E_DISPLAY_MISMATCH/);
  const ok = approvalRequest({ packageDigest: s.digest, bindingIndex: 0, rendered: renderOf(w, s), nonce: w.iss.nonces.issue('approval') });
  assert.ok(dev.sign(ok, { pkg: s.pkg, material: s.materials[0] }) instanceof Map, 'control');
});

test('MIP-CONF-113: interactive mode: a named, idempotent, exact pattern renderable with F2 gets a Permit and a receipt per request, proves follows the table, the outcome is the observed value', async () => {
  const w = xltWorld();
  const jtis = [];
  for (const [i, outcome] of [[1, 'REQUEST_DISPATCHED'], [2, 'REQUEST_DISPATCHED']]) {
    const s = sealMaterials(w, [MATERIALS.transfer], { domain: `ui:${i}`, reversibility: 'exact' });
    const rendered = renderOf(w, s);
    assert.equal(rendered.autoEligible, true);
    const p = issue(w, s, { displayDigest: rendered.displayDigest, approvals: [], interactive: M([['pattern', 'ui-confirm'], ['kind', 'dialog']]) });
    assert.ok(p.payload, p.rejection?.message);
    assert.equal(p.payload.get('approvals').length, 0, 'automatic Permit');
    const r = await consume(w, p, { outcome });
    assert.equal(receiptOutcome(r.result.outcome, outcome), outcome);
    const { bundle, rc } = bundleFor(w, p, { outcome: r.result.outcome, displayDigest: rendered.displayDigest, decision: 'auto' });
    assert.equal(rc.payload.get('decision'), 'auto');
    const v = verifyBundle(bundle);
    assert.equal(v.exitCode, 0, JSON.stringify(v.detail?.reasons));
    assert.equal(v.output.proves, 'decision', 'row (1) of the table from an observe store');
    jtis.push(hex(p.payload.get(7)));
  }
  assert.equal(new Set(jtis).size, 2, 'a separate Permit per request');
});

test('MIP-CONF-129: reversibility outside the enum, including the string full; rejected', () => {
  const w = xltWorld();
  for (const rev of ['full', 'partial', '']) {
    const b = new Map([...httpBinding({ host: 'api.github.com', method: 'PATCH', path: '/x', body: '{}', domain: 'github:o/r' }), ['reversibility', rev]]);
    assert.throws(() => seal(w, { bindings: [b] }), (e) => e.rule === 'MIP-OBJ-12' && e.code === 'E_SEAL_REJECTED', `sealer: ${rev}`);
    assert.throws(() => issue(w, __buildUncheckedPackageForTests(w, { bindings: [b] })), (e) => e instanceof BadRequest && /reversibility/.test(e.message), rev);
  }
});

test('MIP-CONF-262: comment held back without a named mandate; with a named mandate the outcome is the observed value, and a fixed outcome is an error', () => {
  const w = xltWorld({ allowlist: ['ui-confirm', 'pr-comment'] });
  assert.equal(commentAllowed(w.iss.mandate.payload, { pattern: 'issue-comment', kind: 'comment' }), false, 'not named: held back');
  assert.equal(commentAllowed(w.iss.mandate.payload, { pattern: 'pr-comment', kind: 'comment' }), true);
  assert.equal(receiptOutcome('REQUEST_DISPATCHED', 'REQUEST_DISPATCHED'), 'REQUEST_DISPATCHED');
  assert.throws(() => receiptOutcome('REQUEST_DISPATCHED', 'TRANSITION_OBSERVED'), /E_FIXED_OUTCOME/);
});

test('MIP-CONF-263: payment without native_stage; not supported', () => {
  assert.throws(() => paymentPlan({ nativeStage: false }), /E_UNSUPPORTED/);
});

test('MIP-CONF-264: payment with native_stage: two packages, two Permits, a stage boundary between them', async () => {
  const w = xltWorld();
  const plan = paymentPlan({ nativeStage: true });
  assert.deepEqual(plan.stages, ['authorize', 'capture']);
  const s1 = sealMaterials(w, [MATERIALS.transfer], { domain: 'pay:1' });
  const p1 = issueRendered(w, s1);
  assert.equal(plan.canSealSecond(null), false, 'stage boundary: no second package before the first is COMMITTED');
  const r1 = await consume(w, p1);
  assert.equal(plan.canSealSecond(r1.result.state), true);
  const s2 = sealMaterials(w, [{ ...MATERIALS.transfer, body: { ...MATERIALS.transfer.body, request: { ...MATERIALS.transfer.body.request, path: '/v1/transfers/capture' } } }], { domain: 'pay:1' });
  const p2 = issueRendered(w, s2);
  assert.ok(p2.payload, p2.rejection?.message);
  assert.notEqual(hex(s1.digest), hex(s2.digest));
  assert.notEqual(hex(p1.payload.get(7)), hex(p2.payload.get(7)));
});

test('MIP-CONF-265: the synchronously waiting held variant answers with fabricated content; error', async () => {
  const ok = await syncHeld(7, 'held-1', async () => ({ approved: false }));
  assert.equal(ok.result.held, true);
  await assert.rejects(syncHeld(7, 'held-2', async () => ({ approved: false, fabricate: { content: [{ type: 'text', text: 'Issue #1 created' }] } })), /E_HELD_FABRICATED/);
  const done = await syncHeld(7, 'held-3', async () => ({ approved: true, result: { content: [{ type: 'text', text: 'real' }] } }));
  assert.equal(done.result.content[0].text, 'real');
});

test('MIP-CONF-424: per-pattern count limit exceeded; no Permit', () => {
  const w = xltWorld({ patterns: [new Map([...PATTERN, ['count_limit', 1]])] });
  const it = M([['pattern', 'ui-confirm'], ['kind', 'dialog']]);
  const mk = (i) => sealMaterials(w, [MATERIALS.transfer], { domain: `cnt:${i}`, reversibility: 'exact' });
  const s1 = mk(1);
  assert.ok(issue(w, s1, { displayDigest: renderOf(w, s1).displayDigest, approvals: [], interactive: it, taskId: 'task-ui' }).payload);
  const s2 = mk(2);
  assert.equal(issue(w, s2, { displayDigest: renderOf(w, s2).displayDigest, approvals: [], interactive: it, taskId: 'task-ui' }).rejection?.code, 'E_BUDGET');
});

test('issuer-sweep-1 (2) MIP-UI-2 (MIP 1.2at U-207: an issuance limit): the pattern count budget counts Permits: under a Cedar forbid with count_limit 1 the second request is refused by the policy again (E_POLICY_DENIED), not by the budget; the attempt counter (MIP-CONF-154) still counts both', () => {
  const w = makeWorld({
    policy: (p) => new Map([...p, ['cedar_policy', 'forbid(principal, action, resource);'], ['interactive_patterns', [M([['name', 'pay'], ['idempotent', false], ['reversibility', 'none'], ['translator', 'F1'], ['count_limit', 1]])]]]),
  });
  const s = seal(w, { domain: 'github:o/r#ui' });
  const interactive = M([['pattern', 'pay'], ['kind', 'note']]);
  const r1 = issue(w, s, { interactive, taskId: 'task-ui', approvals: [] });
  const r2 = issue(w, s, { interactive, taskId: 'task-ui', approvals: [] });
  assert.deepEqual([r1.rejection?.code, r2.rejection?.code], ['E_POLICY_DENIED', 'E_POLICY_DENIED'], r2.rejection?.hint);
  assert.equal(w.iss.permits.size, 0);
  assert.equal(w.iss.attempts.get('task-ui'), 2, 'the attempt counter counts the requests');
});

test('MIP-CONF-425: per-task time limit exceeded; no Permit', () => {
  const w = xltWorld({ patterns: [new Map([...PATTERN, ['task_seconds', 600]])] });
  const it = M([['pattern', 'ui-confirm'], ['kind', 'dialog']]);
  const mk = (i) => sealMaterials(w, [MATERIALS.transfer], { domain: `time:${i}`, reversibility: 'exact' });
  const s1 = mk(1);
  assert.ok(issue(w, s1, { displayDigest: renderOf(w, s1).displayDigest, approvals: [], interactive: it, taskId: 'task-t' }).payload);
  w.clock.t += 601;
  const s2 = mk(2);
  assert.equal(issue(w, s2, { displayDigest: renderOf(w, s2).displayDigest, approvals: [], interactive: it, taskId: 'task-t' }).rejection?.code, 'E_BUDGET');
});
