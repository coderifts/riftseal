// Covers: MIP-CONF-862 (MIP-GIT-3, MIP 1.2as U-190): on the hosted path one readback is not a CAS verdict. The activation writes
// ATTEMPTED and one `success` check run; the merge queue merges after the check-run response, in a separate step, and COMMITTED is
// written only for an observed transition: the `push` event on the protected ref (after = the group head), the `merge_group`
// `destroyed` event with reason `merged`, or the bounded ETag poll. The controls: a group destroyed without a merge (dequeued) is
// REJECTED with GitHub's reason in the detail (the consume record's reason is `other`, its enum is closed); no event and no ref move
// is RECONCILING after the window, never REJECTED; events dropped, the poll alone commits; a ref moved elsewhere without the group
// head among its ancestors is REJECTED cas_conflict. Also: the pending observation survives a restart with the rest of the window.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, writeHostedReceipt, SCOPE, FILES } from './p3/github-world.js';
import { TransitionObserver, OBSERVE_FILE } from '../src/executor/github-hook/observer.js';
import { boundedAfter } from './bounded-after.js';

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}

/** PR → reading check → merge group → consuming check; the first response (ATTEMPTED) without the observation helper. */
async function activate(gw, { automation = true, faults = null } = {}) {
  if (automation) gw.mock.automation = { installationId: gw.apps.check.installationId };
  gw.mock.faults = faults;
  const pr = openPr(gw);
  assert.equal((await deliverPr(gw, pr)).status, 200);
  const head = mergeGroup(gw, pr);
  const first = JSON.parse((await deliverMergeGroup(gw, head, pr.parent, { observe: false })).body).result;
  assert.deepEqual(first, { ok: null, state: 'ATTEMPTED' }, 'the readback saw the base: the queue merges after the check-run response');
  await gw.mock.idle(); // the merge step and the events GitHub sends after it
  return { pr, head, jti: pr.permit.payload.get(7) };
}

const stateOf = (gw, jti) => [gw.store.lastStateOf(jti), gw.store.recordOf(jti).get('reason') ?? null, gw.store.recordOf(jti).get('outcome') ?? null];

test('MIP-CONF-862 positive path: the queue merges after the check-run response; the push event (after = the group head) commits with the receipt; the destroyed (merged) event that follows finds nothing pending; the check run conclusion is not patched, its summary once (live-6)', async () => {
  await withGw({}, async (gw) => {
    const { head, jti } = await activate(gw);
    const r = gw.hook.observer.resultOfHead(head);
    assert.deepEqual([r.state, r.outcome, r.observedBy], ['COMMITTED', 'TRANSITION_OBSERVED', 'push']);
    assert.equal(r.receipt.verifier.exitCode, 0);
    assert.deepEqual(stateOf(gw, jti), ['COMMITTED', null, 'TRANSITION_OBSERVED']);
    assert.equal(gw.mock.ref('refs/heads/main'), head);
    assert.deepEqual(gw.results.filter((x) => x.event !== 'pull_request').map((x) => [x.event, x.r?.state ?? null]), [['merge_group', 'ATTEMPTED'], ['push', 'verified'], ['merge_group', 'DESTROYED']]);
    assert.equal(gw.mock.calls('PATCH', /^\/repos\/o\/r\/check-runs\/\d+$/).length, 1, 'one summary PATCH after the decision');
    assert.equal(gw.mock.repo.checkRuns.get(r.checkRunId).conclusion, 'success');
    assert.equal(gw.mock.calls('POST', /^\/repos\/o\/r\/check-runs$/).length, 2, 'one reading and one consuming check run, each written once');
  });
});

test('MIP-CONF-862 destroyed with reason merged and no push event: the ref is read, at the group head → COMMITTED', async () => {
  await withGw({}, async (gw) => {
    const { head, jti } = await activate(gw, { automation: false });
    // GitHub's destroyed event only (the push delivery lost), after the queue merged
    assert.equal(gw.mock.ref('refs/heads/main'), head);
    const mg = { head_sha: head, base_sha: gw.mock.mergeGroups.get(head).baseSha };
    const res = await gw.mock.deliver('merge_group', { action: 'destroyed', reason: 'merged', merge_group: mg, repository: { id: SCOPE.repositoryId }, installation: { id: gw.apps.check.installationId } });
    assert.deepEqual(JSON.parse(res.body).result, { ok: null, state: 'DESTROYED' });
    assert.equal(gw.hook.observer.resultOfHead(head).observedBy, 'merge_group.destroyed');
    assert.deepEqual(stateOf(gw, jti), ['COMMITTED', null, 'TRANSITION_OBSERVED']);
  });
});

test('MIP-CONF-862 negative control: the group is destroyed with reason dequeued and no merge → REJECTED with GitHub\'s reason (record reason other), never COMMITTED, no receipt', async () => {
  await withGw({}, async (gw) => {
    const { pr, head, jti } = await activate(gw, { faults: { destroyReason: 'dequeued' } });
    const r = gw.hook.observer.resultOfHead(head);
    assert.deepEqual([r.state, r.reason], ['REJECTED', 'other']);
    assert.equal(r.detail, 'the merge group was destroyed without a merge (GitHub reason: dequeued)');
    assert.deepEqual(stateOf(gw, jti), ['REJECTED', 'other', 'APPROVED_REQUEST']);
    assert.equal(gw.mock.ref('refs/heads/main'), pr.parent, 'no merge');
    // live-6: the summary of the consuming check run shows the REJECTED record; the conclusion stays success (display only)
    const run = gw.mock.repo.checkRuns.get(r.checkRunId ?? [...gw.mock.repo.checkRuns.values()].find((x) => x.head_sha === head).id);
    assert.equal(run.conclusion, 'success');
    assert.equal(run.output.title, 'RiftSeal: consuming check, REJECTED other', 'hosted-sweep-1 (11): the title says the state');
    assert.equal(run.output.summary, 'Record: REJECTED, reason other.\nthe merge group was destroyed without a merge (GitHub reason: dequeued)\nNo receipt.\nThe receipt is the evidence; this summary is a display only, since any App with checks: write can change it.');
    assert.ok(gw.observeLog.some((l) => /REJECTED other: .*GitHub reason: dequeued/.test(l)), 'GitHub\'s reason in the runtime log');
  });
});

test('MIP-CONF-862 negative control: no event and no ref move → RECONCILING (UNCERTAIN) after the window, never REJECTED; the poll is conditional (ETag, 304 without a body)', async () => {
  await withGw({ observe: { windowS: 120 } }, async (gw) => {
    const { pr, head, jti } = await activate(gw, { faults: { neverMerge: true } });
    const obs = gw.hook.observer;
    await obs.poll();
    await obs.poll();
    assert.equal(gw.mock.notModified, 1, 'the second poll got 304 Not Modified on If-None-Match');
    assert.equal(obs.resultOfHead(head), null, 'within the window: still pending');
    assert.equal(gw.store.lastStateOf(jti), 'ATTEMPTED');
    gw.clock.t += 120;
    await obs.poll();
    const r = obs.resultOfHead(head);
    assert.deepEqual([r.state, r.outcome], ['RECONCILING', 'UNCERTAIN']);
    assert.match(r.detail, /^no transition to [0-9a-f]{40} observed within the 120 s observation window/);
    assert.deepEqual(stateOf(gw, jti), ['RECONCILING', null, 'UNCERTAIN']);
    assert.equal(gw.mock.ref('refs/heads/main'), pr.parent);
    // hosted-sweep-1 (11): the summary PATCH's title says RECONCILING; the conclusion is not written
    const run = [...gw.mock.repo.checkRuns.values()].find((x) => x.head_sha === head);
    assert.deepEqual([run.conclusion, run.output.title], ['success', 'RiftSeal: consuming check, RECONCILING']);
  });
});

test('MIP-CONF-862 control: the events dropped, the poll alone observes the merge → COMMITTED', async () => {
  await withGw({}, async (gw) => {
    const { head, jti } = await activate(gw, { faults: { dropEvents: true } });
    assert.equal(gw.mock.ref('refs/heads/main'), head, 'merged');
    assert.equal(gw.hook.observer.resultOfHead(head), null, 'no event arrived');
    await gw.hook.observer.poll();
    assert.deepEqual([gw.hook.observer.resultOfHead(head).state, gw.hook.observer.resultOfHead(head).observedBy], ['COMMITTED', 'poll']);
    assert.deepEqual(stateOf(gw, jti), ['COMMITTED', null, 'TRANSITION_OBSERVED']);
  });
});

test('MIP-CONF-862 negative control: the ref moved elsewhere, the group head not among its ancestors → REJECTED cas_conflict', async () => {
  await withGw({}, async (gw) => {
    const { pr, head, jti } = await activate(gw, { faults: { neverMerge: true } });
    const other = gw.mock.addCommit({ parents: [pr.parent], files: [...FILES, { path: 'other.txt', content: 'x\n' }], message: 'another push' });
    gw.mock.setRef('refs/heads/main', other);
    await gw.hook.observer.poll();
    const r = gw.hook.observer.resultOfHead(head);
    assert.deepEqual([r.state, r.reason], ['REJECTED', 'cas_conflict']);
    assert.match(r.detail, /does not have the group head [0-9a-f]{40} among its ancestors \(poll\)/);
    assert.deepEqual(stateOf(gw, jti), ['REJECTED', 'cas_conflict', 'APPROVED_REQUEST']);
  });
});

test('MIP-CONF-862 a destroyed event that arrives while the activation is still in its webhook handler (before the observer has the entry) is not lost: REJECTED with GitHub\'s reason at the catch-up', async () => {
  await withGw({}, async (gw) => {
    gw.mock.faults = { neverMerge: true };
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    const early = await gw.mock.deliver('merge_group', { action: 'destroyed', reason: 'dequeued', merge_group: { head_sha: head, base_sha: pr.parent }, repository: { id: SCOPE.repositoryId }, installation: { id: gw.apps.check.installationId } });
    assert.deepEqual(JSON.parse(early.body).result, { ok: null, state: 'DESTROYED' });
    const r = JSON.parse((await deliverMergeGroup(gw, head, pr.parent, { observe: false })).body).result;
    assert.deepEqual(r, { ok: false, state: 'REJECTED' });
    assert.equal(gw.hook.observer.resultOfHead(head).detail, 'the merge group was destroyed without a merge (GitHub reason: dequeued)');
    assert.deepEqual(stateOf(gw, pr.permit.payload.get(7)), ['REJECTED', 'other', 'APPROVED_REQUEST']);
  });
});

test('U-190 restart (observer level): the pending observation is persisted; a new observer over the same store resumes it with the window counted from attempted_at; after the commit its receipt (written past the Permit\'s not_after) stays receipt_invalid in the file, and a later load keeps that entry without counting it as a receipt', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-observe-'));
  const file = join(dir, OBSERVE_FILE);
  try {
    await withGw({ observe: { file, windowS: 600 } }, async (gw) => {
      const { head, jti } = await activate(gw, { faults: { neverMerge: true } });
      assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).map((e) => e.head), [head]);
      const attemptedAt = gw.store.recordOf(jti).get('attempted_at');
      gw.clock.t += 599;
      const again = () => new TransitionObserver({ app: gw.gh.check, scope: SCOPE, cp: gw.cp, writeReceipt: (x) => writeHostedReceipt(gw, x), now: gw.now, windowS: 600, file });
      const next = again();
      assert.deepEqual(next.load(), { resumed: 1, receipts: 0, missing: 0, file: 'ok' });
      assert.equal(next.byHead(head).started_at, attemptedAt);
      await next.poll();
      assert.equal(next.resultOfHead(head), null, '599 s of 600: the rest of the window still runs');
      gw.mock.setRef('refs/heads/main', head);
      await next.poll();
      assert.equal(next.resultOfHead(head).state, 'COMMITTED');
      // hosted-sweep-1 (5): the receipt is written 599 s after the activation, past the Permit's not_after and its leeway, so its own
      // verifier gives E_PERMIT_EXPIRED (exit 1): it is not published and the entry stops as receipt_invalid (before, it was published)
      assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).map((e) => [e.phase, e.verifier_exit, e.verifier_reason?.split(':')[0]]), [['receipt_invalid', 1, 'E_PERMIT_EXPIRED']]);
      // the old observer's file entry for a record no longer ATTEMPTED is not resumed
      assert.deepEqual(again().load(), { resumed: 0, receipts: 0, missing: 0, file: 'ok' });
    });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
