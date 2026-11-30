// hosted-sweep-1: the hosted GitHub executor path (src/executor/github-hook/observer.js, hosted-check.js) on the mock GitHub world.
// Each test measures one defect of the 2026-11-28 bug hunt (it failed on ef752fd) and stays as the guard of its fix:
//   (1) a COMMITTED store record whose receipt was not written is resumed from the store, whatever the observer's own phase said,
//       and the order of the store commit and the phase write loses no work on either side of a crash;
//   (2) every transition reads the entry's current state (not the caller's copy) and the store's: two events for one entry make one
//       store transition;
//   (3) the consuming check activates (observer, ATTEMPTED left to it) only when its check run was created (201 with an id);
//   (4) the PR count of the merge group pages the compare to total_commits; a truncated compare is said (attesting store) or refused;
//   (5) no publication of a receipt whose own verifier verdict is not exit 0.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, writeHostedReceipt, hostedBundle, SCOPE, CHAIN, FILES } from './p3/github-world.js';
import { execFileSync, spawnSync } from 'node:child_process';
import { bundleFileBytes, bundleFiles, loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { decode } from '../src/cbor.js';
import { TransitionObserver, OBSERVE_FILE } from '../src/executor/github-hook/observer.js';
import { FallbackPoller } from '../src/executor/github-hook/fallback.js';
import { HostedCheck } from '../src/executor/github-hook/hosted-check.js';
import { boundedAfter } from './bounded-after.js';

async function withFile(o, fn) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-hosted-sweep-'));
  const file = join(dir, OBSERVE_FILE);
  const gw = await githubWorld({ ...o, observe: { ...(o.observe ?? {}), file } });
  try { await fn(gw, file); } finally { await gw.close(); rmSync(dir, { recursive: true, force: true }); }
}

/** PR → reading check → merge group → consuming check; the first response (ATTEMPTED) without the observation helper. */
async function activate(gw, { faults = { neverMerge: true } } = {}) {
  gw.mock.automation = { installationId: gw.apps.check.installationId };
  gw.mock.faults = faults;
  const pr = openPr(gw);
  assert.equal((await deliverPr(gw, pr)).status, 200);
  const head = mergeGroup(gw, pr);
  const first = JSON.parse((await deliverMergeGroup(gw, head, pr.parent, { observe: false })).body).result;
  await gw.mock.idle();
  return { pr, head, first, jti: pr.permit.payload.get(7), jtiHex: pr.jti };
}

const entries = (file) => (existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : []);
/** A new observer over the same store and file (a restart), its receipts written by the world's writer and counted. */
function restarted(gw, file, o = {}) {
  const written = [];
  const logs = [];
  const obs = new TransitionObserver({
    app: gw.gh.check, scope: SCOPE, cp: gw.cp, now: gw.now, windowS: 600, file, log: (l) => logs.push(l),
    writeReceipt: async (x) => { const r = await writeHostedReceipt(gw, x); written.push(Buffer.from(x.permit.payload.get(7)).toString('hex')); return r; }, ...o,
  });
  return { obs, written, logs };
}

test('hosted-sweep-1 (1) a crash between the store commit and the phase write (the store COMMITTED, the file entry still observing): after the restart the receipt is written from the store record, not lost', async () => {
  await withFile({}, async (gw, file) => {
    const { head, jti, jtiHex } = await activate(gw);
    // the state such a crash leaves: the store's COMMITTED written, the observations file not yet rewritten (phase observing)
    const before = entries(file);
    assert.deepEqual(before.map((e) => [e.jti, e.phase]), [[jtiHex, 'observing']]);
    gw.cp.store.commit(jti, { outcome: 'TRANSITION_OBSERVED' }, gw.cp.lease());
    gw.mock.setRef('refs/heads/main', head);
    const { obs, written } = restarted(gw, file);
    const loaded = obs.load();
    assert.equal(loaded.receipts, 1, 'the COMMITTED record is resumed at its receipt');
    await obs.poll();
    assert.deepEqual(written, [jtiHex], 'the receipt is written once');
    assert.equal(obs.resultOfHead(head)?.state, 'COMMITTED');
    assert.deepEqual(entries(file), []);
  });
});

/** hosted-sweep-1 (14): a COMMITTED record without a file entry, and a new observer whose receipt directory gives `receiptJtis`. */
async function committedWithoutEntry(fn) {
  await withFile({}, async (gw, file) => {
    const { jti, jtiHex } = await activate(gw);
    gw.cp.store.commit(jti, { outcome: 'TRANSITION_OBSERVED' }, gw.cp.lease());
    writeFileSync(file, '[]\n');
    await fn(gw, file, jtiHex);
  });
}

test('hosted-sweep-1 (14) a COMMITTED record without an entry whose jti the receipt directory holds a receipt of: left alone, not resumed', async () => {
  await committedWithoutEntry(async (gw, file, jtiHex) => {
    const has = restarted(gw, file, { receiptJtis: () => ({ jtis: new Set([jtiHex]), unreadable: [] }) });
    assert.equal(has.obs.load().receipts, 0);
    assert.equal(has.obs.pending.size, 0);
    assert.ok(!has.logs.some((l) => l.includes(jtiHex)), has.logs.join('\n'));
  });
});

test('hosted-sweep-1 (1, 14) a COMMITTED record without an entry and without a receipt, every receipt directory readable (the readback path\'s crash before the observer had it): resumed receipt_pending and named, never dropped silently', async () => {
  await committedWithoutEntry(async (gw, file, jtiHex) => {
    const none = restarted(gw, file, { receiptJtis: () => ({ jtis: new Set(), unreadable: [] }) });
    assert.equal(none.obs.load().receipts, 1);
    assert.equal(none.obs.pending.get(jtiHex)?.phase, 'receipt_pending');
    assert.ok(none.logs.some((l) => l.includes(jtiHex) && /COMMITTED/.test(l) && /no receipt/.test(l) && /resumed receipt_pending/.test(l)), none.logs.join('\n'));
  });
});

test('hosted-sweep-1 (14) a COMMITTED record without an entry outside the readable jtis while a receipt directory cannot be read: not resumed (it may hold its receipt: no second receipt), the jti and the unreadable directory named', async () => {
  await committedWithoutEntry(async (gw, file, jtiHex) => {
    const bad = '00000003-' + 'f'.repeat(64);
    const one = restarted(gw, file, { receiptJtis: () => ({ jtis: new Set(['00'.repeat(16)]), unreadable: [bad] }) });
    assert.equal(one.obs.load().receipts, 0);
    assert.equal(one.obs.pending.size, 0, 'not resumed');
    assert.ok(one.logs.some((l) => l.includes(jtiHex) && l.includes(bad) && /not resumed/.test(l) && /cannot be read/.test(l)), one.logs.join('\n'));
  });
});

test('hosted-sweep-1 (1) the order of the phase write and the store commit: a crash after the phase write (the store still ATTEMPTED) is observed again with its ingredients; a crash after the store commit is resumed at the receipt; neither loses the receipt', async () => {
  for (const point of ['observer:after-phase', 'observer:after-commit']) {
    await withFile({}, async (gw, file) => {
      const { head, jtiHex } = await activate(gw);
      gw.mock.setRef('refs/heads/main', head);
      let crashed = false;
      gw.hook.observer.faults = { at: (p) => { if (p === point && !crashed) { crashed = true; throw new Error(`injected crash at ${p}`); } } };
      await assert.rejects(gw.hook.observer.poll(), /injected crash/);
      assert.equal(crashed, true, `${point}: the fault fired`);
      const { obs, written } = restarted(gw, file);
      obs.load();
      await obs.poll();
      assert.deepEqual(written, [jtiHex], `${point}: the receipt is written once after the restart`);
      assert.equal(obs.resultOfHead(head)?.state, 'COMMITTED', point);
      assert.equal(gw.store.lastStateOf(Buffer.from(jtiHex, 'hex')), 'COMMITTED', point);
    });
  }
});

test('hosted-sweep-1 (1) the hosted check\'s readback path: a crash after the consumption point\'s COMMITTED, before the observer takes the entry over, is resumed at the receipt after the restart', async () => {
  await withFile({}, async (gw, file) => {
    let crashed = false;
    gw.hook.faults = { ...(gw.hook.faults ?? {}), at: (p) => { if (p === 'readback:after-commit' && !crashed) { crashed = true; throw new Error('injected crash at readback:after-commit'); } } };
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    gw.mock.faults = { neverMerge: true };
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    gw.mock.setRef('refs/heads/main', head); // the readback sees the group head: the consumption point writes COMMITTED itself
    await deliverMergeGroup(gw, head, pr.parent, { observe: false });
    assert.equal(crashed, true, 'the fault fired');
    assert.equal(gw.store.lastStateOf(pr.permit.payload.get(7)), 'COMMITTED');
    const { obs, written } = restarted(gw, file);
    assert.equal(obs.load().receipts, 1);
    await obs.poll();
    assert.deepEqual(written, [pr.jti]);
  });
});

test('hosted-sweep-1 (2) two events for one entry (a push queued first, the readback\'s catch-up with the caller\'s stale copy) while the entry is still pending (its receipt not yet written): one store transition, no E_STATE', async () => {
  await withFile({}, async (gw) => {
    const { head, pr } = await activate(gw);
    gw.hook.writeReceipt = async () => { throw new Error('injected: the receipt directory is not writable'); };
    const obs = gw.hook.observer;
    const stale = obs.byHead(head);
    const past = gw.mock.addCommit({ parents: [head], files: [...FILES, { path: 'later.txt', content: 'x\n' }], message: 'a commit after the group head' });
    gw.mock.setRef('refs/heads/main', past);
    const commits = [];
    const commit = gw.cp.store.commit.bind(gw.cp.store);
    gw.cp.store.commit = (...a) => { commits.push(Buffer.from(a[0]).toString('hex')); return commit(...a); };
    const pushed = obs.onPush({ ref: SCOPE.ref, after: head, repository: { id: SCOPE.repositoryId, full_name: 'o/r' } });
    const caught = obs.catchUp(stale, past);
    const [p, c] = await Promise.allSettled([pushed, caught]);
    assert.equal(p.status, 'fulfilled');
    assert.equal(c.status, 'fulfilled', c.reason?.message);
    assert.deepEqual(commits, [pr.jti], 'one store commit');
    assert.equal(obs.resultOfHead(head)?.state, 'COMMITTED');
  });
});

test('audit-2 H6 (MIP-GIT-17, U-190) a push to the protected ref name of another repository (the Permit chain repo, or any repo) is not a transition of the work repo: the ATTEMPTED activation stays ATTEMPTED, the push is logged as ignored; the push of the work repo itself is observed', async () => {
  await withFile({}, async (gw) => {
    const logs = [];
    gw.hook.observer.log = (l) => logs.push(l);
    const { head, jtiHex } = await activate(gw);
    const state = () => gw.cp.store.lastStateOf(Buffer.from(jtiHex, 'hex'));
    assert.equal(state(), 'ATTEMPTED');
    // the chain repo (the check App is installed on it too) and a repository unknown to the deployment, with the work ref's name
    for (const repository of [{ id: CHAIN.repositoryId, full_name: `${CHAIN.owner}/${CHAIN.repo}` }, { id: 999999, full_name: 'someone/else' }]) {
      await gw.mock.deliver('push', { ref: SCOPE.ref, before: 'a'.repeat(40), after: head, repository, installation: { id: gw.apps.check.installationId }, sender: { login: 'someone' } });
      assert.equal(state(), 'ATTEMPTED', `a push of ${repository.full_name} is not the work repo's transition`);
    }
    assert.ok(logs.some((l) => /^transition: a push of o\/r-permits refs\/heads\/main is not the work repository o\/r \(424242\); ignored$/.test(l)), logs.join('\n'));
    // the work repo's own push of the group head is the transition
    gw.mock.setRef('refs/heads/main', head);
    await gw.mock.deliver('push', { ref: SCOPE.ref, before: 'a'.repeat(40), after: head, repository: { id: SCOPE.repositoryId, full_name: 'o/r' }, installation: { id: gw.apps.check.installationId }, sender: { login: 'github-merge-queue[bot]' } });
    assert.equal(state(), 'COMMITTED');
  });
});

test('audit-2 H7 (MIP-GIT-17) transient blob read failures (HTTP 503) in the consuming check does not burn the Permit: the record stays ATTEMPTED, no failure report, the jti is not revoked, no check run; the next poll reads the tree and goes the normal way (the consuming check run success, the observer)', async () => {
  await withFile({}, async (gw) => {
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    // the first two blob reads of the work repo in the consuming check answer 503 (a transient GitHub error): the Permit-Proof tree
    // and the merge result tree (the same tree) both stay unread; then the blobs are read normally (the chain repo's blobs, which
    // the inventory reads, are not touched)
    let refused = 0;
    gw.mock.faults = { neverMerge: true, refuse: (e) => (e.method === 'GET' && /^\/repos\/o\/r\/git\/blobs\//.test(e.path) && refused++ < 2 ? 503 : null) };
    await deliverMergeGroup(gw, head, pr.parent, { observe: false });
    const jti = Buffer.from(pr.jti, 'hex');
    assert.equal(refused > 0, true, 'the 503 was served');
    assert.equal(gw.cp.store.lastStateOf(jti), 'ATTEMPTED', 'not REJECTED: the read failed, the tree did not differ');
    assert.equal(gw.iss.revokedJtis.has(pr.jti), false, 'the jti is not revoked');
    assert.equal(gw.integ?.failureReports?.has?.(pr.jti) ?? false, false, 'no failure report');
    assert.equal([...gw.mock.repo.checkRuns.values()].filter((x) => x.head_sha === head).length, 0, 'no check run: the merge queue does not merge on a check that did not decide');
    // the next poll: the group head has no riftseal check run, the hosted check runs again and the tree reads
    const p = new FallbackPoller({ app: gw.gh.check, scope: SCOPE, hook: gw.hook, pollS: 300, probeS: 300, probe: async () => ({ ok: true }), step: () => {}, note: () => {} });
    await p.tick();
    const run = [...gw.mock.repo.checkRuns.values()].find((x) => x.head_sha === head);
    assert.equal(run?.conclusion, 'success', 'the consuming check run after the successful read');
    assert.equal(gw.cp.store.lastStateOf(jti), 'ATTEMPTED', 'the activation waits for the transition (the observer)');
    assert.ok(gw.hook.observer.byHead(head), 'the observer has the entry');
  });
});

test('audit-2 H7 (MIP-GIT-17, MIP-OBJ-4) a merge result tree that stays unreadable until the Permit\'s window has passed is the expiry: REJECTED other, no failure report, the jti not revoked', async () => {
  await withFile({}, async (gw) => {
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    gw.mock.faults = { neverMerge: true, refuse: (e) => (e.method === 'GET' && /^\/repos\/o\/r\/git\/blobs\//.test(e.path) ? 503 : null) };
    await deliverMergeGroup(gw, head, pr.parent, { observe: false });
    const jti = Buffer.from(pr.jti, 'hex');
    assert.equal(gw.cp.store.lastStateOf(jti), 'ATTEMPTED');
    gw.clock.t = pr.permit.payload.get(4) + 31;
    const p = new FallbackPoller({ app: gw.gh.check, scope: SCOPE, hook: gw.hook, pollS: 300, probeS: 300, probe: async () => ({ ok: true }), step: () => {}, note: () => {} });
    await p.tick();
    assert.equal(gw.cp.store.lastStateOf(jti), 'REJECTED');
    assert.equal(gw.cp.store.recordOf(jti).get('reason'), 'other');
    assert.equal(gw.integ.failureReports.has(pr.jti), false, 'no failure report: the tree was never seen to differ');
    assert.equal(gw.iss.revokedJtis.has(pr.jti), false);
  });
});

/** audit-3 F1 (H7b): a restarted executor: a new HostedCheck on the same consumption point and store (no memory of the old one). */
const restartedHook = (gw) => new HostedCheck({
  app: gw.hook.app, scope: gw.hook.scope, chain: gw.hook.chain, cp: gw.hook.cp, executorKey: gw.hook.executorKey, reportFailure: gw.hook.reportFailure,
  refreshInventory: gw.hook.refreshInventory, enforceAllowed: gw.hook.enforceAllowed, attesting: gw.hook.attesting, writersAtConsumption: gw.hook.writersAtConsumption,
  observeAllowed: gw.hook.observeAllowed, writeReceipt: gw.hook.writeReceipt, onPush: gw.hook.onPush, faults: gw.hook.faults, observe: gw.hook.observe,
});

for (const [name, late] of [['the tree reads, the normal way (the consuming check run success, the observer)', false], ['the tree still unreadable after the Permit\'s window: REJECTED other, no failure report, the jti not revoked', true]]) {
  test(`audit-3 F1 H7b (MIP-GIT-17) a merge result tree unread (HTTP 503) before a restart: the restarted executor's first poll reads the tree again; ${name}`, async () => {
    await withFile({}, async (gw) => {
      gw.mock.automation = { installationId: gw.apps.check.installationId };
      const pr = openPr(gw);
      assert.equal((await deliverPr(gw, pr)).status, 200);
      const head = mergeGroup(gw, pr);
      gw.mock.faults = { neverMerge: true, refuse: (e) => (e.method === 'GET' && /^\/repos\/o\/r\/git\/blobs\//.test(e.path) ? 503 : null) };
      await deliverMergeGroup(gw, head, pr.parent, { observe: false });
      const jti = Buffer.from(pr.jti, 'hex');
      assert.equal(gw.cp.store.lastStateOf(jti), 'ATTEMPTED');
      // the restart: a new HostedCheck and a new poller on the same store; the GitHub reads now answer, counted
      const hook = restartedHook(gw);
      let treeReads = 0;
      // the GitHub reads after the restart, counted: they answer (the normal way), or, for the window case, the blobs stay 503
      gw.mock.faults = { neverMerge: true, refuse: (e) => {
        if (e.method !== 'GET' || !/^\/repos\/o\/r\/git\/(blobs|trees)\//.test(e.path)) return null;
        treeReads += 1;
        return late && /\/blobs\//.test(e.path) ? 503 : null;
      } };
      if (late) gw.clock.t = pr.permit.payload.get(4) + 31;
      const p = new FallbackPoller({ app: gw.gh.check, scope: SCOPE, hook, pollS: 300, probeS: 300, probe: async () => ({ ok: true }), step: () => {}, note: () => {} });
      const tick = await p.tick();
      assert.deepEqual(tick.errors, []);
      assert.ok(treeReads > 0, `the restarted poll reads the merge result tree again (${treeReads} tree and blob GETs)`);
      if (late) {
        assert.equal(gw.cp.store.lastStateOf(jti), 'REJECTED');
        assert.equal(gw.cp.store.recordOf(jti).get('reason'), 'other');
        assert.equal(gw.integ.failureReports.has(pr.jti), false, 'no failure report');
        assert.equal(gw.iss.revokedJtis.has(pr.jti), false, 'the jti is not revoked');
      } else {
        const run = [...gw.mock.repo.checkRuns.values()].find((x) => x.head_sha === head);
        assert.equal(run?.conclusion, 'success', 'the consuming check run after the read');
        assert.equal(gw.cp.store.lastStateOf(jti), 'ATTEMPTED', 'the activation waits for the transition (the observer)');
        assert.ok(hook.observer.byHead(head), 'the restarted observer has the entry');
        // the head with its check run is now left alone: a second tick finds nothing to run
        assert.deepEqual((await p.tick()).found, []);
      }
    });
  });
}

for (const status of [403, 422]) {
  test(`hosted-sweep-1 (3) the consuming check run is refused (HTTP ${status}): no observer entry and no ATTEMPTED left behind; the Permit's activation stands (single use), the record is REJECTED other and the hosted check's log names the status`, async () => {
    await withFile({}, async (gw, file) => {
      const logs = [];
      gw.hook.log = (l) => logs.push(l);
      gw.mock.automation = { installationId: gw.apps.check.installationId };
      gw.mock.faults = { neverMerge: true };
      const pr = openPr(gw);
      assert.equal((await deliverPr(gw, pr)).status, 200);
      const head = mergeGroup(gw, pr);
      gw.mock.faults = { neverMerge: true, refuse: (e) => (e.method === 'POST' && e.path === '/repos/o/r/check-runs' ? status : null) };
      const r = JSON.parse((await deliverMergeGroup(gw, head, pr.parent, { observe: false })).body).result;
      assert.deepEqual(r, { ok: false, state: 'REJECTED' });
      assert.equal(gw.hook.observer.pending.size, 0, 'the observer does not start');
      assert.deepEqual(entries(file), []);
      assert.equal(gw.store.lastStateOf(pr.permit.payload.get(7)), 'REJECTED');
      assert.equal(gw.store.recordOf(pr.permit.payload.get(7)).get('reason'), 'other');
      assert.ok(logs.some((l) => new RegExp(`the consuming check run was not created \\(HTTP ${status}`).test(l)), logs.join('\n'));
    });
  });
}

/** A merge group of `n` merges on the first-parent chain (each with its own one-commit PR branch), the last one this PR's. */
function wideGroup(gw, pr, n) {
  let c = pr.parent;
  for (let i = 1; i < n; i += 1) {
    const side = gw.mock.addCommit({ parents: [pr.parent], files: [...FILES, { path: `side-${i}.txt`, content: `${i}\n` }], message: `side ${i}` });
    c = gw.mock.addCommit({ parents: [c, side], files: FILES, message: `Merge pull request #${100 + i}` });
  }
  const head = gw.mock.addCommit({ parents: [c, pr.prHead], files: FILES, message: `Merge pull request #${pr.number}` });
  gw.mock.addMergeGroup({ headSha: head, baseSha: pr.parent, prs: [pr.number] });
  return head;
}

test('hosted-sweep-1 (4) the PR count of a merge group of 61 merges (122 commits, more than one compare page of 100): 61, from every page up to total_commits', async () => {
  await withFile({}, async (gw) => {
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    gw.mock.faults = { neverMerge: true };
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = wideGroup(gw, pr, 61);
    await deliverMergeGroup(gw, head, pr.parent, { observe: false });
    const r = gw.results.filter((x) => x.event === 'merge_group').at(-1).r;
    assert.equal(r.prCount, 61, JSON.stringify(r));
  });
});

test('hosted-sweep-1 (4) a compare cut short of total_commits (the paginated ceiling): without an attesting store the consumption is refused with E_MERGE_GROUP_SIZE before the activation; the PR count is never a guess', async () => {
  await withFile({}, async (gw) => {
    const logs = [];
    gw.hook.log = (l) => logs.push(l);
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    gw.mock.faults = { neverMerge: true };
    gw.mock.compareCap = 100;
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = wideGroup(gw, pr, 61);
    const r = JSON.parse((await deliverMergeGroup(gw, head, pr.parent, { observe: false })).body).result;
    assert.equal(r.ok, false);
    assert.equal(gw.store.recordOf(pr.permit.payload.get(7)), null, 'no consume record: refused before the activation');
    const run = [...gw.mock.repo.checkRuns.values()].find((x) => x.head_sha === head);
    assert.equal(run.conclusion, 'failure');
    assert.match(run.output.summary, /^E_MERGE_GROUP_SIZE: the merge group's compare lists 100 of its 122 commits/);
  });
});

test('hosted-sweep-1 (4) a compare cut short of total_commits with an attesting store: the consumption goes on (the activation is made), the PR count is unknown (null: no enforcement, the receipt\'s merge_group_size null)', async () => {
  await withFile({}, async (gw) => {
    gw.hook.attesting = true; // the attesting store's branch of the rule (the TPM store itself is not needed for the PR count)
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    gw.mock.faults = { neverMerge: true };
    gw.mock.compareCap = 100;
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = wideGroup(gw, pr, 61);
    await deliverMergeGroup(gw, head, pr.parent, { observe: false });
    const r = gw.results.filter((x) => x.event === 'merge_group').at(-1).r;
    assert.equal(r.prCount, null, JSON.stringify(r));
    assert.notEqual(gw.store.recordOf(pr.permit.payload.get(7)), null, 'activated: the consume record is there');
  });
});

test('hosted-sweep-1 (5) a written receipt whose own verifier verdict is not exit 0 is not published: the entry stops as receipt_invalid, the log names the verdict and its first reason, nothing is retried or published', async () => {
  const published = [];
  await withFile({ observe: { publishReceipt: async ({ jti }) => { published.push(jti); return { url: `https://example.invalid/${jti}`, commit: 'c' }; } } }, async (gw, file) => {
    const { head, jtiHex } = await activate(gw);
    // a receipt the verifier rejects: the writer signs an observed_via outside the closed enum (E_RECEIPT_ENUM, MALFORMED, exit 2)
    gw.hook.writeReceipt = (x) => writeHostedReceipt(gw, { ...x, observedVia: 'a-signal-that-is-not-in-the-enum' });
    gw.mock.setRef('refs/heads/main', head);
    await gw.hook.observer.poll();
    const r = gw.hook.observer.resultOfHead(head);
    assert.notEqual(r.receipt?.verifier?.exitCode ?? 0, 0, 'the receipt is one the verifier rejects');
    assert.deepEqual(published, [], 'not published');
    assert.deepEqual(entries(file).map((e) => [e.jti, e.phase]), [[jtiHex, 'receipt_invalid']]);
    assert.ok(gw.observeLog.some((l) => l.includes(jtiHex) && /verifier exit [12]/.test(l) && /E_[A-Z_]+/.test(l)), gw.observeLog.join('\n'));
    await gw.hook.observer.poll();
    assert.deepEqual(published, [], 'no retry publishes it');
  });
});


for (const [label, how] of [['HTTP 503', { refuse: true }], ['no answer (status 0)', { zero: true }]]) {
  test(`hosted-sweep-1 (17) the consuming check run's creation answered ${label}: RECONCILING (the check run may exist), reason check_run_unknown, the observer does not start, and the log says the Permit is used`, async () => {
    await withFile({}, async (gw, file) => {
      const logs = [];
      gw.hook.log = (l) => logs.push(l);
      gw.mock.automation = { installationId: gw.apps.check.installationId };
      gw.mock.faults = { neverMerge: true };
      const pr = openPr(gw);
      assert.equal((await deliverPr(gw, pr)).status, 200);
      const head = mergeGroup(gw, pr);
      const isCreate = (m, p) => m === 'POST' && p === '/repos/o/r/check-runs';
      if (how.refuse) gw.mock.faults = { neverMerge: true, refuse: (e) => (isCreate(e.method, e.path) ? 503 : null) };
      const call = gw.hook.app.call.bind(gw.hook.app);
      if (how.zero) gw.hook.app.call = async (m, p, o) => (isCreate(m, p) ? { status: 0, body: null } : call(m, p, o));
      const r = await gw.hook.handle('merge_group', { action: 'checks_requested', merge_group: { head_sha: head, base_sha: pr.parent } });
      gw.hook.app.call = call;
      assert.deepEqual([r.ok, r.state, r.reason], [false, 'RECONCILING', 'check_run_unknown']);
      assert.equal(gw.store.lastStateOf(pr.permit.payload.get(7)), 'RECONCILING');
      assert.equal(gw.hook.observer.pending.size, 0, 'the observer does not start');
      assert.deepEqual(entries(file), []);
      const status = how.zero ? 0 : 503;
      assert.ok(logs.includes(`consumption: the consuming check run was not created (HTTP ${status}); the activation stands, the Permit is used`), logs.join('\n'));
    });
  });
}

/** hosted-sweep-1 (15, 16): a single-PR merge group whose consuming check reads the compare through `faults`; @returns what it did. */
async function groupWithCompare(gw, faults, { attesting = false } = {}) {
  const logs = [];
  gw.hook.log = (l) => logs.push(l);
  gw.hook.attesting = attesting;
  gw.mock.automation = { installationId: gw.apps.check.installationId };
  gw.mock.faults = { neverMerge: true };
  const pr = openPr(gw);
  assert.equal((await deliverPr(gw, pr)).status, 200);
  const head = mergeGroup(gw, pr);
  gw.mock.faults = { neverMerge: true, ...faults };
  const started = Date.now();
  const r = JSON.parse((await deliverMergeGroup(gw, head, pr.parent, { observe: false })).body).result;
  const ms = Date.now() - started;
  gw.mock.faults = { neverMerge: true };
  const pages = gw.mock.calls('GET', /\/compare\//).filter((c) => c.query?.per_page === '100').length;
  const run = [...gw.mock.repo.checkRuns.values()].find((x) => x.head_sha === head);
  const last = gw.results.filter((x) => x.event === 'merge_group').at(-1)?.r;
  return { r, ms, pages, run, logs, record: gw.store.recordOf(pr.permit.payload.get(7)), prCount: last?.prCount };
}
const refusedBySize = (x, why) => {
  assert.equal(x.r.ok, false);
  assert.equal(x.record, null, 'refused before the activation: no consume record');
  assert.equal(x.run.conclusion, 'failure');
  assert.match(x.run.output.summary, new RegExp(`^E_MERGE_GROUP_SIZE: the merge group's compare ${why}, so its PR count is not known; without an attesting store this consumption needs it \\(MIP-GIT-17\\)$`));
};

test('hosted-sweep-1 (15) a compare that answers HTTP 500, without an attesting store: refused before the activation with E_MERGE_GROUP_SIZE naming the status (before, the count was null and the consumption went on)', async () => {
  await withFile({}, async (gw) => {
    const x = await groupWithCompare(gw, { refuse: (e) => (e.method === 'GET' && /\/compare\//.test(e.path) && e.query?.per_page === '100' ? 500 : null) });
    refusedBySize(x, 'answered HTTP 500 on page 1');
  });
});

test('hosted-sweep-1 (15) a compare that answers HTTP 500, with an attesting store: the consumption goes on with an unknown PR count (null) and the log names the status', async () => {
  await withFile({}, async (gw) => {
    const x = await groupWithCompare(gw, { refuse: (e) => (e.method === 'GET' && /\/compare\//.test(e.path) && e.query?.per_page === '100' ? 500 : null) }, { attesting: true });
    assert.notEqual(x.record, null, 'activated');
    assert.equal(x.prCount, null);
    assert.ok(x.logs.some((l) => l === "consumption with an unknown PR count: the merge group's compare answered HTTP 500 on page 1; the receipt's merge_group_size is null"), x.logs.join('\n'));
  });
});

/** A compare body of `n` made-up commits for page `page` (none of them the group head: the walk cannot end on them). */
const fakeCommits = (page, n) => Array.from({ length: n }, (_, i) => ({ sha: `${String(page).padStart(4, '0')}${String(i).padStart(36, '0')}`, parents: [{ sha: 'f'.repeat(40) }] }));

test(`hosted-sweep-1 (16) a lying compare: a full page of 100 commits on every page and no total_commits: at most MAX_COMPARE_PAGES pages, truncated, refused without an attesting store, in bounded time`, async () => {
  const { MAX_COMPARE_PAGES } = await import('../src/executor/github-hook/hosted-check.js');
  await withFile({}, async (gw) => {
    const x = await groupWithCompare(gw, { compare: (body, query) => { const { total_commits: _t, ...rest } = body; return { ...rest, commits: fakeCommits(Number(query.page ?? 1), 100) }; } });
    assert.equal(x.pages, MAX_COMPARE_PAGES);
    refusedBySize(x, `lists ${MAX_COMPARE_PAGES * 100} commits on ${MAX_COMPARE_PAGES} pages \\(MAX_COMPARE_PAGES\\) without an end and without total_commits`);
  });
});

test('hosted-sweep-1 (16) a lying compare: a huge total_commits (10^12): the pages are bounded by MAX_COMPARE_PAGES, the compare is truncated (it lists fewer than its total), refused without an attesting store', async () => {
  const { MAX_COMPARE_PAGES } = await import('../src/executor/github-hook/hosted-check.js');
  await withFile({}, async (gw) => {
    const x = await groupWithCompare(gw, { compare: (body, query) => ({ ...body, total_commits: 1e12, commits: fakeCommits(Number(query.page ?? 1), 100) }) });
    assert.equal(x.pages, MAX_COMPARE_PAGES);
    refusedBySize(x, `lists ${MAX_COMPARE_PAGES * 100} of its 1000000000000 commits`);
  });
});

test('issuer-sweep-1 (5) a lying compare: the head commit comes without a parents array: the walk stops truncated (no TypeError), refused without an attesting store before the activation', async () => {
  await withFile({}, async (gw) => {
    const x = await groupWithCompare(gw, { compare: (body, query, { head }) => {
      const { parents: _p, ...headCommit } = body.commits.find((c) => c.sha === head);
      return { ...body, commits: body.commits.map((c) => (c.sha === head ? headCommit : c)) };
    } });
    assert.equal(x.pages, 1);
    refusedBySize(x, `gives the commit ${'[0-9a-f]{40}'} without a parents list`);
  });
});

test('hosted-sweep-1 (16) a lying compare: a first-parent cycle (the head\'s first parent leads back to the head): the walk keeps the commits it saw and stops, truncated, refused without an attesting store', async () => {
  await withFile({}, async (gw) => {
    const x = await groupWithCompare(gw, { compare: (body, query, { head }) => {
      const loop = 'c'.repeat(40);
      const headCommit = body.commits.find((c) => c.sha === head);
      return { ...body, total_commits: 2, commits: [{ ...headCommit, parents: [{ sha: loop }, ...headCommit.parents.slice(1)] }, { sha: loop, parents: [{ sha: head }] }] };
    } });
    assert.equal(x.pages, 1);
    refusedBySize(x, 'gives a first-parent chain that returns to [0-9a-f]{40} \\(a cycle\\)');
  });
});

/** A Python interpreter with the verifier's dependency (RIFTSEAL_PYTHON, python3, /usr/bin/python3), or null. */
function capablePython() {
  for (const p of [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean)) {
    try { execFileSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }); return p; } catch { /* the next one */ }
  }
  return null;
}

test('mip-window-1 (MIP 1.2at U-206) a truncated compare with an attesting store: merge_group_size null, and the check run summary and the log name the truncation reason (the receipt does not); the summary keeps it after the patch at COMMITTED', async () => {
  await withFile({}, async (gw) => {
    const logs = [];
    gw.hook.log = (l) => logs.push(l);
    gw.hook.attesting = true;
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    gw.mock.faults = { neverMerge: true };
    gw.mock.compareCap = 0; // a single-PR group whose compare lists none of its commits: truncated, the PR count unknown
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    await deliverMergeGroup(gw, head, pr.parent, { observe: false });
    const why = logs.map((l) => /the merge group's compare [^;]+/.exec(l)?.[0]).find(Boolean);
    assert.ok(why && logs.some((l) => l.includes(why) && l.includes('merge_group_size is null')), logs.join('\n'));
    const run = [...gw.mock.repo.checkRuns.values()].find((x) => x.head_sha === head);
    assert.equal(run.conclusion, 'success', JSON.stringify(run.output));
    assert.ok(run.output.summary.includes(why) && run.output.summary.includes('merge_group_size null'), run.output.summary);
  });
  await withFile({}, async (gw) => {
    gw.hook.attesting = true;
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    gw.mock.compareCap = 0;
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    assert.deepEqual(JSON.parse((await deliverMergeGroup(gw, head, pr.parent)).body).result, { ok: true, state: 'COMMITTED' });
    const r = gw.hook.observer.resultOfHead(head);
    assert.equal(decode(decode(r.receipt.bytes)[2]).get('merge_group_size'), null);
    const run = gw.mock.repo.checkRuns.get(r.checkRunId);
    assert.match(run.output.summary, /^Record: COMMITTED/);
    assert.ok(/merge group's compare .*merge_group_size null/.test(run.output.summary), run.output.summary);
  });
});

test('hosted-sweep-1 (10) the receipt of the truncated attesting branch (merge_group_size null, enforcement observe): VALID by the JS verifier (and by the Python one, byte for byte, when an interpreter with its dependency is there), and published under the rule of (5)', async (t) => {
  const published = [];
  await withFile({ observe: { publishReceipt: async ({ jti, bytes }) => { published.push({ jti, bytes }); return { url: `https://example.invalid/${jti}`, commit: 'c1' }; } } }, async (gw) => {
    gw.hook.attesting = true;
    // the world's receipt writer gives no bundle: it is assembled here as the runtime does, so that the publication rule applies
    gw.hook.writeReceipt = async (x) => {
      const r = await writeHostedReceipt(gw, x);
      const { bundle } = await hostedBundle(gw, x.permit, r.bytes);
      return { ...r, bundleBytes: bundleFileBytes(bundleFiles(bundle)) };
    };
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    gw.mock.compareCap = 0; // a single-PR group whose compare lists none of its commits: truncated, the PR count unknown
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const head = mergeGroup(gw, pr);
    const res = JSON.parse((await deliverMergeGroup(gw, head, pr.parent)).body).result;
    assert.deepEqual(res, { ok: true, state: 'COMMITTED' });
    const r = gw.hook.observer.resultOfHead(head);
    const p = decode(decode(r.receipt.bytes)[2]);
    assert.deepEqual([p.get('merge_group_size'), p.get('enforcement')], [null, 'observe']);
    assert.equal(published.length, 1, 'published');
    assert.equal(r.receiptRef?.url, `https://example.invalid/${pr.jti}`);
    // (11): the summary PATCH's title says the published receipt; the conclusion stays success
    const run = gw.mock.repo.checkRuns.get(r.checkRunId);
    assert.deepEqual([run.conclusion, run.output.title], ['success', 'RiftSeal: consuming check, COMMITTED, receipt published']);
    const js = verifyBundle(loadBundleFile(published[0].bytes));
    assert.deepEqual([js.exitCode, js.output.receipt_verdict], [0, 'SIGNATURE_VALID']);
    const python = capablePython();
    if (!python) { t.diagnostic('no Python with the cryptography module here: the Python verdict is not measured'); return; }
    const dir = mkdtempSync(join(tmpdir(), 'rs-hs10-'));
    try {
      const f = join(dir, 'bundle.cbor');
      writeFileSync(f, published[0].bytes);
      const py = spawnSync(python, ['-m', 'riftseal_verifier.cli', '--bundle-file', f, '--trust-bundle-pin'], { encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: new URL('../python', import.meta.url).pathname } });
      assert.deepEqual([py.status, py.stdout], [0, js.json], 'the Python verifier: exit 0, the same output');
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

boundedAfter();
