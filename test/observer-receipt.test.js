// Covers: no CONF row; the runtime side of MIP 1.2as U-190 (live-5). The receipt after COMMITTED is a separate step: a failed write
// keeps the entry receipt_pending in the observations file and is retried on the next poll, after the window and after a restart,
// every attempt in the log (steps transition.receipt_pending, transition.receipt_written). After a restart the store's ATTEMPTED
// records are the truth: without the observations file, or with an unreadable one, the activation is observed through the ref (its
// head is the merge commit whose PR head carries its jti); its COMMITTED stays receipt_pending with the missing ingredients named,
// and with no transition the window gives RECONCILING.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, writeHostedReceipt, SCOPE } from './p3/github-world.js';
import { TransitionObserver, OBSERVE_FILE } from '../src/executor/github-hook/observer.js';
import { boundedAfter } from './bounded-after.js';

async function withFile(o, fn) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-observe-'));
  const file = join(dir, OBSERVE_FILE);
  const gw = await githubWorld({ ...o, observe: { ...(o.observe ?? {}), file } });
  try { await fn(gw, file); } finally { await gw.close(); rmSync(dir, { recursive: true, force: true }); }
}

/** PR → merge group → consuming check, the first response ATTEMPTED; then the queue's merge step and its events. */
async function activate(gw, { faults = null, automation = true } = {}) {
  if (automation) gw.mock.automation = { installationId: gw.apps.check.installationId };
  gw.mock.faults = faults;
  const pr = openPr(gw);
  assert.equal((await deliverPr(gw, pr)).status, 200);
  const head = mergeGroup(gw, pr);
  assert.equal(JSON.parse((await deliverMergeGroup(gw, head, pr.parent, { observe: false })).body).result.state, 'ATTEMPTED');
  await gw.mock.idle();
  return { pr, head, jti: pr.permit.payload.get(7), jtiHex: pr.jti };
}

/** The receipt writer of the world, failing the first `n` attempts. */
function failing(gw, n) {
  let left = n;
  gw.hook.writeReceipt = async (x) => {
    if (left > 0) { left -= 1; throw new Error('injected: the receipt directory is not writable'); }
    return writeHostedReceipt(gw, x);
  };
}

const entries = (file) => JSON.parse(readFileSync(file, 'utf8'));
const again = (gw, file, o = {}) => new TransitionObserver({ app: gw.gh.check, scope: SCOPE, cp: gw.cp, writeReceipt: (x) => writeHostedReceipt(gw, x), now: gw.now, windowS: 600, file, ...o });

test('live-5 receipt_pending: the first receipt write fails (injected), COMMITTED stands, the entry stays receipt_pending in the file; the next poll writes the receipt; every attempt in the log, steps receipt_pending then receipt_written', async () => {
  await withFile({}, async (gw, file) => {
    failing(gw, 1);
    const { head, jti, jtiHex } = await activate(gw);
    const first = gw.hook.observer.resultOfHead(head);
    assert.deepEqual([first.state, first.observedBy, first.receipt, first.receiptPending, first.receiptError], ['COMMITTED', 'push', null, true, 'injected: the receipt directory is not writable']);
    assert.equal(gw.store.lastStateOf(jti), 'COMMITTED');
    assert.deepEqual(entries(file).map((e) => [e.jti, e.phase, e.receipt_attempts]), [[jtiHex, 'receipt_pending', 1]]);
    await gw.hook.observer.poll();
    const done = gw.hook.observer.resultOfHead(head);
    assert.deepEqual([done.state, done.receiptPending, done.receipt.verifier.exitCode], ['COMMITTED', false, 0]);
    assert.match(done.receiptDigest, /^[0-9a-f]{64}$/);
    assert.deepEqual(entries(file), []);
    assert.deepEqual(gw.observeSteps, ['transition.committed', 'transition.receipt_pending', 'transition.receipt_written']);
    assert.ok(gw.observeLog.some((l) => l === `transition: the receipt of ${jtiHex} (${head}) not written (attempt 1): injected: the receipt directory is not writable; COMMITTED stands, retried on the next poll`));
    assert.ok(gw.observeLog.some((l) => l.startsWith(`transition: the receipt of ${jtiHex} (${head}) written (attempt 2), sha256 `)));
  });
});

test('live-5 receipt_pending: the window does not stop the receipt attempts; a restart retries from the file\'s ingredients', async () => {
  await withFile({ observe: { windowS: 60 } }, async (gw, file) => {
    failing(gw, 2);
    const { head, jti, jtiHex } = await activate(gw);
    gw.clock.t += 120; // past the window
    await gw.hook.observer.poll();
    assert.equal(gw.hook.observer.resultOfHead(head).receiptPending, true, 'attempt 2 failed, still pending after the window');
    assert.equal(gw.store.lastStateOf(jti), 'COMMITTED', 'never RECONCILING once COMMITTED');
    // the service stops with the receipt still missing; the next one (another observer over the same store and file) retries
    const next = again(gw, file);
    const logs = []; next.log = (l) => logs.push(l);
    assert.deepEqual(next.load(), { resumed: 0, receipts: 1, missing: 0, file: 'ok' });
    assert.ok(logs.some((l) => l === `transition: the receipt of ${jtiHex} (${head}) is still missing after 2 attempt(s); retried`));
    await next.retryReceipts();
    assert.equal(next.resultOfHead(head).receipt.verifier.exitCode, 0);
    assert.ok(logs.some((l) => l.startsWith(`transition: the receipt of ${jtiHex} (${head}) written (attempt 3)`)));
    assert.deepEqual(entries(file), []);
  });
});

test('live-5 restart without observations.json: the store\'s ATTEMPTED record is observed through the ref; the merge gives COMMITTED with receipt_pending and the missing ingredients named', async () => {
  await withFile({}, async (gw, file) => {
    const { pr, head, jti, jtiHex } = await activate(gw, { faults: { neverMerge: true } });
    unlinkSync(file);
    const next = again(gw, file);
    const logs = []; const steps = []; next.log = (l) => logs.push(l); next.step = (s) => steps.push(s);
    assert.deepEqual(next.load(), { resumed: 1, receipts: 0, missing: 1, file: 'missing' });
    assert.ok(logs.some((l) => /1 ATTEMPTED record\(s\) without an entry in .*observations\.json \(missing\): observed through the ref/.test(l)));
    assert.equal(next.pending.get(jtiHex).started_at, gw.store.recordOf(jti).get('attempted_at'));
    // the queue merges (as the merge result commit of the PR); a later commit on top: the head is found on the first-parent chain
    gw.mock.setRef('refs/heads/main', head);
    const later = gw.mock.addCommit({ parents: [head], files: [{ path: 'README.md', content: 'later\n' }], message: 'later' });
    gw.mock.setRef('refs/heads/main', later);
    await next.poll();
    const r = next.resultOfHead(head);
    assert.deepEqual([r.state, r.observedBy, r.receiptPending], ['COMMITTED', 'poll', true]);
    assert.equal(gw.store.lastStateOf(jti), 'COMMITTED');
    assert.deepEqual(steps, ['transition.committed', 'transition.receipt_pending']);
    assert.ok(logs.includes(`transition: ${jtiHex} (${head}) COMMITTED; the receipt ingredients are missing (no entry in the observations file), the receipt is not written`));
    assert.deepEqual(entries(file).map((e) => [e.jti, e.head, e.phase, e.permit]), [[jtiHex, head, 'receipt_pending', null]], 'kept, the missing receipt stays visible');
    assert.notEqual(pr.parent, head);
  });
});

test('live-5 restart with an unreadable observations.json: logged, the ATTEMPTED record observed through the ref; no transition in the window → RECONCILING; the service writes service.observation_file_unreadable', async () => {
  await withFile({ observe: { windowS: 60 } }, async (gw, file) => {
    const { jti, jtiHex } = await activate(gw, { faults: { neverMerge: true } });
    writeFileSync(file, '{ not json');
    const next = again(gw, file, { windowS: 60 });
    const logs = []; next.log = (l) => logs.push(l);
    assert.deepEqual(next.load(), { resumed: 1, receipts: 0, missing: 1, file: 'unreadable' });
    assert.ok(logs.some((l) => /observations\.json is unreadable \(.+\); the pending observations come from the store's ATTEMPTED records, without the receipt ingredients/.test(l)));
    await next.poll();
    assert.equal(gw.store.lastStateOf(jti), 'ATTEMPTED', 'within the window');
    gw.clock.t += 61;
    await next.poll();
    assert.equal(gw.store.lastStateOf(jti), 'RECONCILING');
    assert.ok(logs.some((l) => l.startsWith(`transition: RECONCILING (UNCERTAIN): no transition to the merge commit of ${jtiHex} observed within the 60 s observation window`)));
    assert.ok(existsSync(file));
  });
});

/** The receipt writer of the world, always failing with `err()`; the count of its calls. */
function alwaysFailing(gw, err) {
  const calls = { n: 0 };
  gw.hook.writeReceipt = async () => { calls.n += 1; throw err(); };
  return calls;
}

test('hygiene-2 (1) a determinate receipt failure (a named refusal, E_RECEIPT_DIR_DAMAGED) is not retried on every poll: the entry stops as receipt_stopped at the first attempt, named once; a restart tries it once more', async () => {
  await withFile({}, async (gw, file) => {
    const named = () => Object.assign(new Error('E_RECEIPT_DIR_DAMAGED: the receipt directory x is damaged (injected)'), { code: 'E_RECEIPT_DIR_DAMAGED' });
    const calls = alwaysFailing(gw, named);
    const { head, jtiHex } = await activate(gw);
    for (let i = 0; i < 4; i += 1) { gw.clock.t += 3600; await gw.hook.observer.poll(); }
    assert.equal(calls.n, 1, `${calls.n} receipt attempts`);
    assert.deepEqual(entries(file).map((e) => [e.jti, e.phase, e.receipt_attempts]), [[jtiHex, 'receipt_stopped', 1]]);
    const stops = gw.observeLog.filter((l) => l.includes('receipt_stopped'));
    assert.deepEqual(stops, [`transition: the receipt of ${jtiHex} (${head}) not written (attempt 1): E_RECEIPT_DIR_DAMAGED: the receipt directory x is damaged (injected); stopped as receipt_stopped (a named refusal does not change on its own); COMMITTED stands, a restart of the runtime tries it once more`]);
    assert.ok(gw.observeSteps.includes('transition.receipt_stopped'));
    // the restart: one more attempt
    const next = again(gw, file, { writeReceipt: async () => { calls.n += 1; throw named(); } });
    const logs = []; next.log = (l) => logs.push(l);
    next.load();
    assert.ok(logs.includes(`transition: the receipt of ${jtiHex} (${head}) stopped as receipt_stopped after 1 attempt(s) (E_RECEIPT_DIR_DAMAGED: the receipt directory x is damaged (injected)); the restart tries it once more`), logs.join('\n'));
    await next.retryReceipts(); await next.retryReceipts();
    assert.equal(calls.n, 2);
    assert.deepEqual(entries(file).map((e) => [e.phase, e.receipt_attempts]), [['receipt_stopped', 2]]);
  });
});

test('hygiene-2 (1) a transient receipt failure is retried a bounded number of times with a growing wait: the next poll, then not before 30 s, 60 s, 120 s, ...; after RECEIPT_MAX_ATTEMPTS the entry stops as receipt_stopped, named', async () => {
  const { RECEIPT_MAX_ATTEMPTS, receiptRetryWait } = await import('../src/executor/github-hook/observer.js');
  assert.deepEqual([1, 2, 3, 4, 8, 20].map(receiptRetryWait), [0, 30, 60, 120, 1920, 3600]);
  await withFile({}, async (gw, file) => {
    const calls = alwaysFailing(gw, () => new Error('injected: the disk is full'));
    const { head, jtiHex } = await activate(gw);
    assert.equal(calls.n, 1);
    await gw.hook.observer.poll(); // the first retry: the next poll
    assert.equal(calls.n, 2);
    assert.ok(gw.observeLog.includes(`transition: the receipt of ${jtiHex} (${head}) not written (attempt 2): injected: the disk is full; COMMITTED stands, retried in 30 s (attempt 3 of ${RECEIPT_MAX_ATTEMPTS})`), gw.observeLog.join('\n'));
    await gw.hook.observer.poll(); // within the wait: no attempt
    gw.clock.t += 29; await gw.hook.observer.poll();
    assert.equal(calls.n, 2, 'not before the wait');
    gw.clock.t += 1; await gw.hook.observer.poll();
    assert.equal(calls.n, 3);
    for (let i = 0; i < 20; i += 1) { gw.clock.t += 3600; await gw.hook.observer.poll(); }
    assert.equal(calls.n, RECEIPT_MAX_ATTEMPTS, 'bounded');
    assert.deepEqual(entries(file).map((e) => [e.phase, e.receipt_attempts]), [['receipt_stopped', RECEIPT_MAX_ATTEMPTS]]);
    assert.ok(gw.observeLog.includes(`transition: the receipt of ${jtiHex} (${head}) not written (attempt ${RECEIPT_MAX_ATTEMPTS}): injected: the disk is full; stopped as receipt_stopped (${RECEIPT_MAX_ATTEMPTS} attempts); COMMITTED stands, a restart of the runtime tries it once more`));
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
