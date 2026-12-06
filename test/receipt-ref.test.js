// Covers: MIP-CONF-882…MIP-CONF-887 (receipt-ref-2, D10, MIP 1.2at U-201, MIP-GIT-30): the receipt bundle on the receipt ref of the
// Permit repository. Against the P3 mock: the first publication creates the ref, a second jti appends (the tree keeps the first bundle,
// the commit's parent is the previous head); the same bytes again add nothing and name the commit that carries them; other bytes for a
// published jti are refused; a concurrent publication (HTTP 422) rebuilds on the new head, five refused fast-forwards stop; the merge
// group check run summary gets the bundle's URL, or the fixed sentence while it is not published, and is patched again when it is
// (the conclusion is never touched); the preflight measures both branches of the Permit repository, and the work repo may not carry the
// receipt ref's name.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { githubWorld, openPr, mergeGroup, deliverPr, deliverMergeGroup, writeHostedReceipt, SCOPE } from './p3/github-world.js';
import { createHash } from 'node:crypto';
import { contentsBytes, publishReceiptBundle, RECEIPT_REF, receiptPath, receiptUrl } from '../src/executor/github-hook/receipt-ref.js';
import { ChainError, CHAIN_REF, PUBLISH_RETRIES, gitBlobOid, workRepoReservedRefs } from '../src/executor/github-hook/permit-chain.js';
import { RECEIPT_REF_MISSING, RECEIPT_RETRY_BASE_S, receiptRefLine } from '../src/executor/github-hook/observer.js';
import { boundedAfter } from './bounded-after.js';

const CHAIN = SCOPE.chain;
const golden = (n) => new Uint8Array(readFileSync(new URL(`../conformance/bundle-files/${n}.bundle.cbor`, import.meta.url)));
const A = golden('valid-request.v1'); const B = golden('rotation-planned-foreign-signer');
const JA = 'a1'.repeat(16); const JB = 'b2'.repeat(16);

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { return await fn(gw); } finally { await gw.close(); }
}
const head = (gw) => gw.mock.ref(RECEIPT_REF, gw.chainRepo);
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const treeOf = (gw, commit) => gw.chainRepo.trees.get(gw.chainRepo.commits.get(commit).tree);

test('MIP-CONF-882 the receipt bundle on the receipt ref: the first publication creates the branch, the next jti appends (the tree keeps the earlier bundle, the parent is the previous head); the URL names the commit and the path', async () => {
  await withGw({}, async (gw) => {
    const a = await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JA, bytes: A });
    assert.deepEqual([a.existing, a.attempts, a.path, a.blob], [false, 1, receiptPath(JA), gitBlobOid(A)]);
    assert.equal(head(gw), a.commit);
    assert.equal(a.url, `https://github.com/${CHAIN.owner}/${CHAIN.repo}/blob/${a.commit}/receipts/${JA}/bundle.cbor`);
    const b = await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JB, bytes: B });
    assert.equal(head(gw), b.commit);
    assert.deepEqual(gw.chainRepo.commits.get(b.commit).parents, [a.commit], 'append-only: the single parent is the previous head');
    assert.deepEqual(treeOf(gw, b.commit).map((e) => e.path), [receiptPath(JA), receiptPath(JB)]);
    assert.deepEqual(Buffer.from(gw.chainRepo.blobs.get(treeOf(gw, b.commit).find((e) => e.path === receiptPath(JB)).sha)), Buffer.from(B));
    // the Permit chain is another branch of the same repository, untouched
    assert.equal(gw.mock.ref(CHAIN_REF, gw.chainRepo) ?? null, null);
  });
});

test('MIP-CONF-883 the same bytes again for a published jti: no new element (the same SHA-256 of the content at the path, audit-8), the result names the commit that carries them; other bytes for that jti are refused', async () => {
  await withGw({}, async (gw) => {
    const a = await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JA, bytes: A });
    await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JB, bytes: B });
    const tip = head(gw);
    const again = await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JA, bytes: A });
    assert.deepEqual([again.existing, again.commit, again.url], [true, a.commit, receiptUrl(CHAIN, a.commit, JA)]);
    assert.equal(head(gw), tip, 'the ref did not move');
    await assert.rejects(publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JA, bytes: B }),
      (e) => e instanceof ChainError && e.final === true && e.message === `${RECEIPT_REF} already carries another receipt bundle for jti ${JA} (${receiptPath(JA)}: sha256 ${sha256(A)}, blob ${gitBlobOid(A)}, not sha256 ${sha256(B)}); a jti has one receipt bundle`);
    assert.equal(head(gw), tip);
  });
});

/** GitHub's contents answer: the base64 of a file in lines of 60 characters, each line ended by a newline. */
const githubLines = (bytes) => `${Buffer.from(bytes).toString('base64').match(/.{1,60}/g).join('\n')}\n`;

test('audit-8 (1) the receipt identity is the SHA-256 of the downloaded content: the same blob OID with other bytes is refused (final, no carrier walk, nothing written); the same bytes in GitHub\'s 60-character lines are the existing bundle (one carrier walk)', async () => {
  await withGw({}, async (gw) => {
    const a = await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JA, bytes: A });
    const tip = head(gw);
    // the contents answer for the path keeps its blob OID (the OID of A) and carries the bytes the test gives
    const answering = (body) => {
      const calls = [];
      const app = { call: async (method, path, opts) => {
        calls.push(`${method} ${path.replace(/^\/repos\/[^/]+\/[^/]+/, '')}`);
        const r = await gw.gh.executor.call(method, path, opts);
        return method === 'GET' && path.endsWith(`/contents/${receiptPath(JA)}`) && r.status === 200 ? { ...r, body: { ...r.body, ...body(r.body) } } : r;
      } };
      return { app, calls, carrierCalls: () => calls.filter((c) => c.startsWith('GET /git/commits/')).length, writes: () => calls.filter((c) => !c.startsWith('GET ')).length };
    };
    const refusals = [
      ['other bytes under the same blob OID', () => ({ content: githubLines(B), size: B.length }), `sha256 ${sha256(B)}, blob ${gitBlobOid(A)}`],
      ['a decoded length other than size', () => ({ content: githubLines(A), size: A.length + 1 }), null],
      ['a character outside the base64 alphabet (Buffer.from would skip it)', () => ({ content: `${githubLines(A).slice(0, 30)}!${githubLines(A).slice(30)}` }), null],
      ['encoding none with an empty content (a file over 1 MB)', () => ({ encoding: 'none', content: '' }), null],
    ];
    for (const [name, body, what] of refusals) {
      const w = answering(body);
      await assert.rejects(publishReceiptBundle(w.app, CHAIN, { jti: JA, bytes: A }), (e) => e instanceof ChainError && e.final === true
        && e.message === `${RECEIPT_REF} already carries another receipt bundle for jti ${JA} (${receiptPath(JA)}: ${what ?? `the contents answer carries no base64 content of its stated size (blob ${gitBlobOid(A)})`}, not sha256 ${sha256(A)}); a jti has one receipt bundle`, name);
      assert.deepEqual([w.carrierCalls(), w.writes()], [0, 0], `${name}: no carrier walk, nothing written`);
    }
    // the same bytes as GitHub sends them: the existing bundle, its carrier found by one commit read (the first commit of the ref)
    const same = answering(() => ({ content: githubLines(A), size: A.length }));
    const again = await publishReceiptBundle(same.app, CHAIN, { jti: JA, bytes: A });
    assert.deepEqual([again.existing, again.commit, again.blob], [true, a.commit, gitBlobOid(A)]);
    assert.deepEqual([same.carrierCalls(), same.writes()], [1, 0]);
    assert.equal(head(gw), tip, 'the ref did not move');
  });
});

test('audit-8 (1) contentsBytes: the base64 of GitHub\'s contents answer, its lines joined, its decoded length the stated size; anything else null', () => {
  const body = { encoding: 'base64', content: githubLines(A), size: A.length };
  assert.ok(githubLines(A).includes('\n'), 'the measured shape has line breaks');
  assert.deepEqual(Buffer.from(contentsBytes(body)), Buffer.from(A));
  assert.deepEqual(Buffer.from(contentsBytes({ ...body, content: Buffer.from(A).toString('base64') })), Buffer.from(A), 'one line');
  assert.equal(Buffer.from(`${githubLines(A).slice(0, 30)}!${githubLines(A).slice(30)}`, 'base64').length, A.length, 'Buffer.from alone skips the foreign character');
  for (const bad of [{ ...body, size: A.length - 1 }, { ...body, size: undefined }, { ...body, encoding: 'none' }, { ...body, content: null },
    { ...body, content: `${githubLines(A)}=` }, { ...body, content: `${githubLines(A).slice(0, 30)}!${githubLines(A).slice(30)}` }, null]) {
    assert.equal(contentsBytes(bad), null);
  }
});

test('issuer-sweep-1 (13) the same bytes again, while a commit of the receipt ref cannot be read (HTTP 500) or the contents read of a parent fails: a named ChainError, not the head as the carrier', async () => {
  await withGw({}, async (gw) => {
    await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JA, bytes: A });
    await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JB, bytes: B });
    const tip = head(gw);
    gw.mock.faults = { refuse: (e) => (e.method === 'GET' && /\/git\/commits\//.test(e.path) ? 500 : null) };
    await assert.rejects(publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JA, bytes: A }),
      (e) => e instanceof ChainError && new RegExp(`^the commit ${tip} of ${RECEIPT_REF} cannot be read \\(HTTP 500[^)]*\\): the commit that carries ${receiptPath(JA).replace(/[.]/g, '\\.')} is not known$`).test(e.message), 'the commit read');
    let reads = 0;
    gw.mock.faults = { refuse: (e) => (e.method === 'GET' && /\/contents\//.test(e.path) && e.query?.ref !== tip && ++reads === 1 ? 500 : null) };
    await assert.rejects(publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JA, bytes: A }),
      (e) => e instanceof ChainError && new RegExp(`^${receiptPath(JA).replace(/[.]/g, '\\.')} at [0-9a-f]{40} cannot be read \\(HTTP 500[^)]*\\): the commit that carries it is not known$`).test(e.message), 'the parent contents read');
    gw.mock.faults = {};
    assert.equal(head(gw), tip, 'the ref did not move');
  });
});

test('MIP-CONF-884 a concurrent publication between the read and the ref update (HTTP 422, not a fast-forward): rebuilt on the new head, one element per jti; five refused updates stop with the ref where it was', async () => {
  await withGw({}, async (gw) => {
    await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: JA, bytes: A });
    let raced = false;
    const racing = { call: async (method, path, opts) => {
      if (method === 'PATCH' && !raced) { raced = true; await publishReceiptBundle(gw.gh.executor, CHAIN, { jti: 'c3'.repeat(16), bytes: golden('consume-leaf-record-extra-key') }); }
      return gw.gh.executor.call(method, path, opts);
    } };
    const b = await publishReceiptBundle(racing, CHAIN, { jti: JB, bytes: B });
    assert.equal(b.attempts, 2);
    assert.deepEqual(treeOf(gw, head(gw)).map((e) => e.path).sort(), [receiptPath(JA), receiptPath(JB), receiptPath('c3'.repeat(16))].sort());
    // the same bytes of the racing jti on a retry: no second element for it
    const tip = head(gw);
    const refused = { call: async (method, path, opts) => (method === 'PATCH' ? { status: 422, body: { message: 'Update is not a fast forward' } } : gw.gh.executor.call(method, path, opts)) };
    await assert.rejects(publishReceiptBundle(refused, CHAIN, { jti: 'd4'.repeat(16), bytes: golden('receipt-1.2as-baseline-digest-mismatch') }),
      (e) => e instanceof ChainError && e.status === 422 && e.message.startsWith(`receipt ref update: HTTP 422 on all ${PUBLISH_RETRIES} attempts`));
    assert.equal(head(gw), tip);
  });
});

/** PR → merge group → consuming check → the observed merge, with the receipt writer of the world giving a bundle.cbor too. */
async function settledRun(gw) {
  gw.hook.writeReceipt = async (x) => ({ ...(await writeHostedReceipt(gw, x)), bundleBytes: A });
  gw.mock.automation = { installationId: gw.apps.check.installationId };
  const pr = openPr(gw);
  assert.equal((await deliverPr(gw, pr)).status, 200);
  const h = mergeGroup(gw, pr);
  await deliverMergeGroup(gw, h, pr.parent);
  await gw.mock.idle();
  return { pr, head: h };
}
const summaryOf = (gw, h) => [...gw.mock.repo.checkRuns.values()].find((r) => r.head_sha === h && r.name === 'riftseal');

test('MIP-CONF-885 the merge group check run summary: after the receipt line, the URL of the published bundle; the conclusion stays the decision (success), never patched', async () => {
  let w = null;
  await withGw({ observe: { publishReceipt: (o) => publishReceiptBundle(w.gh.executor, CHAIN, o) } }, async (gw) => {
    w = gw;
    const { head: h } = await settledRun(gw);
    const r = gw.hook.observer.resultOfHead(h);
    assert.match(r.receiptRef.url, /^https:\/\/github\.com\/o\/r-permits\/blob\/[0-9a-f]{40}\/receipts\/[0-9a-f]{32}\/bundle\.cbor$/);
    const run = summaryOf(gw, h);
    const lines = run.output.summary.split('\n');
    const i = lines.findIndex((l) => l.startsWith('Receipt sha256 '));
    assert.equal(lines[i + 1], receiptRefLine(r.receiptRef.url));
    assert.equal(run.conclusion, 'success');
    for (const p of gw.mock.calls('PATCH', /\/check-runs\/\d+$/)) assert.equal(p.body?.conclusion, undefined, 'the summary PATCH carries no conclusion');
    assert.ok(gw.observeSteps.includes('transition.receipt_published'));
  });
});

test('MIP-CONF-886 a failed first publication: the summary says the bundle is not published (the fixed sentence), the entry stays ref_pending with the same bytes; a second failed attempt leaves the summary as it is (its text did not change: no PATCH); the publication on the next poll patches it again with the URL and closes the entry, after which nothing patches it', async () => {
  let w = null; let fail = 2;
  const publishReceipt = async (o) => {
    if (fail > 0) { fail -= 1; throw new ChainError('injected: the receipt ref cannot be read (HTTP 502)'); }
    return publishReceiptBundle(w.gh.executor, CHAIN, o);
  };
  await withGw({ observe: { publishReceipt } }, async (gw) => {
    w = gw;
    const { head: h } = await settledRun(gw);
    const patches = () => gw.mock.calls('PATCH', /\/check-runs\/\d+$/).length;
    const first = gw.hook.observer.resultOfHead(h);
    assert.deepEqual([first.state, first.receiptRef, first.receiptRefError], ['COMMITTED', null, 'injected: the receipt ref cannot be read (HTTP 502)']);
    assert.ok(summaryOf(gw, h).output.summary.split('\n').includes(RECEIPT_REF_MISSING));
    const afterFirst = patches();
    const receiptsBefore = gw.observeSteps.filter((s) => s === 'transition.receipt_written').length;
    await gw.hook.observer.poll(); // the second attempt fails as well
    assert.equal(patches(), afterFirst, 'the same summary text: no PATCH');
    assert.equal(gw.hook.observer.byHead(h)?.phase, 'ref_pending');
    // hygiene-2 (1): after the second failed attempt the next one waits RECEIPT_RETRY_BASE_S (the first retry is the next poll)
    await gw.hook.observer.poll();
    assert.equal(gw.hook.observer.byHead(h)?.ref_attempts, 2, 'within the wait: no third attempt');
    gw.clock.t += RECEIPT_RETRY_BASE_S;
    await gw.hook.observer.poll(); // the third attempt publishes
    const done = gw.hook.observer.resultOfHead(h);
    assert.match(done.receiptRef.url, /\/blob\/[0-9a-f]{40}\/receipts\/[0-9a-f]{32}\/bundle\.cbor$/);
    assert.deepEqual(Buffer.from(gw.chainRepo.blobs.get(treeOf(gw, head(gw))[0].sha)), Buffer.from(A), 'the same bytes');
    assert.equal(gw.observeSteps.filter((s) => s === 'transition.receipt_written').length, receiptsBefore, 'no second receipt');
    assert.equal(patches(), afterFirst + 1, 'patched again with the URL');
    assert.equal(gw.hook.observer.byHead(h), null, 'the entry is closed');
    const summary = summaryOf(gw, h).output.summary.split('\n');
    assert.ok(summary.includes(receiptRefLine(done.receiptRef.url)) && !summary.includes(RECEIPT_REF_MISSING));
    assert.equal(summaryOf(gw, h).conclusion, 'success');
    await gw.hook.observer.poll();
    assert.equal(patches(), afterFirst + 1, 'closed: not patched again');
    assert.deepEqual(gw.observeSteps.filter((s) => s.startsWith('transition.receipt_')), ['transition.receipt_written', 'transition.receipt_ref_pending', 'transition.receipt_ref_pending', 'transition.receipt_published']);
  });
});

test('hygiene-2 (1) a publication refused for good (HTTP 403 on the receipt ref read: final) is not retried on every poll: ref_stopped at the first attempt, named; the receipt stands', async () => {
  let calls = 0; let w = null;
  // the publisher's client answers 403 to the receipt ref read (only this client: the rest of the world is untouched)
  const refusing = () => ({ call: (m, path, o) => (m === 'GET' && path.endsWith('/git/ref/heads/coderifts/receipts') ? Promise.resolve({ status: 403, body: { message: 'mock: refused' } }) : w.gh.executor.call(m, path, o)) });
  const publishReceipt = async (o) => { calls += 1; return publishReceiptBundle(refusing(), CHAIN, o); };
  await withGw({ observe: { publishReceipt } }, async (gw) => {
    w = gw;
    const { head: h } = await settledRun(gw);
    for (let i = 0; i < 3; i += 1) { gw.clock.t += 3600; await gw.hook.observer.poll(); }
    assert.equal(calls, 1, `${calls} publication attempts`);
    assert.equal(gw.hook.observer.byHead(h)?.phase, 'ref_stopped');
    assert.ok(gw.observeLog.some((l) => /not published on refs\/heads\/coderifts\/receipts \(attempt 1\): the receipt ref cannot be read \(HTTP 403\); stopped as ref_stopped \(a refusal that does not change on its own\); the receipt stands, a restart of the runtime tries it once more$/.test(l)), gw.observeLog.join('\n'));
    assert.ok(gw.observeSteps.includes('transition.receipt_ref_stopped'));
    assert.equal(gw.observeSteps.filter((x) => x === 'transition.receipt_written').length, 1, 'the receipt written once');
  });
});

test('hygiene-2 (1) a stopped receipt resumed once after a restart that then succeeds: its publication gets its own bounded attempts (a transient failure stays ref_pending, not ref_stopped)', async () => {
  let w = null; let refFails = true;
  const publishReceipt = async (o) => { if (refFails) throw new ChainError('injected: the receipt ref cannot be read (HTTP 502)'); return publishReceiptBundle(w.gh.executor, CHAIN, o); };
  await withGw({ observe: { publishReceipt } }, async (gw) => {
    w = gw;
    let named = true;
    gw.hook.writeReceipt = async (x) => {
      if (named) throw Object.assign(new Error('E_RECEIPT_DIR_DAMAGED: injected'), { code: 'E_RECEIPT_DIR_DAMAGED' });
      return { ...(await writeHostedReceipt(gw, x)), bundleBytes: A };
    };
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    const h = mergeGroup(gw, pr);
    await deliverMergeGroup(gw, h, pr.parent);
    await gw.mock.idle();
    assert.equal(gw.hook.observer.byHead(h)?.phase, 'receipt_stopped');
    named = false;
    gw.hook.observer.load(); // the restart: one more attempt
    await gw.hook.observer.retryReceipts(); // the receipt is written; its first publication fails (transient)
    const e = gw.hook.observer.byHead(h);
    assert.deepEqual([e?.phase, e?.ref_attempts, e?.resumed_once], ['ref_pending', 1, undefined], JSON.stringify(e));
    refFails = false;
    await gw.hook.observer.poll(); // the next poll publishes
    assert.ok(gw.hook.observer.resultOfHead(h).receiptRef?.url);
  });
});

test('sweep-1 an observations entry written before receipt-ref-2b (no summary_text): the next poll patches the summary once and writes the field, then the usual rule (no PATCH while the text is the same); also for an entry no retry reaches (receipt_pending without its ingredients)', async () => {
  const publishReceipt = async () => { throw new ChainError('injected: the receipt ref cannot be read (HTTP 502)'); };
  await withGw({ observe: { publishReceipt } }, async (gw) => {
    const { head: h } = await settledRun(gw);
    const patches = () => gw.mock.calls('PATCH', /\/check-runs\/\d+$/).length;
    const obs = gw.hook.observer;
    const e = obs.byHead(h);
    assert.equal(e.phase, 'ref_pending');
    assert.equal(typeof e.summary_text, 'string', 'a 2b entry carries the field');
    // the same entry in the old shape (as observations.json held it before 2b)
    const { summary_text: _gone, ...old } = e;
    obs.pending.set(old.jti, old);
    const before = patches();
    await obs.poll();
    assert.equal(patches(), before + 1, 'one PATCH for the old entry');
    assert.equal(obs.byHead(h).summary_text, summaryOf(gw, h).output.summary, 'the field is written with the patched text');
    await obs.poll();
    assert.equal(patches(), before + 1, 'then the usual rule: the same text, no PATCH');
    // an old receipt_pending entry without the receipt ingredients: no retry runs, the poll still patches it once
    const { summary_text: _g2, permit: _p, bundle: _b, receipt_digest: _d, ref_attempts: _r, ...bare } = obs.byHead(h);
    obs.pending.set(bare.jti, { ...bare, phase: 'receipt_pending' });
    obs.results.delete(bare.jti);
    await obs.poll();
    assert.equal(patches(), before + 2, 'one PATCH for the entry no retry reaches');
    assert.ok(obs.byHead(h).summary_text.split('\n').includes('Receipt: not written yet (receipt_pending); the runtime retries it and its log names every attempt.'));
    await obs.poll();
    assert.equal(patches(), before + 2, 'then no PATCH while the text is the same');
  });
});

test('MIP-CONF-887 the work repo may not carry a branch with the receipt ref\'s name (MIP-GIT-8, U-187): workRepoReservedRefs names it', async () => {
  await withGw({}, async (gw) => {
    gw.mock.setRef(RECEIPT_REF, gw.mock.ref('refs/heads/main'));
    const r = await workRepoReservedRefs(gw.gh.check, SCOPE);
    assert.deepEqual(r, { ok: true, refs: [RECEIPT_REF] });
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
