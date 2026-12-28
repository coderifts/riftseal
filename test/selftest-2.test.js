// Covers: no CONF row (MIP-CONF-871 and MIP-CONF-888 through the self-test, as before); the second part of the self-test's tests
// (fix-050: moved unchanged from test/selftest.test.js, so that each file stays within the suite's 600 s per file under Node 22.23.2
// at the load of the full suite): the cleanup after a failure and a signal, the merge queue's transient refusals and the mergeable
// read, the owner key change, the receipt ref read of (d), the path scope of the canary, the waits that end by name, and what the PASS
// of (c), (d) and (e) rests on.
import { test } from 'node:test';
import { EventEmitter } from 'node:events';
import assert from 'node:assert/strict';
import { createServer as httpsServer } from 'node:https';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { decode } from '../src/cbor.js';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { X509Certificate, generateKeyPairSync } from 'node:crypto';
import { GithubApp } from '../src/issuer/github/app.js';
import { restClient } from '../src/issuer/github/rest.js';
import { freePort } from './free-port.js';
import { execFileSync } from 'node:child_process';
import { runSelftestCli } from '../src/selftest/cli.js';
import { JOURNAL_FILE } from '../src/provision/journal.js';
import { ENV_FILE, WEBHOOK_TLS } from '../src/provision/steps.js';
import { runApproverCli } from '../src/approver/service-cli.js';
import { SOFTWARE_MARKER } from '../src/provision/software-authenticator.js';
import { githubWorld, addPrApp } from './p3/github-world.js';
import { protectedRuleset } from './p3/github-mock.js';
import { machine, provision, enroll, envFile, runner } from './p5/provisioned.js';
import { boundedAfter, trackChild } from './bounded-after.js';
import { PYTHON, dLine, assertPassed, withApprover, selftest, prAppThroughApprover } from './p5/selftest-world.js';

const RUNTIME_MODULE = new URL('../src/issuer/github/runtime.js', import.meta.url).pathname;
// m23-ports: the approval origin's port, from the common helper; free on 127.0.0.1 and ::1, where the approver service listens
const freeTcpPort = () => freePort({ ipv6: true });
/**
 * The two other required checks of the ruleset; `gate` is the contract-gate conclusion, `issuer` the other App's (neutral, as
 * measured live 2026-11-20 on PR #39: "no contract artifacts", and GitHub counted it as satisfied). They finish after
 * the hosted check on the PR head and on the merge group too (as measured live): the queue merges only then, after the hosted
 * check's response, and the hosted check observes the transition (MIP 1.2as U-190: the push event, the destroyed event, the poll).
 */
const FOREIGN = (gate, issuer = 'neutral') => [{ name: 'CodeRifts / contract-gate', appId: 15368, conclusion: gate, delayMs: 120, mergeGroupDelayMs: 120 }, { name: 'CodeRifts / issuer', appId: 2860592, conclusion: issuer, delayMs: 160, mergeGroupDelayMs: 160 }];


/** agent-auth-3: every installation token the mock issued (the PR App's included): none may appear in an output or a log. */

test('live-8 selftest cleanup: when (a) fails after the Permit and before the branch (the /v1/executor/prepare chain read refused), the branch never existed: the cleanup line says so (DELETE answered HTTP 422), not "deleted"', async () => {
  // the executor App's read of the chain ref is refused: the preparation refuses after the Permit was issued; no branch, no PR
  const refuse = (gw, e) => (e.method === 'GET' && e.path.endsWith('/git/ref/heads/coderifts/permits') && e.installationId === gw.apps.executor.installationId ? 500 : null);
  const { result } = await prAppThroughApprover({ refuse });
  assert.notEqual(result.code, 0);
  assert.match(result.out, /^FAIL \(a\) .*riftseal-agent request exited 1: request: the executor's preparation refused: HTTP 403 E_EXECUTOR_REFUSED: the Permit chain could not be read/m);
  // live-8b: the agent's own permit line names the Permit it got before the refusal: the cleanup names it as abandoned
  assert.match(result.out, /^cleanup: branch riftseal-selftest-\S+ did not exist, nothing to delete \(DELETE answered HTTP 422\), Permit jti [0-9a-f]{32} abandoned \(issued, not consumed; it expires with its activation window\)$/m);
  assert.doesNotMatch(result.out, /^cleanup: .*deleted HTTP/m);
});


test('live-8b selftest cleanup after the agent\'s PR: (a) fails after the PR opened (the self-test\'s read of the PR refused once): the cleanup closes the PR by the number the agent printed, deletes the branch and names the abandoned Permit', async () => {
  let refused = false;
  const refuse = (gw, e) => (!refused && e.method === 'GET' && /^\/repos\/o\/r\/pulls\/\d+$/.test(e.path) && e.installationId === 990111 ? ((refused = true), 500) : null);
  const { result, gw } = await prAppThroughApprover({ refuse });
  assert.equal(result.code, 1);
  assert.match(result.out, /^FAIL \(a\) the agent's PR \(riftseal-agent request\): pull request: HTTP 500/m);
  const n = Number(/^cleanup: PR #(\d+) closed ok, branch riftseal-selftest-\S+ deleted ok, Permit jti [0-9a-f]{32} abandoned \(issued, not consumed; it expires with its activation window\)$/m.exec(result.out)?.[1]);
  assert.ok(n > 0, result.out);
  assert.equal(gw.mock.repo.pulls.get(n).state, 'closed');
  assert.deepEqual(result.openPrs, [], 'no self-test PR left open');
  assert.equal(result.out.match(/^cleanup: /gm).length, 1, 'one cleanup line');
});

test('live-8b selftest SIGINT after the PR opened: the agent\'s PR closed, the branch deleted, the Permit named, one cleanup line, "interrupted (SIGINT)", exit 130; no step after (a) runs', async () => {
  const { result, gw } = await prAppThroughApprover({ interrupt: { signal: 'SIGINT', when: (out) => /^PASS \(a\) /m.test(out) } });
  assert.equal(result.exited, 130);
  assert.equal(result.code, 130);
  assert.match(result.out, /^PASS \(a\) /m);
  assert.doesNotMatch(result.out, /^(PASS|FAIL) \(b\) /m);
  const n = Number(/^cleanup: PR #(\d+) closed ok, branch riftseal-selftest-\S+ deleted ok, Permit jti [0-9a-f]{32} abandoned \(issued, not consumed; it expires with its activation window\)$/m.exec(result.out)?.[1]);
  assert.ok(n > 0, result.out);
  assert.equal(gw.mock.repo.pulls.get(n).state, 'closed');
  assert.deepEqual(result.openPrs, []);
  assert.equal(result.out.match(/^cleanup: /gm).length, 1, 'one cleanup line');
  assert.match(result.out, /^selftest: interrupted \(SIGINT\); cleanup done$/m);
});


test('live-8d selftest SIGINT during (a), after the agent printed its pr: and permit: lines (its token revocation held back): the child is stopped and closed, its lines read, then the one cleanup closes the PR, deletes the branch and names the jti; exit 130', async () => {
  const onMock = (gw, e) => (e.method === 'DELETE' && e.path === '/installation/token' ? 3000 : 0);
  const { result, gw } = await prAppThroughApprover({ interrupt: { signal: 'SIGINT', onMock } });
  assert.equal(result.exited, 130);
  assert.doesNotMatch(result.out, /^PASS \(a\) /m, 'the signal came during (a)');
  const n = Number(/^cleanup: PR #(\d+) closed ok, branch riftseal-selftest-\S+ deleted ok, Permit jti [0-9a-f]{32} abandoned \(issued, not consumed; it expires with its activation window\)$/m.exec(result.out)?.[1]);
  assert.ok(n > 0, result.out);
  assert.equal(gw.mock.repo.pulls.get(n).state, 'closed');
  assert.deepEqual(result.openPrs, []);
  assert.equal(result.out.match(/^cleanup: /gm).length, 1, 'one cleanup line');
  assert.match(result.out, /^selftest: interrupted \(SIGINT\); cleanup done$/m);
  // receipt-ref-1c: under the signal the step writes no FAIL row (the signal's line is enough), and nothing says "exited null"
  assert.doesNotMatch(result.out, /^FAIL /m);
  assert.doesNotMatch(result.out, /exited null/);
});

test('receipt-ref-1c selftest: a FAIL row of an agent child ended by a signal names the signal, not "exited null"', async () => {
  const { childEnded } = await import('../src/selftest/selftest.js');
  assert.equal(childEnded(null, 'SIGTERM'), 'was stopped by SIGTERM');
  assert.equal(childEnded(null, 'SIGKILL'), 'was stopped by SIGKILL');
  assert.equal(childEnded(1, null), 'exited 1');
});

test('live-8d selftest cleanup: a PR the PR App identity cannot read (HTTP 401 / 403) is left open without a PATCH; a refused branch DELETE is "not deleted (HTTP 401)", a refused PATCH "left open (HTTP 422)"', async () => {
  const { cleanUp } = await import('../src/selftest/selftest.js');
  const run = async (answers, ctx) => {
    const calls = [];
    const d = { agentGh: { call: async (method, path) => { calls.push(`${method} ${path}`); return answers(method, path); } } };
    return { line: await cleanUp(d, '/repos/o/r', ctx), calls };
  };
  for (const status of [401, 403]) {
    const r = await run(() => ({ status }), { prNumber: 5, branch: 'b' });
    assert.equal(r.line, `PR #5 left open: the PR App identity could not read it (HTTP ${status}), branch b not deleted (HTTP ${status})`);
    assert.deepEqual(r.calls, ['GET /repos/o/r/pulls/5', 'DELETE /repos/o/r/git/refs/heads/b'], 'no PATCH');
  }
  const r = await run((method) => (method === 'GET' ? { status: 200, body: { state: 'open', merged: false } } : method === 'PATCH' ? { status: 422 } : { status: 204 }), { prNumber: 6, branch: 'c' });
  assert.equal(r.line, 'PR #6 left open (HTTP 422), branch c deleted ok');
});

const QUEUED = 'Pull request Required status check "CodeRifts / contract-gate" is queued.';

test('live-9 selftest: GitHub refuses the first enqueue with "is queued" (its merge queue lags the check-run API), the second goes through: the self-test waits for the required checks again, repeats, one line per attempt, PASS', async () => {
  let refusals = 0;
  const { result } = await prAppThroughApprover({ after: (gw) => { gw.mock.faults = { ...(gw.mock.faults ?? {}), enqueueRefusal: () => (refusals++ === 0 ? QUEUED : null) }; } });
  assertPassed(result);
  const lines = result.out.match(/^enqueue attempt .*$/gm);
  assert.deepEqual(lines, [`enqueue attempt 1 (mergeable true, mergeable_state clean): refused, GitHub names a required check as not closed yet: ${QUEUED}`, 'enqueue attempt 2 (mergeable true, mergeable_state clean): enqueued']);
  assert.match(result.out, /^PASS \(c\) merge queue and merge: enqueued on attempt 2; merged as [0-9a-f]{40}/m);
});

test('live-9 selftest: GitHub refuses every enqueue with "is queued" until the Permit\'s activation window passes: FAIL with GitHub\'s last text, the window and what the check-run API showed; the cleanup runs', async () => {
  let refusals = 0;
  const { result, gw } = await prAppThroughApprover({
    after: (g) => { g.mock.faults = { ...(g.mock.faults ?? {}), enqueueRefusal: () => { refusals += 1; return QUEUED; } }; },
    // the clock jumps past the window after the second refusal (400 s: past the 5 min window and its leeway, within the PR token)
    now: (g) => g.now() + (refusals >= 2 ? 400 : 0),
  });
  assert.equal(result.code, 1);
  assert.equal(result.out.match(/^enqueue attempt \d+ \(mergeable true, mergeable_state clean\): refused/gm).length, 2);
  const fail = /^FAIL \(c\) merge queue and merge: (.*)$/m.exec(result.out)?.[1];
  assert.ok(fail, result.out);
  assert.match(fail, new RegExp(`^enqueue: ${QUEUED.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} \\(attempt 2, the last\\); the Permit's activation window has passed \\(activation window \\d+ min \\(not after \\S+, the issuer's leeway 30 s\\)\\); the check-run API showed: riftseal success \\(check run \\d+, completed \\S+\\)`));
  assert.match(result.out, /^cleanup: PR #\d+ closed ok/m);
  assert.deepEqual([...gw.mock.repo.pulls.values()].filter((p) => p.state === 'open'), []);
});

test('live-9 the enqueue refusals that are transient: a required check named queued, pending, expected or in progress, and GitHub\'s count form with K > 0 expected; others are not', async () => {
  const { ENQUEUE_TRANSIENT } = await import('../src/selftest/selftest.js');
  for (const t of [QUEUED, 'Required status check "x" is pending.', 'Required status check "x" is expected.', 'Required status check "x" is in_progress.', 'Pull request 2 of 3 required status checks have not succeeded: 2 expected']) assert.ok(ENQUEUE_TRANSIENT.test(t), t);
  for (const t of ['Required status check "x" has failed.', 'Pull request 1 of 3 required status checks have not succeeded: 0 expected', 'Could not resolve to a PullRequest', 'Pull request is not mergeable']) assert.ok(!ENQUEUE_TRANSIENT.test(t), t);
});

test('live-9b selftest: the PR reads mergeable null twice (GitHub computing it in the background), then true: the attempt waits for it at the poll interval and its line says mergeable and mergeable_state; the enqueue carries the measured head as expectedHeadOid', async () => {
  let reads = 0;
  const { result, calls } = await prAppThroughApprover({ after: (g) => {
    g.mock.faults = { ...(g.mock.faults ?? {}), mergeable: () => (reads++ < 2 ? { mergeable: null, mergeable_state: 'unknown' } : { mergeable: true, mergeable_state: 'clean' }) };
  } });
  assertPassed(result);
  assert.deepEqual(result.out.match(/^enqueue attempt .*$/gm), ['enqueue attempt 1 (mergeable true, mergeable_state clean): enqueued']);
  // the PR reads of the attempt: two null, then true, then the one enqueue (the head the mutation carries: the next test)
  const enqueueAt = calls.findIndex((e) => e.method === 'POST' && e.path === '/graphql');
  const n = Number(/PR #(\d+)/.exec(result.out)[1]);
  const prReads = calls.slice(0, enqueueAt).filter((e) => e.method === 'GET' && e.path === `/repos/o/r/pulls/${n}`).length;
  assert.equal(prReads, 3, `${prReads} PR reads before the enqueue`);
  assert.ok(reads >= 3);
});

test('live-9b selftest: GitHub refuses the enqueue for another head than the expectedHeadOid the (c) PR-head step measured: not transient, an immediate FAIL with the text', async () => {
  const other = 'f'.repeat(40);
  const { result } = await prAppThroughApprover({ after: (g) => {
    // the PR's head moves between the (c) PR-head step and the enqueue (the mock's record changed at the PR read)
    g.mock.faults = { ...(g.mock.faults ?? {}), mergeable: (p) => { p.head = { ...p.head, sha: other }; return null; } };
  } });
  assert.equal(result.code, 1);
  assert.deepEqual(result.out.match(/^enqueue attempt .*$/gm), null, 'no retry line');
  assert.match(result.out, new RegExp(`^FAIL \\(c\\) merge queue and merge: enqueue: mock: the head of the pull request is ${other}, not the expected head OID [0-9a-f]{40} \\(expected head [0-9a-f]{40}; mergeable true, mergeable_state clean\\)$`, 'm'));
});

test('live-9b selftest: a commit status of the required name still pending beside the green check run keeps the wait; once it is success the self-test goes on, and the line names both (the status is not bound to an App)', async () => {
  let statusReads = 0;
  const { result } = await prAppThroughApprover({ after: (g) => {
    g.mock.faults = { ...(g.mock.faults ?? {}), statuses: () => [{ context: 'riftseal', state: statusReads++ < 3 ? 'pending' : 'success' }] };
  } });
  assertPassed(result);
  assert.ok(statusReads > 3, `${statusReads} status reads`);
  assert.match(result.out, /^PASS \(c\) PR, the hosted check on the PR head: .*; required checks: riftseal success, commit status success, not bound to an App$/m);
});

test('live-9b selftest: a commit status of the required name in failure beside the green check run: FAIL naming the commit status', async () => {
  const { result } = await prAppThroughApprover({ after: (g) => {
    g.mock.faults = { ...(g.mock.faults ?? {}), statuses: () => [{ context: 'riftseal', state: 'failure' }] };
  } });
  assert.equal(result.code, 1);
  assert.match(result.out, /^FAIL \(c\) PR, the hosted check on the PR head: the required check "riftseal" \(commit status, not bound to an App\) is failure on [0-9a-f]{40}$/m);
});

test('MIP-CONF-871 schema-4 (1.2at U-200) a planned owner key change before serve: the self-test runs through (the issuer opens the owner objects with the new key), and the runtime\'s receipt bundle verifies with the chain from the root (its pin with recovery_keys, bundle format 1.2at)', async () => {
  const out = mkdtempSync(join(tmpdir(), 'rs-owner-next-'));
  try {
    const { result, verifierOutputs } = await prAppThroughApprover({ after: async (gw, m) => {
      const rotated = await provision(gw, m, ['owner-key', 'rotate', '--reason', 'planned', '--out', out]);
      assert.equal(rotated.code, 0, rotated.err);
      assert.ok(existsSync(join(m.runtimeDir, 'key-change.0.cose')) && existsSync(join(m.runtimeDir, 'recovery-pin.json')));
    } });
    assertPassed(result);
    dLine(result.out);
    assert.ok(verifierOutputs.length >= 1);
    for (const o of verifierOutputs) {
      assert.deepEqual([o.signers.executor, o.signers.issuer], ['SIGNATURE_VALID', 'SIGNATURE_VALID'], JSON.stringify(o));
      assert.ok(o.inputs.some((i) => i.typ === 'application/vnd.riftseal.key-change.v1+cwt'), 'the key change is an input of the runtime bundle');
    }
  } finally { rmSync(out, { recursive: true, force: true }); }
});

test('ci-hang-1 rotate → sign → selftest: after an owner key change the sign step chains the mandate history to the current element (archived), the preflight\'s mandate-history line passes and the receipt verifies (d); the history the sign step wrote before (a new first element, previous null) fails that line by name', async () => {
  const out = mkdtempSync(join(tmpdir(), 'rs-owner-next-'));
  const lines = {};
  try {
    const { result, verifierOutputs } = await prAppThroughApprover({ after: async (gw, m) => {
      const rotated = await provision(gw, m, ['owner-key', 'rotate', '--reason', 'planned', '--out', out]);
      assert.equal(rotated.code, 0, rotated.err);
      const historyPath = join(m.runtimeDir, 'mandate-history.cose');
      const rotation = readFileSync(historyPath);
      // the history as the sign step wrote it before ci-hang-1: a first element (previous null) for the mandate, with the new key
      const { signObject } = await import('../src/provision/objects.js');
      const { signerOf } = await import('../src/issuer/github/runtime.js');
      const { createPrivateKey } = await import('node:crypto');
      const head = decode(decode(new Uint8Array(rotation))[2]);
      const first = new Map([...head].map(([k, v]) => [k, k === 'previous_mandate_digest' ? null : v]));
      writeFileSync(historyPath, signObject(signerOf(createPrivateKey(readFileSync(join(out, 'owner-signing.key.pem')))), 'mandate-history', first));
      lines.broken = (await runner(gw, m, ['preflight'], envFile(m))).out.split('\n').find((l) => / mandate-history: /.test(l));
      writeFileSync(historyPath, rotation);
      // the sign step after the key change (a narrower path scope: the mandate is signed again)
      m.env.RIFTSEAL_VISIBLE_PATHS = 'docs/';
      const signed = await provision(gw, m, ['sign'], { answers: { 'Type "yes"': 'yes' } });
      assert.equal(signed.code, 0, signed.err);
      assert.match(signed.out, /^MANDATE HISTORY \(the next element, chained to the current one\)$/m);
      const now = decode(decode(new Uint8Array(readFileSync(historyPath)))[2]);
      assert.deepEqual(Buffer.from(now.get('previous_mandate_digest')), Buffer.from(head.get('mandate_digest')), 'chained to the rotation\'s element');
      assert.deepEqual(readFileSync(join(m.runtimeDir, 'mandate-history-archive.1.cose')), rotation, 'the rotation\'s element archived after the first one');
      lines.chained = (await runner(gw, m, ['preflight'], envFile(m))).out.split('\n').find((l) => / mandate-history: /.test(l));
    } });
    assert.match(lines.broken, /^FAIL mandate-history: E_MANDATE_NOT_CURRENT: the Permit mandate is not current at the receipt as_of per the mandate history \(MIP-DEF-21, MIP-VER-7\) \(2 history element\(s\), 1 key change\(s\)\): a receipt written now would not verify; riftseal-provision sign signs the mandate and its history again$/);
    assert.equal(lines.chained, 'PASS mandate-history: the mandate is current under the pin\'s owner chain (3 history element(s), 1 key change(s); MIP-DEF-21, MIP-OBJ-46)');
    assertPassed(result);
    dLine(result.out);
    for (const o of verifierOutputs) assert.deepEqual([o.signers.executor, o.signers.issuer], ['SIGNATURE_VALID', 'SIGNATURE_VALID'], JSON.stringify(o));
  } finally { rmSync(out, { recursive: true, force: true }); }
});

test('MIP-CONF-888 receipt-ref-2 (MIP-GIT-30) selftest (d): the receipt bundle is read from the receipt ref of the Permit repository (GET contents receipts/<jti>/bundle.cbor, the check App), verified with both verifiers (the Python one when an interpreter with its dependency is there); the receipt directory is the second measurement', async () => {
  // hygiene-1 (3): the interpreter is the file's PYTHON (RIFTSEAL_PYTHON is set to it); without one the (d) line FAILs by name
  const { result, calls, gw } = await prAppThroughApprover();
  assertPassed(result);
  const line = dLine(result.out);
  assert.match(line, /^receipt sha256 [0-9a-f]{64} from receipts\/([0-9a-f]{32})\/bundle\.cbor on refs\/heads\/coderifts\/receipts, blob ([0-9a-f]{40}); /);
  assert.match(line, PYTHON ? /verifier exit 0 \(JS; Python exit 0, the same output\) with the deployment's own pin \(compared: same trust-root keys\)/ : /verifier exit 0 \(JS; Python not run \(/);
  assert.match(line, /second measurement: the receipt directory holds the same bundle\.cbor/);
  const jti = /receipts\/([0-9a-f]{32})\//.exec(line)[1];
  const read = calls.find((e) => e.method === 'GET' && e.path === `/repos/o/r-permits/contents/receipts/${jti}/bundle.cbor`);
  assert.ok(read, 'the blob was read from the mock');
  assert.equal(read.installationId, gw.apps.check.installationId, 'with the check App');
});

test('path-scope-1 (MIP-PROTO-48) selftest: the canary file goes inside the mandate\'s path scope (docs/riftseal-selftest.txt under docs/), every step PASS; a scope of exact paths only has no place for it, the canary stays at the root, outside, and the run stops with the named reason before any approval, nothing pushed to the protected ref', async () => {
  const inside = await prAppThroughApprover({ visiblePaths: 'docs/' });
  assertPassed(inside.result);
  assert.match(inside.result.out, /a canary file docs\/riftseal-selftest\.txt \(inside the mandate's path scope\)/);
  const outside = await prAppThroughApprover({ visiblePaths: 'README.md' });
  assert.equal(outside.result.code, 1);
  assert.match(outside.result.out, /a canary file riftseal-selftest\.txt \(outside the mandate's path scope README\.md: the agent and the issuer refuse it\)/);
  assert.match(outside.result.out, /^FAIL \(a\) the agent's PR \(riftseal-agent request\): .*E_MANDATE_SCOPE: 1 changed path outside the mandate scope\.visible_paths \(README\.md\): riftseal-selftest\.txt \(added\) \(MIP-PROTO-48\)$/m);
  assert.equal(outside.calls.filter((c) => c.method === 'POST' && c.path === '/repos/o/r/pulls').length, 0, 'no PR opened');
});

test('hygiene-2 (3) selftest: a PR closed without a merge while the self-test waits for the merge stops the wait by name, long before the timeout', async () => {
  let closed = false;
  const r = (await prAppThroughApprover({ after: (gw) => {
    gw.mock.faults = { ...(gw.mock.faults ?? {}), delay: (e) => {
      // right after the enqueue: the PR is closed and its group never merges
      if (!closed && e.method === 'POST' && e.path === '/graphql' && e.status === 200 && gw.mock.mergeGroups.size > 0) {
        closed = true;
        gw.mock.faults.neverMerge = true;
        for (const pr of gw.mock.repo.pulls.values()) if (pr.state === 'open' && !/replay/.test(pr.title ?? '')) pr.state = 'closed';
      }
      return 0;
    } };
  } })).results[0];
  assert.ok(closed, 'the fault ran');
  assert.match(r.out, /^FAIL \(c\) merge queue and merge: the pull request #\d+ was closed without a merge \(state closed\) while the self-test waited for the merge; nothing was merged$/m, r.out);
  assert.ok(r.ms < 20000, `${r.ms} ms: not the 30 s timeout`);
});

test('hygiene-2 (3) selftest: a PR that leaves the merge queue without a merge (its group destroyed, dequeued) stops the wait by name, long before the timeout', async () => {
  const r = (await prAppThroughApprover({ after: (gw) => { gw.mock.faults = { ...(gw.mock.faults ?? {}), destroyReason: 'dequeued' }; } })).results[0];
  assert.match(r.out, /^FAIL \(c\) merge queue and merge: the pull request #\d+ left the merge queue without a merge \(not in the merge queue on two reads in a row, state open\) while the self-test waited for the merge; nothing was merged$/m, r.out);
  assert.ok(r.ms < 20000, `${r.ms} ms: not the 30 s timeout`);
});

test('hygiene-2 (4) selftest --timeout reaches the agent child: an agent request still waiting for the issuer\'s preparation (the executor App\'s GitHub calls held 3 s each, as test/agent-request.test.js holds them) is stopped at the self-test\'s limit (SIGTERM; it revokes its tokens and exits 143), and the (a) line says so', async () => {
  let held = 0;
  const r = (await prAppThroughApprover({ timeoutS: 8, after: (gw) => {
    gw.mock.faults = { ...(gw.mock.faults ?? {}), delay: (e) => {
      if (e.installationId !== gw.apps.executor.installationId || held >= 60000) return 0;
      held += 3000; return 3000;
    } };
  } })).results[0];
  assert.ok(held > 0, 'the preparation was held');
  assert.match(r.out, /^FAIL \(a\) the agent's PR \(riftseal-agent request\): riftseal-agent request did not end within the self-test's time limit \(8 s in all\): stopped with SIGTERM \(exited 143\)/m, r.out);
  assert.ok(r.ms < 25000, `${r.ms} ms: not the preparation's 60 s of holds`);
});

// hygiene-1 (3): what the PASS of (c), (d) and (e) rests on. The replay PR's head carries the commit message "... replay".
const isReplay = (sha, repo) => /replay/.test(repo.commits.get(sha)?.message ?? '');

test('hygiene-1 (3) selftest (e): the replay accepted by the hosted check while another App posts a check run named riftseal with failure on the replay head: FAIL (the second use was accepted), the foreign run is not read; a refusal for another reason than the consumed Permit is a FAIL too; the PASS names the jti', async () => {
  const foreign = await prAppThroughApprover({ after: (gw) => {
    gw.mock.faults = { failureAsSuccess: true };
    gw.mock.foreignChecks = [{ name: 'riftseal', appId: 999001, conclusion: 'failure', delayMs: 0, onlyIf: isReplay }];
  } });
  assert.match(foreign.result.out, /^FAIL \(e\) replay of the same Permit refused: the second use of the Permit was accepted \(check run /m, foreign.result.out);
  assert.equal(foreign.result.code, 1);
  const other = await prAppThroughApprover({ after: (gw) => {
    gw.mock.faults = { output: (run) => (run.name === 'riftseal' && run.conclusion === 'failure' && isReplay(run.head_sha, gw.mock.repo) ? { title: 'RiftSeal: refused', summary: 'the commit is not the shape the Permit binds' } : undefined) };
  } });
  assert.match(other.result.out, /^FAIL \(e\) replay of the same Permit refused: the replay was refused \(failure\), but not as the consumed Permit [0-9a-f]{32}: the check run says "the commit is not the shape the Permit binds" \(check run /m, other.result.out);
  const plain = await prAppThroughApprover();
  assert.match(plain.result.out, /^PASS \(e\) replay of the same Permit refused: refused \(failure\): the Permit is already consumed \(jti ([0-9a-f]{32}), state COMMITTED\)/m, plain.result.out);
});

test('hygiene-1 (3) selftest (d): the Python verifier not run is a FAIL named at the start of the line and in the SUMMARY (the steps after it still run); a receipt directory that holds no receipt of the Permit, or another bundle.cbor, is a FAIL', async () => {
  const before = process.env.RIFTSEAL_PYTHON;
  process.env.RIFTSEAL_PYTHON = '/nonexistent/hygiene-python';
  let r;
  try { r = (await prAppThroughApprover()).result; } finally { if (before === undefined) delete process.env.RIFTSEAL_PYTHON; else process.env.RIFTSEAL_PYTHON = before; }
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /^FAIL \(d\) receipt verified: the Python verifier did not run \(\/nonexistent\/hygiene-python: spawn \/nonexistent\/hygiene-python ENOENT\): MIP-VER-25 judges every receipt with both verifiers; receipt sha256 [0-9a-f]{64} /m);
  assert.match(r.out, /^SUMMARY\n(?:.*\n)*FAIL \(d\) receipt verified \(the Python verifier did not run\)\n/m);
  assert.match(r.out, /^PASS \(e\) replay of the same Permit refused: /m, 'the replay is still measured');
  assert.match(r.out, /^selftest: FAIL$/m);
  // the runtime's receipt directory changed when the self-test reads the published bundle (the runtime has written both by then)
  const at = (m) => join(m.runtimeDir, 'receipts');
  const onRead = (fn) => (gw, m) => { gw.mock.faults = { delay: (e) => { if (e.method === 'GET' && /\/contents\/receipts\/[0-9a-f]{32}\/bundle\.cbor$/.test(e.path) && existsSync(at(m))) fn(m); return 0; } }; };
  const emptied = (await prAppThroughApprover({ after: onRead((m) => { for (const n of readdirSync(at(m))) rmSync(join(at(m), n), { recursive: true, force: true }); }) })).result;
  assert.equal(emptied.code, 1, emptied.out);
  assert.match(emptied.out, /^FAIL \(d\) receipt verified: (?:.*; )?the receipt directory .*receipts holds no receipt of the Permit [0-9a-f]{32}: the runtime keeps every receipt there too/m);
  const other = (await prAppThroughApprover({ after: onRead((m) => { for (const n of readdirSync(at(m))) writeFileSync(join(at(m), n, 'bundle.cbor'), 'another bundle'); }) })).result;
  assert.equal(other.code, 1, other.out);
  assert.match(other.out, /^FAIL \(d\) receipt verified: (?:.*; )?the receipt directory .*receipts holds another bundle\.cbor for the Permit [0-9a-f]{32} than receipts\/[0-9a-f]{32}\/bundle\.cbor on refs\/heads\/coderifts\/receipts/m);
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
