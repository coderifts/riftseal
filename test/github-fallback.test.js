// Covers: MIP-CONF-864; live-7 (MIP 1.2as U-189): the poll fallback of the hosted check (src/executor/github-hook/fallback.js) and
// the probe of the public webhook URL (probe.js), against the mock GitHub. No delivery reaches the runtime: the poll runs the reading
// check on the PR head and the consuming check on the merge group head, once per head (a head with a check run, or in flight, is
// left alone), and a failed request creates no check run (E_POLL, the next tick retries). The API calls of a tick with 0, 1 and 5
// open PRs are counted. The probe: 401 with the deployment's echo passes; 530, another status, no answer, a timeout, and a 401
// without the echo (another service, or another secret) fail with their code; a failed probe logs webhook.unreachable and polls at once.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer as httpsServer } from 'node:https';
import { createServer as netServer } from 'node:net';
import { createHmac } from 'node:crypto';
import { githubWorld, openPr, mergeGroup, settled, SCOPE, WEBHOOK_SECRET, FILES } from './p3/github-world.js';
import { pem } from './p3/github-mock.js';
import { FallbackPoller } from '../src/executor/github-hook/fallback.js';
import { probeWebhook, probeEcho, PROBE_ECHO } from '../src/executor/github-hook/probe.js';
import { createWebhookServer, signatureOf } from '../src/executor/github-hook/webhook.js';
import { CHECK_NAME } from '../src/executor/github-hook/hosted-check.js';

const TLS = { key: pem('server.key.pem'), cert: pem('server.cert.pem') };
const CA = pem('ca.cert.pem');

function poller(gw, o = {}) {
  const steps = []; const notes = [];
  const p = new FallbackPoller({ app: gw.gh.check, scope: SCOPE, hook: gw.hook, pollS: 300, probeS: 300, probe: o.probe ?? (async () => ({ ok: true })), step: (s) => steps.push(s), note: (n) => notes.push(n) });
  return { p, steps, notes };
}
const runsOn = (gw, sha) => [...gw.mock.repo.checkRuns.values()].filter((r) => r.head_sha === sha && r.name === CHECK_NAME);
/** The mock's API calls of one action, without the installation token requests. */
async function callsOf(gw, fn) {
  const from = gw.mock.log.length;
  const out = await fn();
  return { out, calls: gw.mock.log.slice(from).filter((e) => !/access_tokens$/.test(e.path)) };
}
async function listen(handler) {
  const s = httpsServer(TLS, handler);
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  return { url: `https://127.0.0.1:${s.address().port}/webhook`, close: () => new Promise((r) => { s.closeAllConnections?.(); s.close(r); }) };
}

test('MIP-CONF-864: no delivery reaches the runtime: the poll runs the reading check on the PR head, then the consuming check on the merge group head, once per head; the group base is the merge base with the protected ref; the observer commits the merge', async () => {
  const gw = await githubWorld();
  try {
    const pr = openPr(gw);
    await settled(gw);
    const { p, steps, notes } = poller(gw);
    const first = await p.tick();
    assert.deepEqual(first.errors, []);
    assert.deepEqual(first.found.map((f) => [f.kind, f.head, f.outcome]), [['pr', pr.prHead, 'ok']]);
    assert.equal(runsOn(gw, pr.prHead).length, 1);
    assert.equal(runsOn(gw, pr.prHead)[0].conclusion, 'success');
    assert.deepEqual(steps, ['poll.pull_request.ok']);
    assert.equal(notes[0], `poll: PR #1 head ${pr.prHead} had no riftseal check run; the hosted check ran from the poll (ok)`);
    // the next tick: the head carries the check run, nothing is made again
    assert.deepEqual((await p.tick()).found, []);
    assert.equal(runsOn(gw, pr.prHead).length, 1);
    // the merge queue builds the group; no merge_group delivery either
    const head = mergeGroup(gw, pr);
    const seen = [];
    const consuming = gw.hook.mergeGroup.bind(gw.hook);
    gw.hook.mergeGroup = (payload) => { seen.push(payload.merge_group); return consuming(payload); };
    const third = await p.tick();
    assert.deepEqual(third.found.map((f) => [f.kind, f.head]), [['mg', head]]);
    assert.equal(runsOn(gw, head).length, 1);
    // the payload the poll gives the consuming check: the base is the merge base of the protected ref and the group head
    assert.deepEqual(seen, [{ head_sha: head, base_sha: pr.parent, head_ref: `refs/heads/gh-readonly-queue/main/pr-1-${head}`, base_ref: 'refs/heads/main' }]);
    await gw.mock.idle();
    await gw.hook.observer.poll();
    assert.equal(gw.hook.observer.resultOfHead(head)?.state, 'COMMITTED');
    assert.equal(gw.mock.delivered.length, 0, 'no webhook was delivered');
    // the merged group's branch is gone: the poll finds nothing more
    assert.deepEqual((await p.tick()).found, []);
  } finally { await gw.close(); }
});

test('live-7 poll cost: API calls of one tick with 0, 1 and 5 open PRs whose heads carry the check run: the first tick, then the steady state (304s); the installation token is not counted', async () => {
  const measured = {};
  for (const n of [0, 1, 5]) {
    const gw = await githubWorld();
    try {
      const main = gw.mock.ref('refs/heads/main');
      for (let i = 1; i <= n; i += 1) {
        const head = gw.mock.addCommit({ parents: [main], files: [...FILES, { path: `f${i}.txt`, content: `${i}\n` }], message: `pr ${i}` });
        gw.mock.addPull({ number: i, head, baseSha: main });
        await gw.gh.check.call('POST', '/repos/o/r/check-runs', { body: { name: CHECK_NAME, head_sha: head, status: 'completed', conclusion: 'success', output: { title: 't', summary: 's' } } });
      }
      const { p } = poller(gw);
      const one = await callsOf(gw, () => p.tick());
      const notModified = gw.mock.notModified ?? 0;
      const two = await callsOf(gw, () => p.tick());
      measured[n] = { first: one.calls.length, steady: two.calls.length, steady304: (gw.mock.notModified ?? 0) - notModified, kinds: one.calls.map((c) => c.path.replace(/[0-9a-f]{40}/, '<sha>')) };
      assert.deepEqual(one.out, { found: [], errors: [] });
    } finally { await gw.close(); }
  }
  // 0 PRs: the PR list and the queue branches; n PRs: one check-run lookup per new head on the first tick, none after
  assert.deepEqual(Object.fromEntries(Object.entries(measured).map(([n, m]) => [n, [m.first, m.steady, m.steady304]])), { 0: [2, 2, 2], 1: [3, 2, 2], 5: [7, 2, 2] });
  assert.deepEqual(measured[1].kinds, ['/repos/o/r/pulls', '/repos/o/r/git/matching-refs/heads/gh-readonly-queue/main/', '/repos/o/r/commits/<sha>/check-runs']);
});

test('live-7 poll idempotent: a head in flight (a delivery being handled) is not started again by the poll, and a delivery for a head the poll runs gets the same run', async () => {
  const gw = await githubWorld();
  try {
    const pr = openPr(gw);
    await settled(gw);
    const payload = { action: 'opened', pull_request: { number: pr.number, head: { sha: pr.prHead } } };
    let calls = 0;
    const slow = gw.hook.once('pr', pr.prHead, async () => { calls += 1; return gw.hook.pullRequest(payload); });
    const second = gw.hook.handle('pull_request', payload);
    const { p } = poller(gw);
    const t = await p.tick();
    assert.deepEqual(t.found, [], 'the poll leaves a head in flight alone');
    assert.deepEqual(await second, await slow);
    assert.equal(calls, 1);
    assert.equal(runsOn(gw, pr.prHead).length, 1, 'one check run');
    assert.deepEqual((await p.tick()).found, []);
  } finally { await gw.close(); }
});

test('live-7 poll fail closed: requests that fail (the installation is down, no token) make no check run; poll.error with E_POLL; the next tick retries and makes it', async () => {
  const gw = await githubWorld();
  try {
    const pr = openPr(gw);
    await settled(gw);
    const { p, steps, notes } = poller(gw);
    gw.mock.installations.get(gw.apps.check.installationId).down = true;
    const t = await p.tick();
    assert.deepEqual(t.found, []);
    // the installation is down, so the token request fails before any list request
    assert.deepEqual(t.errors, ['GET /repos/o/r/pulls got no answer (no installation token)', 'GET /repos/o/r/git/matching-refs/heads/gh-readonly-queue/main/ got no answer (no installation token)']);
    assert.deepEqual(steps, ['poll.error']);
    assert.equal(notes[0], 'poll: E_POLL: GET /repos/o/r/pulls got no answer (no installation token); GET /repos/o/r/git/matching-refs/heads/gh-readonly-queue/main/ got no answer (no installation token); no check run is made from a failed request, the next tick retries');
    assert.equal(runsOn(gw, pr.prHead).length, 0);
    gw.mock.installations.get(gw.apps.check.installationId).down = false;
    assert.deepEqual((await p.tick()).found.map((f) => f.head), [pr.prHead]);
    assert.equal(runsOn(gw, pr.prHead).length, 1);
  } finally { await gw.close(); }
});

test('live-7 probe: the runtime\'s 401 with the echo passes; 530, another status, no answer, a timeout, a 401 without the echo and a 401 of another secret fail with their code; without the secret only the status counts', async () => {
  const hook = createWebhookServer({ ...TLS, secret: WEBHOOK_SECRET, onEvent: async () => ({}) });
  await new Promise((r) => hook.listen(0, '127.0.0.1', r));
  const runtimeUrl = `https://127.0.0.1:${hook.address().port}/webhook`;
  const other = createWebhookServer({ ...TLS, secret: 'another-secret', onEvent: async () => ({}) });
  await new Promise((r) => other.listen(0, '127.0.0.1', r));
  const cf = await listen((req, res) => { req.resume(); res.writeHead(530, { 'content-type': 'text/html' }); res.end('error code: 1033'); });
  const plain401 = await listen((req, res) => { req.resume(); res.writeHead(401); res.end(); });
  const silent = await listen(() => {});
  const dead = await new Promise((r) => { const s = netServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => r(`https://127.0.0.1:${port}/webhook`)); }); });
  try {
    assert.deepEqual(await probeWebhook({ url: runtimeUrl, secret: WEBHOOK_SECRET, ca: CA }), { ok: true, status: 401, code: null, detail: `${runtimeUrl} reached this runtime (401 to an unsigned probe)` });
    assert.deepEqual(await probeWebhook({ url: cf.url, secret: WEBHOOK_SECRET, ca: CA }), { ok: false, status: 530, code: 'E_WEBHOOK_UNREACHABLE', detail: `${cf.url} answered 530 (expected 401 from this runtime to an unsigned probe)` });
    assert.deepEqual(await probeWebhook({ url: plain401.url, secret: WEBHOOK_SECRET, ca: CA }), { ok: false, status: 401, code: 'E_WEBHOOK_FOREIGN', detail: `${plain401.url} answered 401, but without this deployment's probe echo (another service answers the public URL)` });
    const otherUrl = `https://127.0.0.1:${other.address().port}/webhook`;
    assert.equal((await probeWebhook({ url: otherUrl, secret: WEBHOOK_SECRET, ca: CA })).code, 'E_WEBHOOK_FOREIGN', 'a receiver with another secret is not this deployment');
    const none = await probeWebhook({ url: dead, secret: WEBHOOK_SECRET, ca: CA });
    assert.deepEqual([none.ok, none.status, none.code], [false, null, 'E_WEBHOOK_UNREACHABLE']);
    assert.equal(none.detail, `no answer from ${dead} (ECONNREFUSED)`);
    assert.deepEqual(await probeWebhook({ url: silent.url, secret: WEBHOOK_SECRET, ca: CA, timeoutMs: 200 }), { ok: false, status: null, code: 'E_WEBHOOK_UNREACHABLE', detail: `no answer from ${silent.url} (timeout after 0.2 s)` });
    // the TLS of the public URL is verified (the system CAs, not the test CA)
    const untrusted = await probeWebhook({ url: runtimeUrl, secret: WEBHOOK_SECRET });
    assert.deepEqual([untrusted.ok, untrusted.status, untrusted.code], [false, null, 'E_WEBHOOK_UNREACHABLE']);
    assert.match(untrusted.detail, /\((UNABLE_TO_VERIFY_LEAF_SIGNATURE|SELF_SIGNED_CERT_IN_CHAIN|DEPTH_ZERO_SELF_SIGNED_CERT|UNABLE_TO_GET_ISSUER_CERT_LOCALLY)\)$/);
    // the self-test (no secret): the status only
    assert.equal((await probeWebhook({ url: plain401.url, secret: null, ca: CA })).ok, true);
    assert.equal((await probeWebhook({ url: cf.url, secret: null, ca: CA })).status, 530);
    // the echo is not the webhook signature over the token, and only a probe token gets one
    const token = 'ab'.repeat(16);
    assert.notEqual(probeEcho(WEBHOOK_SECRET, token), signatureOf(WEBHOOK_SECRET, token).slice(7));
    assert.notEqual(probeEcho(WEBHOOK_SECRET, token), createHmac('sha256', WEBHOOK_SECRET).update(token).digest('hex'));
    assert.equal(probeEcho(WEBHOOK_SECRET, 'not-a-token'), null);
    assert.equal(PROBE_ECHO, 'x-riftseal-probe-echo');
  } finally {
    for (const s of [hook, other]) await new Promise((r) => { s.closeAllConnections?.(); s.close(r); });
    for (const s of [cf, plain401, silent]) await s.close();
  }
});

test('live-7 probe in the poller: a failed probe logs webhook.unreachable with its code and runs the poll at once; a later pass logs webhook.reachable once; a passing probe logs nothing', async () => {
  const gw = await githubWorld();
  try {
    const pr = openPr(gw);
    await settled(gw);
    let answer = { ok: false, status: 530, code: 'E_WEBHOOK_UNREACHABLE', detail: 'https://hooks.example/x answered 530 (expected 401 from this runtime to an unsigned probe)' };
    const { p, steps, notes } = poller(gw, { probe: async () => answer });
    await p.probeOnce();
    assert.deepEqual(steps, ['webhook.unreachable', 'poll.pull_request.ok']);
    assert.equal(notes[0], 'webhook: E_WEBHOOK_UNREACHABLE: https://hooks.example/x answered 530 (expected 401 from this runtime to an unsigned probe); the poll runs now instead of in up to 300 s');
    assert.equal(runsOn(gw, pr.prHead).length, 1, 'the poll ran at once');
    answer = { ok: true, status: 401, code: null, detail: 'https://hooks.example/x reached this runtime (401 to an unsigned probe)' };
    await p.probeOnce();
    await p.probeOnce();
    assert.deepEqual(steps, ['webhook.unreachable', 'poll.pull_request.ok', 'webhook.reachable']);
    // start: the probe at once, the timers unref'd; stop waits for the work in progress
    const q = poller(gw);
    q.p.start();
    await q.p.stop();
    assert.deepEqual(q.steps, []);
  } finally { await gw.close(); }
});
