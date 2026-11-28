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
import { FallbackPoller, DEGRADED_INTERVAL_S, forecastDetail, openPullsMissingCheck } from '../src/executor/github-hook/fallback.js';
import { probeWebhook, probeEcho, PROBE_ECHO } from '../src/executor/github-hook/probe.js';
import { createWebhookServer, signatureOf } from '../src/executor/github-hook/webhook.js';
import { CHECK_NAME } from '../src/executor/github-hook/hosted-check.js';
import { boundedAfter } from './bounded-after.js';

const TLS = { key: pem('server.key.pem'), cert: pem('server.cert.pem') };
const CA = pem('ca.cert.pem');

function poller(gw, o = {}) {
  const steps = []; const notes = [];
  const p = new FallbackPoller({ app: gw.gh.check, scope: SCOPE, hook: gw.hook, pollS: 300, probeS: 300, probe: o.probe ?? (async () => ({ ok: true })), step: (s) => steps.push(s), note: (n) => notes.push(n), ...(o.timers ? { timers: o.timers } : {}) });
  return { p, steps, notes };
}

/** live-7b: a fake scheduler (the delays are read, a timer is fired by hand) and a helper that lets the fired work settle. */
function fakeTimers() {
  let id = 0; const pending = new Map();
  return {
    pending,
    setTimeout: (fn, ms) => { id += 1; pending.set(id, { fn, ms }); return id; },
    clearTimeout: (h) => { pending.delete(h); },
  };
}
const delays = (t, p) => ({ poll: t.pending.get(p.timers.poll)?.ms, probe: t.pending.get(p.timers.probe)?.ms });
async function settle(p) {
  for (let i = 0; i < 5; i += 1) {
    await Promise.allSettled([p.busy, p.probing].filter(Boolean));
    await new Promise((r) => setTimeout(r, 0));
  }
}
/** Advances the world clock by the timer's delay and fires it, as the scheduler would. */
async function fire(gw, t, p, name) {
  const h = p.timers[name]; const { fn, ms } = t.pending.get(h);
  t.pending.delete(h);
  gw.clock.t += ms / 1000;
  fn();
  await settle(p);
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
    // sweep-1b: the whole message of the refused connection, as rest.js gives it
    assert.equal(none.detail, `no answer from ${dead} (connect ECONNREFUSED 127.0.0.1:${new URL(dead).port})`);
    assert.deepEqual(await probeWebhook({ url: silent.url, secret: WEBHOOK_SECRET, ca: CA, timeoutMs: 200 }), { ok: false, status: null, code: 'E_WEBHOOK_UNREACHABLE', detail: `no answer from ${silent.url} (timeout: the webhook probe of ${silent.url} got no complete answer within 200 ms (the whole call, from the connection to the end of the answer))` });
    // the TLS of the public URL is verified (the system CAs, not the test CA)
    const untrusted = await probeWebhook({ url: runtimeUrl, secret: WEBHOOK_SECRET });
    assert.deepEqual([untrusted.ok, untrusted.status, untrusted.code], [false, null, 'E_WEBHOOK_UNREACHABLE']);
    // sweep-1b: the code and the whole message of the verification error
    assert.match(untrusted.detail, /\((UNABLE_TO_VERIFY_LEAF_SIGNATURE|SELF_SIGNED_CERT_IN_CHAIN|DEPTH_ZERO_SELF_SIGNED_CERT|UNABLE_TO_GET_ISSUER_CERT_LOCALLY): [a-z][^()]*(\([^)]*\))?[^()]*\)$/);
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
    assert.equal(notes[0], 'webhook: E_WEBHOOK_UNREACHABLE: https://hooks.example/x answered 530 (expected 401 from this runtime to an unsigned probe); the poll runs every 60 s until the public URL answers again (the first one now)');
    // live-7b: a second failure in the degraded mode is not logged again (the poll still runs)
    await p.probeOnce();
    assert.deepEqual(steps, ['webhook.unreachable', 'poll.pull_request.ok']);
    assert.equal(runsOn(gw, pr.prHead).length, 1, 'the poll ran at once');
    answer = { ok: true, status: 401, code: null, detail: 'https://hooks.example/x reached this runtime (401 to an unsigned probe)' };
    await p.probeOnce();
    await p.probeOnce();
    assert.deepEqual(steps, ['webhook.unreachable', 'poll.pull_request.ok', 'webhook.reachable']);
    assert.equal(notes.at(-1), 'webhook: https://hooks.example/x reached this runtime (401 to an unsigned probe); the poll is back to every 300 s');
    // start: the probe at once, the timers unref'd; stop waits for the work in progress
    const q = poller(gw);
    q.p.start();
    await q.p.stop();
    assert.deepEqual(q.steps, []);
  } finally { await gw.close(); }
});

const DEAD = { ok: false, status: 530, code: 'E_WEBHOOK_UNREACHABLE', detail: 'https://hooks.example/x answered 530 (expected 401 from this runtime to an unsigned probe)' };
const ALIVE = { ok: true, status: 401, code: null, detail: 'https://hooks.example/x reached this runtime (401 to an unsigned probe)' };

test('live-7b degraded poll: while the probe fails the poll and the probe run every 60 s (the fake clock); a Permit of the default 300 s is consumed without any delivery, PR head at +60 s and group head at +120 s; the first passing probe sets both back to 300 s; each change of mode is logged once', async () => {
  assert.equal(DEGRADED_INTERVAL_S, 60);
  const gw = await githubWorld();
  const t = fakeTimers();
  let answer = DEAD;
  const { p, steps, notes } = poller(gw, { probe: async () => answer, timers: t });
  try {
    p.start();
    await settle(p);
    // the probe at start fails: degraded, both at 60 s, logged once
    assert.deepEqual(delays(t, p), { poll: 60000, probe: 60000 });
    assert.deepEqual(steps, ['webhook.unreachable']);
    assert.match(notes[0], /; the poll runs every 60 s until the public URL answers again \(the first one now\)$/);
    assert.equal(t.pending.size, 2, 'one timer each');
    // the agent's Permit (lifetime 300 s at the issuer, plus 30 s of leeway) and its PR; no webhook is ever delivered
    const t0 = gw.clock.t;
    const pr = openPr(gw);
    await settled(gw);
    assert.equal(pr.permit.payload.get(4) - pr.permit.payload.get(6), 300);
    await fire(gw, t, p, 'poll');
    assert.equal(runsOn(gw, pr.prHead).at(0)?.conclusion, 'success', 'the reading check at +60 s');
    const head = mergeGroup(gw, pr);
    await fire(gw, t, p, 'poll');
    assert.equal(gw.clock.t - t0, 120);
    await gw.mock.idle();
    await gw.hook.observer.poll();
    assert.equal(gw.hook.observer.resultOfHead(head)?.state, 'COMMITTED', 'consumed at +120 s, inside the Permit window');
    assert.equal(gw.mock.delivered.length, 0);
    assert.deepEqual(delays(t, p), { poll: 60000, probe: 60000 });
    // a probe that fails again: still degraded, not logged again
    await fire(gw, t, p, 'probe');
    assert.equal(steps.filter((x) => x === 'webhook.unreachable').length, 1);
    assert.deepEqual(delays(t, p), { poll: 60000, probe: 60000 });
    // the public URL answers again: back to the configured 300 s, logged once
    answer = ALIVE;
    await fire(gw, t, p, 'probe');
    assert.deepEqual(delays(t, p), { poll: 300000, probe: 300000 });
    assert.equal(steps.filter((x) => x === 'webhook.reachable').length, 1);
    assert.equal(notes.at(-1), 'webhook: https://hooks.example/x reached this runtime (401 to an unsigned probe); the poll is back to every 300 s');
    await fire(gw, t, p, 'probe');
    assert.equal(steps.filter((x) => x === 'webhook.reachable').length, 1);
    assert.equal(t.pending.size, 2, 'still one timer each');
  } finally { await p.stop(); await gw.close(); }
});

test('live-7b control: at the configured 300 s without the degraded mode the group head poll comes at +600 s, after the Permit window; the consuming check is denied (expired Permit)', async () => {
  const gw = await githubWorld();
  const t = fakeTimers();
  const { p } = poller(gw, { probe: async () => ALIVE, timers: t });
  try {
    p.start();
    await settle(p);
    assert.deepEqual(delays(t, p), { poll: 300000, probe: 300000 });
    const t0 = gw.clock.t;
    const pr = openPr(gw);
    await settled(gw);
    await fire(gw, t, p, 'poll');
    assert.equal(runsOn(gw, pr.prHead).at(0)?.conclusion, 'success', 'the reading check at +300 s, still inside 330 s');
    const head = mergeGroup(gw, pr);
    const out = await (async () => { const h = p.timers.poll; const { ms } = t.pending.get(h); t.pending.delete(h); gw.clock.t += ms / 1000; return p.tick(); })();
    assert.equal(gw.clock.t - t0, 600);
    assert.deepEqual(out.found.map((f) => [f.kind, f.head, f.outcome]), [['mg', head, 'denied']]);
    assert.match(runsOn(gw, head)[0].output.summary, /activation rejected/);
  } finally { await p.stop(); await gw.close(); }
});

test('live-7c probe at the Permit issuance: the tunnel dies after the last scheduled probe; the issuance probe (as the service wires it to permit.issued) fails, so the degraded mode starts at the issuance: the PR head at once (at the latest +60 s), the group head at +120 s; a passing issuance probe changes nothing and keeps one timer per name', async () => {
  const gw = await githubWorld();
  const t = fakeTimers();
  let answer = ALIVE;
  let probes = 0;
  const { p, steps } = poller(gw, { probe: async () => { probes += 1; return answer; }, timers: t });
  try {
    p.start();
    await settle(p);
    assert.deepEqual([probes, steps.length], [1, 0]);
    assert.deepEqual(delays(t, p), { poll: 300000, probe: 300000 });
    const scheduled = { poll: p.timers.poll, probe: p.timers.probe };
    // a passing probe at an issuance: no log, no change of mode, the same timers
    openPr(gw, { number: 7 });
    await p.probeOnce();
    assert.deepEqual([probes, steps.length, p.degraded], [2, 0, false]);
    assert.deepEqual({ poll: p.timers.poll, probe: p.timers.probe }, scheduled);
    assert.equal(t.pending.size, 2);
    // the tunnel dies; the next scheduled probe is up to 300 s away. The agent's Permit is issued now: the issuance probe fails
    gw.mock.repo.pulls.get(7).state = 'closed';
    answer = DEAD;
    const t0 = gw.clock.t;
    const pr = openPr(gw, { number: 8 });
    await settled(gw);
    await p.probeOnce();
    await settle(p);
    assert.equal(p.degraded, true);
    assert.deepEqual(steps.slice(0, 1), ['webhook.unreachable']);
    assert.deepEqual(delays(t, p), { poll: 60000, probe: 60000 }, 'the degraded schedule counts from the issuance');
    assert.equal(t.pending.size, 2, 'one timer per name');
    // the immediate poll of the degraded mode already ran the reading check (the PR existed); the group head at the next tick
    assert.equal(runsOn(gw, pr.prHead).at(0)?.conclusion, 'success');
    await fire(gw, t, p, 'poll');
    const head = mergeGroup(gw, pr);
    await fire(gw, t, p, 'poll');
    assert.equal(gw.clock.t - t0, 120);
    await gw.mock.idle();
    await gw.hook.observer.poll();
    assert.equal(gw.hook.observer.resultOfHead(head)?.state, 'COMMITTED', 'consumed within 120 s of the issuance, without any delivery');
  } finally { await p.stop(); await gw.close(); }
});

const shaOf = (n) => n.toString(16).padStart(40, '0');

test('live-7d forecast: every open PR on the protected branch, one check-run read per head, past the first page, and no queue read; a riftseal check run from the check App is not counted, another name or another App is', async () => {
  const gw = await githubWorld();
  try {
    const main = gw.mock.ref('refs/heads/main');
    const stamp = (head, name, appId) => {
      const id = gw.mock.repo.checkRuns.size + 1;
      gw.mock.repo.checkRuns.set(id, { id, name, head_sha: head, status: 'completed', conclusion: 'failure', app: { id: appId } });
    };
    // 101 open PRs: page 1 is numbers 101..2, page 2 is number 1. The check App's riftseal run is on number 101, so a first-page-only count is 99; the full count is 100
    for (let i = 1; i <= 101; i += 1) gw.mock.addPull({ number: i, head: shaOf(i), baseSha: main });
    stamp(shaOf(101), CHECK_NAME, gw.apps.check.appId);
    stamp(shaOf(2), 'other-check', gw.apps.check.appId);
    stamp(shaOf(3), CHECK_NAME, 999999);
    gw.mock.addPull({ number: 200, head: shaOf(200), baseSha: main, base: 'other' });
    gw.mock.addPull({ number: 201, head: shaOf(201), baseSha: main });
    gw.mock.repo.pulls.get(201).state = 'closed';
    const { out, calls } = await callsOf(gw, () => openPullsMissingCheck({ app: gw.gh.check, scope: SCOPE }));
    assert.deepEqual(out, { missing: 100, branch: 'main' });
    assert.equal(forecastDetail(out), '100 open pull requests on main have no riftseal check run yet; the first poll will run the reading check on them');
    assert.equal(calls.filter((c) => c.path === '/repos/o/r/pulls').length, 2, 'the list is read past the first page');
    assert.equal(calls.filter((c) => c.path.endsWith('/check-runs')).length, 101);
    assert.equal(calls.some((c) => c.path.includes('matching-refs')), false, 'the forecast does not read the merge queue');
    // a head that is not a commit: no count
    gw.mock.addPull({ number: 300, head: 'not-a-sha', baseSha: main });
    const bad = await openPullsMissingCheck({ app: gw.gh.check, scope: SCOPE });
    assert.deepEqual(bad, { error: 'a PR without a head commit', branch: 'main' });
    assert.equal(Object.hasOwn(bad, 'missing'), false);
    assert.match(forecastDetail(bad), /^the open pull requests on main could not be counted \(a PR without a head commit\); the first poll retries$/);
  } finally { await gw.close(); }
});

test('live-7d forecast: a failed list is an error, not a count', async () => {
  const gw = await githubWorld();
  try {
    gw.mock.listPulls = () => { throw new Error('boom'); };
    const out = await openPullsMissingCheck({ app: gw.gh.check, scope: SCOPE });
    assert.deepEqual(out, { error: 'GET /repos/o/r/pulls answered 500', branch: 'main' });
    assert.equal(forecastDetail(out), 'the open pull requests on main could not be counted (GET /repos/o/r/pulls answered 500); the first poll retries');
  } finally { await gw.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
