// Covers: no CONF row; `riftseal selftest` (src/selftest/, bin/riftseal-selftest.js) against the P3 mock world, next to the provisioned
// hosted runtime: the agent's own token pushes the canary tree and opens the PRs, the software authenticator approves, the Permit is
// requested over mTLS, the mock merge queue merges, the receipt is verified, the replay of the same Permit is refused; every line
// PASS and exit 0. Negative controls: a mock that reports the refused replay as a success gives a FAIL on the replay line; no
// webhooks (the hosted check never runs) gives a FAIL on the timeout, exit 1. Also P5c in the provisioning: the webhook TLS pair is
// generated when it is missing, and the software authenticator is marked in the journal, the status and the environment file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer as httpsServer } from 'node:https';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { decode } from '../src/cbor.js';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { X509Certificate, generateKeyPairSync } from 'node:crypto';
import { GithubApp } from '../src/issuer/github/app.js';
import { restClient } from '../src/issuer/github/rest.js';
import { createServer as tcpServer } from 'node:net';
import { runSelftestCli } from '../src/selftest/cli.js';
import { JOURNAL_FILE } from '../src/provision/journal.js';
import { ENV_FILE, WEBHOOK_TLS } from '../src/provision/steps.js';
import { runApproverCli } from '../src/approver/service-cli.js';
import { SOFTWARE_MARKER } from '../src/provision/software-authenticator.js';
import { githubWorld, addPrApp } from './p3/github-world.js';
import { protectedRuleset } from './p3/github-mock.js';
import { machine, provision, enroll, envFile, runner } from './p5/provisioned.js';

const RUNTIME_MODULE = new URL('../src/issuer/github/runtime.js', import.meta.url).pathname;
const freeTcpPort = () => new Promise((resolve) => { const s = tcpServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }); });
const TOKEN = 'github_pat_selftest_agent_token_value';
/**
 * The two other required checks of the ruleset; `gate` is the contract-gate conclusion, `issuer` the other App's (neutral, as
 * measured live 2026-11-20 on PR #39: "no contract artifacts", and GitHub counted it as satisfied). They finish after
 * the hosted check on the PR head and on the merge group too (as measured live): the queue merges only then, after the hosted
 * check's response, and the hosted check observes the transition (MIP 1.2as U-190: the push event, the destroyed event, the poll).
 */
const FOREIGN = (gate, issuer = 'neutral') => [{ name: 'CodeRifts / contract-gate', appId: 15368, conclusion: gate, delayMs: 120, mergeGroupDelayMs: 120 }, { name: 'CodeRifts / issuer', appId: 2860592, conclusion: issuer, delayMs: 160, mergeGroupDelayMs: 160 }];

/**
 * agent-auth-1: a second credential for the agent, an App installation token of the mock (renewed by the GithubApp client), to show
 * that the swap of the credential is local to the provider. The App is the test's own, added to the mock.
 */
function agentAppCredential(gw, { appId = 990001, installationId = 990011, slug = 'riftseal-agent-test', permissions = { metadata: 'read', contents: 'write', pull_requests: 'write', checks: 'read', statuses: 'read' }, repos = ['o/r'] } = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  gw.mock.addApp('agent', { appId, installationId, publicKey, slug, permissions, events: [], repos });
  const app = new GithubApp({ name: 'agent', slug, appId, installationId, privateKey, rest: restClient({ baseUrl: gw.mock.baseUrl, ca: gw.mock.ca }), now: gw.now });
  let calls = 0;
  return {
    credential: { kind: 'app', authorization: async () => { calls += 1; const t = await app.token(); return `token ${t?.token ?? 'none'}`; }, identity: async () => ({ installationId, slug }) },
    calls: () => calls, app, installationId,
  };
}

async function selftest(gw, m, statePath, extra = [], { ask = async () => 'yes', env = join('runtime', ENV_FILE), now = gw.now, credential = null } = {}) {
  let out = ''; let err = '';
  const code = await runSelftestCli(['--env', env, '--agent-dir', m.agentHome, '--authenticator', statePath, ...extra], {
    baseDir: m.baseDir, processEnv: { RIFTSEAL_SELFTEST_GITHUB_TOKEN: TOKEN }, now, out: (t) => { out += t; }, err: (t) => { err += t; }, ask,
    // live-7: the CA of the local public webhook URL, for the probe of a (c) FAIL
    transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca, webhookCa: existsSync(join(m.baseDir, WEBHOOK_TLS.cert)) ? readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) : undefined },
    sleep: (ms) => new Promise((r) => setTimeout(r, Math.min(ms, 20))), credential,
  });
  return { code, out, err };
}

test('selftest: provisioned with the software authenticator and a generated webhook pair; every step PASS against the mock (exit 0); the replay FAILs on a mock that accepts it; no webhooks → timeout FAIL (exit 1)', async () => {
  // U-188: a SaaS App in the organization with contents: write on other repositories only; without the owner-signed writer
  // baseline it would count as a writer of the work repo and suspend the writes, with it the self-test runs through
  // live 2 (2026-11-19): the ruleset requires two more checks besides the hosted check: an Actions workflow and another App, which
  // finish after it (success, and neutral or skipped, which GitHub counts as satisfied for another App's check)
  const gw = await githubWorld({ setup: (mock, apps) => {
    mock.otherInstallations.push({ id: 7201, app_id: 720001, app_slug: 'saas-elsewhere', permissions: { contents: 'write' }, repository_selection: 'selected', repos: [], updated_at: '2026-11-19T09:00:00Z' });
    const s = protectedRuleset({ checkAppId: apps.check.appId });
    const req = s.rules.find((x) => x.type === 'required_status_checks').parameters.required_status_checks;
    req.push({ context: 'CodeRifts / contract-gate', integration_id: 15368 }, { context: 'CodeRifts / issuer', integration_id: 2860592 });
    mock.putRuleset(s, { id: 1, type: 'User' });
  } });
  gw.mock.foreignChecks = FOREIGN('success');
  const m = await machine(gw, { webhook: false });
  const stateDir = mkdtempSync(join(tmpdir(), 'rs-authenticator-'));
  const statePath = join(stateDir, 'software-authenticator.json');
  try {
    const keys = await provision(gw, m, ['keys', '--owner-key', m.ownerKey]);
    assert.equal(keys.code, 0, keys.err);
    assert.match(keys.out, /webhook TLS pair generated \(self-signed\)/);
    const cert = new X509Certificate(readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)));
    assert.equal(cert.issuer, cert.subject, 'self-signed');
    assert.match(cert.subjectAltName, /IP Address:127\.0\.0\.1/);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    // the software authenticator: refused inside the runtime directory, then written outside it, marked everywhere
    const inside = await provision(gw, m, ['credentials', '--software-authenticator', '--state', join(m.runtimeDir, 'sa.json')]);
    assert.equal(inside.code, 1);
    assert.match(inside.err, /E_OPERATOR_INPUT: authenticator_state_path: the authenticator state is not kept in the runtime directory/);
    const cr = await provision(gw, m, ['credentials', '--software-authenticator', '--state', statePath]);
    assert.equal(cr.code, 0, cr.err);
    const run = await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    // approver-3: run wrote the approver variables (the approver step issued its files); this test measures the direct path, so
    // its environment file goes without them (the path through the approver service is the approver-2 test below)
    const envPath = join(m.runtimeDir, ENV_FILE);
    writeFileSync(envPath, readFileSync(envPath, 'utf8').split('\n').filter((l) => !l.startsWith('RIFTSEAL_RUNTIME_APPROVER_')).join('\n'));
    assert.match(run.out, /not writer saas-elsewhere: selected, not reaching the repo per the writer baseline, updated_at unchanged/);
    assert.match(run.out, /key_class: "B"[\s\S]*key_class: "B"[\s\S]*key_class: "B"/, 'the three software credentials are key_class B in the mandate');
    // U-186: a software key carries no attestation; the three entries are none / none, no packed in the mandate text
    assert.equal(run.out.match(/attestation_format: "none"\n {6}attestation_type: "none"/g)?.length, 3);
    assert.doesNotMatch(run.out, /attestation_format: "packed"/);
    const journal = JSON.parse(readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8'));
    assert.equal(journal.steps.credentials.result.marker, SOFTWARE_MARKER);
    assert.equal(journal.steps.sign.result.credentials, SOFTWARE_MARKER);
    assert.match((await provision(gw, m, ['status'])).out, new RegExp(`approver credentials: ${SOFTWARE_MARKER}`));
    assert.match(readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8'), new RegExp(`^# approver credentials: ${SOFTWARE_MARKER}`, 'm'));
    // the agent's own GitHub access (a user token on the work repo) and the GitHub behaviour of the mock: webhooks are sent
    gw.mock.addUserToken(TOKEN, { login: 'agent', permissions: { metadata: 'read', contents: 'write', pull_requests: 'write', checks: 'read', statuses: 'read' } });
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    const env = envFile(m);
    const results = {};
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env, async () => {
      // not confirmed: nothing runs
      results.no = await selftest(gw, m, statePath, [], { ask: async () => 'no' });
      results.ok = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']);
      // an issuer refusal: the self-test's environment names a branch outside the mandate scope (E_MANDATE_SCOPE, target_scope)
      gw.mock.setRef('refs/heads/side', gw.mock.ref('refs/heads/main'));
      writeFileSync(join(m.baseDir, 'side.env'), readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8').replace('RIFTSEAL_GITHUB_REF=refs/heads/main', 'RIFTSEAL_GITHUB_REF=refs/heads/side'));
      results.refused = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05'], { env: 'side.env' });
      // an other required check fails: the self-test names it and does not enqueue
      gw.mock.foreignChecks = FOREIGN('failure');
      results.gateFails = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']);
      // 2026-11-19 (#37): the other App's check skipped; GitHub counts it as satisfied too
      gw.mock.foreignChecks = FOREIGN('success', 'skipped');
      results.skipped = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']);
      gw.mock.foreignChecks = FOREIGN('success');
      // MIP-GIT-16 binds the hosted check's own conclusion: a riftseal neutral is a FAIL with the rule's name
      gw.mock.faults = { hostedNeutral: true };
      results.neutral = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']);
      gw.mock.faults = {};
      gw.mock.faults = { failureAsSuccess: true };
      results.replay = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']);
      gw.mock.faults = {};
      // live-6: the queue does not build the group in time; the FAIL names the delay, the cleanup closes the queued PR
      gw.mock.faults = { neverMerge: true };
      results.mergeTimeout = await selftest(gw, m, statePath, ['--yes', '--timeout', '3', '--poll', '0.05']);
      gw.mock.faults = {};
      gw.mock.automation = null;
      results.timeout = await selftest(gw, m, statePath, ['--yes', '--timeout', '1', '--poll', '0.05']);
      // live-7: the Permit's activation window passes while the PR head waits: the self-test clock jumps 400 s once its PR is open
      // (after that it only uses the agent's own token; an App JWT from the future would be refused)
      const pulls = gw.mock.repo.pulls.size;
      results.window = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05'], { now: () => gw.now() + (gw.mock.repo.pulls.size > pulls ? 400 : 0) });
      // live-7: the public URL answers 530 (the tunnel's edge without a connection, measured 2026-11-21)
      const edge = httpsServer({ key: readFileSync(join(m.baseDir, WEBHOOK_TLS.key)), cert: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) }, (req, res) => { req.resume(); res.writeHead(530); res.end('error code: 1033'); });
      await new Promise((r) => edge.listen(0, '127.0.0.1', r));
      results.edgeUrl = `https://127.0.0.1:${edge.address().port}/webhook`;
      writeFileSync(join(m.baseDir, 'edge.env'), readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8').replace(/^RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL=.*$/m, `RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL=${results.edgeUrl}`));
      try { results.edge = await selftest(gw, m, statePath, ['--yes', '--timeout', '1', '--poll', '0.05'], { env: 'edge.env' }); } finally { await new Promise((r) => { edge.closeAllConnections?.(); edge.close(r); }); }
      // agent-auth-1: the same self-test with an App installation token for the agent instead of the token of an account; only the
      // credential provider differs. Last in the session: the test App is a contents: write installation, so once the inventory has
      // read it the issuer suspends new Permits (writes_suspended, MIP-GIT-22) until the owner's reattestation
      gw.mock.automation = { installationId: gw.apps.check.installationId };
      results.agentApp = agentAppCredential(gw);
      const from = gw.mock.log.length;
      results.app = await selftest(gw, m, statePath, ['--yes', '--timeout', '3', '--poll', '0.05'], { credential: results.agentApp.credential });
      results.appCalls = gw.mock.log.slice(from);
    }, { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    assert.equal(serve.code, 0, serve.err);
    assert.match(serve.err, /runtime: writer baseline: signed by the owner, 1 installation\(s\), digest [0-9a-f]{64}/);
    assert.doesNotMatch(serve.err, /inventory: App writers/, 'with the baseline the SaaS App is not a writer');
    assert.equal(results.no.code, 1);
    assert.match(results.no.out, /performs a real merge into o\/r refs\/heads\/main[\s\S]*not run: the answer was not "yes"/);
    // every step PASS
    const ok = results.ok;
    // agent-auth-1: the (a) line names the agent's account and its place in the writer count (the mock's agent token is not a collaborator)
    assert.match(ok.out, /^PASS \(a\) canary tree in the work repo: tree [0-9a-f]{40} on [0-9a-f]{40}; agent identity: agent, not a collaborator with write access \(not counted as a writer\)$/m);
    // agent-auth-1: with an App installation token every agent-side call carried that token, none the account's; the token came
    // from the provider on every call. agent-auth-2a (D5, MIP-GIT-23): that test App is not one of the deployment's Apps, so it is a
    // contents: write writer outside the executor; in observe the consumption is refused by name, the merge does not happen
    assert.equal(results.app.code, 1, results.app.out);
    assert.match(results.app.out, /^FAIL \(c\) merge queue and merge: timeout waiting for the merge/m);
    assert.match(serve.err, /^runtime: consumption refused: E_INVENTORY_WRITERS: 1 writer\(s\) outside the executor at consumption \(app:990001\); observe consumes only with none \(MIP-GIT-23\)$/m);
    assert.match(results.app.out, /^PASS \(a\) canary tree in the work repo: tree [0-9a-f]{40} on [0-9a-f]{40}; agent identity: the App installation 990011 \(riftseal-agent-test\), an installation token, not an account's$/m);
    const agentSide = results.appCalls.filter((e) => /\/git\/(blobs|trees|commits)$|\/git\/refs$|\/pulls$|^\/graphql$/.test(e.path) && e.method === 'POST' && e.path.startsWith('/repos/o/r/') || e.path === '/graphql');
    assert.ok(agentSide.length >= 6, 'blob, tree, two commits, two refs, two PRs and the enqueue');
    assert.deepEqual([...new Set(agentSide.map((e) => e.installationId))], [results.agentApp.installationId]);
    assert.equal(results.appCalls.filter((e) => e.auth === 'user').length, 0, 'no call with the account token');
    assert.ok(results.agentApp.calls() >= agentSide.length);
    assert.equal(ok.code, 0, ok.out + ok.err);
    for (const step of ['(a) canary tree', '(b) approvals and the Permit', '(c) PR, the hosted check', '(c) merge queue and merge', '(d) receipt verified', '(e) replay of the same Permit refused']) {
      assert.match(ok.out, new RegExp(`^PASS ${step.replace(/[()]/g, '\\$&')}`, 'm'), step);
    }
    assert.match(ok.out, /PASS \(d\) receipt verified: receipt sha256 [0-9a-f]{64}, verifier exit 0/);
    // live-5: the three instants of the jti (ISO UTC) with the differences in seconds, the observation source, proves and enforcement
    assert.match(ok.out, /^PASS \(d\) receipt verified: receipt sha256 [0-9a-f]{64}, verifier exit 0, proves \w+, enforcement observe, countersign \w+; jti ([0-9a-f]{32}): riftseal check completed \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ; transition observed \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ by push \(\+-?\d+ s\); COMMITTED \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \(\+-?\d+ s\); approvals: direct, the software authenticator signing \(no approver service configured\)$/m);
    assert.equal(/^PASS \(c\) merge queue and merge: .*; jti ([0-9a-f]{32}):/m.exec(ok.out)[1], /^PASS \(d\) receipt verified: .*; jti ([0-9a-f]{32}):/m.exec(ok.out)[1], 'the same jti on both lines');
    // U-190: the queue merged after the hosted check's response (the other checks closed after it); the receipt came from the push event
    assert.match(serve.err, /^runtime: transition observed \(push\): [0-9a-f]{40} on refs\/heads\/main, COMMITTED$/m);
    assert.doesNotMatch(serve.err, /transition observed \((poll|readback)\)/);
    assert.match(serve.out, /"step":"merge_group\.attempted"[\s\S]*"step":"transition\.committed"[\s\S]*"step":"merge_group\.destroyed"/);
    // every required check closed before the enqueue, and on the merge group (names and conclusions on the PASS lines)
    assert.match(ok.out, /^PASS \(c\) PR, the hosted check on the PR head: .*; required checks: riftseal success, CodeRifts \/ contract-gate success, CodeRifts \/ issuer neutral$/m);
    assert.match(ok.out, /^PASS \(c\) merge queue and merge: .*; required checks: riftseal success, CodeRifts \/ contract-gate success, CodeRifts \/ issuer neutral; jti [0-9a-f]{32}: riftseal check completed \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/m);
    // the other App's check skipped (as on #37): every step PASS, the line names it
    assert.equal(results.skipped.code, 0, results.skipped.out);
    assert.match(results.skipped.out, /^PASS \(c\) merge queue and merge: .*; required checks: riftseal success, CodeRifts \/ contract-gate success, CodeRifts \/ issuer skipped; jti [0-9a-f]{32}: riftseal check completed \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/m);
    // a failing other required check: FAIL with its name and conclusion, no enqueue
    assert.equal(results.gateFails.code, 1);
    assert.match(results.gateFails.out, /^FAIL \(c\) PR, the hosted check on the PR head: the required check "CodeRifts \/ contract-gate" concluded failure on [0-9a-f]{40}/m);
    assert.match(results.gateFails.out, /^SKIP \(c\) merge queue and merge$/m);
    // the hosted check's own neutral: FAIL at once with MIP-GIT-16, no enqueue
    assert.equal(results.neutral.code, 1);
    assert.match(results.neutral.out, /^FAIL \(c\) PR, the hosted check on the PR head: the hosted check concluded neutral \(MIP-GIT-16: neutral is not a pass for the hosted check\)/m);
    assert.match(results.neutral.out, /^SKIP \(c\) merge queue and merge$/m);
    assert.match(ok.out, /PASS \(e\) replay of the same Permit refused: refused \(failure\): the Permit is already consumed \(jti [0-9a-f]{32}, state COMMITTED\): a Permit is used once \(MIP-PROTO-9\)/);
    assert.match(ok.out, /PR: https:\/\/github\.example\/o\/r\/pull\/\d+/);
    assert.match(ok.out, /selftest: PASS$/m);
    assert.equal(`${ok.out}${ok.err}`.includes(TOKEN), false, 'the agent token is never printed');
    // the receipt names the solo profile, but with key_class B approvers it does not claim a second hardware key (MIP-SOLO-8, MIP-OBJ-19)
    const [first] = readdirSync(join(m.runtimeDir, 'receipts')).sort();
    const receipt = decode(decode(new Uint8Array(readFileSync(join(m.runtimeDir, 'receipts', first, 'receipt.cose'))))[2]);
    assert.deepEqual(receipt.get('solo').get('substitutes'), ['sampling']);
    assert.ok(receipt.get('solo').get('credential_id') instanceof Uint8Array, 'the second credential is still named');
    // the issuer's refusal as the response gives it (status, code, field_path, hint), and the reason in the runtime's own log
    assert.equal(results.refused.code, 1);
    assert.match(results.refused.out, /^FAIL \(b\) approvals and the Permit over mTLS: Permit request refused: HTTP 422 E_MANDATE_SCOPE field_path target_scope: the ref is outside the mandate scope\.branch \(MIP-PROTO-46\)$/m);
    assert.match(serve.err, /^runtime: permit rejected: E_MANDATE_SCOPE field_path target_scope: the ref is outside the mandate scope\.branch \(MIP-PROTO-46\)$/m);
    assert.match(serve.out, /"step":"permit\.rejected\.E_MANDATE_SCOPE"/, 'the harness log keeps its step form');
    // the replay accepted by a misconfigured mock: FAIL on that line, exit 1
    assert.equal(results.replay.code, 1);
    assert.match(results.replay.out, /^FAIL \(e\) replay of the same Permit refused: the second use of the Permit was accepted/m);
    assert.match(results.replay.out, /selftest: FAIL$/m);
    // no webhooks: the hosted check never runs; the wait times out and fails closed
    assert.equal(results.timeout.code, 1);
    // live-7: the FAIL names the cause from the probe of the public webhook URL: serve answers (401), the delivery is missing
    assert.match(results.timeout.out, /^FAIL \(c\) PR, the hosted check on the PR head: timeout waiting for the hosted check on the PR head \(the self-test waits at most 1 s in all\): no riftseal check on the PR head after \d+ s; the public webhook URL https:\/\/127\.0\.0\.1:\d+\/webhook answered 401: the runtime is reachable, the delivery is missing or late \(see the App's Recent Deliveries\)$/m);
    assert.match(results.timeout.out, /^SKIP \(d\) receipt verified$/m);
    assert.match(results.edge.out, new RegExp(`^FAIL \\(c\\) PR, the hosted check on the PR head: timeout waiting for the hosted check on the PR head \\(the self-test waits at most 1 s in all\\): no riftseal check on the PR head after \\d+ s; the public webhook URL ${results.edgeUrl.replace(/[./]/g, '\\$&')} answered 530 \\(expected 401\\): the deliveries did not reach the runtime$`, 'm'));
    // live-7: the activation window, printed with the Permit, ends the wait before the global timeout
    assert.match(ok.out, /^PASS \(b\) approvals and the Permit over mTLS: jti [0-9a-f]{32}, display_digest [0-9a-f]{64}, activation window 5 min \(not after \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ, the issuer's leeway 30 s\)$/m);
    assert.match(results.window.out, /^FAIL \(c\) PR, the hosted check on the PR head: the Permit's activation window has passed \(activation window 5 min \(not after [^)]+, the issuer's leeway 30 s\)\): no riftseal check on the PR head after \d+ s; the public webhook URL https:\/\/127\.0\.0\.1:\d+\/webhook answered 401: the runtime is reachable, the delivery is missing or late \(see the App's Recent Deliveries\)$/m);
    // live-6: the cleanup on every branch: the PASS run leaves the merged PR, closes the replay PR, deletes both branches; the timeout
    // runs close their open PR (#41 stayed open live) and delete their branch
    assert.match(ok.out, /^cleanup: PR #\d+ merged, left as is, replay PR #\d+ closed ok, branch riftseal-selftest-\S+ deleted ok, branch riftseal-selftest-\S+-replay deleted ok$/m);
    for (const r of [results.timeout, results.mergeTimeout, results.gateFails, results.window, results.edge]) {
      // live-7: the Permit issued and not consumed is named by its jti
      const n = Number(/^cleanup: PR #(\d+) closed ok, branch riftseal-selftest-\S+ deleted ok, Permit jti [0-9a-f]{32} abandoned \(issued, not consumed; it expires with its activation window\)$/m.exec(r.out)?.[1]);
      assert.ok(n > 0, r.out);
      assert.equal(gw.mock.repo.pulls.get(n).state, 'closed');
    }
    assert.equal([...gw.mock.repo.pulls.values()].filter((p) => p.state === 'open').length, 0, 'no self-test PR left open');
    assert.match(results.mergeTimeout.out, /^FAIL \(c\) merge queue and merge: timeout waiting for the merge \(GitHub may build the merge group minutes after the enqueue; measured once 12 minutes\)/m);
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await gw.close();
  }
});

test('selftest: usage and an unreadable deployment exit 2; a missing agent token is named, its value is never needed for the message', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    for (const args of [[], ['--env', 'x'], ['--env', 'x', '--agent-dir', 'y', '--authenticator', 'z', '--timeout', '0'], ['--bogus']]) {
      let err = '';
      const code = await runSelftestCli(args, { baseDir: m.baseDir, processEnv: {}, now: gw.now, out: () => {}, err: (t) => { err += t; }, ask: async () => 'yes' });
      assert.equal(code, 2, args.join(' '));
      assert.match(err, /usage|positive number/);
    }
    // --help: the options with the defaults (1800 s)
    let help = '';
    assert.equal(await runSelftestCli(['--help'], { baseDir: m.baseDir, processEnv: {}, now: gw.now, out: (t) => { help += t; }, err: () => {}, ask: async () => 'yes' }), 0);
    assert.match(help, /--timeout <seconds> {6}the time limit of the whole run \(default 1800; the merge queue may build the merge group/);
    let err = '';
    const code = await runSelftestCli(['--env', 'missing.env', '--agent-dir', m.agentHome, '--authenticator', 'none.json', '--yes'], { baseDir: m.baseDir, processEnv: {}, now: gw.now, out: () => {}, err: (t) => { err += t; }, ask: async () => 'yes' });
    assert.equal(code, 2);
    assert.match(err, /the environment file .*missing\.env cannot be read/);
  } finally {
    m.cleanup();
    await gw.close();
  }
});

/** approver-2: the approver files of the machine: the page certificate (self-signed leaf for the RP ID) and the service's client certificate from the deployment CA. */
test('approver-2 selftest through the approver service: the provision approver step issues the page and client certificates, the env step writes the approver variables, riftseal-approver serve runs next to the runtime, the selftest puts the binding down over the agent API and approves on the page API with the software authenticator; every step PASS and the (d) line names the path', async () => {
  const gw = await githubWorld();
  const port = await freeTcpPort();
  const RP = 'approve.riftseal.invalid';
  const origin = `https://${RP}:${port}`;
  const m = await machine(gw, { webhook: false, approval: { origin, rpId: RP } });
  const stateDir = mkdtempSync(join(tmpdir(), 'rs-authenticator-'));
  const statePath = join(stateDir, 'software-authenticator.json');
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', statePath])).code, 0);
    const run = await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    const envText = readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8');
    for (const k of ['PORT', 'AGENT_PORT', 'TLS_CERT', 'TLS_KEY', 'ISSUER', 'CLIENT_CERT', 'CLIENT_KEY', 'MANDATE']) assert.match(envText, new RegExp(`^RIFTSEAL_RUNTIME_APPROVER_${k}=`, 'm'), k);
    gw.mock.addUserToken(TOKEN, { login: 'agent', permissions: { metadata: 'read', contents: 'write', pull_requests: 'write', checks: 'read', statuses: 'read' } });
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    let result = null; let approverErr = '';
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], envFile(m), async () => {
      let release; const stop = new Promise((r) => { release = r; });
      let listening; const up = new Promise((r) => { listening = r; });
      const service = runApproverCli(['serve', '--env', join('runtime', ENV_FILE)], { env: {}, baseDir: m.baseDir, now: gw.now, out: () => {}, err: (t) => { approverErr += t; }, stop, onListening: listening });
      await Promise.race([up, service.then((code) => { throw new Error(`the approver service exited ${code}: ${approverErr}`); })]);
      try { result = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']); } finally { release(); assert.equal(await service, 0); }
    }, { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    assert.equal(serve.code, 0, serve.err);
    assert.equal(result.code, 0, result.out + result.err + approverErr);
    assert.match(result.out, new RegExp(`^PASS \\(d\\) receipt verified: .*; approvals: the approver service ${origin.replace(/\./g, '\\.')}$`, 'm'));
    assert.match(approverErr, /approval request [A-Za-z0-9_-]{16}: 2 approval\(s\) asked, display_digest [0-9a-f]{64}/);
    assert.match(approverErr, /approval request [A-Za-z0-9_-]{16}: 2 record\(s\) handed over/);
    // the software authenticator's sign counts advanced in its state file (two approvals, one per credential)
    const state = JSON.parse(readFileSync(statePath, 'utf8'));
    assert.deepEqual(state.credentials.filter((c) => c.role === 'approver').map((c) => c.sign_count), [1, 1]);
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await gw.close();
  }
});

test('agent-auth-2a selftest with the executor PR App as the agent: the App installation token replaces the account token (none is registered), the (a) line names the installation, the inventory stays clean with no writer, and a second run is not suspended (no writes_suspended)', async () => {
  const gw = await githubWorld();
  addPrApp(gw);
  // a private work repo (the mock's default): the PR App reads its PR's check runs and commit statuses with checks: read and
  // statuses: read, not by a public-repository exemption
  assert.notEqual(gw.mock.repo.public, true);
  const m = await machine(gw, { webhook: false });
  const stateDir = mkdtempSync(join(tmpdir(), 'rs-authenticator-'));
  const statePath = join(stateDir, 'software-authenticator.json');
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', statePath])).code, 0);
    assert.equal((await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } })).code, 0);
    const envPath = join(m.runtimeDir, ENV_FILE);
    writeFileSync(envPath, readFileSync(envPath, 'utf8').split('\n').filter((l) => !l.startsWith('RIFTSEAL_RUNTIME_APPROVER_')).join('\n'));
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    const env = envFile(m);
    const results = {};
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env, async (svc) => {
      const from = gw.mock.log.length;
      results.first = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']);
      results.second = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']);
      results.calls = gw.mock.log.slice(from);
      results.inventory = { state: svc.integ.inventory.current(), writers: svc.integ.inventory.writers, list: svc.integ.inventory.writerList };
    }, { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    assert.equal(serve.code, 0, serve.err);
    for (const r of [results.first, results.second]) {
      assert.equal(r.code, 0, r.out);
      assert.match(r.out, /^PASS \(a\) canary tree in the work repo: tree [0-9a-f]{40} on [0-9a-f]{40}; agent identity: the App installation 990111 \(riftseal-pr-test\), an installation token, not an account's$/m);
      assert.doesNotMatch(r.out, /writes_suspended/);
    }
    // the PRs and their commits came from the PR App's installation; no call carried an account token
    const prs = results.calls.filter((c) => c.method === 'POST' && c.path === '/repos/o/r/pulls');
    assert.equal(prs.length, 4, 'two PRs and two replay PRs');
    assert.deepEqual([...new Set(prs.map((c) => c.installationId))], [990111]);
    assert.equal(results.calls.filter((c) => c.auth === 'user').length, 0);
    // the two reads, on the private repo, by the PR App's installation, answered 200
    for (const re of [/^\/repos\/o\/r\/commits\/[0-9a-f]{40}\/check-runs$/, /^\/repos\/o\/r\/commits\/[0-9a-f]{40}\/status$/]) {
      const reads = results.calls.filter((c) => c.method === 'GET' && re.test(c.path) && c.installationId === 990111);
      assert.ok(reads.length > 0, String(re));
      assert.deepEqual([...new Set(reads.map((c) => c.status))], [200], String(re));
    }
    // the PR App is the deployment's own App: no writer, the inventory clean; the receipt carries INVENTORY_CLEAN
    assert.deepEqual(results.inventory, { state: 'clean', writers: 0, list: [] });
    const sha = /receipt sha256 ([0-9a-f]{64})/.exec(results.first.out)[1];
    const dir = readdirSync(join(m.runtimeDir, 'receipts')).find((n) => n.endsWith(sha));
    const claims = decode(decode(new Uint8Array(readFileSync(join(m.runtimeDir, 'receipts', dir, 'receipt.cose'))))[2]).get('claims');
    assert.ok(claims.includes('INVENTORY_CLEAN'), claims.join(', '));
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await gw.close();
  }
});

test('agent-auth-2a selftest: a credential that is refused a read (the PR App without checks: read, HTTP 403) is a FAIL with the status and the endpoint at once, not a wait until the timeout (fail-closed)', async () => {
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw, { webhook: false });
  const stateDir = mkdtempSync(join(tmpdir(), 'rs-authenticator-'));
  const statePath = join(stateDir, 'software-authenticator.json');
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', statePath])).code, 0);
    assert.equal((await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } })).code, 0);
    const envPath = join(m.runtimeDir, ENV_FILE);
    writeFileSync(envPath, readFileSync(envPath, 'utf8').split('\n').filter((l) => !l.startsWith('RIFTSEAL_RUNTIME_APPROVER_')).join('\n'));
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    // after the provisioning (whose preflight measured the five permissions) the owner takes checks: read away from the installation
    const inst = gw.mock.installations.get(990111);
    inst.permissions = Object.fromEntries(Object.entries(inst.permissions).filter(([k]) => k !== 'checks'));
    const env = envFile(m);
    const results = {};
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env, async () => {
      const t0 = Date.now();
      results.first = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']);
      results.ms = Date.now() - t0;
    }, { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    assert.equal(serve.code, 0, serve.err);
    const r = results.first;
    assert.notEqual(r.code, 0, r.out);
    assert.match(r.out, /^FAIL .*GET \/repos\/o\/r\/commits\/[0-9a-f]{40}\/check-runs answered HTTP 403.*: the agent's credential cannot read it, so waiting would only time out/m);
    assert.doesNotMatch(r.out, /timed? ?out after|timeout reached/i);
    assert.ok(results.ms < 25000, `${results.ms} ms: not the 30 s deadline`);
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await gw.close();
  }
});

/**
 * live-pr-app-1: the live shape of 2026-11-22: the executor PR App as the agent and the approver service for the approvals (the PR
 * App test above strips the approver variables, so it took the direct path). `refuse` is the mock's faults.refuse.
 */
async function prAppThroughApprover({ refuse = null } = {}) {
  const gw = await githubWorld();
  addPrApp(gw);
  const port = await freeTcpPort();
  const RP = 'approve.riftseal.invalid';
  const origin = `https://${RP}:${port}`;
  const m = await machine(gw, { webhook: false, approval: { origin, rpId: RP } });
  const stateDir = mkdtempSync(join(tmpdir(), 'rs-authenticator-'));
  const statePath = join(stateDir, 'software-authenticator.json');
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', statePath])).code, 0);
    const run = await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    if (refuse) gw.mock.faults = { refuse: (entry) => refuse(gw, entry) };
    let result = null; let approverErr = '';
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], envFile(m), async () => {
      let release; const stop = new Promise((r) => { release = r; });
      let listening; const up = new Promise((r) => { listening = r; });
      const service = runApproverCli(['serve', '--env', join('runtime', ENV_FILE)], { env: {}, baseDir: m.baseDir, now: gw.now, out: () => {}, err: (t) => { approverErr += t; }, stop, onListening: listening });
      await Promise.race([up, service.then((code) => { throw new Error(`the approver service exited ${code}: ${approverErr}`); })]);
      try { result = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']); } finally { release(); assert.equal(await service, 0); }
    }, { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    assert.equal(serve.code, 0, serve.err);
    return { result, serve, approverErr, origin };
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await gw.close();
  }
}

test('live-pr-app-1 selftest in the live shape (the executor PR App as the agent, the approvals through the approver service): every step PASS; the package is the one the direct path seals', async () => {
  const { result, origin } = await prAppThroughApprover();
  assert.equal(result.code, 0, result.out + result.err);
  assert.match(result.out, /^PASS \(a\) .*agent identity: the App installation 990111 \(riftseal-pr-test\), an installation token, not an account's$/m);
  assert.match(result.out, new RegExp(`^PASS \\(d\\) receipt verified: .*; approvals: the approver service ${origin.replace(/\./g, '\\.')}$`, 'm'));
});

test('live-pr-app-1 E_NO_TRANSLATOR is named: when the issuer\'s own read of the canary tree through the check App fails, the Permit refusal says which read and its HTTP status (it said only "no renderable canonical material"), and the issuer log has the same line', async () => {
  // the check App's tree read is refused; the agent's own read in (a) (the PR App installation) is not
  const refuse = (gw, e) => (e.method === 'GET' && /\/git\/trees\/[0-9a-f]{40}$/.test(e.path) && e.installationId === gw.apps.check.installationId ? 404 : null);
  const { result, serve } = await prAppThroughApprover({ refuse });
  assert.notEqual(result.code, 0);
  assert.match(result.out, /^PASS \(a\) /m);
  assert.match(result.out, /^FAIL \(b\) .*Permit request refused: HTTP 422 E_NO_TRANSLATOR field_path package: the binding has no renderable canonical material \(MIP-XLT-10\): the issuer's read of the tree [0-9a-f]{40} through the check App failed: the tree cannot be read completely \(HTTP 404\)/m);
  assert.match(serve.out + serve.err, /Permit request: no canonical material for the binding: the issuer's read of the tree [0-9a-f]{40} through the check App failed: the tree cannot be read completely \(HTTP 404\) \(MIP-XLT-10\)/);
});

test('live-pr-app-1 riftseal-approver serve as a process (l14): hand-built agent connections (TCP closed at once, a half ClientHello, no client certificate, a valid one closed at once) leave it listening; every exit has a stderr line and its code: SIGTERM 0, an uncaught exception 70, SIGHUP 129', async () => {
  const { spawn } = await import('node:child_process');
  const { connect: tlsConnect } = await import('node:tls');
  const { connect: netConnect } = await import('node:net');
  const pause = (ms) => new Promise((r) => setTimeout(r, ms));
  const gw = await githubWorld();
  const port = await freeTcpPort();
  const RP = 'approve.riftseal.invalid';
  const m = await machine(gw, { webhook: false, approval: { origin: `https://${RP}:${port}`, rpId: RP } });
  const stateDir = mkdtempSync(join(tmpdir(), 'rs-authenticator-'));
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', join(stateDir, 's.json')])).code, 0);
    assert.equal((await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } })).code, 0);
    const agentPort = Number(/^RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT=(\d+)$/m.exec(readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8'))[1]);
    const bin = new URL('../bin/riftseal-approver.js', import.meta.url).pathname;
    const start = async (nodeArgs = []) => {
      const child = spawn(process.execPath, [...nodeArgs, bin, 'serve', '--env', join('runtime', ENV_FILE)], { cwd: m.baseDir, env: { PATH: process.env.PATH } });
      const p = { child, text: '', exit: null };
      child.stdout.on('data', (d) => { p.text += d; }); child.stderr.on('data', (d) => { p.text += d; });
      p.done = new Promise((r) => child.on('exit', (code, signal) => { p.exit = { code, signal }; r(p.exit); }));
      for (let i = 0; i < 200 && !/agent API port/.test(p.text) && !p.exit; i++) await pause(25);
      assert.match(p.text, /agent API port/, p.text);
      return p;
    };
    const key = readFileSync(join(m.agentHome, 'agent.key.pem')); const cert = readFileSync(join(m.agentHome, 'agent.cert.pem'));
    let p = await start();
    const tls = (o, then) => { const s = tlsConnect({ port: agentPort, host: '127.0.0.1', rejectUnauthorized: false, ...o }); s.on('error', () => {}); s.on('secureConnect', () => then(s)); };
    for (const a of [
      () => { const s = netConnect(agentPort, '127.0.0.1', () => s.destroy()); s.on('error', () => {}); },
      () => { const s = netConnect(agentPort, '127.0.0.1', () => { s.write(Buffer.from('16030100c8010000c40303', 'hex')); setTimeout(() => s.destroy(), 30); }); s.on('error', () => {}); },
      () => tls({}, (s) => s.write('GET /v1/requests/AAAAAAAAAAAAAAAA HTTP/1.1\r\nhost: a\r\n\r\n')),
      () => tls({ key, cert }, (s) => s.destroy()),
    ]) { a(); await pause(200); assert.equal(p.exit, null, p.text); }
    p.child.kill('SIGTERM');
    assert.deepEqual(await p.done, { code: 0, signal: null });
    assert.match(p.text, /^approver: stopping \(SIGTERM\)$/m);
    assert.match(p.text, /^approver: TLS client refused \(/m, 'the refused client is logged');
    // an exception nothing catches (injected after the start): its line and exit 70
    p = await start(['--import', `data:text/javascript,setTimeout(() => { throw new Error('injected after the listen'); }, 300);`]);
    assert.deepEqual(await p.done, { code: 70, signal: null });
    assert.match(p.text, /^approver: exiting: uncaught Error: injected after the listen; exit 70$/m);
    // the terminal closes
    p = await start();
    p.child.kill('SIGHUP');
    assert.deepEqual(await p.done, { code: 129, signal: null });
    assert.match(p.text, /^approver: exiting: SIGHUP \(the terminal closed\); exit 129$/m);
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await gw.close();
  }
});
