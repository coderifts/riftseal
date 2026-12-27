// Covers: no CONF row; `riftseal selftest` (src/selftest/, bin/riftseal-selftest.js) against the P3 mock world, next to the provisioned
// hosted runtime: the agent's own token pushes the canary tree and opens the PRs, the software authenticator approves, the Permit is
// requested over mTLS, the mock merge queue merges, the receipt is verified, the replay of the same Permit is refused; every line
// PASS and exit 0. Negative controls: a mock that reports the refused replay as a success gives a FAIL on the replay line; no
// webhooks (the hosted check never runs) gives a FAIL on the timeout, exit 1. Also P5c in the provisioning: the webhook TLS pair is
// generated when it is missing, and the software authenticator is marked in the journal, the status and the environment file.
// hygiene-1 (3): (c) and (e) read the check App's own check run only; (e) passes on the consumed-Permit refusal of this jti only;
// (d) needs both verifiers and the runtime's copy of the receipt (else a FAIL named on the line and in the SUMMARY).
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

/**
 * hygiene-1 (3): the Python verifier of (d) (MIP-VER-25): RIFTSEAL_PYTHON, python3 or /usr/bin/python3, the first with its dependency
 * (cryptography). Without one the (d) line FAILs by name and the self-test exits 1; the tests assert that branch then (the Node CI
 * job may have no cryptography).
 */
const PYTHON = [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean).find((p) => { try { execFileSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }); return true; } catch { return false; } }) ?? null;
if (PYTHON) process.env.RIFTSEAL_PYTHON = PYTHON;
const D_HEAD = PYTHON ? /^PASS \(d\) receipt verified: (.*)$/m : /^FAIL \(d\) receipt verified: the Python verifier did not run \([^\n]*?\): MIP-VER-25 judges every receipt with both verifiers; (.*)$/m;
/** The (d) line's text after its head: PASS with the Python verifier, else its named FAIL. */
const dLine = (out) => { const x = D_HEAD.exec(out); assert.ok(x, out); return x[1]; };
/** Every step PASS and exit 0 with the Python verifier; without it the (d) FAIL (line and SUMMARY) is the only FAIL, exit 1. */
function assertPassed(r) {
  if (PYTHON) { assert.equal(r.code, 0, r.out + r.err); assert.match(r.out, /^selftest: PASS$/m); return; }
  assert.equal(r.code, 1, r.out + r.err);
  dLine(r.out);
  assert.deepEqual(r.out.match(/^FAIL .*$/gm).map((l) => (l.startsWith('FAIL (d) receipt verified: ') ? 'FAIL (d) receipt verified: …' : l)), ['FAIL (d) receipt verified: …', 'FAIL (d) receipt verified (the Python verifier did not run)'], r.out);
  assert.match(r.out, /^PASS \(e\) replay of the same Permit refused: /m);
  assert.match(r.out, /^selftest: FAIL$/m);
}

test('hygiene-1 (3) selftest: which branch the Python verifier gives this run', (t) => {
  t.diagnostic(PYTHON ? `the Python verifier runs (${PYTHON}): the self-tests assert every step PASS` : 'no Python with cryptography (RIFTSEAL_PYTHON, python3, /usr/bin/python3): the self-tests assert the (d) FAIL by name, the other steps PASS');
});

/** agent-auth-3: riftseal-approver serve next to the runtime for `fn` (the agent asks for its approvals only through it). */
async function withApprover(gw, m, fn) {
  let release; const stop = new Promise((r) => { release = r; });
  let listening; const up = new Promise((r) => { listening = r; });
  const log = { err: '' };
  const service = runApproverCli(['serve', '--env', join('runtime', ENV_FILE)], { env: {}, baseDir: m.baseDir, now: gw.now, out: () => {}, err: (t) => { log.err += t; }, stop, onListening: listening });
  await Promise.race([up, service.then((code) => { throw new Error(`the approver service exited ${code}: ${log.err}`); })]);
  try { return await fn(log); } finally { release(); assert.equal(await service, 0); }
}

/** agent-auth-3: every installation token the mock issued (the PR App's included): none may appear in an output or a log. */
const tokensIn = (gw, text) => (gw.mock.tokensIssued ?? []).filter((t) => text.includes(t));

async function selftest(gw, m, statePath, extra = [], { ask = async () => 'yes', env = join('runtime', ENV_FILE), now = gw.now, signals = null, exit = null, onOut = null } = {}) {
  let out = ''; let err = '';
  const code = await runSelftestCli(['--env', env, '--agent-dir', m.agentHome, '--authenticator', statePath, ...extra], {
    baseDir: m.baseDir, now, out: (t) => { out += t; onOut?.(out); }, err: (t) => { err += t; }, ask, signals, exit,
    // live-7: the CA of the local public webhook URL, for the probe of a (c) FAIL
    transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca, webhookCa: existsSync(join(m.baseDir, WEBHOOK_TLS.cert)) ? readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) : undefined },
    sleep: (ms) => new Promise((r) => setTimeout(r, Math.min(ms, 20))),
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
  addPrApp(gw); // agent-auth-3: the agent's only GitHub credential is the token the executor issues from the PR App
  const port = await freeTcpPort();
  const m = await machine(gw, { webhook: false, approval: { origin: `https://approve.riftseal.invalid:${port}`, rpId: 'approve.riftseal.invalid' } });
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
    // agent-auth-3: the approvals go through the approver service (riftseal-approver serve below); there is no direct path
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
    // the GitHub behaviour of the mock: webhooks are sent
    gw.mock.automation = { installationId: gw.apps.check.installationId };
    const env = envFile(m);
    const results = {};
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env, async () => withApprover(gw, m, async (approverLog) => {
      results.approverLog = approverLog;
      // not confirmed: nothing runs
      results.no = await selftest(gw, m, statePath, [], { ask: async () => 'no' });
      results.ok = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']);
      // agent-auth-3: an agent directory that names another ref than the deployment serves: the agent refuses before any request
      const side = mkdtempSync(join(tmpdir(), 'rs-agent-side-'));
      for (const f of ['agent.key.pem', 'agent.cert.pem', 'issuer-ca.pem']) writeFileSync(join(side, f), readFileSync(join(m.agentHome, f)), { mode: 0o600 });
      writeFileSync(join(side, 'agent.json'), readFileSync(join(m.agentHome, 'agent.json'), 'utf8').replace('"refs/heads/main"', '"refs/heads/side"'));
      results.refused = await selftest(gw, { ...m, agentHome: side }, statePath, ['--yes', '--timeout', '30', '--poll', '0.05']);
      rmSync(side, { recursive: true, force: true });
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
      // audit-6: 8 s, as the timeout case below: the durable writes (src/durable-file.js) made (a) and (b) longer than 3 s in all
      results.mergeTimeout = await selftest(gw, m, statePath, ['--yes', '--timeout', '8', '--poll', '0.05']);
      gw.mock.faults = {};
      gw.mock.automation = null;
      // hygiene-2 (4): the limit covers the agent child of (a) too, so it leaves (a) its time and runs out in (c)
      results.timeout = await selftest(gw, m, statePath, ['--yes', '--timeout', '8', '--poll', '0.05']);
      // live-7: the Permit's activation window passes while the PR head waits: the self-test clock jumps 400 s once it waits on the
      // PR head (after that it only uses the PR App token it already holds; an App JWT from the future would be refused)
      // agent-auth-3: from the first check-run read of (c) on (the Permit is read back from the chain with the check App in (b))
      const mark = gw.mock.log.length;
      const jumped = () => gw.mock.log.slice(mark).some((e) => /\/check-runs$/.test(e.path));
      results.window = await selftest(gw, m, statePath, ['--yes', '--timeout', '30', '--poll', '0.05'], { now: () => gw.now() + (jumped() ? 400 : 0) });
      // live-7: the public URL answers 530 (the tunnel's edge without a connection, measured 2026-11-21)
      const edge = httpsServer({ key: readFileSync(join(m.baseDir, WEBHOOK_TLS.key)), cert: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) }, (req, res) => { req.resume(); res.writeHead(530); res.end('error code: 1033'); });
      await new Promise((r) => edge.listen(0, '127.0.0.1', r));
      results.edgeUrl = `https://127.0.0.1:${edge.address().port}/webhook`;
      writeFileSync(join(m.baseDir, 'edge.env'), readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8').replace(/^RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL=.*$/m, `RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL=${results.edgeUrl}`));
      try { results.edge = await selftest(gw, m, statePath, ['--yes', '--timeout', '8', '--poll', '0.05'], { env: 'edge.env' }); } finally { await new Promise((r) => { edge.closeAllConnections?.(); edge.close(r); }); }
    }), { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    assert.equal(serve.code, 0, serve.err);
    assert.match(serve.err, /runtime: writer baseline: signed by the owner, 1 installation\(s\), digest [0-9a-f]{64}/);
    assert.doesNotMatch(serve.err, /inventory: App writers/, 'with the baseline the SaaS App is not a writer');
    assert.equal(results.no.code, 1);
    assert.match(results.no.out, /performs a real merge into o\/r refs\/heads\/main[\s\S]*not run: the answer was not "yes"/);
    // every step PASS
    const ok = results.ok;
    // agent-auth-3: the (a) line: the child process with the agent directory only, the PR's author the PR App's bot, its token issued
    // to the workload by the executor; the serve log names each token issued (workload, installation, repository, expiry)
    assert.match(ok.out, /^PASS \(a\) the agent's PR \(riftseal-agent request\): tree [0-9a-f]{40} on [0-9a-f]{40}, PR #\d+ by riftseal-agent request \(a child process with the agent directory only: no App key, no executor or issuer key, no GitHub token of its own\); agent identity: the PR's author riftseal-pr-test\[bot\], with a token of the App installation 990111 \(riftseal-pr-test\) issued to the workload by the executor, expiring \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/m);
    assert.match(serve.err, /^runtime: executor: PR App token issued to spiffe:\/\/\S+: installation 990111, repository o\/r, expires \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/m);
    assert.match(serve.err, /^runtime: executor: Permit [0-9a-f]{32} of spiffe:\/\/\S+ published on the chain/m);
    assertPassed(ok);
    for (const step of ['(a) the agent\'s PR', '(b) approvals and the Permit', '(c) PR, the hosted check', '(c) merge queue and merge', '(e) replay of the same Permit refused']) {
      assert.match(ok.out, new RegExp(`^PASS ${step.replace(/[()]/g, '\\$&')}`, 'm'), step);
    }
    // receipt-ref-2 (MIP-GIT-30): the receipt bundle read from the receipt ref of the Permit repository, both verifiers, the receipt
    // directory as the second measurement
    assert.match(dLine(ok.out), /^receipt sha256 [0-9a-f]{64} from receipts\/[0-9a-f]{32}\/bundle\.cbor on refs\/heads\/coderifts\/receipts, blob [0-9a-f]{40}; verifier exit 0 \(JS; (Python exit 0, the same output|Python not run \([^)]*\))\) with the deployment's own pin \(compared: same trust-root keys\)/);
    // live-5: the three instants of the jti (ISO UTC) with the differences in seconds, the observation source, proves and enforcement
    assert.match(dLine(ok.out), /^receipt sha256 [0-9a-f]{64} from .*\), proves \w+, enforcement observe, countersign \w+; second measurement: the receipt directory holds the same bundle\.cbor; jti ([0-9a-f]{32}): riftseal check completed \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ; transition observed \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ by push \(\+-?\d+ s\); COMMITTED \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \(\+-?\d+ s\); approvals: the approver service https:\/\/approve\.riftseal\.invalid:\d+$/m);
    assert.equal(/^PASS \(c\) merge queue and merge: .*; jti ([0-9a-f]{32}):/m.exec(ok.out)[1], /; jti ([0-9a-f]{32}):/.exec(dLine(ok.out))[1], 'the same jti on both lines');
    // U-190: the queue merged after the hosted check's response (the other checks closed after it); the receipt came from the push event
    assert.match(serve.err, /^runtime: transition observed \(push\): [0-9a-f]{40} on refs\/heads\/main, COMMITTED$/m);
    assert.doesNotMatch(serve.err, /transition observed \((poll|readback)\)/);
    assert.match(serve.out, /"step":"merge_group\.attempted"[\s\S]*"step":"transition\.committed"[\s\S]*"step":"merge_group\.destroyed"/);
    // every required check closed before the enqueue, and on the merge group (names and conclusions on the PASS lines)
    assert.match(ok.out, /^PASS \(c\) PR, the hosted check on the PR head: .*; required checks: riftseal success, CodeRifts \/ contract-gate success, CodeRifts \/ issuer neutral$/m);
    assert.match(ok.out, /^PASS \(c\) merge queue and merge: .*; required checks: riftseal success, CodeRifts \/ contract-gate success, CodeRifts \/ issuer neutral; jti [0-9a-f]{32}: riftseal check completed \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/m);
    // the other App's check skipped (as on #37): every step PASS, the line names it
    assertPassed(results.skipped);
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
    // agent-auth-3: no installation token the mock issued (the PR App's to the agent included) is in an output or a log (grep)
    assert.deepEqual(tokensIn(gw, `${ok.out}${ok.err}${serve.out}${serve.err}${results.approverLog.err}`), []);
    // the receipt names the solo profile, but with key_class B approvers it does not claim a second hardware key (MIP-SOLO-8, MIP-OBJ-19)
    const [first] = readdirSync(join(m.runtimeDir, 'receipts')).sort();
    const receipt = decode(decode(new Uint8Array(readFileSync(join(m.runtimeDir, 'receipts', first, 'receipt.cose'))))[2]);
    assert.deepEqual(receipt.get('solo').get('substitutes'), ['sampling']);
    assert.ok(receipt.get('solo').get('credential_id') instanceof Uint8Array, 'the second credential is still named');
    // agent-auth-3: the agent refuses an agent directory that names another ref (FAIL on the (a) line, nothing requested)
    assert.equal(results.refused.code, 1);
    assert.match(results.refused.out, /^FAIL \(a\) the agent's PR \(riftseal-agent request\): riftseal-agent request exited 1: request: the deployment serves o\/r refs\/heads\/main \(repository \d+\), the agent directory names o\/r refs\/heads\/side \(repository \d+\)$/m);
    // the replay accepted by a misconfigured mock: FAIL on that line, exit 1
    assert.equal(results.replay.code, 1);
    assert.match(results.replay.out, /^FAIL \(e\) replay of the same Permit refused: the second use of the Permit was accepted/m);
    assert.match(results.replay.out, /selftest: FAIL$/m);
    // no webhooks: the hosted check never runs; the wait times out and fails closed
    assert.equal(results.timeout.code, 1);
    // live-7: the FAIL names the cause from the probe of the public webhook URL: serve answers (401), the delivery is missing
    assert.match(results.timeout.out, /^FAIL \(c\) PR, the hosted check on the PR head: timeout waiting for the hosted check on the PR head \(the self-test waits at most 8 s in all\): no riftseal check on the PR head after \d+ s; the public webhook URL https:\/\/127\.0\.0\.1:\d+\/webhook answered 401: the runtime is reachable, the delivery is missing or late \(see the App's Recent Deliveries\)$/m);
    assert.match(results.timeout.out, /^SKIP \(d\) receipt verified$/m);
    assert.match(results.edge.out, new RegExp(`^FAIL \\(c\\) PR, the hosted check on the PR head: timeout waiting for the hosted check on the PR head \\(the self-test waits at most 8 s in all\\): no riftseal check on the PR head after \\d+ s; the public webhook URL ${results.edgeUrl.replace(/[./]/g, '\\$&')} answered 530 \\(expected 401\\): the deliveries did not reach the runtime$`, 'm'));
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

test('selftest: usage and an unreadable deployment exit 2; the help names the agent\'s child process and no account token', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    for (const args of [[], ['--env', 'x'], ['--env', 'x', '--agent-dir', 'y', '--authenticator', 'z', '--timeout', '0'], ['--bogus']]) {
      let err = '';
      const code = await runSelftestCli(args, { baseDir: m.baseDir, now: gw.now, out: () => {}, err: (t) => { err += t; }, ask: async () => 'yes' });
      assert.equal(code, 2, args.join(' '));
      assert.match(err, /usage|positive number/);
    }
    // --help: the options with the defaults (1800 s)
    let help = '';
    assert.equal(await runSelftestCli(['--help'], { baseDir: m.baseDir, now: gw.now, out: (t) => { help += t; }, err: () => {}, ask: async () => 'yes' }), 0);
    assert.match(help, /--timeout <seconds> {6}the time limit of the whole run \(default 1800; the merge queue may build the merge group/);
    assert.match(help, /The agent's PR is opened by riftseal-agent request, run as a child process with the agent directory only/);
    assert.doesNotMatch(help, /RIFTSEAL_SELFTEST_GITHUB_TOKEN/);
    let err = '';
    const code = await runSelftestCli(['--env', 'missing.env', '--agent-dir', m.agentHome, '--authenticator', 'none.json', '--yes'], { baseDir: m.baseDir, now: gw.now, out: () => {}, err: (t) => { err += t; }, ask: async () => 'yes' });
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
    const envText = readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8');
    for (const k of ['PORT', 'AGENT_PORT', 'TLS_CERT', 'TLS_KEY', 'ISSUER', 'CLIENT_CERT', 'CLIENT_KEY', 'MANDATE']) assert.match(envText, new RegExp(`^RIFTSEAL_RUNTIME_APPROVER_${k}=`, 'm'), k);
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
    assertPassed(result);
    assert.match(dLine(result.out), new RegExp(`; approvals: the approver service ${origin.replace(/\./g, '\\.')}$`));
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

/**
 * live-pr-app-1 / agent-auth-3: the live shape: the executor PR App, the approver service, serve; the agent's PR by riftseal-agent
 * request as a child process. `prApp: false` provisions without the PR App; `after(gw, m)` runs once the provisioning is done;
 * `runs` self-tests in one session; `refuse` is the mock's faults.refuse; `onOut(gw, m, text)` sees the self-test's output as it grows.
 */
async function prAppThroughApprover({ refuse = null, prApp = true, after = null, runs = 1, interrupt = null, now = null, visiblePaths = null, onOut: watch = null, timeoutS = 30 } = {}) {
  const gw = await githubWorld();
  if (prApp) addPrApp(gw);
  const port = await freeTcpPort();
  const RP = 'approve.riftseal.invalid';
  const origin = `https://${RP}:${port}`;
  const m = await machine(gw, { webhook: false, approval: { origin, rpId: RP } });
  // path-scope-1: the mandate's path scope (default: the whole tree `/` of the test machine)
  if (visiblePaths) m.env.RIFTSEAL_VISIBLE_PATHS = visiblePaths;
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
    await after?.(gw, m);
    const results = []; let approverErr = ''; let calls = []; let inventory = null;
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], envFile(m), async (svc) => withApprover(gw, m, async (log) => {
      const from = gw.mock.log.length;
      for (let i = 0; i < runs; i += 1) {
        const t0 = Date.now();
        // live-8b: `interrupt` { signal, when (out) => bool }: the signal sent once when the output says so; the exit code recorded
        const signals = interrupt ? new EventEmitter() : null; let exited = null; let sent = false;
        const onOut = interrupt?.when ? (text) => { if (!sent && interrupt.when(text)) { sent = true; signals.emit(interrupt.signal); } } : watch ? (text) => watch(gw, m, text) : null;
        // live-8d: `interrupt.onMock(gw, entry)` → milliseconds to hold that GitHub answer; the signal goes 100 ms after the first hold
        if (interrupt?.onMock) {
          gw.mock.faults = { ...(gw.mock.faults ?? {}), delay: (e) => {
            const hold = sent ? 0 : interrupt.onMock(gw, e);
            if (hold) { sent = true; setTimeout(() => signals.emit(interrupt.signal), 100); }
            return hold;
          } };
        }
        // live-9: `now(gw)` → the self-test's clock (the Permit's activation window is read on it)
        const r = await selftest(gw, m, statePath, ['--yes', '--timeout', String(timeoutS), '--poll', '0.05'], { signals, onOut, exit: (c) => { exited = c; }, ...(now ? { now: () => now(gw) } : {}) });
        results.push({ ...r, ms: Date.now() - t0, exited, openPrs: [...gw.mock.repo.pulls.values()].filter((p) => p.state === 'open').map((p) => p.number) });
      }
      calls = gw.mock.log.slice(from);
      inventory = { state: svc.integ.inventory.current(), writers: svc.integ.inventory.writers, list: svc.integ.inventory.writerList };
      approverErr = log.err;
    }), { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    assert.equal(serve.code, 0, serve.err);
    // the claims of the first run's receipt, read before the machine is cleaned up
    const sha = /receipt sha256 ([0-9a-f]{64})/.exec(results[0].out)?.[1];
    const dir = sha && readdirSync(join(m.runtimeDir, 'receipts')).find((n) => n.endsWith(sha));
    const claims = dir ? decode(decode(new Uint8Array(readFileSync(join(m.runtimeDir, 'receipts', dir, 'receipt.cose'))))[2]).get('claims') : null;
    // schema-4: the runtime's own verifier output of each receipt (its bundle: the pin and the owner key chain of the runtime directory)
    const receiptDirs = existsSync(join(m.runtimeDir, 'receipts')) ? readdirSync(join(m.runtimeDir, 'receipts')).sort() : [];
    const verifierOutputs = receiptDirs.map((n) => JSON.parse(readFileSync(join(m.runtimeDir, 'receipts', n, 'verifier-output.json'), 'utf8')));
    return { result: results[0], results, serve, approverErr, origin, calls, inventory, gw, claims, verifierOutputs };
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await gw.close();
  }
}

test('agent-auth-2a / agent-auth-3 selftest with the executor PR App: two runs; every agent-side and self-test call carries a PR App installation token (no account token is registered or read); the inventory stays clean with no writer, the second run is not suspended, the receipt carries INVENTORY_CLEAN', async () => {
  const { results, calls, inventory, gw, claims } = await prAppThroughApprover({ runs: 2 });
  for (const r of results) {
    assertPassed(r);
    assert.doesNotMatch(r.out, /writes_suspended/);
  }
  const prs = calls.filter((c) => c.method === 'POST' && c.path === '/repos/o/r/pulls');
  assert.equal(prs.length, 4, 'two PRs (the agent\'s) and two replay PRs (the self-test\'s)');
  assert.deepEqual([...new Set(prs.map((c) => c.installationId))], [990111]);
  assert.equal(calls.filter((c) => c.auth === 'user').length, 0, 'no call with an account token');
  // the two reads on the private repo by the PR App's installation, answered 200
  assert.notEqual(gw.mock.repo.public, true);
  for (const re of [/^\/repos\/o\/r\/commits\/[0-9a-f]{40}\/check-runs$/, /^\/repos\/o\/r\/commits\/[0-9a-f]{40}\/status$/]) {
    const reads = calls.filter((c) => c.method === 'GET' && re.test(c.path) && c.installationId === 990111);
    assert.ok(reads.length > 0, String(re));
    assert.deepEqual([...new Set(reads.map((c) => c.status))], [200], String(re));
  }
  assert.deepEqual(inventory, { state: 'clean', writers: 0, list: [] });
  assert.ok(claims.includes('INVENTORY_CLEAN'), claims.join(', '));
});

test('agent-auth-2a selftest: a credential that is refused a read (the PR App without checks: read, HTTP 403) is a FAIL with the status and the endpoint at once, not a wait until the timeout (fail-closed)', async () => {
  // after the provisioning (whose preflight measured the five permissions) the owner takes checks: read away from the installation
  const after = (gw) => { const inst = gw.mock.installations.get(990111); inst.permissions = Object.fromEntries(Object.entries(inst.permissions).filter(([k]) => k !== 'checks')); };
  const { result } = await prAppThroughApprover({ after });
  assert.notEqual(result.code, 0, result.out);
  assert.match(result.out, /^FAIL .*GET \/repos\/o\/r\/commits\/[0-9a-f]{40}\/check-runs answered HTTP 403.*: the agent's credential cannot read it, so waiting would only time out/m);
  assert.doesNotMatch(result.out, /timed? ?out after|timeout reached/i);
  assert.ok(result.ms < 25000, `${result.ms} ms: not the 30 s deadline`);
});

test('agent-auth-3 selftest without the executor PR App: the (a) line FAILs by name, there is no account-token fallback, nothing is pushed', async () => {
  const { result, calls } = await prAppThroughApprover({ prApp: false });
  assert.equal(result.code, 1);
  assert.match(result.out, /^FAIL \(a\) the agent's PR \(riftseal-agent request\): no executor PR App is configured \(RIFTSEAL_GITHUB_PR_APP_ID, RIFTSEAL_GITHUB_PR_INSTALLATION_ID\): the agent gets its GitHub token only from the executor PR App, and there is no account-token fallback$/m);
  assert.match(result.out, /^cleanup: nothing to clean up$/m);
  assert.equal(calls.filter((c) => c.method === 'POST' && c.path.startsWith('/repos/o/r/')).length, 0);
});

test('live-pr-app-1 selftest in the live shape (the executor PR App as the agent, the approvals through the approver service): every step PASS; the package is the one the direct path seals', async () => {
  const { result, origin } = await prAppThroughApprover();
  assertPassed(result);
  assert.match(result.out, /^PASS \(a\) .*agent identity: the PR's author riftseal-pr-test\[bot\], with a token of the App installation 990111 \(riftseal-pr-test\) issued to the workload by the executor, expiring \S+$/m);
  assert.match(dLine(result.out), new RegExp(`; approvals: the approver service ${origin.replace(/\./g, '\\.')}$`));
});

test('live-pr-app-1 E_NO_TRANSLATOR is named: when the issuer\'s own read of the canary tree through the check App fails, the Permit refusal says which read and its HTTP status (it said only "no renderable canonical material"), and the issuer log has the same line', async () => {
  // the check App's tree read is refused; the agent's own read in (a) (the PR App installation) is not
  const refuse = (gw, e) => (e.method === 'GET' && /\/git\/trees\/[0-9a-f]{40}$/.test(e.path) && e.installationId === gw.apps.check.installationId ? 404 : null);
  const { result, serve } = await prAppThroughApprover({ refuse });
  assert.notEqual(result.code, 0);
  // agent-auth-3: the Permit request is the agent's (the child process): its refusal ends the (a) line, with the same hint
  assert.match(result.out, /^FAIL \(a\) .*riftseal-agent request exited 1: request: the Permit request refused: HTTP 422 E_NO_TRANSLATOR field_path package: the binding has no renderable canonical material \(MIP-XLT-10\): the issuer's read of the tree [0-9a-f]{40} through the check App failed: the tree cannot be read completely \(HTTP 404\)/m);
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
      const child = trackChild(spawn(process.execPath, [...nodeArgs, bin, 'serve', '--env', join('runtime', ENV_FILE)], { cwd: m.baseDir, env: { PATH: process.env.PATH } }));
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

/** deploy-gate-2: the (f) step's world: an environment with the check App's rule, the PR App with Actions write (each optional). */
const deployWorld = ({ environment = true, actionsWrite = true, bypass = false } = {}) => (gw) => {
  if (environment) gw.mock.addEnvironment({ name: 'production', ruleAppId: gw.apps.check.appId, canAdminsBypass: bypass });
  if (actionsWrite) { const inst = gw.mock.installations.get(990111); inst.permissions = { ...inst.permissions, actions: 'write' }; }
};

test('MIP-CONF-947 deploy-gate-2 selftest (f): the deployment gate against the mock in the live shape: the workflow dispatched with the PR App, the deployment_protection_rule event, the pending deployment and the Permit by riftseal-agent deploy (a child process, the approvals through the approver service), the callback approved, the receipt bundle verified (proves decision, enforcement observe) and deploy.json on the receipt ref', async () => {
  const { result, gw } = await prAppThroughApprover({ after: deployWorld(), timeoutS: 60 });
  assertPassed(result);
  const f = /^PASS \(f\) the deployment gate \(riftseal-agent deploy\): (.*)$/m.exec(result.out)?.[1];
  assert.ok(f, result.out);
  assert.match(f, /^environment production \(the check App's rule \d+, administrators' bypass disabled\), riftseal-deploy\.yml dispatched on [0-9a-f]{40}, run (\d+); Permit jti [0-9a-f]{32} \(display_digest [0-9a-f]{64}\) by riftseal-agent deploy, the callback approved \(run status in_progress\); receipt bundle https:\/\/github\.com\/\S+\/receipts\/[0-9a-f]{32}\/bundle\.cbor: verifier exit 0, proves decision, enforcement observe; receipts\/[0-9a-f]{32}\/deploy\.json callback_status 204$/);
  const runId = Number(/run (\d+);/.exec(f)[1]);
  assert.deepEqual(gw.mock.dispatched, [runId]);
  assert.deepEqual(gw.mock.repo.runs.get(runId).rules.get('production').posts.map((p) => p.state ?? null), [null, 'approved', null]);
  assert.match(result.out, /^SUMMARY\n(?:.*\n)*(?:PASS|FAIL) \(e\) replay of the same Permit refused\nPASS \(f\) the deployment gate \(riftseal-agent deploy\)\n/m);
});

test('deploy-gate-2 selftest (f): no environment with the check App\'s rule is a SKIP said by name (the run PASSes without it); the PR App without Actions write is a SKIP naming the permission; the administrators\' bypass enabled is a FAIL (MIP-GIT-36)', async () => {
  const none = await prAppThroughApprover({});
  assertPassed(none.result);
  assert.match(none.result.out, /^SKIP \(f\) the deployment gate \(riftseal-agent deploy\): the work repository o\/r has no environment: the deployment gate is not set up \(docs\/operations\.md, "The deployment gate"\), nothing to run$/m);
  assert.match(none.result.out, /^SKIP \(f\) the deployment gate \(riftseal-agent deploy\)$/m);
  const noWrite = await prAppThroughApprover({ after: deployWorld({ actionsWrite: false }) });
  assertPassed(noWrite.result);
  assert.match(noWrite.result.out, /^SKIP \(f\) the deployment gate \(riftseal-agent deploy\): the environment production has the check App's rule, but the executor PR App carries no Actions: write, so the self-test cannot dispatch riftseal-deploy\.yml \(the gate itself needs no such permission\)$/m);
  assert.equal(noWrite.gw.mock.dispatched, undefined);
  const bypass = await prAppThroughApprover({ after: deployWorld({ bypass: true }) });
  assert.equal(bypass.result.code, 1);
  assert.match(bypass.result.out, /^FAIL \(f\) the deployment gate \(riftseal-agent deploy\): the environment production lets administrators bypass its protection rules \(can_admins_bypass true\): the deployment gate requires the bypass disabled \(MIP-GIT-36\)$/m);
  assert.match(bypass.result.out, /^selftest: FAIL$/m);
});
