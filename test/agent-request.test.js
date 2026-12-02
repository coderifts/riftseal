// Covers: MIP-CONF-866 (agent-auth-3, D6 b, MIP 1.2as U-195): `riftseal-agent request` (src/agent/request.js) as a child process
// with the agent directory only, and the executor surface of the hosted runtime (src/issuer/github/executor-api.js) against the P3
// mock: the PR of a directory's tree (nested paths and an executable file included) opened with the PR App token the executor issued
// to the enrolled workload, narrowed to the work repo, with the four trailers; no enqueue, no merge; nothing of the token in the
// agent directory, in an output or in a log. Negative: a workload that is not in the mandate's scope.workloads, and a deployment
// without the PR App, are refused by name (E_EXECUTOR_REFUSED), logged and audited, and no token is issued.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createPrivateKey } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer as tcpServer } from 'node:net';
import { freePort } from './free-port.js';
import { githubWorld, addPrApp } from './p3/github-world.js';
import { machine, provision, enroll, envFile, runner } from './p5/provisioned.js';
import { ENV_FILE, WEBHOOK_TLS, CA_KEY } from '../src/provision/steps.js';
import { runApproverCli } from '../src/approver/service-cli.js';
import { approverConfig } from '../src/approver/config.js';
import { approverPageClient } from '../src/approver/client.js';
import { loadSoftwareAuthenticator, softwareAssertion } from '../src/provision/software-authenticator.js';
import { enrollInvitation, enrollRequest, checkEnrollRequest } from '../src/provision/agent.js';
import { clientCertificate, materialOf } from '../src/provision/material.js';
import { permitTrailers, parseTrailers } from '../src/executor/github-hook/trailers.js';
import { issuerClient } from '../src/executor/client.js';
import { E_EXECUTOR_REFUSED } from '../src/issuer/github/executor-api.js';
import { boundedAfter, trackChild, stepWithin } from './bounded-after.js';
import { CLOSE_GRACE_MS } from '../src/server-close.js';

const RUNTIME_MODULE = new URL('../src/issuer/github/runtime.js', import.meta.url).pathname;
const AGENT_BIN = new URL('../bin/riftseal-agent.js', import.meta.url).pathname;
// m23-ports: the approval origin's port, from the common helper; free on 127.0.0.1 and ::1, where the approver service listens
const freeTcpPort = () => freePort({ ipv6: true });
const RP = 'approve.riftseal.invalid';
const M = (e) => new Map(e);

/** The child process `riftseal-agent request`, the test playing the approvers' browser for the request it names. */
function agentRequest(gw, m, { agentDir = m.agentHome, tree, statePath, approve = true }) {
  const env = { PATH: process.env.PATH }; // agent-auth-3: no seam: the mock's API is in agent.json, written by the provisioning
  const child = trackChild(spawn(process.execPath, [AGENT_BIN, 'request', '--agent-dir', agentDir, '--tree', tree, '--message', 'agent-auth-3 request\n\nthe body of the message'], { cwd: agentDir, env }));
  let out = ''; let err = ''; let approving = null;
  const cfg = approverConfig(envFile(m));
  const ca = readFileSync(join(m.baseDir, cfg.tlsCert));
  const creds = loadSoftwareAuthenticator(statePath);
  child.stdout.on('data', (c) => {
    out += c;
    const id = /^approval request ([A-Za-z0-9_-]{16}): /m.exec(out)?.[1];
    if (id && approve && !approving) {
      const page = approverPageClient({ port: cfg.port, rpId: cfg.rpId, origin: cfg.origin, ca });
      approving = (async () => { for (const who of ['approver1', 'approver2']) { const o = await page.options(id); await page.assertion(id, softwareAssertion(creds[who], o.json.publicKey, { origin: cfg.origin, rpId: cfg.rpId })); } })();
    }
  });
  child.stderr.on('data', (c) => { err += c; });
  return new Promise((r) => child.on('close', async (code) => { await approving; r({ code, out, err }); }));
}

/** ci-flake-3: the bounds of the closing chain (the src stops' CLOSE_GRACE_MS per step, and a margin for a loaded runner). */
const APPROVER_START_MS = 30000;
const APPROVER_STOP_MS = 2 * CLOSE_GRACE_MS + 5000;
const SERVE_STOP_MS = 4 * CLOSE_GRACE_MS + 10000;
const WORLD_CLOSE_MS = 2 * CLOSE_GRACE_MS + 5000;

/** A provisioned deployment (PR App optional), serve and the approver service around `fn`. */
async function deployment({ prApp = true }, fn) {
  const gw = await githubWorld();
  if (prApp) addPrApp(gw);
  const port = await freeTcpPort();
  const m = await machine(gw, { webhook: false, approval: { origin: `https://${RP}:${port}`, rpId: RP } });
  const stateDir = mkdtempSync(join(tmpdir(), 'rs-authenticator-'));
  const statePath = join(stateDir, 'software-authenticator.json');
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    const approved = await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome]);
    assert.equal(approved.code, 0, approved.err);
    assert.match(approved.out, /^agent configuration: .*agent\.json \(issuer 127\.0\.0\.1:\d+, o\/r refs\/heads\/main, GitHub API https:\/\/127\.0\.0\.1:\d+\/?\); it goes back to the agent with the certificate$/m);
    assert.equal((await provision(gw, m, ['credentials', '--software-authenticator', '--state', statePath])).code, 0);
    assert.equal((await provision(gw, m, ['run'], { answers: { 'Type "yes"': 'yes' } })).code, 0);
    let approverErr = ''; let result;
    // ci-flake-3: the closing chain of every test of this file (the approver stop, the serve stop, the world close) is bounded here,
    // each step by name (test/bounded-after.js stepWithin); the approver's and the serve's own stops are bounded in src as well
    let sessionEnded; const ended = new Promise((r) => { sessionEnded = r; });
    const serving = runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], envFile(m), async (svc) => {
      let release; const stop = new Promise((r) => { release = r; });
      let listening; const up = new Promise((r) => { listening = r; });
      const service = runApproverCli(['serve', '--env', join('runtime', ENV_FILE)], { env: {}, baseDir: m.baseDir, now: gw.now, out: () => {}, err: (t) => { approverErr += t; }, stop, onListening: listening });
      await stepWithin('the approver service start', up, APPROVER_START_MS);
      try { result = await fn({ gw, m, statePath, svc }); } finally {
        release();
        try { await stepWithin('the approver service stop', service, APPROVER_STOP_MS); } finally { sessionEnded(); }
      }
    }, { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    // the serve stop: from the end of the session to the runner's return (the hosted service's close, src/server-close.js)
    const serve = await Promise.race([serving, ended.then(() => stepWithin('the serve stop', serving, SERVE_STOP_MS))]);
    assert.equal(serve.code, 0, serve.err);
    return { ...result, serve, approverErr, gw };
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await stepWithin('the GitHub world close', gw.close(), WORLD_CLOSE_MS);
  }
}

/** The work repo's tree in a directory, with a nested file and an executable one added. */
function treeDir(gw) {
  const dir = mkdtempSync(join(tmpdir(), 'rs-agent-tree-'));
  const head = gw.mock.repo.commits.get(gw.mock.ref('refs/heads/main'));
  for (const e of gw.mock.repo.trees.get(head.tree)) writeFileSync(join(dir, e.path), e.content);
  mkdirSync(join(dir, 'docs', 'deep'), { recursive: true });
  writeFileSync(join(dir, 'docs', 'deep', 'note.md'), 'a nested file\n');
  writeFileSync(join(dir, 'run.sh'), '#!/bin/sh\necho riftseal\n');
  chmodSync(join(dir, 'run.sh'), 0o755);
  mkdirSync(join(dir, '.git')); writeFileSync(join(dir, '.git', 'HEAD'), 'ref: refs/heads/main\n'); // not part of the tree
  return dir;
}

/** The repositories each token was narrowed to, read while the mock still holds the token (a revoked one is gone). */
const r0repos = (gw, tokens) => Object.fromEntries(tokens.map((t) => [t, gw.mock.tokenRepos?.get(t) ?? null]));
const tokensIn = (gw, text) => (gw.mock.tokensIssued ?? []).filter((t) => text.includes(t));

test('MIP-CONF-866 riftseal-agent request: the PR of the directory\'s tree with the PR App token the executor issued to the workload (narrowed to the work repo), the four trailers, the Permit on the chain; no enqueue, no merge; the token nowhere in the agent directory, an output or a log', async () => {
  const r = await deployment({}, async ({ gw, m, statePath, svc }) => {
    const base = gw.mock.repo.trees.get(gw.mock.repo.commits.get(gw.mock.ref('refs/heads/main')).tree).map((e) => e.path);
    const tree = treeDir(gw);
    const before = readdirSync(m.agentHome).sort();
    const from = gw.mock.log.length;
    const tokensFrom = (gw.mock.tokensIssued ?? []).length;
    try {
      const res = await agentRequest(gw, m, { tree, statePath });
      const tokens = gw.mock.tokensIssued.slice(tokensFrom);
      return { res, base, calls: gw.mock.log.slice(from), tokens, tokenRepos: r0repos(gw, tokens), before, after: readdirSync(m.agentHome).sort(), audit: svc.integ.iss.audit.filter((a) => a.kind.startsWith('executor_')), agentFiles: readdirSync(m.agentHome).map((f) => readFileSync(join(m.agentHome, f), 'utf8')).join('\n') };
    } finally { rmSync(tree, { recursive: true, force: true }); }
  });
  const { res, calls, gw } = r;
  assert.equal(res.code, 0, res.err);
  // the output: the deployment, the token (no value), the tree, the approval request, the Permit, the window, the chain, the PR
  assert.match(res.out, /^deployment: o\/r refs\/heads\/main \(repository \d+\), workload spiffe:\/\/\S+, issuer 127\.0\.0\.1:\d+$/m);
  assert.match(res.out, /^github: an installation token of the executor PR App \(installation 990111, o\/r only\), expires \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ; held in this process only$/m);
  assert.match(res.out, new RegExp(`^tree: [0-9a-f]{40} on [0-9a-f]{40} \\(${r.base.length + 2} files, tree_sha256 [0-9a-f]{64}\\)$`, 'm'));
  assert.match(res.out, /^permit: jti [0-9a-f]{32}, display_digest [0-9a-f]{64}, 2 approval\(s\)$/m);
  assert.match(res.out, /^activation window ends: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \(the Permit's not_after; the issuer's leeway 30 s, Permit TTL 300 s\)$/m);
  const pr = /^pr: (https:\/\/github\.example\/o\/r\/pull\/(\d+)) \(#\d+, branch (riftseal-agent-\S+), head ([0-9a-f]{40})\)$/m.exec(res.out);
  assert.ok(pr, res.out);
  // the PR: by the PR App's bot, open, not merged, not enqueued; its head commit carries the four trailers and the message
  const p = gw.mock.repo.pulls.get(Number(pr[2]));
  assert.deepEqual([p.user.login, p.state, p.merged, p.title], ['riftseal-pr-test[bot]', 'open', false, 'agent-auth-3 request']);
  assert.equal(calls.filter((c) => c.path === '/graphql').length, 0, 'no enqueuePullRequest');
  const commit = gw.mock.repo.commits.get(pr[4]);
  assert.ok(permitTrailers(commit.message).ok, commit.message);
  assert.deepEqual([...parseTrailers(commit.message).keys()], ['CodeRifts-Permit', 'CodeRifts-Package', 'CodeRifts-Permit-Digest', 'Permit-Proof']);
  assert.match(commit.message, /^agent-auth-3 request\n\nthe body of the message\n\n/);
  // the tree: the directory's files (the nested and the executable one), not .git
  const files = gw.mock.repo.trees.get(commit.tree).map((e) => `${e.mode} ${e.path}`).sort();
  assert.deepEqual(files, [...r.base.map((f) => `100644 ${f}`), '100644 docs/deep/note.md', '100755 run.sh'].sort());
  // every GitHub write of the agent is the PR App installation's, with a token narrowed to the work repo
  const writes = calls.filter((c) => c.method === 'POST' && c.path.startsWith('/repos/o/r/'));
  assert.ok(writes.length >= 4, 'blobs, tree, commit, ref, PR');
  assert.deepEqual([...new Set(writes.map((c) => c.installationId))], [990111]);
  const narrowed = calls.filter((c) => c.method === 'POST' && c.path === '/app/installations/990111/access_tokens');
  assert.ok(narrowed.length >= 1);
  // the PR App tokens issued during the request (the provisioning's own permission measurement took an unnarrowed one before)
  const agentTokens = r.tokens.filter((t) => gw.mock.tokenInstallation.get(t) === 990111);
  assert.ok(agentTokens.length >= 1);
  assert.ok(agentTokens.every((t) => JSON.stringify(r.tokenRepos[t]) === '["o/r"]'), 'each PR App token reaches o/r only');
  // agent-auth-3: every token of the run revoked at its end (DELETE /installation/token): gone from the mock, the output says so
  assert.deepEqual(agentTokens.filter((t) => !(gw.mock.tokensRevoked ?? []).includes(t) || gw.mock.tokens.has(t)), []);
  assert.match(res.out, new RegExp(`^github: PR App token revoked \\(${agentTokens.length} installation token\\(s\\), DELETE /installation/token, 204\\)$`, 'm'));
  // the executor's log line and audit record per token, never the token; nothing of it in the agent directory
  assert.match(r.serve.err, /^runtime: executor: PR App token issued to spiffe:\/\/\S+: installation 990111, repository o\/r, expires \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/m);
  assert.ok(r.audit.some((a) => a.kind === 'executor_pr_token' && a.installation_id === 990111 && a.repository === 'o/r'), JSON.stringify(r.audit));
  assert.deepEqual(r.after, r.before, 'no file added to the agent directory');
  assert.deepEqual(tokensIn(gw, `${res.out}${res.err}${r.serve.out}${r.serve.err}${r.approverErr}${r.agentFiles}${JSON.stringify(r.audit)}`), [], 'no issued token in an output, a log, the audit or the agent directory');
});

test('MIP-CONF-866 E_EXECUTOR_REFUSED: a workload that is not in the mandate\'s scope.workloads is refused by name on every executor route, logged and audited, and gets no token; the request command exits 1 with the refusal', async () => {
  const r = await deployment({}, async ({ gw, m, statePath, svc }) => {
    // an agent of the deployment CA that this mandate does not list (issued here, after the mandate was signed)
    const other = mkdtempSync(join(tmpdir(), 'rs-agent-other-'));
    const spiffe = 'spiffe://riftseal.test/agent/not-enrolled';
    const inv = enrollInvitation({ spiffeId: spiffe, now: gw.now() });
    const e = enrollRequest({ invitation: inv.invitation });
    const point = checkEnrollRequest(e.request, e.code, { invitationKeyPem: inv.privateKeyPem, spiffeId: spiffe }).point;
    writeFileSync(join(other, 'agent.key.pem'), e.privateKeyPem, { mode: 0o600 });
    writeFileSync(join(other, 'agent.cert.pem'), clientCertificate(materialOf(createPrivateKey(readFileSync(join(m.baseDir, CA_KEY)))), point, spiffe, gw.now()));
    for (const f of ['issuer-ca.pem', 'agent.json']) writeFileSync(join(other, f), readFileSync(join(m.agentHome, f)));
    const tokensBefore = (gw.mock.tokensIssued ?? []).length;
    const issued = () => gw.mock.tokensIssued.slice(tokensBefore).filter((t) => gw.mock.tokenInstallation.get(t) === 990111).length;
    const [host, port] = JSON.parse(readFileSync(join(other, 'agent.json'), 'utf8')).issuer.split(':');
    const c = issuerClient({ host, port: Number(port), tls: { key: readFileSync(join(other, 'agent.key.pem')), cert: readFileSync(join(other, 'agent.cert.pem')), ca: readFileSync(join(other, 'issuer-ca.pem')) } });
    const direct = [];
    for (const path of ['/v1/executor/deployment', '/v1/executor/pr-token', '/v1/executor/prepare']) direct.push(await c.call('POST', path, M([['mip_version', 'riftseal-mip/1.0']])));
    const tree = treeDir(gw);
    try {
      const res = await agentRequest(gw, m, { agentDir: other, tree, statePath, approve: false });
      return { direct, res, spiffe, issued: issued(), audit: svc.integ.iss.audit.filter((a) => a.kind === 'executor_refused') };
    } finally { rmSync(tree, { recursive: true, force: true }); rmSync(other, { recursive: true, force: true }); }
  });
  for (const d of r.direct) {
    assert.equal(d.status, 403);
    assert.deepEqual([d.body.get('code'), d.body.get('hint')], [E_EXECUTOR_REFUSED, `the workload ${r.spiffe} is not in the mandate's scope.workloads (MIP-DEF-21): enroll it and sign the mandate again`]);
  }
  assert.equal(r.res.code, 1);
  assert.match(r.res.err, new RegExp(`^request: the deployment refused: HTTP 403 E_EXECUTOR_REFUSED: the workload ${r.spiffe.replace(/[/.]/g, '\\$&')} is not in the mandate's scope\\.workloads \\(MIP-DEF-21\\)`, 'm'));
  assert.equal(r.issued, 0, 'no PR App token issued');
  assert.match(r.serve.err, new RegExp(`^runtime: executor: /v1/executor/pr-token refused to ${r.spiffe.replace(/[/.]/g, '\\$&')}: the workload`, 'm'));
  assert.ok(r.audit.length >= 4 && r.audit.every((a) => a.workload === r.spiffe));
});

test('MIP-CONF-866 E_EXECUTOR_REFUSED: without the executor PR App the token route refuses the enrolled workload by name (there is no other GitHub credential); the request command exits 1 before any GitHub call', async () => {
  const r = await deployment({ prApp: false }, async ({ gw, m, statePath }) => {
    const tree = treeDir(gw);
    const from = gw.mock.log.length;
    try { return { res: await agentRequest(gw, m, { tree, statePath, approve: false }), calls: gw.mock.log.slice(from) }; } finally { rmSync(tree, { recursive: true, force: true }); }
  });
  assert.equal(r.res.code, 1);
  assert.match(r.res.err, /^request: the PR token refused: HTTP 403 E_EXECUTOR_REFUSED: no executor PR App is configured at the deployment \(RIFTSEAL_GITHUB_PR_APP_ID, RIFTSEAL_GITHUB_PR_INSTALLATION_ID\): the agent has no other GitHub credential$/m);
  assert.match(r.serve.err, /^runtime: executor: \/v1\/executor\/pr-token refused to spiffe:\/\/\S+: no executor PR App is configured/m);
  assert.equal(r.calls.filter((c) => c.path.startsWith('/repos/o/r/')).length, 0, 'no GitHub call of the agent');
});

test('agent-auth-3 riftseal-agent request: usage and an agent directory without agent.json exit 2 with the fix named', async () => {
  const { runAgentCli } = await import('../src/provision/agent-cli.js');
  for (const args of [['request'], ['request', '--agent-dir', 'x'], ['request', '--tree', 'y'], ['request', '--agent-dir', 'x', '--tree', 'y', '--bogus', 'z']]) {
    let err = '';
    assert.equal(await runAgentCli(args, { baseDir: tmpdir(), out: () => {}, err: (t) => { err += t; } }), 2, args.join(' '));
    assert.match(err, /^usage: riftseal-agent\.js enroll .* \| request --agent-dir <dir> --tree <dir>/);
  }
  const dir = mkdtempSync(join(tmpdir(), 'rs-agent-empty-'));
  try {
    let err = '';
    assert.equal(await runAgentCli(['request', '--agent-dir', dir, '--tree', dir], { baseDir: tmpdir(), out: () => {}, err: (t) => { err += t; } }), 2);
    assert.match(err, /^request: .*agent\.key\.pem cannot be read/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('agent-auth-3 riftseal-agent request revokes its tokens on a failure too (the PR is refused: exit 1, the tokens revoked), and a revocation that fails is said in the output without changing the exit code', async () => {
  const r = await deployment({}, async ({ gw, m, statePath }) => {
    const out = {};
    // the PR creation refused: the run fails after it got its token
    gw.mock.faults = { refuse: (e) => (e.method === 'POST' && e.path === '/repos/o/r/pulls' ? 422 : null) };
    let from = (gw.mock.tokensIssued ?? []).length;
    let tree = treeDir(gw);
    try { out.failed = await agentRequest(gw, m, { tree, statePath }); } finally { rmSync(tree, { recursive: true, force: true }); }
    out.failedTokens = gw.mock.tokensIssued.slice(from).filter((t) => gw.mock.tokenInstallation?.get(t) === 990111);
    // the revocation itself refused (HTTP 500): the PR is open, exit 0, the output names the token's installation and expiry
    gw.mock.faults = { refuse: (e) => (e.method === 'DELETE' && e.path === '/installation/token' ? 500 : null) };
    from = gw.mock.tokensIssued.length;
    tree = treeDir(gw);
    try { out.unrevoked = await agentRequest(gw, m, { tree, statePath }); } finally { rmSync(tree, { recursive: true, force: true }); gw.mock.faults = {}; }
    out.unrevokedTokens = gw.mock.tokensIssued.slice(from).filter((t) => gw.mock.tokenInstallation?.get(t) === 990111);
    return out;
  });
  const { gw } = r;
  assert.equal(r.failed.code, 1);
  assert.match(r.failed.err, /^request: pull request: HTTP 422/m);
  assert.ok(r.failedTokens.length >= 1);
  assert.deepEqual(r.failedTokens.filter((t) => !gw.mock.tokensRevoked.includes(t)), [], 'revoked on the failure branch');
  assert.match(r.failed.out, /^github: PR App token revoked \(\d+ installation token\(s\), DELETE \/installation\/token, 204\)$/m);
  assert.equal(r.unrevoked.code, 0, r.unrevoked.err);
  assert.match(r.unrevoked.out, /^pr: /m);
  assert.match(r.unrevoked.out, /^github: PR App token not revoked: a token of installation 990111 \(DELETE \/installation\/token answered HTTP 500\); it stays valid until \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/m);
  assert.doesNotMatch(r.unrevoked.out, /PR App token revoked/);
  assert.ok(r.unrevokedTokens.length >= 1);
});

test('MIP-CONF-866 /v1/executor/prepare signs the activation evidence only for the binding\'s own parent and tree: a forged parent or a forged tree is refused by name (E_EXECUTOR_REFUSED, the two fields and the tree_sha256), nothing published; the true pair is accepted', async () => {
  const { findPermit } = await import('../src/executor/github-hook/permit-chain.js');
  const { SCOPE } = await import('./p3/github-world.js');
  const r = await deployment({}, async ({ gw, m, statePath }) => {
    const tree = treeDir(gw);
    let res;
    try { res = await agentRequest(gw, m, { tree, statePath }); } finally { rmSync(tree, { recursive: true, force: true }); }
    assert.equal(res.code, 0, res.err);
    const head = /^pr: \S+ \(#\d+, branch \S+, head ([0-9a-f]{40})\)$/m.exec(res.out)[1];
    const commit = gw.mock.repo.commits.get(head);
    const t = permitTrailers(commit.message);
    const found = await findPermit(gw.gh.check, SCOPE.chain, t.permitDigest);
    const [host, port] = JSON.parse(readFileSync(join(m.agentHome, 'agent.json'), 'utf8')).issuer.split(':');
    const c = issuerClient({ host, port: Number(port), tls: { key: readFileSync(join(m.agentHome, 'agent.key.pem')), cert: readFileSync(join(m.agentHome, 'agent.cert.pem')), ca: readFileSync(join(m.agentHome, 'issuer-ca.pem')) } });
    const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
    const parent = commit.parents[0];
    const baseTree = gw.mock.repo.commits.get(parent).tree; // a real tree of the repo, not the binding's
    const prepare = (p, tr) => c.call('POST', '/v1/executor/prepare', M([['mip_version', 'riftseal-mip/1.0'], ['permit', found.permitBytes], ['package', found.packagePayload], ['parent_oid', raw(p)], ['tree_oid', raw(tr)]]));
    const chainBefore = gw.mock.repos.get('o/r-permits').refs.get('refs/heads/coderifts/permits');
    const out = { forgedTree: await prepare(parent, baseTree), forgedParent: await prepare(head, commit.tree), truePair: await prepare(parent, commit.tree), parent, head, tree: commit.tree, baseTree };
    out.chainSame = gw.mock.repos.get('o/r-permits').refs.get('refs/heads/coderifts/permits') === chainBefore;
    return out;
  });
  for (const [k, p, tr] of [['forgedTree', r.parent, r.baseTree], ['forgedParent', r.head, r.tree]]) {
    const x = r[k];
    assert.equal(x.status, 403, k);
    assert.equal(x.body.get('code'), E_EXECUTOR_REFUSED);
    assert.match(x.body.get('hint'), new RegExp(`^parent_oid ${p} and tree_oid ${tr} \\(tree_sha256 [0-9a-f]{64}\\) are not the Permit's binding \\(its action_digest over repository_id, ref, parent_oid and tree_sha256, MIP-GIT-9\\): the activation evidence is signed only for the binding's own parent and tree$`), k);
  }
  assert.equal(r.truePair.status, 200);
  assert.ok(r.truePair.body.get('proof') instanceof Uint8Array);
  assert.ok(r.chainSame, 'the chain did not grow: the Permit was already there, nothing new was published');
  // live-8c: the agent's run publishes (prepare_published); the two forged pairs stop after the tree; the true pair finds the Permit
  // already on the chain (prepare_found, no prepare_published)
  const steps = [...r.serve.out.matchAll(/"step":"(executor\.prepare[a-z_]*|executor\.refused)"/g)].map((x) => x[1]);
  assert.deepEqual(steps, [
    'executor.prepare_started', 'executor.prepare_tree', 'executor.prepare_chain_searched', 'executor.prepare_published', 'executor.prepared',
    'executor.prepare_started', 'executor.prepare_tree', 'executor.refused',
    'executor.prepare_started', 'executor.prepare_tree', 'executor.refused',
    'executor.prepare_started', 'executor.prepare_tree', 'executor.prepare_chain_searched', 'executor.prepare_found', 'executor.prepared',
  ]);
  assert.match(r.serve.err, /^runtime: executor: \/v1\/executor\/prepare refused to spiffe:\/\/\S+: parent_oid [0-9a-f]{40} and tree_oid [0-9a-f]{40}/m);
});

/** The agent's mTLS client of the issuer endpoint, from its agent directory. */
function agentIssuer(dir) {
  const [host, port] = JSON.parse(readFileSync(join(dir, 'agent.json'), 'utf8')).issuer.split(':');
  return issuerClient({ host, port: Number(port), tls: { key: readFileSync(join(dir, 'agent.key.pem')), cert: readFileSync(join(dir, 'agent.cert.pem')), ca: readFileSync(join(dir, 'issuer-ca.pem')) } });
}

test('MIP-CONF-866 /v1/executor/pr-token hands out a token only when GitHub\'s answer names exactly the work repo with repository_selection "selected": an empty list, a missing field, two repos, an element without full_name and "all" are refused by name and the token is revoked at once; the right answer passes', async () => {
  const VARIANTS = {
    empty: (a) => ({ ...a, repositories: [] }),
    missing: (a) => { const { repositories: _, ...rest } = a; return rest; },
    two: (a) => ({ ...a, repositories: [...a.repositories, { full_name: 'o/r-permits', id: 424243 }] }),
    noName: (a) => ({ ...a, repositories: [{ id: 424242 }] }),
    all: (a) => ({ ...a, repository_selection: 'all' }),
  };
  const r = await deployment({}, async ({ gw, m }) => {
    const c = agentIssuer(m.agentHome);
    const ask = () => c.call('POST', '/v1/executor/pr-token', M([['mip_version', 'riftseal-mip/1.0']]));
    const out = {};
    for (const [k, f] of Object.entries(VARIANTS)) {
      gw.mock.faults = { tokenResponse: (a, inst) => (inst.id === 990111 ? f(a) : a) };
      const from = gw.mock.tokensIssued.length;
      const res = await ask();
      const issued = gw.mock.tokensIssued.slice(from).filter((t) => gw.mock.tokenInstallation.get(t) === 990111);
      out[k] = { res, issued, revoked: issued.every((t) => gw.mock.tokensRevoked?.includes(t) && !gw.mock.tokens.has(t)), body: JSON.stringify([...(res.body ?? new Map())]) };
    }
    gw.mock.faults = {};
    out.good = await ask();
    return out;
  });
  const want = {
    empty: 'repository_selection selected, repositories []', missing: 'repository_selection selected, repositories missing', two: 'repository_selection selected, repositories [o/r, o/r-permits]',
    noName: 'repository_selection selected, repositories [<no full_name>]', all: 'repository_selection all, repositories [o/r]',
  };
  for (const [k, seen] of Object.entries(want)) {
    const x = r[k];
    assert.equal(x.res.status, 403, k);
    assert.equal(x.res.body.get('code'), E_EXECUTOR_REFUSED, k);
    assert.equal(x.res.body.get('hint'), `the PR App token GitHub issued is not narrowed to o/r only (${seen}); it is not handed out and it was revoked (MIP-GIT-8)`, k);
    assert.equal(x.res.body.has('token'), false, k);
    assert.equal(x.issued.length, 1, k);
    assert.ok(x.revoked, `${k}: revoked by the executor`);
    assert.equal(x.issued.some((t) => x.body.includes(t)), false, `${k}: the token is not in the refusal`);
  }
  assert.equal(r.good.status, 200);
  assert.ok(typeof r.good.body.get('token') === 'string');
});

test('agent-auth-3 riftseal-agent request interrupted by SIGTERM while it waits for the approvers: its PR token revoked, the line (live-8d: the approval request left open named), exit 143', async () => {
  const r = await deployment({}, async ({ gw, m }) => {
    const tree = treeDir(gw);
    const from = gw.mock.tokensIssued.length;
    try {
      const child = trackChild(spawn(process.execPath, [AGENT_BIN, 'request', '--agent-dir', m.agentHome, '--tree', tree], { cwd: m.agentHome, env: { PATH: process.env.PATH } }));
      let out = ''; let err = '';
      child.stdout.on('data', (c) => { out += c; if (/^approval request /m.test(out) && !child.killed) child.kill('SIGTERM'); });
      child.stderr.on('data', (c) => { err += c; });
      const [code, signal] = await new Promise((res) => child.on('close', (cd, sg) => res([cd, sg])));
      const issued = gw.mock.tokensIssued.slice(from).filter((t) => gw.mock.tokenInstallation.get(t) === 990111);
      return { code, signal, out, err, issued, revoked: issued.filter((t) => gw.mock.tokensRevoked?.includes(t) && !gw.mock.tokens.has(t)), pulls: gw.mock.repo.pulls.size };
    } finally { rmSync(tree, { recursive: true, force: true }); }
  });
  assert.equal(r.code, 143, r.err);
  assert.match(r.out, /^approval request [A-Za-z0-9_-]{16}: waiting/m);
  // live-8d: the approval wait is aborted: the line says the approval request stays open at the approver (no Permit yet)
  assert.match(r.err, /^request: interrupted \(SIGTERM\) while waiting for the approvals: the approval request [A-Za-z0-9_-]{16} stays open at the approver service until its own expiry \(\S+, 900 s after it was put down\); no Permit was issued; tokens revoked$/m);
  assert.match(r.out, /^github: PR App token revoked \(\d+ installation token\(s\), DELETE \/installation\/token, 204\)$/m);
  assert.ok(r.issued.length >= 1);
  assert.deepEqual(r.revoked, r.issued, 'every token of the run revoked');
  assert.equal(r.pulls, 0, 'no PR opened');
});

test('MIP-CONF-866 /v1/executor/prepare: a Permit chain that cannot be read (its ref 500) or whose walk reaches CHAIN_WALK_MAX is a refusal, not "not on the chain": nothing is published', async () => {
  const { permitTrailers: trailersOf } = await import('../src/executor/github-hook/trailers.js');
  const { findPermit, CHAIN_REF, CHAIN_WALK_MAX } = await import('../src/executor/github-hook/permit-chain.js');
  const { PREPARE_TIMEOUT_S } = await import('../src/agent/request.js');
  const { SCOPE } = await import('./p3/github-world.js');
  const { encode } = await import('../src/cbor.js');
  const r = await deployment({}, async ({ gw, m, statePath }) => {
    const tree = treeDir(gw);
    let res;
    try { res = await agentRequest(gw, m, { tree, statePath }); } finally { rmSync(tree, { recursive: true, force: true }); }
    assert.equal(res.code, 0, res.err);
    const head = /^pr: \S+ \(#\d+, branch \S+, head ([0-9a-f]{40})\)$/m.exec(res.out)[1];
    const commit = gw.mock.repo.commits.get(head);
    const found = await findPermit(gw.gh.check, SCOPE.chain, trailersOf(commit.message).permitDigest);
    const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
    const c = agentIssuer(m.agentHome);
    // ci-hang-1: the agent's own limit of the prepare call (src/agent/request.js), not the client's 5000 ms default: the walk to
    // CHAIN_WALK_MAX takes about 3 s alone and passed 5 s on a loaded full run (Node 20, measured)
    const prepare = () => c.call('POST', '/v1/executor/prepare', M([['mip_version', 'riftseal-mip/1.0'], ['permit', found.permitBytes], ['package', found.packagePayload], ['parent_oid', raw(commit.parents[0])], ['tree_oid', raw(commit.tree)]]), { timeoutMs: PREPARE_TIMEOUT_S * 1000 });
    const chain = gw.mock.repos.get('o/r-permits');
    const out = {};
    // the chain ref answers 500 to the executor's publishing App
    gw.mock.faults = { refuse: (e) => (e.method === 'GET' && e.path.endsWith('/git/ref/heads/coderifts/permits') && e.installationId === gw.apps.executor.installationId ? 500 : null) };
    const before = chain.refs.get(CHAIN_REF);
    out.unreadable = await prepare();
    out.unreadableSame = chain.refs.get(CHAIN_REF) === before;
    gw.mock.faults = {};
    // a chain whose head is its own previous (a cycle): every walk reaches the limit before the chain's start
    const self = 'c'.repeat(40);
    const elementTree = gw.mock.addTree([{ path: 'permit.cose', content: Buffer.from(encode([new Uint8Array(0), new Map(), new Uint8Array([0xa0]), new Uint8Array(0)])) }, { path: 'package.cbor', content: Buffer.from([0xa0]) }, { path: 'previous', content: self }], chain);
    chain.commits.set(self, { sha: self, parents: [self], tree: elementTree, message: 'a cycle', time: 1 });
    chain.refs.set(CHAIN_REF, self);
    out.cycle = await prepare();
    out.cycleSame = chain.refs.get(CHAIN_REF) === self && chain.commits.get(self).parents[0] === self;
    out.max = CHAIN_WALK_MAX;
    return out;
  });
  assert.equal(r.unreadable.status, 403);
  assert.equal(r.unreadable.body.get('hint'), 'the Permit chain could not be read (the chain ref cannot be read (HTTP 500)); nothing is published');
  assert.ok(r.unreadableSame);
  assert.equal(r.cycle.status, 403);
  assert.equal(r.cycle.body.get('hint'), `the Permit chain could not be read (the chain walk reached the ${r.max} element limit before the chain's start); nothing is published`);
  assert.ok(r.cycleSame, 'nothing was published on top of it');
});

/**
 * agent-auth-3 (Folytatás 3): the request child, SIGTERM at the moment the mock holds back the PR App's token answer number
 * `nth` (the service is waiting for it, so the agent's pr-token call is in flight). @returns the exit, the outputs and the tokens
 */
async function interruptAtToken(gw, m, { nth, shortLived = false }) {
  const tree = treeDir(gw);
  const from = gw.mock.tokensIssued.length;
  let seen = 0; let child = null;
  gw.mock.faults = {
    // a token that expires inside the agent's renewal margin (300 s): the next GitHub call of the agent asks for a new one
    ...(shortLived ? { tokenResponse: (a, inst) => (inst.id === 990111 ? { ...a, expires_at: new Date((gw.now() + 200) * 1000).toISOString() } : a) } : {}),
    delay: (e) => {
      if (e.method !== 'POST' || e.path !== '/app/installations/990111/access_tokens') return 0;
      seen += 1;
      if (seen !== nth) return 0;
      setTimeout(() => child.kill('SIGTERM'), 100); // the agent waits for this answer now
      return 1500;
    },
  };
  try {
    child = trackChild(spawn(process.execPath, [AGENT_BIN, 'request', '--agent-dir', m.agentHome, '--tree', tree], { cwd: m.agentHome, env: { PATH: process.env.PATH } }));
    let out = ''; let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    const code = await new Promise((res) => child.on('close', (cd) => res(cd)));
    const issued = gw.mock.tokensIssued.slice(from).filter((t) => gw.mock.tokenInstallation.get(t) === 990111);
    return { code, out, err, issued, unrevoked: issued.filter((t) => !gw.mock.tokensRevoked?.includes(t) || gw.mock.tokens.has(t)), seen };
  } finally { gw.mock.faults = {}; rmSync(tree, { recursive: true, force: true }); }
}

test('agent-auth-3 SIGTERM while the first pr-token answer is still on its way: the handler awaits it, the token issued meanwhile is revoked, exit 143', async () => {
  const r = await deployment({}, async ({ gw, m }) => interruptAtToken(gw, m, { nth: 1 }));
  assert.equal(r.code, 143, r.err);
  assert.equal(r.issued.length, 1, 'the mock issued the token after the signal');
  assert.deepEqual(r.unrevoked, [], 'the token in flight at the signal is revoked');
  assert.match(r.err, /^request: interrupted \(SIGTERM\); tokens revoked$/m);
  assert.match(r.out, /^github: PR App token revoked \(1 installation token\(s\), DELETE \/installation\/token, 204\)$/m);
});

test('agent-auth-3 SIGTERM during a token renewal: the held token and the renewal that arrives after the signal are both revoked, exit 143', async () => {
  const r = await deployment({}, async ({ gw, m }) => interruptAtToken(gw, m, { nth: 2, shortLived: true }));
  assert.equal(r.code, 143, r.err);
  assert.equal(r.issued.length, 2, 'the first token and its renewal');
  assert.deepEqual(r.unrevoked, [], 'both revoked');
  assert.match(r.err, /^request: interrupted \(SIGTERM\); tokens revoked$/m);
  assert.doesNotMatch(r.out, /^pr: /m, 'no PR');
});

test('hygiene-1 the executor\'s prepare uses the tree_sha256 the issuer computed at the Permit\'s issuance: the check App reads the PR tree once (the prefetch), not twice; the serve log names the source', async () => {
  const r = await deployment({}, async ({ gw, m, statePath }) => {
    const tree = treeDir(gw);
    const from = gw.mock.log.length;
    try { return { res: await agentRequest(gw, m, { tree, statePath }), calls: gw.mock.log.slice(from), check: gw.apps.check.installationId }; } finally { rmSync(tree, { recursive: true, force: true }); }
  });
  assert.equal(r.res.code, 0, r.res.err);
  const treeOid = /^tree: ([0-9a-f]{40}) on /m.exec(r.res.out)[1];
  const reads = r.calls.filter((c) => c.method === 'GET' && c.path === `/repos/o/r/git/trees/${treeOid}` && c.installationId === r.check);
  assert.equal(reads.length, 1, 'one read of the PR tree through the check App: the issuance prefetch');
  assert.match(r.serve.err, new RegExp(`^runtime: executor: Permit [0-9a-f]{32} of \\S+ published on the chain \\([0-9a-f]{40}\\); activation evidence for parent [0-9a-f]{40} and tree ${treeOid} \\(tree_sha256 from the issuance read\\)$`, 'm'));
});

test('hygiene-1 treeShaCache: a hit for the same package digest, binding index and tree OID within the ttl; another tree OID, another binding or an expired entry is a miss (the tree is read again)', async () => {
  const { treeShaCache } = await import('../src/issuer/github/runtime.js');
  let t = 1000;
  const c = treeShaCache({ now: () => t, ttl: 330 });
  const pd = new Uint8Array(32).fill(7); const sha = new Uint8Array(32).fill(9);
  c.put(pd, 0, 'a'.repeat(40), sha);
  assert.equal(c.get(pd, 0, 'a'.repeat(40)), sha);
  assert.equal(c.get(pd, 0, 'b'.repeat(40)), null, 'another tree OID');
  assert.equal(c.get(pd, 1, 'a'.repeat(40)), null, 'another binding');
  t += 329;
  assert.equal(c.get(pd, 0, 'a'.repeat(40)), sha, 'still within the ttl');
  t += 1;
  assert.equal(c.get(pd, 0, 'a'.repeat(40)), null, 'expired: read again');
  assert.equal(c.size(), 0, 'the expired entry is gone');
});

/**
 * live-8: `riftseal-agent request` in this process (agentRequest, the same function as the child's), the test playing the approvers'
 * browser; `opts` are the function's own options (prepareTimeoutS, progressS), not a process seam. Once the Permit is issued, the
 * executor App's GitHub calls (the /v1/executor/prepare chain search and publication) are held back `holdMs` in total.
 */
const HOLD_STEP_MS = 2000;
async function inProcessRequest(gw, m, { tree, statePath, holdMs = 0, holdSteps = [], onOut: watch = null, approve = true, hold = null, faults = {}, ...opts }) {
  const { agentRequest: runAgent } = await import('../src/agent/request.js');
  const cfg = approverConfig(envFile(m));
  const ca = readFileSync(join(m.baseDir, cfg.tlsCert));
  const creds = loadSoftwareAuthenticator(statePath);
  let out = ''; let err = ''; let approving = null; let armed = false; let held = 0; let step = 0;
  // each held call stays under the issuer's own GitHub timeout (5 s, src/issuer/github/rest.js): the preparation is slow the way a
  // long chain walk is, call by call (at most HOLD_STEP_MS each until holdMs in total)
  gw.mock.faults = {
    ...faults,
    delay: (e) => {
      // live-9: `hold(entry)` → milliseconds to hold that GitHub answer (any installation)
      const h = hold?.(e) ?? 0;
      if (h) return h;
      if (!armed || held >= holdMs || e.installationId !== gw.apps.executor.installationId) return 0;
      // installer-2c: `holdSteps` gives the first holds their own lengths (then HOLD_STEP_MS each)
      const d = Math.min(holdSteps[step] ?? HOLD_STEP_MS, holdMs - held); held += d; step += 1; return d;
    },
  };
  const onOut = (t) => {
    out += t;
    watch?.(out);
    if (/^permit: jti /m.test(out)) armed = true;
    const id = /^approval request ([A-Za-z0-9_-]{16}): /m.exec(out)?.[1];
    if (id && !approving && approve) {
      const page = approverPageClient({ port: cfg.port, rpId: cfg.rpId, origin: cfg.origin, ca });
      approving = (async () => { for (const who of ['approver1', 'approver2']) { const o = await page.options(id); await page.assertion(id, softwareAssertion(creds[who], o.json.publicKey, { origin: cfg.origin, rpId: cfg.rpId })); } })();
    }
  };
  const started = Date.now();
  try {
    const summary = await runAgent({ agentDir: m.agentHome, treeDir: tree, message: 'live-8 request', out: onOut, err: (t) => { err += t; }, ...opts });
    return { ok: true, summary, out, err, ms: Date.now() - started, held };
  } catch (e) {
    return { ok: false, error: e, out, err, ms: Date.now() - started, held };
  } finally { await approving; gw.mock.faults = {}; }
}

test('live-8 a /v1/executor/prepare that takes 7 s passes (the old 5000 ms client timeout would have failed it): the default wait is the Permit\'s window and the client waits the whole preparation, with a progress line while it waits and the prepare steps in the serve log; with a wait shorter than the preparation (1 s, the function\'s option) the same request runs out: the error names the wait and the Permit the issuer may have published, and the PR App token is revoked', async () => {
  const r = await deployment({}, async ({ gw, m, statePath }) => {
    const out = {};
    let tree = treeDir(gw);
    try { out.slow = await inProcessRequest(gw, m, { tree, statePath, holdMs: 7000, progressS: 2 }); } finally { rmSync(tree, { recursive: true, force: true }); }
    const from = (gw.mock.tokensIssued ?? []).length;
    tree = treeDir(gw);
    // ci-flake-1: the wait (1 s) is shorter than the preparation by construction: its GitHub calls are held 7 s in total, so the client
    // runs out whatever the load (6 s between the two); before, a 5 s wait raced two 2600 ms holds (2.4 s of slack, failed in CI)
    try { out.short = await inProcessRequest(gw, m, { tree, statePath, holdMs: 7000, prepareTimeoutS: 1 }); } finally { rmSync(tree, { recursive: true, force: true }); }
    out.shortTokens = gw.mock.tokensIssued.slice(from).filter((t) => gw.mock.tokenInstallation?.get(t) === 990111);
    return out;
  });
  const { slow, short, gw } = r;
  // the default wait (the Permit's window): the 7 s preparation is waited for, the PR is opened
  assert.equal(slow.held, 7000, 'the preparation\'s GitHub calls were held back 7 s in total');
  assert.equal(slow.ok, true, slow.error?.message);
  // ci-flake-1: the fact of the wait, not a margin: the call returned after the 7 s of holds (a timer never fires early), past 5 s
  assert.ok(slow.ms >= 7000, `${slow.ms} ms`);
  assert.match(slow.summary.pr, /\/pull\/\d+$/);
  assert.ok((slow.out.match(/^waiting for the issuer: the preparation publishes a Permit on the chain, \d+ s so far$/gm) ?? []).length >= 1, slow.out);
  assert.match(slow.out, /^github: PR App token revoked \(\d+ installation token\(s\), DELETE \/installation\/token, 204\)$/m);
  const steps = [...r.serve.out.matchAll(/"step":"(executor\.prepare[a-z_]*)"/g)].map((x) => x[1]);
  assert.deepEqual(steps.slice(0, 5), ['executor.prepare_started', 'executor.prepare_tree', 'executor.prepare_chain_searched', 'executor.prepare_published', 'executor.prepared'], r.serve.out.slice(-2000));
  // a wait shorter than the preparation: the same preparation runs out at the wait, before the preparation could end; the message
  // names the wait and the Permit with its window; the token is revoked on this branch
  assert.equal(short.ok, false);
  assert.ok(short.ms < 7000, `the client gave up at its 1 s wait, not after the 7 s preparation (${short.ms} ms)`);
  assert.match(short.error.message, /^the issuer endpoint 127\.0\.0\.1:\d+ gave no answer to \/v1\/executor\/prepare within 1 s \(timeout: POST \/v1\/executor\/prepare got no response within 1000 ms\): the issuer may have published Permit [0-9a-f]{32} \(not_after \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ, leeway 30 s\) on the chain meanwhile; this client did not take it over, and it expires in its own window$/);
  assert.match(short.out, /^github: PR App token revoked \(\d+ installation token\(s\), DELETE \/installation\/token, 204\)$/m);
  assert.ok(r.shortTokens.length >= 1);
  assert.deepEqual(r.shortTokens.filter((t) => !gw.mock.tokensRevoked.includes(t)), [], 'revoked on the /prepare timeout branch');
});


test('live-8c the /prepare wait is the Permit\'s remaining window: not_after = now + 15 gives 45 s (not 330); at most PREPARE_TIMEOUT_S; a passed window and a missing not_after are an AgentError with the jti before any call (no RangeError)', async () => {
  const { prepareWait, prepareCall, PREPARE_TIMEOUT_S, AgentError } = await import('../src/agent/request.js');
  const jti = '2bce4aad84eea2795fc8c6afdde7c719';
  const now = 1795418934;
  assert.equal(PREPARE_TIMEOUT_S, 330);
  assert.equal(prepareWait({ jti, notAfter: now + 15, now }), 45);
  assert.equal(prepareWait({ jti, notAfter: now + 300, now }), 330);
  assert.equal(prepareWait({ jti, notAfter: now + 3000, now }), 330, 'at most PREPARE_TIMEOUT_S');
  assert.equal(prepareWait({ jti, notAfter: now - 29, now }), 1, 'at least 1 s while the leeway lasts');
  assert.throws(() => prepareWait({ jti, notAfter: now - 40, now }), (e) => e instanceof AgentError && e.message === `Permit ${jti}: its activation window has passed (not_after 2026-11-23T07:28:14Z, leeway 30 s, 10 s ago); /v1/executor/prepare is not called`);
  for (const notAfter of [undefined, null, 'x', 1.5]) {
    assert.throws(() => prepareWait({ jti, notAfter, now }), (e) => e instanceof AgentError && e.message === `Permit ${jti}: the Permit names no not_after; /v1/executor/prepare is not called`, String(notAfter));
  }
  // prepareCall: the limit goes to the call; a passed window makes no call
  const calls = [];
  const issuer = { call: async (method, path, body, opts) => { calls.push({ path, timeoutMs: opts.timeoutMs }); return { status: 200, body: new Map() }; } };
  const a = { issuer: { host: '127.0.0.1', port: 8443 } };
  await prepareCall({}, a, issuer, () => {}, new Map(), { jti, notAfter: now + 15, now: () => now });
  assert.deepEqual(calls, [{ path: '/v1/executor/prepare', timeoutMs: 45000 }]);
  await assert.rejects(prepareCall({}, a, issuer, () => {}, new Map(), { jti, notAfter: now - 40, now: () => now }), AgentError);
  await assert.rejects(prepareCall({}, a, issuer, () => {}, new Map(), { jti, notAfter: undefined, now: () => now }), (e) => e instanceof AgentError && !(e instanceof RangeError));
  assert.equal(calls.length, 1, 'no /prepare call for a passed window or a missing not_after');
  // a failure that is not a timeout names the Permit too
  const hangUp = { call: async () => { throw new Error('socket hang up'); } };
  await assert.rejects(prepareCall({}, a, hangUp, () => {}, new Map(), { jti, notAfter: now + 300, now: () => now }),
    (e) => e.message === `the issuer endpoint 127.0.0.1:8443 does not answer /v1/executor/prepare (socket hang up); is riftseal-github serve running? The issuer may have published Permit ${jti} (not_after 2026-11-23T07:33:54Z, leeway 30 s) on the chain meanwhile; this client did not take it over, and it expires in its own window`);
  const altname = Object.assign(new Error('Hostname/IP does not match certificate\'s altnames: IP: 127.0.0.1 is not in the cert\'s list: '), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' });
  await assert.rejects(prepareCall({}, a, { call: async () => { throw altname; } }, () => {}, new Map(), { jti, notAfter: now + 300, now: () => now }),
    (e) => e.message.startsWith('E_ISSUER_SAN: the issuer endpoint\'s certificate does not name 127.0.0.1 (') && e.message.includes(altname.message));
  for (const code of ['CERT_HAS_EXPIRED', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE']) {
    const node = Object.assign(new Error(`node:${code}`), { code });
    await assert.rejects(prepareCall({}, a, { call: async () => { throw node; } }, () => {}, new Map(), { jti, notAfter: now + 300, now: () => now }),
      (e) => e.message.includes(code) && !e.message.includes('E_ISSUER_SAN'));
  }
});

test('live-8c SIGINT during /v1/executor/prepare (in this process): the open call is aborted, the run\'s finally revokes the PR App token (one DELETE), the line names the Permit and that the issuer may still publish it, exit 130; no progress line after the signal', async () => {
  const { EventEmitter } = await import('node:events');
  const r = await deployment({}, async ({ gw, m, statePath }) => {
    const tree = treeDir(gw);
    const signals = new EventEmitter();
    let exited = null; let sentAt = null;
    const from = (gw.mock.tokensIssued ?? []).length;
    const deletesBefore = gw.mock.log.filter((e) => e.method === 'DELETE' && e.path === '/installation/token').length;
    let res;
    try {
      // the preparation is held (the executor App's calls, 2 s each up to 10 s); the signal comes 1 s after the Permit line
      res = await inProcessRequest(gw, m, { tree, statePath, holdMs: 10000, progressS: 0.5, signals, exit: (c) => { exited = c; }, onOut: (t) => {
        if (!sentAt && /^permit: jti /m.test(t)) { sentAt = Date.now(); setTimeout(() => signals.emit('SIGINT'), 1000); }
      } });
    } finally { rmSync(tree, { recursive: true, force: true }); }
    const tokens = gw.mock.tokensIssued.slice(from).filter((t) => gw.mock.tokenInstallation?.get(t) === 990111);
    const deletes = gw.mock.log.filter((e) => e.method === 'DELETE' && e.path === '/installation/token').length - deletesBefore;
    return { res, exited, tokens, deletes, sentAt };
  });
  const { res, gw } = r;
  assert.equal(r.exited, 130);
  assert.equal(res.ok, false);
  const jti = /^permit: jti ([0-9a-f]{32}),/m.exec(res.out)[1];
  assert.equal(res.error.message, `interrupted (SIGINT) while waiting for /v1/executor/prepare: the issuer may finish the preparation after this client exits and publish Permit ${jti} (not_after ${/^activation window ends: (\S+) /m.exec(res.out)[1]}, leeway 30 s) on the chain; this client does not take it over, and it expires in its own window`);
  assert.match(res.err, new RegExp(`^request: interrupted \\(SIGINT\\) while waiting for /v1/executor/prepare: .*Permit ${jti} .*; tokens revoked$`, 'm'));
  assert.equal(r.deletes, 1, 'one DELETE /installation/token');
  assert.ok(r.tokens.length === 1 && gw.mock.tokensRevoked.includes(r.tokens[0]), 'the PR App token revoked');
  assert.match(res.out, /^github: PR App token revoked \(1 installation token\(s\), DELETE \/installation\/token, 204\)$/m);
  // the progress timer stopped with the abort: no waiting line after the revocation line
  const tail = res.out.slice(res.out.indexOf('github: PR App token revoked'));
  assert.doesNotMatch(tail, /waiting for the issuer/);
  assert.ok(res.ms < 15000, `the run ended with the signal, not with the held preparation (${res.ms} ms)`);
});

test('live-8c publishPermit: five refused fast-forwards (HTTP 422) say that the chain ref did not move and that each attempt left its blobs, tree and commit in the repository without a ref', async () => {
  const { publishPermit, ChainError, PUBLISH_RETRIES } = await import('../src/executor/github-hook/permit-chain.js');
  const { encode } = await import('../src/cbor.js');
  // the chain head: one element published before U-199 (no index); every attempt reads it and indexes it (the migration of one element)
  const headPermit = encode([new Uint8Array(1), new Map(), encode(new Map([[7, new Uint8Array(16).fill(1)]])), new Uint8Array(64)]);
  const files = { ['p'.repeat(40)]: headPermit, ['k'.repeat(40)]: new Uint8Array(1), ['v'.repeat(40)]: new Uint8Array(0) };
  const counts = { blobs: 0, trees: 0, commits: 0, patches: 0 };
  const app = { call: async (method, path) => {
    if (method === 'GET' && path.includes('/git/ref/')) return { status: 200, body: { object: { sha: 'a'.repeat(40) } } };
    if (method === 'GET' && path.includes('/git/commits/')) return { status: 200, body: { tree: { sha: 't'.repeat(40) }, parents: [] } };
    if (method === 'GET' && path.includes('/git/trees/')) return { status: 200, body: { tree: [{ path: 'permit.cose', sha: 'p'.repeat(40), type: 'blob' }, { path: 'package.cbor', sha: 'k'.repeat(40), type: 'blob' }, { path: 'previous', sha: 'v'.repeat(40), type: 'blob' }] } };
    if (method === 'GET' && path.includes('/git/blobs/')) return { status: 200, body: { content: Buffer.from(files[path.split('/').at(-1)]).toString('base64') } };
    if (path.endsWith('/git/blobs')) { counts.blobs += 1; return { status: 201, body: { sha: 'b'.repeat(40) } }; }
    if (path.endsWith('/git/trees')) { counts.trees += 1; return { status: 201, body: { sha: 'c'.repeat(40) } }; }
    if (path.endsWith('/git/commits')) { counts.commits += 1; return { status: 201, body: { sha: 'd'.repeat(40) } }; }
    counts.patches += 1; return { status: 422, body: { message: 'Update is not a fast forward' } };
  } };
  const permitBytes = encode([new Uint8Array(1), new Map(), encode(new Map([[7, new Uint8Array(16)]])), new Uint8Array(64)]);
  await assert.rejects(publishPermit(app, { owner: 'o', repo: 'r-permits' }, { permitBytes, packagePayload: new Map() }),
    (e) => e instanceof ChainError && e.status === 422 && e.message === `chain ref update: HTTP 422 on all ${PUBLISH_RETRIES} attempts (the fast-forward was refused each time): the chain ref did not move; each attempt created its blobs (the three files and its index entries), its tree and its commit in the repository, without a ref`);
  // receipt-ref-1: each attempt also wrote the head's index entry (four blobs per attempt)
  assert.deepEqual(counts, { blobs: 20, trees: 5, commits: 5, patches: 5 });
});


test('live-8d the /prepare ceiling is the deployment\'s Permit TTL plus the leeway (330 only without it), the limit still the not_after\'s remainder: permit_ttl 60, not_after now + 3000 → 90; permit_ttl 600, not_after now + 500 → 530', async () => {
  const { prepareWait, prepareCeiling, PREPARE_TIMEOUT_S } = await import('../src/agent/request.js');
  const now = 1795418934; const jti = '2bce4aad84eea2795fc8c6afdde7c719';
  assert.equal(prepareCeiling(60), 90);
  assert.equal(prepareCeiling(600), 630);
  assert.equal(prepareCeiling(undefined), PREPARE_TIMEOUT_S);
  assert.equal(prepareWait({ jti, notAfter: now + 3000, now, maxS: prepareCeiling(60) }), 90);
  assert.equal(prepareWait({ jti, notAfter: now + 500, now, maxS: prepareCeiling(600) }), 530);
});

test('receipt-ref-1c a permit_ttl that is not a positive integer keeps the 330 s ceiling, and the activation-window line says the deployment\'s TTL was ignored and why (its shape, not its value)', async () => {
  const { prepareCeiling, ttlText, PREPARE_TIMEOUT_S } = await import('../src/agent/request.js');
  const ignored = (shape) => `the deployment's permit_ttl ignored: ${shape}, not a positive integer, so the wait for /v1/executor/prepare is at most the default ${PREPARE_TIMEOUT_S} s`;
  const cases = [[0, 'an integer not above 0'], [-30, 'an integer not above 0'], ['60', 'a text string'], [1.5, 'a number that is not an integer'], [null, 'null'], [false, 'a boolean'], [2 ** 60, 'an integer outside the safe range']];
  for (const [ttl, shape] of cases) {
    assert.equal(prepareCeiling(ttl), PREPARE_TIMEOUT_S, String(ttl));
    assert.equal(ttlText(ttl), ignored(shape), String(ttl));
  }
  assert.doesNotMatch(ttlText('60'), /60/, 'the shape, not the value');
  assert.equal(ttlText(300), 'Permit TTL 300 s');
  assert.equal(ttlText(undefined), 'Permit TTL not given by the deployment');
});

test('live-8d SIGINT during the approval wait (in this process): the open approver call and the pause end, the finally revokes the token (one DELETE), the line says the approval request stays open at the approver until its 900 s expiry and names no Permit, exit 130; the run returns (no promise that never settles)', async () => {
  const { EventEmitter } = await import('node:events');
  const r = await deployment({}, async ({ gw, m, statePath }) => {
    const tree = treeDir(gw);
    const signals = new EventEmitter();
    let exited = null; let sent = false;
    const deletesBefore = gw.mock.log.filter((e) => e.method === 'DELETE' && e.path === '/installation/token').length;
    let res;
    try {
      res = await inProcessRequest(gw, m, { tree, statePath, approve: false, signals, exit: (c) => { exited = c; }, onOut: (t) => {
        if (!sent && /^approval request /m.test(t)) { sent = true; setTimeout(() => signals.emit('SIGINT'), 300); }
      } });
    } finally { rmSync(tree, { recursive: true, force: true }); }
    const deletes = gw.mock.log.filter((e) => e.method === 'DELETE' && e.path === '/installation/token').length - deletesBefore;
    return { res, exited, deletes };
  });
  const { res } = r;
  assert.equal(r.exited, 130);
  assert.equal(res.ok, false);
  const id = /^approval request ([A-Za-z0-9_-]{16}): waiting for the approvers on \S+ \(until (\S+)\)$/m.exec(res.out);
  assert.equal(res.error.message, `interrupted (SIGINT) while waiting for the approvals: the approval request ${id[1]} stays open at the approver service until its own expiry (${id[2]}, 900 s after it was put down); no Permit was issued`);
  assert.match(res.err, /^request: interrupted \(SIGINT\) while waiting for the approvals: .*; tokens revoked$/m);
  assert.doesNotMatch(res.out, /^permit: /m);
  assert.equal(r.deletes, 1);
  assert.ok(res.ms < 20000, `${res.ms} ms`);
});

test('ci-flake-3 stepWithin: a closing step that does not end fails by name within its bound; one that ends gives its value', async () => {
  const started = Date.now();
  await assert.rejects(stepWithin('the serve stop', new Promise(() => {}), 200), (e) => e.message === 'test cleanup: the serve stop did not end within 200 ms');
  assert.ok(Date.now() - started < 2000);
  assert.equal(await stepWithin('the approver service stop', Promise.resolve(7), 200), 7);
  await assert.rejects(stepWithin('the GitHub world close', Promise.reject(new Error('boom')), 200), /^Error: boom$|boom/);
});

test('live-8d publishPermit: a refused ref update other than 422 says that the chain ref did not move and that this one attempt left its blobs, tree and commit in the repository without a ref', async () => {
  const { publishPermit, ChainError } = await import('../src/executor/github-hook/permit-chain.js');
  const { encode } = await import('../src/cbor.js');
  const app = { call: async (method, path) => {
    if (method === 'GET') return { status: 404, body: null }; // no chain yet: the first element, POST /git/refs
    if (path.endsWith('/git/blobs')) return { status: 201, body: { sha: 'b'.repeat(40) } };
    if (path.endsWith('/git/trees')) return { status: 201, body: { sha: 'c'.repeat(40) } };
    if (path.endsWith('/git/commits')) return { status: 201, body: { sha: 'd'.repeat(40) } };
    return { status: 409, body: { message: 'Conflict' } };
  } };
  const permitBytes = encode([new Uint8Array(1), new Map(), encode(new Map([[7, new Uint8Array(16)]])), new Uint8Array(64)]);
  await assert.rejects(publishPermit(app, { owner: 'o', repo: 'r-permits' }, { permitBytes, packagePayload: new Map() }),
    (e) => e instanceof ChainError && e.status === 409 && e.message === `chain ref update: HTTP 409: the chain ref did not move; this attempt created its blobs (the three files and its index entries), its tree and its commit ${'d'.repeat(40)} in the repository, without a ref`);
});

test('live-9 /v1/executor/pr-token: GitHub holds the issuer\'s access_tokens call 8 s; the issuer ends it at its own deadline (GITHUB_CALL_TIMEOUT_MS) and refuses with the cause named, not "HTTP 0"; the agent waits longer (PR_TOKEN_TIMEOUT_MS) and gets that answer; the step is executor.refused', async () => {
  const { PR_TOKEN_TIMEOUT_MS, ISSUER_MARGIN_MS } = await import('../src/agent/request.js');
  const { GITHUB_CALL_TIMEOUT_MS } = await import('../src/issuer/github/rest.js');
  assert.equal(PR_TOKEN_TIMEOUT_MS, 2 * GITHUB_CALL_TIMEOUT_MS + ISSUER_MARGIN_MS);
  const r = await deployment({}, async ({ gw, m, statePath }) => {
    const tree = treeDir(gw);
    let held = 0;
    const path = `/app/installations/${gw.apps.pr.installationId}/access_tokens`;
    try {
      return { res: await inProcessRequest(gw, m, { tree, statePath, hold: (e) => (e.method === 'POST' && e.path === path && held++ === 0 ? 8000 : 0) }) };
    } finally { rmSync(tree, { recursive: true, force: true }); }
  });
  const { res } = r;
  assert.equal(res.ok, false);
  assert.equal(res.error.message, `the PR token refused: HTTP 403 ${E_EXECUTOR_REFUSED}: the executor PR App gave no installation token: POST ${`/app/installations/${r.gw.apps.pr.installationId}/access_tokens`} got no answer (timeout)`);
  assert.doesNotMatch(res.error.message, /HTTP 0|serve running/);
  // the issuer's call ends at its whole deadline, or earlier: a reused keep-alive socket's inactivity timeout counts from its last use
  assert.ok(res.ms < PR_TOKEN_TIMEOUT_MS, `${res.ms} ms`);
  assert.match(r.serve.out + r.serve.err, /executor\.refused/);
  assert.match(r.serve.out + r.serve.err, /\/v1\/executor\/pr-token refused to spiffe:\/\/\S+: the executor PR App gave no installation token: POST \/app\/installations\/\d+\/access_tokens got no answer \(timeout\)/);
});

test('live-9 an issuer that does not answer within the client\'s deadline: the line says the issuer did not answer in time, not that serve is missing', async () => {
  const { agentRequest, AGENT_CONFIG_FILE, ISSUER_TIMEOUT_MS } = await import('../src/agent/request.js');
  // ci-flake-1: the mechanism, not a wall-clock wait: the client's deadline is injected (the function's option, 300 ms) against an
  // issuer that never answers, so the call times out whatever the load; the default deadline is the constant the client uses
  assert.equal(ISSUER_TIMEOUT_MS, 5000);
  const deadlineMs = 300;
  const accepted = [];
  const silent = tcpServer((sock) => { sock.on('error', () => {}); accepted.push(sock); }); // accepts, never answers (no TLS handshake)
  await new Promise((r) => silent.listen(0, '127.0.0.1', r));
  const dir = mkdtempSync(join(tmpdir(), 'rs-agent-silent-'));
  try {
    const r = await deployment({}, async ({ m }) => {
      for (const f of readdirSync(m.agentHome)) writeFileSync(join(dir, f), readFileSync(join(m.agentHome, f)));
      const cfg = JSON.parse(readFileSync(join(dir, AGENT_CONFIG_FILE), 'utf8'));
      writeFileSync(join(dir, AGENT_CONFIG_FILE), JSON.stringify({ ...cfg, issuer: `127.0.0.1:${silent.address().port}` }));
      try { await agentRequest({ agentDir: dir, treeDir: dir, message: 'm', out: () => {}, err: () => {}, issuerTimeoutMs: deadlineMs }); return { e: null }; } catch (e) { return { e }; }
    });
    assert.equal(r.e?.message, `the issuer endpoint 127.0.0.1:${silent.address().port} did not answer /v1/executor/deployment within the client's deadline (timeout: POST /v1/executor/deployment got no response within ${deadlineMs} ms): the issuer did not answer in time and may still be working on it`);
  } finally {
    for (const sock of accepted) sock.destroy(); // ci-flake-1: a socket it accepted would keep the file alive after the close
    silent.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('live-9 /v1/executor/pr-token takes the issuer longer than 5 s (a token that is not narrowed, its revocation held): the agent, which gave up after 5000 ms before, waits and gets the issuer\'s refusal with the revocation\'s cause', async () => {
  const { PR_TOKEN_TIMEOUT_MS } = await import('../src/agent/request.js');
  const r = await deployment({}, async ({ gw, m, statePath }) => {
    const tree = treeDir(gw);
    const path = `/app/installations/${gw.apps.pr.installationId}/access_tokens`;
    let issued = 0; let revoked = 0;
    try {
      return { res: await inProcessRequest(gw, m, { tree, statePath,
        // the first narrowed token request answers after 3 s with all repositories; the issuer's revocation of it is held 8 s
        faults: { tokenResponse: (answer) => (answer.repositories ? { ...answer, repository_selection: 'all' } : answer) },
        hold: (e) => {
          if (e.method === 'POST' && e.path === path && issued++ === 0) return 3000;
          if (e.method === 'DELETE' && e.path === '/installation/token' && revoked++ === 0) return 8000;
          return 0;
        } }) };
    } finally { rmSync(tree, { recursive: true, force: true }); }
  });
  const { res } = r;
  assert.equal(res.ok, false);
  assert.match(res.error.message, /^the PR token refused: HTTP 403 \S+: the PR App token GitHub issued is not narrowed to o\/r only \(repository_selection all, repositories \[o\/r\]\); it is not handed out and its revocation failed \(timeout\), it expires at \S+ \(MIP-GIT-8\)$/);
  assert.ok(res.ms > 5000 && res.ms < PR_TOKEN_TIMEOUT_MS, `${res.ms} ms`);
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
