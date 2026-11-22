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
import { githubWorld, addPrApp } from './p3/github-world.js';
import { machine, provision, enroll, envFile, runner } from './p5/provisioned.js';
import { ENV_FILE, WEBHOOK_TLS, CA_KEY } from '../src/provision/steps.js';
import { runApproverCli } from '../src/approver/service-cli.js';
import { approverConfig } from '../src/approver/config.js';
import { approverPageClient } from '../src/approver/client.js';
import { loadSoftwareAuthenticator, softwareAssertion } from '../src/provision/software-authenticator.js';
import { enrollRequest, checkEnrollRequest } from '../src/provision/agent.js';
import { clientCertificate, materialOf } from '../src/provision/material.js';
import { permitTrailers, parseTrailers } from '../src/executor/github-hook/trailers.js';
import { issuerClient } from '../src/executor/client.js';
import { E_EXECUTOR_REFUSED } from '../src/issuer/github/executor-api.js';

const RUNTIME_MODULE = new URL('../src/issuer/github/runtime.js', import.meta.url).pathname;
const AGENT_BIN = new URL('../bin/riftseal-agent.js', import.meta.url).pathname;
const freeTcpPort = () => new Promise((resolve) => { const s = tcpServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }); });
const RP = 'approve.riftseal.invalid';
const M = (e) => new Map(e);

/** The child process `riftseal-agent request`, the test playing the approvers' browser for the request it names. */
function agentRequest(gw, m, { agentDir = m.agentHome, tree, statePath, approve = true }) {
  const env = { PATH: process.env.PATH }; // agent-auth-3: no seam: the mock's API is in agent.json, written by the provisioning
  const child = spawn(process.execPath, [AGENT_BIN, 'request', '--agent-dir', agentDir, '--tree', tree, '--message', 'agent-auth-3 request\n\nthe body of the message'], { cwd: agentDir, env });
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
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], envFile(m), async (svc) => {
      let release; const stop = new Promise((r) => { release = r; });
      let listening; const up = new Promise((r) => { listening = r; });
      const service = runApproverCli(['serve', '--env', join('runtime', ENV_FILE)], { env: {}, baseDir: m.baseDir, now: gw.now, out: () => {}, err: (t) => { approverErr += t; }, stop, onListening: listening });
      await up;
      try { result = await fn({ gw, m, statePath, svc }); } finally { release(); await service; }
    }, { webhookCa: readFileSync(join(m.baseDir, WEBHOOK_TLS.cert)) });
    assert.equal(serve.code, 0, serve.err);
    return { ...result, serve, approverErr, gw };
  } finally {
    m.cleanup();
    rmSync(stateDir, { recursive: true, force: true });
    await gw.close();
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
  assert.match(res.out, /^activation window ends: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \(the Permit's not_after; the issuer's leeway 30 s\)$/m);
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
  assert.match(res.out, new RegExp(`^github: ${agentTokens.length} installation token\\(s\\) revoked \\(DELETE /installation/token, 204\\)$`, 'm'));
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
    const e = enrollRequest({ spiffeId: spiffe });
    const point = checkEnrollRequest(e.request, e.code).point;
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
  assert.match(r.failed.out, /^github: \d+ installation token\(s\) revoked \(DELETE \/installation\/token, 204\)$/m);
  assert.equal(r.unrevoked.code, 0, r.unrevoked.err);
  assert.match(r.unrevoked.out, /^pr: /m);
  assert.match(r.unrevoked.out, /^github: a token of installation 990111 was not revoked \(DELETE \/installation\/token answered HTTP 500\); it stays valid until \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/m);
  assert.doesNotMatch(r.unrevoked.out, /installation token\(s\) revoked/);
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

test('agent-auth-3 riftseal-agent request interrupted by SIGTERM while it waits for the approvers: its PR token revoked, the line, exit 143', async () => {
  const r = await deployment({}, async ({ gw, m }) => {
    const tree = treeDir(gw);
    const from = gw.mock.tokensIssued.length;
    try {
      const child = spawn(process.execPath, [AGENT_BIN, 'request', '--agent-dir', m.agentHome, '--tree', tree], { cwd: m.agentHome, env: { PATH: process.env.PATH } });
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
  assert.match(r.err, /^request: interrupted \(SIGTERM\); tokens revoked$/m);
  assert.match(r.out, /^github: \d+ installation token\(s\) revoked \(DELETE \/installation\/token, 204\)$/m);
  assert.ok(r.issued.length >= 1);
  assert.deepEqual(r.revoked, r.issued, 'every token of the run revoked');
  assert.equal(r.pulls, 0, 'no PR opened');
});

test('MIP-CONF-866 /v1/executor/prepare: a Permit chain that cannot be read (its ref 500) or whose walk reaches CHAIN_WALK_MAX is a refusal, not "not on the chain": nothing is published', async () => {
  const { permitTrailers: trailersOf } = await import('../src/executor/github-hook/trailers.js');
  const { findPermit, CHAIN_REF, CHAIN_WALK_MAX } = await import('../src/executor/github-hook/permit-chain.js');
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
    const prepare = () => c.call('POST', '/v1/executor/prepare', M([['mip_version', 'riftseal-mip/1.0'], ['permit', found.permitBytes], ['package', found.packagePayload], ['parent_oid', raw(commit.parents[0])], ['tree_oid', raw(commit.tree)]]));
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
    child = spawn(process.execPath, [AGENT_BIN, 'request', '--agent-dir', m.agentHome, '--tree', tree], { cwd: m.agentHome, env: { PATH: process.env.PATH } });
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
  assert.match(r.out, /^github: 1 installation token\(s\) revoked \(DELETE \/installation\/token, 204\)$/m);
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
