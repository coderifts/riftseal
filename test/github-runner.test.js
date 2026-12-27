// Covers: no CONF row; the hosted path runner (P4a): the live configuration of the four Apps, the preflight (twelve checks, each with a
// negative control) and the webhook service (src/executor/github-hook/service.js), all against the P3 mock GitHub world; the bin
// (bin/riftseal-github.js) only on its fail-closed paths, because it always points at api.github.com and nothing here calls it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CHAIN_REF } from '../src/executor/github-hook/permit-chain.js';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { freePort } from './free-port.js';
import { connect as tlsConnect } from 'node:tls';
import { createServer as httpsServer } from 'node:https';
import { createWebhookServer } from '../src/executor/github-hook/webhook.js';
import { probeWebhook } from '../src/executor/github-hook/probe.js';
import { githubConfig, GithubConfigError, LIVE_BASE_URL, APP_NAMES, REQUIRED_EVENTS, REQUIRED_PERMISSIONS, requiredRepos } from '../src/issuer/github/config.js';
import { preflight, formatLine, PREFLIGHT_CHECKS, permissionDiff } from '../src/issuer/github/preflight.js';
import { appClients, readWebhookSecret, readWebhookTls, secretFileIssues } from '../src/issuer/github/live.js';
import { startHostedService, logLine, CHECK_EVENTS } from '../src/executor/github-hook/service.js';
import { HARNESS_FIELDS } from '../src/executor/harness-log.js';
import { ownerKeyRemovedJournal } from './p5/provisioned.js';
import { githubWorld, writeOwnerObjects, EVENTS, PERMISSIONS, REPOS, SCOPE, WEBHOOK_SECRET, openPr, deliverPr, mergeGroup, deliverMergeGroup, writeHostedReceipt, settled, addPrApp } from './p3/github-world.js';
import { CHECK_NAME } from '../src/executor/github-hook/hosted-check.js';
import { protectedRuleset, pem } from './p3/github-mock.js';
import { boundedAfter } from './bounded-after.js';

const BIN = new URL('../bin/riftseal-github.js', import.meta.url).pathname;
const UID = process.getuid();
// live-7: the webhook listen port of this file's deployments (the preflight's webhook line listens on it when serve is not running)
const HOOK_PORT = await freePort(); // m23-ports: the common helper (test/free-port.js)
const PUBLIC_URL = `https://127.0.0.1:${HOOK_PORT}/webhook`;
// installer-2: the issuer endpoint of this file's deployments (the preflight's issuer-endpoint line reads its certificate file)
const ISSUER_PORT = await freePort();

/** A base directory with the files of the live configuration (test App keys, test TLS pair, webhook secret), mode 0600. */
function deployment(gw, { keyMode = 0o600 } = {}) {
  const baseDir = mkdtempSync(join(tmpdir(), 'rs-github-'));
  const agentDir = mkdtempSync(join(tmpdir(), 'rs-agent-'));
  mkdirSync(join(baseDir, '.coderifts', 'keys'), { recursive: true });
  mkdirSync(join(baseDir, 'secrets'));
  const put = (rel, data, mode) => { writeFileSync(join(baseDir, rel), data); chmodSync(join(baseDir, rel), mode); };
  for (const n of APP_NAMES.filter((x) => gw.apps[x])) put(`.coderifts/keys/github-app-${n}.pem`, gw.apps[n].privateKey.export({ type: 'pkcs8', format: 'pem' }), n === 'inventory' ? keyMode : 0o600);
  put('.coderifts/keys/github-webhook.key.pem', pem('server.key.pem'), 0o600);
  put('.coderifts/keys/github-webhook.cert.pem', pem('server.cert.pem'), 0o644);
  put('secrets/webhook-secret', `${WEBHOOK_SECRET}\n`, 0o600);
  put('.coderifts/keys/issuer-tls.cert.pem', pem('server.cert.pem'), 0o644);
  const env = {
    RIFTSEAL_GITHUB_LIVE: '1', RIFTSEAL_GITHUB_ORG: SCOPE.org, RIFTSEAL_GITHUB_REPOSITORY: `${SCOPE.owner}/${SCOPE.repo}`, RIFTSEAL_GITHUB_REPOSITORY_ID: String(SCOPE.repositoryId),
    RIFTSEAL_GITHUB_REF: SCOPE.ref, RIFTSEAL_GITHUB_CHAIN_REPOSITORY: `${SCOPE.chain.owner}/${SCOPE.chain.repo}`, RIFTSEAL_GITHUB_CHAIN_REPOSITORY_ID: String(SCOPE.chain.repositoryId),
    RIFTSEAL_GITHUB_OWNER_LOGIN: 'owner-admin', RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE: 'secrets/webhook-secret', RIFTSEAL_GITHUB_WEBHOOK_LISTEN: `127.0.0.1:${HOOK_PORT}`,
    RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: PUBLIC_URL, RIFTSEAL_GITHUB_AGENT_WORKDIRS: agentDir,
    RIFTSEAL_RUNTIME_DIR: 'runtime', // hygiene-1: the provisioning journal the owner-key line reads
    RIFTSEAL_ISSUER_LISTEN: `127.0.0.1:${ISSUER_PORT}`, // installer-2: the issuer-endpoint line
  };
  ownerKeyRemovedJournal(join(baseDir, 'runtime'), undefined, { issuerListen: env.RIFTSEAL_ISSUER_LISTEN });
  writeOwnerObjects(gw, join(baseDir, 'runtime')); // ci-hang-1: the mandate-history line reads the owner objects
  // the check App delivers to the deployment's public URL (GET /app/hook/config of the mock)
  gw.mock.hookUrls = new Map([[gw.apps.check.appId, PUBLIC_URL]]);
  for (const n of APP_NAMES.filter((x) => gw.apps[x])) Object.assign(env, { [`RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`]: String(gw.apps[n].appId), [`RIFTSEAL_GITHUB_${n.toUpperCase()}_INSTALLATION_ID`]: String(gw.apps[n].installationId) });
  return { baseDir, agentDir, env, gwMock: gw.mock, cleanup: () => { rmSync(baseDir, { recursive: true, force: true }); rmSync(agentDir, { recursive: true, force: true }); } };
}

/** The preflight against the mock world (the transport points the clients at the mock; the bin never does). */
async function runPreflight(worldOptions = {}, edit = (d) => d) {
  const gw = await githubWorld(worldOptions);
  // agent-auth-2a: `prApp` adds the executor PR App (addPrApp options), `prSetup(gw)` changes the world after it; agent-auth-3: the
  // PR App is there by default (the preflight fails without it), `prApp: null` leaves it out
  const prApp = worldOptions.prApp === undefined ? {} : worldOptions.prApp;
  if (prApp) { addPrApp(gw, prApp); worldOptions.prSetup?.(gw); }
  const d = edit(deployment(gw, worldOptions.deployment));
  try {
    const r = await preflight({ env: d.env, baseDir: d.baseDir, uid: UID, now: gw.now, transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca, webhookCa: pem('ca.cert.pem') } });
    return { ...r, byCheck: Object.fromEntries(r.lines.map((l) => [l.check, l])) };
  } finally { d.cleanup(); await gw.close(); }
}

test('P4a config: four Apps, the scope, the webhook secret file and listen address from the environment; every value required, fail closed', () => {
  assert.throws(() => githubConfig({}), GithubConfigError);
  assert.deepEqual(githubConfig({}, { baseUrl: 'https://127.0.0.1:1/', ca: 'x' }), { live: false, baseUrl: 'https://127.0.0.1:1/', ca: 'x', apps: null });
  const gwApps = { check: { appId: 1, installationId: 11 }, issuer: { appId: 2, installationId: 12 }, inventory: { appId: 3, installationId: 13 }, executor: { appId: 4, installationId: 14 } };
  const env = { RIFTSEAL_GITHUB_LIVE: '1', RIFTSEAL_GITHUB_ORG: 'o', RIFTSEAL_GITHUB_REPOSITORY: 'o/r', RIFTSEAL_GITHUB_REPOSITORY_ID: '424242', RIFTSEAL_GITHUB_REF: 'refs/heads/main',
    RIFTSEAL_GITHUB_CHAIN_REPOSITORY: 'o/r-permits', RIFTSEAL_GITHUB_CHAIN_REPOSITORY_ID: '424243', RIFTSEAL_GITHUB_OWNER_LOGIN: 'owner-admin',
    RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE: 'secrets/webhook-secret', RIFTSEAL_GITHUB_WEBHOOK_LISTEN: '0.0.0.0:8443', RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: 'https://hooks.example/riftseal' };
  for (const n of APP_NAMES.filter((x) => gwApps[x])) Object.assign(env, { [`RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`]: String(gwApps[n].appId), [`RIFTSEAL_GITHUB_${n.toUpperCase()}_INSTALLATION_ID`]: String(gwApps[n].installationId) });
  const c = githubConfig(env);
  assert.equal(c.baseUrl, LIVE_BASE_URL);
  assert.deepEqual(Object.keys(c.apps), ['check', 'issuer', 'inventory', 'executor']);
  assert.deepEqual(c.apps.executor, { appId: 4, installationId: 14, keyPath: '.coderifts/keys/github-app-executor.pem' });
  assert.deepEqual(c.scope, { org: 'o', owner: 'o', repo: 'r', ref: 'refs/heads/main', repositoryId: 424242, chain: { owner: 'o', repo: 'r-permits', repositoryId: 424243 }, ownerLogin: 'owner-admin' });
  assert.deepEqual(c.webhook, { secretPath: 'secrets/webhook-secret', listen: { host: '0.0.0.0', port: 8443 }, publicUrl: 'https://hooks.example/riftseal', tlsKeyPath: '.coderifts/keys/github-webhook.key.pem', tlsCertPath: '.coderifts/keys/github-webhook.cert.pem' });
  // live-7 (U-189): the poll and the probe intervals, default 300 s, at least 60 s, no off switch
  assert.deepEqual(c.fallback, { pollS: 300, probeS: 300 });
  assert.deepEqual(githubConfig({ ...env, RIFTSEAL_GITHUB_POLL_S: '60', RIFTSEAL_GITHUB_PROBE_S: '120' }).fallback, { pollS: 60, probeS: 120 });
  for (const [k, v] of [['RIFTSEAL_GITHUB_POLL_S', '59'], ['RIFTSEAL_GITHUB_POLL_S', '0'], ['RIFTSEAL_GITHUB_PROBE_S', 'off'], ['RIFTSEAL_GITHUB_PROBE_S', '1.5']]) {
    assert.throws(() => githubConfig({ ...env, [k]: v }), /must be a whole number of seconds, at least 60/, `${k}=${v}`);
  }
  for (const v of ['http://hooks.example/x', 'https://u:p@hooks.example/x', 'https://hooks.example/x#f', 'hooks.example/x']) {
    assert.throws(() => githubConfig({ ...env, RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: v }), /RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL must be the public https:\/\/ URL/, v);
  }
  // only the provisioning before its env step may lack it
  const { RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: _u, ...noUrl } = env;
  assert.equal(githubConfig(noUrl, null, { provisioning: true }).webhook.publicUrl, null);
  // every value is required: dropping any one of them is a configuration error (no default, no skip)
  for (const k of Object.keys(env).filter((x) => x !== 'RIFTSEAL_GITHUB_LIVE')) {
    const { [k]: _dropped, ...without } = env;
    assert.throws(() => githubConfig(without), GithubConfigError, k);
  }
  for (const [k, v] of [['RIFTSEAL_GITHUB_ISSUER_APP_ID', '0x1'], ['RIFTSEAL_GITHUB_CHAIN_REPOSITORY', 'o/r'], ['RIFTSEAL_GITHUB_CHAIN_REPOSITORY', 'other/r-permits'], ['RIFTSEAL_GITHUB_REF', 'main'], ['RIFTSEAL_GITHUB_WEBHOOK_LISTEN', '8443'], ['RIFTSEAL_GITHUB_WEBHOOK_LISTEN', 'h:70000']]) {
    assert.throws(() => githubConfig({ ...env, [k]: v }), GithubConfigError, `${k}=${v}`);
  }
});

test('P4a config: the required permissions and repo selections are the ones the P3 world runs with', () => {
  // the P3 world runs the four Apps; the optional executor PR App (agent-auth-2a) is added by the tests that need it (addPrApp)
  const { pr: prPerms, ...four } = JSON.parse(JSON.stringify(REQUIRED_PERMISSIONS));
  const { pr: prEvents, ...fourEvents } = JSON.parse(JSON.stringify(REQUIRED_EVENTS));
  assert.deepEqual(four, JSON.parse(JSON.stringify(PERMISSIONS)));
  assert.deepEqual(fourEvents, JSON.parse(JSON.stringify(EVENTS)));
  assert.deepEqual(prPerms, { metadata: 'read', contents: 'write', pull_requests: 'write', checks: 'read', statuses: 'read' });
  assert.deepEqual(prEvents, []);
  assert.deepEqual(requiredRepos(SCOPE).pr, ['o/r'], 'the PR App reaches the work repo only (MIP-GIT-8)');
  const want = requiredRepos(SCOPE);
  assert.deepEqual(want.check, [...REPOS.check].sort());
  assert.deepEqual(want.executor, REPOS.executor);
  // deploy-gate-1: the check App's actions: read and deployments: write (the deployment gate) are required too
  assert.deepEqual(permissionDiff({ metadata: 'read', contents: 'read', checks: 'read', issues: 'write' }, REQUIRED_PERMISSIONS.check), { missing: ['checks: write (has read)', 'pull_requests: read (has none)', 'merge_queues: read (has none)', 'actions: read (has none)', 'deployments: write (has none)'], extra: ['issues: write'] });
});

test('P4a preflight: on the mock world every one of the twelve checks passes', async () => {
  const r = await runPreflight();
  assert.deepEqual(r.lines.map((l) => l.check), [...PREFLIGHT_CHECKS]);
  assert.deepEqual(r.lines.filter((l) => !l.ok).map(formatLine), []);
  assert.equal(r.ok, true);
  assert.match(formatLine(r.byCheck.inventory), /^PASS inventory: clean, no writer outside the executor/);
  // live-7: serve is not running, so the preflight answers its own probe on the listen address
  assert.equal(formatLine(r.byCheck.webhook), `PASS webhook: the public URL reached this runtime (401 to an unsigned probe); ${PUBLIC_URL}, answered by the preflight's own listener on 127.0.0.1:${HOOK_PORT} (serve is not running); 0 open pull requests on main have no riftseal check run yet; the first poll will run the reading check on them`);
  // agent-auth-3: without the executor PR App the ninth line fails (the agent has no other GitHub credential), the others pass
  const none = await runPreflight({ prApp: null });
  assert.deepEqual(none.lines.filter((l) => !l.ok).map(formatLine), ['FAIL pr-app: no executor PR App configured: the agent cannot open a PR (riftseal-agent request takes its GitHub token only from the executor PR App); create and install it (riftseal-provision apps prints what)']);
  assert.equal(none.ok, false);
});

test('P4a preflight negative control 1 (config): a missing App ID, an inventory key with mode 0644, a key inside the agent working directory; the later checks do not run', async () => {
  let r = await runPreflight({}, (d) => { delete d.env.RIFTSEAL_GITHUB_EXECUTOR_APP_ID; return d; });
  assert.match(formatLine(r.byCheck.config), /^FAIL config: RIFTSEAL_GITHUB_EXECUTOR_APP_ID and _INSTALLATION_ID must be positive integers/);
  assert.ok(r.lines.slice(1).every((l) => !l.ok && l.detail === 'not run: the configuration is not valid'));
  r = await runPreflight({ deployment: { keyMode: 0o644 } });
  assert.match(r.byCheck.config.detail, /github-app-inventory\.pem: mode 0644, not 0600/);
  assert.equal(r.ok, false);
  r = await runPreflight({}, (d) => ({ ...d, env: { ...d.env, RIFTSEAL_GITHUB_AGENT_WORKDIRS: d.baseDir } }));
  assert.match(r.byCheck.config.detail, /github-app-check\.pem: inside the agent or executor working directory/);
  r = await runPreflight({}, (d) => { writeFileSync(join(d.baseDir, 'secrets/webhook-secret'), ''); return d; });
  assert.match(r.byCheck.config.detail, /webhook secret file secrets\/webhook-secret is empty/);
  // a key file in place with the right mode but not a key: check 2 fails with the reason, the rest do not run (no exception)
  r = await runPreflight({}, (d) => { writeFileSync(join(d.baseDir, '.coderifts/keys/github-app-issuer.pem'), 'not a key'); return d; });
  assert.equal(formatLine(r.byCheck.permissions), 'FAIL permissions: the private key of the issuer App cannot be read (.coderifts/keys/github-app-issuer.pem)');
  assert.ok(r.lines.slice(2).every((l) => !l.ok && l.detail === 'not run: an App key cannot be loaded'));
});

test('P4a preflight negative control 2 (permissions): a missing permission and an extra permission both fail', async () => {
  let r = await runPreflight({ permissions: { check: { pull_requests: undefined } } });
  assert.equal(formatLine(r.byCheck.permissions), 'FAIL permissions: check missing pull_requests: read (has none); fix: in the settings of the App riftseal-check (https://github.com/organizations/o/settings/apps/riftseal-check/permissions) set Repository permissions, Pull requests: Read-only, then accept the new permissions on the installation (https://github.com/organizations/o/settings/installations/920001)');
  r = await runPreflight({ permissions: { executor: { issues: 'read' } } });
  assert.equal(formatLine(r.byCheck.permissions), 'FAIL permissions: executor extra issues: read');
  assert.equal(r.ok, false);
});

test('live-5 preflight negative control (merge_queues): a check App without Merge queues read fails with the slug, the App settings path and the acceptance on the installation; the mock does not deliver merge_group to it, as GitHub', async () => {
  const r = await runPreflight({ permissions: { check: { merge_queues: undefined } } });
  assert.equal(formatLine(r.byCheck.permissions), 'FAIL permissions: check missing merge_queues: read (has none); fix: in the settings of the App riftseal-check (https://github.com/organizations/o/settings/apps/riftseal-check/permissions) set Repository permissions, Merge queues: Read-only, then accept the new permissions on the installation (https://github.com/organizations/o/settings/installations/920001)');
  assert.equal(r.ok, false);
  const gw = await githubWorld({ permissions: { check: { merge_queues: undefined } } });
  try {
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200, 'pull_request is delivered');
    const res = await deliverMergeGroup(gw, mergeGroup(gw, pr), pr.parent);
    assert.deepEqual([res.status, res.undelivered], [0, true]);
    assert.deepEqual(gw.mock.undelivered, [{ event: 'merge_group', action: 'checks_requested', reason: 'the installation has no merge_queues permission' }]);
    assert.equal(gw.results.filter((x) => x.event === 'merge_group').length, 0, 'the hosted check never saw the merge group');
  } finally { await gw.close(); }
});

test('live-6 preflight negative control (events): a check App not subscribed to merge_group, and an inventory App not subscribed to repository_ruleset, fail with the slug and the Subscribe to events path; the mock does not deliver merge_group to it', async () => {
  const r = await runPreflight({ events: { check: ['merge_queue_entry', 'pull_request', 'push', 'deployment_protection_rule'], inventory: ['branch_protection_rule'] } });
  assert.equal(formatLine(r.byCheck.permissions), 'FAIL permissions: check missing events merge_group; fix: in the settings of the App riftseal-check (https://github.com/organizations/o/settings/apps/riftseal-check/permissions) under Subscribe to events select Merge group, then save the changes; inventory missing events repository_ruleset; fix: in the settings of the App riftseal-inventory (https://github.com/organizations/o/settings/apps/riftseal-inventory/permissions) under Subscribe to events select Repository ruleset, then save the changes');
  assert.equal(r.ok, false);
  const gw = await githubWorld({ events: { check: ['merge_queue_entry', 'pull_request', 'push', 'deployment_protection_rule'] } });
  try {
    const pr = openPr(gw);
    assert.equal((await deliverPr(gw, pr)).status, 200, 'pull_request is delivered');
    const res = await deliverMergeGroup(gw, mergeGroup(gw, pr), pr.parent);
    assert.deepEqual([res.status, res.undelivered], [0, true]);
    assert.deepEqual(gw.mock.undelivered, [{ event: 'merge_group', action: 'checks_requested', reason: 'the installation is not subscribed to the event' }]);
  } finally { await gw.close(); }
  const ok = await runPreflight();
  assert.equal(formatLine(ok.byCheck.permissions), 'PASS permissions: every App token carries exactly the required permissions, and every App is subscribed to its required events');
});

test('P4a preflight negative control 3 (installation-repositories): a repo missing from the check App installation fails', async () => {
  const r = await runPreflight({ repos: { check: ['o/r'] } });
  assert.equal(formatLine(r.byCheck['installation-repositories']), 'FAIL installation-repositories: check reaches [o/r], required [o/r, o/r-permits]');
});

test('P4a preflight negative control 4 (inventory): a collaborator with write permission outside the executor makes the inventory fail', async () => {
  const r = await runPreflight({ setup: (mock) => { mock.repo.collaborators.push({ login: 'stranger', role_name: 'write', permissions: { push: true, pull: true } }); } });
  assert.match(formatLine(r.byCheck.inventory), /^FAIL inventory: 1 writer\(s\) outside the executor: .*stranger/);
});

test('P4a preflight negative control 5 (work-ruleset): without the merge_queue rule the check fails', async () => {
  const r = await runPreflight({ setup: (mock, apps) => {
    const s = protectedRuleset({ checkAppId: apps.check.appId });
    mock.putRuleset({ ...s, rules: s.rules.filter((x) => x.type !== 'merge_queue') }, { id: 1, type: 'User' });
  } });
  assert.equal(formatLine(r.byCheck['work-ruleset']), 'FAIL work-ruleset: no active merge_queue rule on refs/heads/main');
});

test('U-188 preflight inventory: an App writer is named by slug and repository selection with the fix; without a writer baseline the line says so', async () => {
  const r = await runPreflight({ setup: (mock) => { mock.otherInstallations.push({ id: 7101, app_id: 710001, app_slug: 'saas-bot', permissions: { contents: 'write' }, repository_selection: 'selected', repos: [], updated_at: '2026-11-19T09:00:00Z' }); } });
  assert.equal(formatLine(r.byCheck.inventory), 'FAIL inventory: 1 writer(s) outside the executor. App writers: saas-bot (repository_selection selected: no owner-signed writer baseline). Narrow each installation to "Only select repositories" without the work repository at https://github.com/organizations/o/settings/installations, then run riftseal-provision writers again. There is no owner-signed writer baseline (writer-baseline.cose in the runtime directory): run riftseal-provision writers.');
  assert.doesNotMatch(formatLine(r.byCheck.inventory), /710001/, 'the slug, not the App ID');
});

test('P4a preflight negative control 6 (chain-ruleset): a refs/coderifts/* ref, or a branch with the chain ref name (U-187), in the work repo fails', async () => {
  for (const ref of [CHAIN_REF, 'refs/coderifts/permits']) {
    const r = await runPreflight({ setup: (mock) => { mock.setRef(ref, mock.ref('refs/heads/main')); } });
    assert.equal(formatLine(r.byCheck['chain-ruleset']), `FAIL chain-ruleset: the work repo carries ${ref}`, ref);
  }
});

test('ci-flake-3 serve stop is bounded: a fallback poll and an observer task that never end, and a connection that holds its request open, do not hold svc.close(); after closeGraceMs each is named in the runtime note and the service stops (service.stopped)', async () => {
  const gw = await githubWorld();
  const d = deployment(gw);
  const lines = []; const notes = [];
  let svc = null; let sock = null;
  try {
    const config = githubConfig(d.env);
    const clients = appClients(config, { baseDir: d.baseDir, now: gw.now, transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca } });
    const runtime = { iss: gw.iss, cp: gw.cp, executorKey: gw.K.executor.privateKey, attesting: false, writeReceipt: (x) => writeHostedReceipt(gw, x), note: (m) => notes.push(m) };
    svc = await startHostedService({ config, clients, runtime, tls: readWebhookTls(config, d.baseDir), secret: readWebhookSecret(config, d.baseDir), now: gw.now, log: (l) => lines.push(l), probe: { ca: pem('ca.cert.pem') }, closeGraceMs: 300 });
    // tests only: a poll and an observer task still running at the stop (their promises never settle), and a webhook request whose
    // body never ends
    svc.fallback.busy = new Promise(() => {});
    svc.hook.observer.busy = new Promise(() => {});
    sock = tlsConnect({ host: '127.0.0.1', port: svc.address.port, servername: 'localhost', ca: pem('ca.cert.pem') });
    await new Promise((r, j) => { sock.once('secureConnect', r); sock.once('error', j); });
    sock.write('POST /webhook HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{');
    await new Promise((r) => setTimeout(r, 200));
    const closing = svc.close();
    svc = null; // the finally does not close it a second time (on a held stop that would hold the file)
    const outcome = await Promise.race([closing.then(() => 'stopped'), new Promise((r) => { setTimeout(() => r('held'), 4000).unref(); })]);
    assert.equal(outcome, 'stopped', 'svc.close() ended within 4 s');
    assert.ok(notes.some((n) => n === 'stop: the fallback poll still running 300 ms after the stop; the service stops without waiting for it'), notes.join('\n'));
    assert.ok(notes.some((n) => n === 'stop: the transition observer still running 300 ms after the stop; the service stops without waiting for it'), notes.join('\n'));
    assert.ok(notes.some((n) => /^stop: \d+ connection\(s\) still open 300 ms after the stop on the webhook listener 127\.0\.0\.1:\d+; closed$/.test(n)), notes.join('\n'));
    assert.equal(JSON.parse(lines.at(-1)).step, 'service.stopped');
  } finally {
    sock?.destroy();
    if (svc) await svc.close();
    d.cleanup();
    await gw.close();
  }
});

test('P4a serve: the webhook service routes the check App events to the hosted check and the inventory App events to the inventory; foreign installations are ignored; log lines have the harness log shape', async () => {
  const gw = await githubWorld();
  const d = deployment(gw);
  const lines = [];
  let svc = null;
  try {
    const parsed = githubConfig(d.env);
    const config = parsed; // live-7: the deployment's own listen port, which the public URL names (the probe reaches it)
    const clients = appClients(config, { baseDir: d.baseDir, now: gw.now, transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca } });
    const notes = [];
    const runtime = { iss: gw.iss, cp: gw.cp, executorKey: gw.K.executor.privateKey, attesting: false, writeReceipt: (x) => writeHostedReceipt(gw, x), note: (m) => notes.push(m) };
    svc = await startHostedService({ config, clients, runtime, tls: readWebhookTls(config, d.baseDir), secret: readWebhookSecret(config, d.baseDir), now: gw.now, log: (l) => lines.push(l), probe: { ca: pem('ca.cert.pem') } });
    gw.mock.webhook = { url: `https://127.0.0.1:${svc.address.port}/webhook`, secret: WEBHOOK_SECRET, ca: pem('ca.cert.pem') };
    // audit-3 F1 (H6b): the start read the work repository's id with the check App (and the scope carries it)
    assert.ok(gw.mock.log.some((e) => e.method === 'GET' && e.path === '/repos/o/r' && e.installationId === gw.apps.check.installationId), 'GET /repos/o/r by the check App at the start');
    assert.equal(svc.hook.scope.repositoryId, config.scope.repositoryId);
    const pr = openPr(gw);
    const read = await deliverPr(gw, pr);
    assert.equal(read.status, 200);
    assert.equal(JSON.parse(read.body).result.ok, true);
    const head = mergeGroup(gw, pr);
    const merged = JSON.parse((await deliverMergeGroup({ ...gw, observer: svc.hook.observer }, head, pr.parent)).body);
    assert.equal(merged.result.state, 'COMMITTED', 'the consuming check ran through the service');
    // live-5: the shape of the first merge_group delivery (key names only), once; a destroyed one with whether `reason` exists
    const destroyed = { action: 'destroyed', reason: 'merged', merge_group: { head_sha: head, base_sha: pr.parent, secret_like: 'v' }, repository: { id: 1 }, installation: { id: gw.apps.check.installationId } };
    await gw.mock.deliver('merge_group', destroyed);
    await gw.mock.deliver('merge_group', destroyed);
    const shapes = notes.filter((n) => n.startsWith('merge_group payload shape'));
    assert.deepEqual(shapes, [
      'merge_group payload shape (first live delivery of this kind, key names only): action checks_requested; keys: action, installation, merge_group, repository; merge_group keys: base_ref, base_sha, head_ref, head_sha',
      'merge_group payload shape (first live delivery of this kind, key names only): action destroyed; keys: action, installation, merge_group, reason, repository; merge_group keys: base_sha, head_sha, secret_like; reason key: present',
    ]);
    assert.equal(shapes.join('\n').includes(head), false, 'no value besides the action');
    // an event of the check App list from another installation, and an event no App of the service handles: ignored
    const foreign = JSON.parse((await gw.mock.deliver('pull_request', { action: 'opened', pull_request: { number: 9, head: { sha: pr.prHead } }, installation: { id: gw.apps.inventory.installationId } })).body);
    assert.deepEqual(foreign.result, { ok: false, ignored: true, reason: "the installation is not the check App's" });
    const other = JSON.parse((await gw.mock.deliver('issues', { action: 'opened', installation: { id: gw.apps.check.installationId } })).body);
    assert.equal(other.result.ignored, true);
    // a ruleset event of the inventory App installation reaches the inventory (unknown until the reread, MIP-GIT-28)
    const rs = JSON.parse((await gw.mock.deliver('repository_ruleset', { action: 'edited', repository_ruleset: { id: 1 }, installation: { id: gw.apps.inventory.installationId } })).body);
    assert.equal(rs.result.ok, true);
    assert.equal(svc.integ.inventory.current(), 'unknown');
    // a wrong signature never reaches the routing
    assert.equal((await gw.mock.deliver('pull_request', { installation: { id: gw.apps.check.installationId } }, { signWith: 'wrong-secret' })).status, 401);
    await svc.close(); svc = null;
    const steps = lines.map((l) => JSON.parse(l));
    for (const s of steps) {
      assert.deepEqual(Object.keys(s).filter((k) => !HARNESS_FIELDS.includes(k)), [], 'only harness log fields');
      assert.equal(s.kind, 'step');
    }
    assert.deepEqual(steps.map((s) => s.step), ['service.inventory_clean', 'service.enforcement_observe_only', 'service.listening', 'pull_request.ok', 'merge_group.attempted', 'transition.committed', 'transition.receipt_written', 'merge_group.destroyed', 'merge_group.destroyed', 'pull_request.ignored', 'issues.ignored', 'repository_ruleset.ok', 'service.stopped']);
    assert.deepEqual([...CHECK_EVENTS], ['pull_request', 'merge_group', 'push', 'deployment_protection_rule']); // deploy-gate-1: the deployment gate's event
  } finally {
    if (svc) await svc.close();
    d.cleanup();
    await gw.close();
  }
});

test('P4a serve: the runtime must supply the issuer, the consumption point, the executor key and the receipt writer', async () => {
  await assert.rejects(() => startHostedService({ config: {}, clients: {}, runtime: { iss: {} }, tls: {}, secret: 'x', now: () => 0 }), /the runtime lacks cp/);
  assert.throws(() => logLine({ at: 1, kind: 'step', step: 'x', body: 'free text' }), /outside the harness log schema/);
  assert.throws(() => logLine({ at: 1, kind: 'step', step: 'free text with spaces' }), /short identifier/);
});

test('P4a secret files: missing, mode, owner and placement are measured, the certificate only for presence and placement', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-secret-'));
  try {
    writeFileSync(join(dir, 'k.pem'), 'x'); chmodSync(join(dir, 'k.pem'), 0o640);
    assert.deepEqual(secretFileIssues('k.pem', { baseDir: dir, uid: UID, workdirs: [] }), ['k.pem: mode 0640, not 0600']);
    assert.deepEqual(secretFileIssues('k.pem', { baseDir: dir, uid: UID, workdirs: [], secret: false }), []);
    chmodSync(join(dir, 'k.pem'), 0o600);
    assert.deepEqual(secretFileIssues('k.pem', { baseDir: dir, uid: UID + 1, workdirs: [] }), [`k.pem: owner uid ${UID}, not the uid of this process (${UID + 1})`]);
    assert.deepEqual(secretFileIssues('nope.pem', { baseDir: dir, uid: UID, workdirs: [] }), ['nope.pem: missing']);
    assert.match(secretFileIssues('k.pem', { baseDir: dir, uid: UID, workdirs: [dir] })[0], /inside the agent or executor working directory/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('P4a bin: usage errors exit 2; preflight without a live configuration prints twelve FAIL lines and exits 1 (no network call); serve without configuration or runtime exits 2', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'rs-bin-'));
  const run = (args) => spawnSync(process.execPath, [BIN, ...args], { cwd, env: { PATH: process.env.PATH }, encoding: 'utf8', timeout: 20000 });
  try {
    for (const args of [[], ['nope'], ['preflight', 'extra'], ['serve'], ['serve', '--runtime'], ['preflight', '--env']]) {
      const r = run(args);
      assert.equal(r.status, 2, args.join(' '));
      assert.match(r.stderr, /usage: riftseal-github\.js preflight \[--env <file>\] \| riftseal-github\.js serve --runtime <module> \[--env <file>\]/);
    }
    // audit-3 (M10): the environment file is read by the strict grammar: a value a shell would execute is E_ENV with the line, exit 2
    writeFileSync(join(cwd, 'bad.env'), '# header\nRIFTSEAL_GITHUB_PUBLIC_URL=https://hook.example/a;pwd\n');
    const bad = run(['preflight', '--env', 'bad.env']);
    assert.equal(bad.status, 2);
    assert.match(bad.stderr, /^E_ENV: .*bad\.env line 2 \(RIFTSEAL_GITHUB_PUBLIC_URL\): .*the value is not shown$/m);
    assert.equal(bad.stderr.includes('pwd'), false);
    const p = run(['preflight']);
    assert.equal(p.status, 1);
    const out = p.stdout.trim().split('\n');
    assert.equal(out.length, 12); // approver-2: the approver check is the seventh; live-7: the webhook check the eighth; agent-auth-2a: pr-app the ninth; hygiene-1: owner-key the tenth; installer-2: issuer-endpoint the eleventh; ci-hang-1: mandate-history the twelfth
    assert.equal(out[0], 'FAIL config: without RIFTSEAL_GITHUB_LIVE only the local mock can be used (no base URL)');
    assert.ok(out.slice(1).every((l) => /^FAIL [a-z-]+: not run: the configuration is not valid$/.test(l)));
    const s = run(['serve', '--runtime', 'runtime.js']);
    assert.equal(s.status, 2);
    assert.match(s.stderr, /^configuration: without RIFTSEAL_GITHUB_LIVE/);
  } finally { rmSync(cwd, { recursive: true, force: true }); }
});

/** An https listener on the deployment's webhook port: a receiver with `secret`, or a plain handler (530, a foreign 401). */
async function occupyHook({ secret = null, handler = null } = {}) {
  const s = secret ? createWebhookServer({ key: pem('server.key.pem'), cert: pem('server.cert.pem'), secret, onEvent: async () => ({}) }) : httpsServer({ key: pem('server.key.pem'), cert: pem('server.cert.pem') }, handler);
  await new Promise((r) => s.listen(HOOK_PORT, '127.0.0.1', r));
  return () => new Promise((r) => { s.closeAllConnections?.(); s.close(r); });
}

test('live-7 preflight webhook line: PASS from the running serve too; FAIL when the App delivers elsewhere, when its webhook configuration cannot be read, on 530 (with the tunnel and Recent Deliveries fix) and on a 401 without this deployment\'s echo', async () => {
  // the listen address in use by a process with the deployment's secret (the running serve): it answers the probe
  let close = await occupyHook({ secret: WEBHOOK_SECRET });
  try {
    const r = await runPreflight();
    assert.equal(formatLine(r.byCheck.webhook), `PASS webhook: the public URL reached this runtime (401 to an unsigned probe); ${PUBLIC_URL}, answered by the process listening on 127.0.0.1:${HOOK_PORT} (the running serve); 0 open pull requests on main have no riftseal check run yet; the first poll will run the reading check on them`);
  } finally { await close(); }
  // the check App delivers to another URL than the environment names
  let r = await runPreflight({}, (d) => ({ ...d, env: { ...d.env, RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: 'https://hooks.example/other' } }));
  assert.equal(formatLine(r.byCheck.webhook), `FAIL webhook: the check App delivers to ${PUBLIC_URL}, not to RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL https://hooks.example/other; make them the same (riftseal-provision env reads the URL from the App)`);
  // the App's webhook configuration cannot be read (the mock answers 404 without a URL)
  r = await runPreflight({}, (d) => { d.gwMock.hookUrls = new Map(); d.gwMock.webhook = null; return d; });
  assert.equal(formatLine(r.byCheck.webhook), 'FAIL webhook: the check App\'s webhook configuration cannot be read (GET /app/hook/config answered 404)');
  // the tunnel is down: the edge answers 530 (measured 2026-11-21, Cloudflare: no active tunnel connection)
  close = await occupyHook({ handler: (req, res) => { req.resume(); res.writeHead(530); res.end('error code: 1033'); } });
  try {
    r = await runPreflight();
    assert.equal(formatLine(r.byCheck.webhook), `FAIL webhook: E_WEBHOOK_UNREACHABLE: ${PUBLIC_URL} answered 530 (expected 401 from this runtime to an unsigned probe): GitHub's deliveries do not reach the runtime. Check that the tunnel or reverse proxy process that forwards ${PUBLIC_URL} to 127.0.0.1:${HOOK_PORT} is running, then redeliver the missed deliveries from the check App's Recent Deliveries (https://github.com/organizations/o/settings/apps/riftseal-check/advanced)`);
    assert.equal(r.ok, false);
  } finally { await close(); }
  // another service answers 401 (or a receiver with another secret): not this deployment
  close = await occupyHook({ secret: 'another-secret' });
  try {
    r = await runPreflight();
    assert.match(formatLine(r.byCheck.webhook), /^FAIL webhook: E_WEBHOOK_FOREIGN: https:\/\/127\.0\.0\.1:\d+\/webhook answered 401, but without this deployment's probe echo \(another service answers the public URL\): GitHub's deliveries do not reach the runtime\./);
  } finally { await close(); }
});

test('live-7 serve: the service runs the poll fallback and the probe: a PR whose delivery is lost gets its reading check from the poll; the probe of a dead public URL logs webhook.unreachable and polls at once; the service refuses to start without the public URL', async () => {
  const gw = await githubWorld();
  const d = deployment(gw);
  const lines = []; const notes = [];
  let svc = null;
  try {
    const config = githubConfig(d.env);
    const clients = appClients(config, { baseDir: d.baseDir, now: gw.now, transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca } });
    const runtime = { iss: gw.iss, cp: gw.cp, executorKey: gw.K.executor.privateKey, attesting: false, writeReceipt: (x) => writeHostedReceipt(gw, x), note: (m) => notes.push(m) };
    const start = (cfg) => startHostedService({ config: cfg, clients, runtime, tls: readWebhookTls(config, d.baseDir), secret: readWebhookSecret(config, d.baseDir), now: gw.now, log: (l) => lines.push(l), probe: { ca: pem('ca.cert.pem') } });
    await assert.rejects(() => start({ ...config, webhook: { ...config.webhook, publicUrl: null } }), /the configuration lacks the public webhook URL \(RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL\)/);
    svc = await start(config);
    gw.mock.webhook = { url: PUBLIC_URL, secret: WEBHOOK_SECRET, ca: pem('ca.cert.pem') };
    const pr = openPr(gw);
    await settled(gw);
    // the delivery is lost (the tunnel is down): no check run until the poll
    assert.equal((await gw.mock.deliver('pull_request', { action: 'opened', pull_request: { number: pr.number, head: { sha: pr.prHead } }, installation: { id: gw.apps.check.installationId } }, { lose: true })).lost, true);
    const t = await svc.fallback.tick();
    assert.deepEqual(t.found.map((f) => [f.kind, f.head, f.outcome]), [['pr', pr.prHead, 'ok']]);
    // the probe at start passed (nothing logged); a dead public URL: webhook.unreachable, then the poll at once (nothing new)
    svc.fallback.probe = () => probeWebhook({ url: 'https://127.0.0.1:1/webhook', secret: WEBHOOK_SECRET, ca: pem('ca.cert.pem') });
    await svc.fallback.probeOnce();
    await svc.close(); svc = null;
    const steps = lines.map((l) => JSON.parse(l).step);
    assert.deepEqual(steps, ['service.inventory_clean', 'service.enforcement_observe_only', 'service.listening', 'poll.pull_request.ok', 'webhook.unreachable', 'service.stopped']);
    assert.ok(notes.includes('webhook: E_WEBHOOK_UNREACHABLE: no answer from https://127.0.0.1:1/webhook (connect ECONNREFUSED 127.0.0.1:1); the poll runs every 60 s until the public URL answers again (the first one now)'));
    // live-7d: this runtime is built by hand and has no onPermitIssued, so the missing issuance probe is logged once
    assert.equal(notes.filter((n) => n === 'the runtime offers no permit-issued hook; the probe runs only on its schedule').length, 1);
  } finally {
    if (svc) await svc.close();
    d.cleanup();
    await gw.close();
  }
});

const shaOf = (n) => n.toString(16).padStart(40, '0');
const ownListenerPass = `PASS webhook: the public URL reached this runtime (401 to an unsigned probe); ${PUBLIC_URL}, answered by the preflight's own listener on 127.0.0.1:${HOOK_PORT} (serve is not running)`;

test('live-7d preflight webhook line: open PRs on the protected branch with no riftseal check run are counted, and the line stays PASS', async () => {
  const r = await runPreflight({ setup: (mock, apps) => {
    const main = mock.ref('refs/heads/main');
    const stamp = (head, name, appId) => {
      const id = mock.repo.checkRuns.size + 1;
      mock.repo.checkRuns.set(id, { id, name, head_sha: head, status: 'completed', conclusion: 'failure', app: { id: appId } });
    };
    mock.addPull({ number: 1, head: shaOf(1), baseSha: main });
    stamp(shaOf(1), CHECK_NAME, 999999); // another App's riftseal check run does not count
    mock.addPull({ number: 2, head: shaOf(2), baseSha: main });
    stamp(shaOf(2), 'other-check', apps.check.appId); // a differently named check run is still missing
    mock.addPull({ number: 3, head: shaOf(3), baseSha: main });
    stamp(shaOf(3), CHECK_NAME, apps.check.appId); // the check App already has one
    mock.addPull({ number: 4, head: shaOf(4), baseSha: main, base: 'other' });
    mock.addPull({ number: 5, head: shaOf(5), baseSha: main });
    mock.repo.pulls.get(5).state = 'closed';
  } });
  assert.equal(r.ok, true);
  assert.equal(formatLine(r.byCheck.webhook), `${ownListenerPass}; 2 open pull requests on main have no riftseal check run yet; the first poll will run the reading check on them`);
});

test('live-7d preflight webhook line: a forecast that cannot read the open PRs stays PASS and does not state a count', async () => {
  const r = await runPreflight({ setup: (mock) => { mock.listPulls = () => { throw new Error('boom'); }; } });
  assert.equal(r.ok, true);
  assert.equal(formatLine(r.byCheck.webhook), `${ownListenerPass}; the open pull requests on main could not be counted (GET /repos/o/r/pulls answered 500); the first poll retries`);
});

test('MIP-CONF-865 preflight (agent-auth-2a) with the executor PR App: twelve PASS (the PR App is the deployment\'s own App, no writer); it reaching the Permit repo, an extra permission, a bypass actor entry and one of its two IDs each fail by name', async () => {
  let r = await runPreflight({ prApp: {} });
  assert.deepEqual(r.lines.filter((l) => !l.ok).map(formatLine), []);
  assert.equal(r.lines.length, 12);
  // live-pr-app-1 (l12): the config line counts the configured Apps (it said "4 Apps" with five)
  assert.match(formatLine(r.byCheck.config), /^PASS config: 5 Apps, o\/r refs\/heads\/main, chain o\/r-permits, /);
  assert.match(formatLine((await runPreflight({ prApp: null })).byCheck.config), /^PASS config: 4 Apps, /);
  assert.equal(formatLine(r.byCheck['pr-app']), 'PASS pr-app: the executor PR App (app id 990101, installation 990111) is no bypass actor of a ruleset of the work repo or the Permit repo; its permissions and its repositories are on the lines above (MIP-GIT-8, MIP-GIT-15)');
  assert.match(formatLine(r.byCheck.inventory), /^PASS inventory: clean, no writer outside the executor/);
  // it reaches the Permit repo too (MIP-GIT-8)
  r = await runPreflight({ prApp: { repos: ['o/r', 'o/r-permits'] } });
  assert.equal(formatLine(r.byCheck['installation-repositories']), 'FAIL installation-repositories: pr reaches [o/r, o/r-permits], required [o/r] (the executor PR App must not reach the Permit repository, MIP-GIT-8)');
  // a permission beyond the three
  r = await runPreflight({ prApp: { permissions: { metadata: 'read', contents: 'write', pull_requests: 'write', checks: 'read', statuses: 'read', issues: 'write' } } });
  assert.match(formatLine(r.byCheck.permissions), /^FAIL permissions: pr extra issues: write$/);
  // the two reads missing (the self-test's waits on a private repo need them)
  r = await runPreflight({ prApp: { permissions: { metadata: 'read', contents: 'write', pull_requests: 'write' } } });
  assert.match(formatLine(r.byCheck.permissions), /^FAIL permissions: pr missing checks: read \(has none\), statuses: read \(has none\); fix: /);
  // a bypass actor of the protected branch's ruleset: the ninth line names the ruleset (the inventory counts it as a writer too)
  r = await runPreflight({ prApp: {}, prSetup: (gw) => { gw.mock.repo.rulesets.get(1).bypass_actors.push({ actor_id: 990101, actor_type: 'Integration', bypass_mode: 'always' }); } });
  assert.equal(formatLine(r.byCheck['pr-app']), 'FAIL pr-app: the executor PR App (app id 990101) is a bypass actor (bypass_mode always) of the ruleset "protect-main-1" (id 1) of o/r; remove it from that ruleset\'s bypass list: the PR App is never a bypass actor (MIP-GIT-8)');
  assert.match(formatLine(r.byCheck.inventory), /^FAIL inventory: 1 writer\(s\) outside the executor: bypass:1:Integration:990101:always/);
  // a bypass actor of the Permit chain repo's ruleset: the ninth line names that repo and ruleset. The writer count does not count
  // chain bypass actors (writerKeys reads the work repo's rulesets only); such a ruleset no longer protects the chain ref, so the
  // inventory's mode drops to observe (protections: chainRules require no bypass actor) and the inventory line itself passes
  r = await runPreflight({ prApp: {}, prSetup: (gw) => { gw.mock.repos.get('o/r-permits').rulesets.get(11).bypass_actors.push({ actor_id: 990101, actor_type: 'Integration', bypass_mode: 'always' }); } });
  assert.equal(formatLine(r.byCheck['pr-app']), 'FAIL pr-app: the executor PR App (app id 990101) is a bypass actor (bypass_mode always) of the ruleset "protect-permit-chain" (id 11) of o/r-permits; remove it from that ruleset\'s bypass list: the PR App is never a bypass actor (MIP-GIT-8)');
  assert.match(formatLine(r.byCheck.inventory), /^PASS inventory: clean, no writer outside the executor, mode observe/);
  // one of its two IDs only: a configuration error
  r = await runPreflight({ prApp: {} }, (d) => { delete d.env.RIFTSEAL_GITHUB_PR_INSTALLATION_ID; return d; });
  assert.equal(formatLine(r.byCheck.config), 'FAIL config: RIFTSEAL_GITHUB_PR_APP_ID and _INSTALLATION_ID must be positive integers (decimal), both or neither');
});

test('MIP-CONF-887 receipt-ref-2 (MIP-GIT-30) preflight chain-ruleset: both branches of the Permit repository by their exact names (the chain and the receipt ref); a ruleset without the receipt ref fails; the receipt ref\'s name in the work repo fails', async () => {
  const ok = await runPreflight({});
  assert.equal(formatLine(ok.byCheck['chain-ruleset']), 'PASS chain-ruleset: refs/heads/coderifts/permits and refs/heads/coderifts/receipts protected (non_fast_forward, deletion), no refs/coderifts/* and neither branch in the work repo');
  const one = await runPreflight({ chainRuleset: { conditions: { ref_name: { include: [CHAIN_REF], exclude: [] } } } });
  assert.equal(formatLine(one.byCheck['chain-ruleset']), 'FAIL chain-ruleset: no active non_fast_forward rule on refs/heads/coderifts/receipts in o/r-permits; no active deletion rule on refs/heads/coderifts/receipts in o/r-permits');
  const stray = await runPreflight({ setup: (mock) => { mock.setRef('refs/heads/coderifts/receipts', mock.ref('refs/heads/main')); } });
  assert.equal(formatLine(stray.byCheck['chain-ruleset']), 'FAIL chain-ruleset: the work repo carries refs/heads/coderifts/receipts');
});

test('MIP-CONF-887 receipt-ref-2b (MIP-GIT-30): the chain repo ruleset counts by exact names only: an include of ~ALL fails with its token (and the inventory is observe), a bypass actor fails with its type and id (observe), a permits-only ruleset leaves the receipt ref unprotected (FAIL; the inventory line names it, observe)', async () => {
  const all = await runPreflight({ chainRuleset: { name: 'chain-all', conditions: { ref_name: { include: ['~ALL'], exclude: [] } } } });
  assert.equal(formatLine(all.byCheck['chain-ruleset']), 'FAIL chain-ruleset: the ruleset chain-all includes ~ALL, not the exact branch names; the deployment check reads exact names; no active non_fast_forward rule on refs/heads/coderifts/permits in o/r-permits; no active deletion rule on refs/heads/coderifts/permits in o/r-permits; no active non_fast_forward rule on refs/heads/coderifts/receipts in o/r-permits; no active deletion rule on refs/heads/coderifts/receipts in o/r-permits');
  assert.match(formatLine(all.byCheck.inventory), /mode observe \(not protected by an exact-name ruleset without a bypass actor: refs\/heads\/coderifts\/permits, refs\/heads\/coderifts\/receipts\)/);
  const bypass = await runPreflight({ chainRuleset: { name: 'chain-exact', bypass_actors: [{ actor_id: 12345, actor_type: 'Integration', bypass_mode: 'always' }] } });
  assert.equal(formatLine(bypass.byCheck['chain-ruleset']), 'FAIL chain-ruleset: the ruleset chain-exact on refs/heads/coderifts/permits has a bypass actor (Integration 12345, always); the ruleset chain-exact on refs/heads/coderifts/receipts has a bypass actor (Integration 12345, always)');
  assert.match(formatLine(bypass.byCheck.inventory), /mode observe \(not protected by an exact-name ruleset without a bypass actor: refs\/heads\/coderifts\/permits, refs\/heads\/coderifts\/receipts\)/);
  const permitsOnly = await runPreflight({ chainRuleset: { conditions: { ref_name: { include: [CHAIN_REF], exclude: [] } } } });
  assert.match(formatLine(permitsOnly.byCheck['chain-ruleset']), /^FAIL chain-ruleset: no active non_fast_forward rule on refs\/heads\/coderifts\/receipts in o\/r-permits/);
  assert.match(formatLine(permitsOnly.byCheck.inventory), /mode observe \(not protected by an exact-name ruleset without a bypass actor: refs\/heads\/coderifts\/receipts\)/);
  const exact = await runPreflight({});
  assert.doesNotMatch(formatLine(exact.byCheck.inventory), /not protected by an exact-name ruleset/);
});

test('provision-fix-1 (8) preflight: a tainted inventory\'s line names the taint\'s reason text (the inventory keeps { reason }), never [object Object]; an unknown inventory\'s line keeps its reason', async () => {
  // the inventory App's own ruleset change, seen in the issuer App's history (MIP-CONF-546): tainted
  const tainted = await runPreflight({ prSetup: (gw) => { gw.mock.putRuleset({ ...protectedRuleset({ checkAppId: gw.apps.check.appId }), name: 'silent' }, { id: gw.apps.inventory.appId, type: 'Integration' }); } });
  const line = formatLine(tainted.byCheck.inventory);
  assert.match(line, /^FAIL inventory: tainted: the inventory App installation performed a ruleset mutation \(issuer App history diff: 1:2\)$/);
  assert.equal(line.includes('[object Object]'), false);
  // an organization ruleset whose history the inventory App may not read (403): unknown, the reason text
  const unknown = await runPreflight({
    permissions: { inventory: { organization_administration: 'read' } },
    setup: (mock, apps) => mock.putRuleset({ ...protectedRuleset({ id: 7, checkAppId: apps.check.appId, sourceType: 'Organization', source: 'o' }) }, { id: 1, type: 'User' }),
  });
  assert.match(formatLine(unknown.byCheck.inventory), /^FAIL inventory: unknown: inventory App: ruleset 7 history \(inherited from organization; Administration \(organization, write\)\): HTTP 403/);
});

test('provision-fix-1 (9) bin/riftseal-github.js: the header names the twelve checks of PREFLIGHT_CHECKS', () => {
  assert.equal(PREFLIGHT_CHECKS.length, 12);
  const header = readFileSync(new URL('../bin/riftseal-github.js', import.meta.url), 'utf8').split('\n').find((l) => l.includes('riftseal-github.js preflight'));
  assert.match(header, /the twelve checks, one PASS \/ FAIL line each; exit 0 only if every check passes$/);
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
