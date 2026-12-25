// Covers: installer-1 (src/provision/apps-create.js, hook-config.js, rulesets.js, tunnel.js; the RP ID of the approver side in
// src/provision/steps.js), against the P3 mock GitHub: the five Apps from the manifest flow (the local page, the conversion, the key
// in .coderifts/keys at 0600 and never on the terminal or in the journal, the installation measured), the webhook configuration
// written with PATCH /app/hook/config only when it differs, the two rulesets (POST when absent, PUT after a diff, without a question
// only for a ruleset riftseal wrote and nobody changed, the manual path after a 403), the tunnel's config and its measured public
// URL (nothing run but `cloudflared --version`), and E_CREDENTIALS_RP_ID for credentials of another RP ID.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync, appendFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { networkInterfaces, tmpdir } from 'node:os';
import { get } from 'node:http';
import { createServer, connect } from 'node:net';
import { listenZero } from './free-port.js';
import { join } from 'node:path';
import { runProvisionCli } from '../src/provision/cli.js';
import { JOURNAL_FILE, Journal } from '../src/provision/journal.js';
import { OPTIONAL_PERMISSIONS, REQUIRED_EVENTS, REQUIRED_PERMISSIONS, APP_NAMES } from '../src/issuer/github/config.js';
import { MERGE_QUEUE, RULESET_NAMES, chainRuleset, rulesetDigest, rulesetForm, workRuleset } from '../src/provision/rulesets.js';
import { MAC_DAEMON_PLIST, TUNNEL_CONFIG, tunnelCommands, tunnelId } from '../src/provision/tunnel.js';
import { githubWorld, SCOPE, addPrApp } from './p3/github-world.js';
import { certSan, isLoopback, issuerRecord, parseSan } from '../src/provision/issuer-endpoint.js';
import { approverIssuerAddress } from '../src/provision/steps.js';
import { runtimeConfig } from '../src/issuer/github/runtime.js';
import { issuerEndpointCheck } from '../src/issuer/github/preflight.js';
import { runAgentCli } from '../src/provision/agent-cli.js';
import { pem } from './p3/github-mock.js';
import { machine, provision, freePort, credential, macTrustExec, enroll, envFile, runner } from './p5/provisioned.js';
import { boundedAfter, trackChild } from './bounded-after.js';

const RUNTIME_MODULE = new URL('../src/issuer/github/runtime.js', import.meta.url).pathname;

const UID = process.getuid();
const PUBLIC_URL = 'RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL';
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const journalOf = (m) => JSON.parse(readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8'));
/** ci-flake-2: a provisioning call's exit code against the expected one, the message its err and the last 20 lines of its out. */
const said = (r) => `exit ${r.code}; err:\n${r.err}\nout (last 20 lines):\n${r.out.split('\n').slice(-21).join('\n')}`;
const exits = (r, code) => assert.equal(r.code, code, said(r));

/** One run of the provisioning command code; an answer function gets (question, run) and sees the output so far. */
async function run(gw, m, args, { answers = {}, exec = undefined } = {}) {
  const r = { out: '', err: '', asked: [] };
  const ask = async (q) => {
    r.asked.push(q);
    const hit = Object.entries(answers).find(([re]) => new RegExp(re).test(q));
    if (!hit) throw new Error(`unexpected question: ${q}`);
    return typeof hit[1] === 'function' ? hit[1](q, r) : hit[1];
  };
  r.code = await runProvisionCli(args, { baseDir: m.baseDir, env: m.env, now: gw.now, uid: UID, out: (t) => { r.out += t; }, err: (t) => { r.err += t; }, ask, transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca, webhookCa: pem('ca.cert.pem') }, ...m.seams, ...(exec ? { exec } : {}) });
  return r;
}

const httpGet = (url) => new Promise((resolve, reject) => {
  get(url, (res) => { let b = ''; res.on('data', (c) => { b += c; }); res.on('end', () => resolve({ status: res.statusCode, text: b })); }).on('error', reject);
});
const unescapeHtml = (s) => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');

/** The operator's browser on the local page: the form read, the manifest "posted" to GitHub (the mock), the redirect followed. */
async function browser(gw, r, { tamper = (x) => x, state: forceState = null } = {}) {
  const url = [...r.out.matchAll(/open (http:\/\/127\.0\.0\.1:\d+\/([0-9a-f]{32})) in the browser/g)].at(-1);
  const page = await httpGet(url[1]);
  assert.equal(page.status, 200);
  const action = unescapeHtml(/<form method="post" action="([^"]+)"/.exec(page.text)[1]);
  assert.equal(action, `https://github.com/organizations/o/settings/apps/new?state=${url[2]}`);
  const manifest = JSON.parse(unescapeHtml(/name="manifest" value="([^"]+)"/.exec(page.text)[1]));
  r.manifests = [...(r.manifests ?? []), manifest];
  const code = gw.mock.registerManifest(tamper(manifest));
  const cb = await httpGet(`${manifest.redirect_url}?code=${code}&state=${forceState ?? url[2]}`);
  r.callbacks = [...(r.callbacks ?? []), cb.status];
  return '';
}

/** The operator's install click: the repositories the step names (or others). */
function installClick(gw, r, repos = null) {
  const m = [...r.out.matchAll(/install the App on https:\/\/github\.com\/apps\/([^/]+)\/installations\/new: the organization o, "Only select repositories": ([^\n]+)\n/g)].at(-1);
  gw.mock.installApp(m[1], repos ?? m[2].split(', '));
  return '';
}

const createAnswers = (gw, o = {}) => ({
  'prefix of the GitHub App names': '',
  'Press Enter when the page says GitHub created': (q, r) => browser(gw, r, o),
  'Press Enter when .* is installed': (q, r) => installClick(gw, r, o.repos?.(q) ?? null),
});

/** A machine with no App yet: no App key, no App or installation ID, no webhook secret file; the public URL given. */
async function bareMachine(gw) {
  const m = await machine(gw);
  for (const n of APP_NAMES) {
    rmSync(join(m.baseDir, `.coderifts/keys/github-app-${n}.pem`), { force: true });
    delete m.env[`RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`];
    delete m.env[`RIFTSEAL_GITHUB_${n.toUpperCase()}_INSTALLATION_ID`];
  }
  rmSync(join(m.baseDir, 'secrets/webhook-secret'));
  m.env[PUBLIC_URL] = `https://${m.env.RIFTSEAL_GITHUB_WEBHOOK_LISTEN}/webhook`;
  return m;
}
const files = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((x) => (x.isDirectory() ? files(join(dir, x.name)) : [join(dir, x.name)]));

test('installer-1 apps create: five Apps from the manifest flow with exactly the required permissions and events; the key is in .coderifts/keys (0600) and on no output, in no journal; GitHub\'s webhook secret and client secret are kept nowhere; the installation and its repositories are measured; the webhook of the check and the inventory App is the public URL, json, the deployment\'s secret; the apps step adopts them; a rerun creates nothing', async () => {
  const gw = await githubWorld();
  const m = await bareMachine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    const r = await run(gw, m, ['apps', 'create'], { answers: createAnswers(gw) });
    assert.equal(r.code, 0, r.err);
    assert.equal(r.err, '');
    // the manifests: the required tables, the local callback, a webhook only for the event Apps
    assert.deepEqual(r.manifests.map((x) => x.name), APP_NAMES.map((n) => `riftseal-o-${n}`));
    for (const [i, n] of APP_NAMES.entries()) {
      const x = r.manifests[i];
      // t6a-collect: the manifest asks for the optional permissions too (the check App's statuses: read)
      assert.deepEqual([x.default_permissions, x.default_events, x.public, x.url], [{ ...REQUIRED_PERMISSIONS[n], ...OPTIONAL_PERMISSIONS[n] }, [...REQUIRED_EVENTS[n]], false, 'https://github.com/o']);
      assert.match(x.redirect_url, /^http:\/\/127\.0\.0\.1:\d+\/callback$/);
      assert.deepEqual(x.hook_attributes ?? null, ['check', 'inventory'].includes(n) ? { url: m.env[PUBLIC_URL], active: true } : null);
    }
    assert.deepEqual(r.callbacks, [200, 200, 200, 200, 200]);
    const j = journalOf(m);
    const secret = readFileSync(join(m.baseDir, 'secrets/webhook-secret'), 'utf8').trim();
    assert.match(secret, /^[0-9a-f]{64}$/);
    assert.equal(statSync(join(m.baseDir, 'secrets/webhook-secret')).mode & 0o777, 0o600);
    for (const [i, n] of APP_NAMES.entries()) {
      const c = gw.mock.converted[i];
      assert.equal(j.answers[`RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`], String(c.appId));
      assert.equal(j.answers[`app_slug_${n}`], c.slug);
      const inst = [...gw.mock.installations.values()].find((x) => x.appId === c.appId);
      assert.equal(j.answers[`RIFTSEAL_GITHUB_${n.toUpperCase()}_INSTALLATION_ID`], String(inst.id));
      const keyFile = join(m.baseDir, `.coderifts/keys/github-app-${n}.pem`);
      assert.equal(statSync(keyFile).mode & 0o777, 0o600);
      assert.deepEqual(createPublicKey(createPrivateKey(readFileSync(keyFile))).export({ format: 'jwk' }), c.publicKey.export({ format: 'jwk' }));
      // the key never reaches the terminal (grep: no line of its PEM, no PEM header) nor the journal
      const lines = c.pem.split('\n').filter((l) => l.length > 20);
      for (const text of [r.out, r.err, readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8')]) {
        assert.ok(!lines.some((l) => text.includes(l)), `the ${n} App's key is not in the output or the journal`);
        assert.doesNotMatch(text, /PRIVATE KEY/);
      }
      // GitHub's own webhook secret and the OAuth client secret: in no file of the base directory, on no output
      for (const s of [c.webhookSecret, c.clientSecret].filter(Boolean)) {
        assert.ok(!r.out.includes(s) && !files(m.baseDir).some((f) => readFileSync(f).includes(s)), `a conversion secret of ${n} is kept nowhere`);
      }
    }
    // the webhook of the event Apps: the public URL, json, the deployment's secret (its digest in the journal, never the secret)
    for (const n of ['check', 'inventory']) {
      const id = Number(j.answers[`RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`]);
      assert.deepEqual(gw.mock.hooks.get(id), { url: m.env[PUBLIC_URL], content_type: 'json', secret, insecure_ssl: '0' });
      assert.equal(j.answers[`hook_secret_sha256_${n}`], sha256(secret));
    }
    assert.ok(!readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8').includes(secret), 'the webhook secret is not in the journal');
    assert.equal(gw.mock.calls('PATCH', /^\/app\/hook\/config$/).length, 2);
    // the apps step adopts the created Apps (the IDs from the journal) and measures their permissions; the webhooks are as written
    const apps = await provision(gw, m, ['apps']);
    assert.equal(apps.code, 0, apps.err);
    assert.match(apps.out, /the five existing App installations adopted \(check, issuer, inventory, executor, pr\)/);
    assert.equal(gw.mock.calls('PATCH', /^\/app\/hook\/config$/).length, 2, 'no PATCH: the configuration is the one required');
    // a rerun: every App given, nothing created, no question
    const again = await run(gw, m, ['apps', 'create']);
    assert.equal(again.code, 0, again.err);
    assert.deepEqual([again.asked, gw.mock.converted.length], [[], 5]);
    assert.equal((again.out.match(/given, adopted/g) ?? []).length, 5);
  } finally { m.cleanup(); await gw.close(); }
});

test('installer-1 apps create fails closed: a callback with another state is refused and no code arrives (E_APPS_CREATE, nothing written); a key file without its App ID is not overwritten; an App registered with other permissions is named with its settings page; an installation on other repositories is refused with its settings page', async () => {
  const gw = await githubWorld();
  const m = await bareMachine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    const wrong = await run(gw, m, ['apps', 'create'], { answers: createAnswers(gw, { state: 'ff'.repeat(16) }) });
    assert.equal(wrong.code, 1, said(wrong));
    assert.deepEqual(wrong.callbacks, [400]);
    assert.match(wrong.err, /^E_APPS_CREATE: no code arrived at http:\/\/127\.0\.0\.1:\d+\/callback for riftseal-o-check/);
    assert.equal(existsSync(join(m.baseDir, '.coderifts/keys/github-app-check.pem')), false);
    assert.equal(gw.mock.converted ?? null, null);
    // a key file of unknown origin
    writeFileSync(join(m.baseDir, '.coderifts/keys/github-app-check.pem'), 'not ours', { mode: 0o600 });
    const kept = await run(gw, m, ['apps', 'create'], { answers: createAnswers(gw) });
    assert.match(kept.err, /^E_APPS_CREATE: \.coderifts\/keys\/github-app-check\.pem exists, but RIFTSEAL_GITHUB_CHECK_APP_ID is not given; this step does not overwrite a key it did not write/);
    assert.equal(readFileSync(join(m.baseDir, '.coderifts/keys/github-app-check.pem'), 'utf8'), 'not ours');
    rmSync(join(m.baseDir, '.coderifts/keys/github-app-check.pem'));
    // the operator's form edit: merge_queues removed on GitHub's page
    const tampered = await run(gw, m, ['apps', 'create'], { answers: createAnswers(gw, { tamper: (x) => ({ ...x, default_permissions: { ...x.default_permissions, merge_queues: undefined } }) }) });
    assert.equal(tampered.code, 1, said(tampered));
    assert.match(tampered.err, /^E_APPS_CREATE: riftseal-o-check was registered with other permissions \(missing merge_queues: read \(has none\)\); set them in https:\/\/github\.com\/organizations\/o\/settings\/apps\/riftseal-o-check\/permissions/);
    assert.ok(existsSync(join(m.baseDir, '.coderifts/keys/github-app-check.pem')), 'the key of the created App is kept (the code is spent)');
    assert.equal(journalOf(m).answers.RIFTSEAL_GITHUB_CHECK_APP_ID, String(gw.mock.converted[0].appId));
    // the App is fixed on GitHub (the mock: its permissions); the rerun adopts it and goes on to the installation, here on one repo only
    gw.mock.apps.get(String(gw.mock.converted[0].appId)).permissions = { ...REQUIRED_PERMISSIONS.check };
    const one = await run(gw, m, ['apps', 'create'], { answers: createAnswers(gw, { repos: () => ['o/r'] }) });
    assert.equal(one.code, 1, said(one));
    assert.match(one.out, /apps create: check: App \d+ given, adopted/);
    assert.match(one.err, /^E_APPS_CREATE: riftseal-o-check reaches o\/r, not exactly o\/r, o\/r-permits; fix the repository selection in https:\/\/github\.com\/organizations\/o\/settings\/installations\/\d+, then run apps create again/);
    assert.equal(gw.mock.converted.length, 1);
  } finally { m.cleanup(); await gw.close(); }
});

test('installer-1 apps: with the public URL given the check and the inventory App\'s webhook is written (PATCH /app/hook/config: url, json, the deployment\'s secret) once; the same URL again writes nothing, another one writes it again', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    exits(await provision(gw, m, ['apps']), 0);
    assert.equal(gw.mock.calls('PATCH', /^\/app\/hook\/config$/).length, 0, 'no public URL: nothing written');
    m.env[PUBLIC_URL] = 'https://hook.example.test/webhook';
    const a = await provision(gw, m, ['apps']);
    assert.equal(a.code, 0, a.err);
    assert.match(a.out, /^apps: the check App's webhook written \(url, secret\): https:\/\/hook\.example\.test\/webhook, json, the deployment's secret$/m);
    assert.match(a.out, /^apps: the inventory App's webhook written \(url, secret\): /m);
    for (const n of ['check', 'inventory']) assert.deepEqual(gw.mock.hooks.get(gw.apps[n].appId), { url: 'https://hook.example.test/webhook', content_type: 'json', secret: 'riftseal-test-webhook-secret', insecure_ssl: '0' });
    const patches = gw.mock.calls('PATCH', /^\/app\/hook\/config$/).length;
    assert.equal(patches, 2);
    exits(await provision(gw, m, ['apps']), 0);
    assert.equal(gw.mock.calls('PATCH', /^\/app\/hook\/config$/).length, patches, 'the same URL: nothing written');
    m.env[PUBLIC_URL] = 'https://hook2.example.test/webhook';
    exits(await provision(gw, m, ['apps']), 0);
    assert.equal(gw.mock.calls('PATCH', /^\/app\/hook\/config$/).length, patches + 2);
    assert.equal(gw.mock.hooks.get(gw.apps.check.appId).url, 'https://hook2.example.test/webhook');
  } finally { m.cleanup(); await gw.close(); }
});

const workDesired = (gw) => workRuleset(SCOPE, gw.apps.check.appId);
const rulesetOf = (gw, repo, name) => [...repo.rulesets.values()].find((s) => s.name === name);

test('installer-1 rulesets: an absent work ruleset is created (POST, the inventory App), the Permit repo\'s adopted; a rerun writes nothing; a ruleset changed by someone is shown as a diff and replaced only after "yes"; a ruleset riftseal wrote and nobody changed is replaced without a question; someone else\'s ruleset that names the ref is updated in place after "yes"', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    exits(await provision(gw, m, ['apps']), 0);
    gw.mock.repo.rulesets.delete(1);
    const r = await run(gw, m, ['rulesets']);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /^rulesets: o\/r: no repository ruleset names refs\/heads\/main; created:$/m);
    assert.match(r.out, /^rulesets: o\/r-permits: the ruleset protect-permit-chain \(id 11\) is the one required, adopted, nothing written$/m);
    const ours = rulesetOf(gw, gw.mock.repo, RULESET_NAMES.work);
    assert.deepEqual(rulesetForm(ours), rulesetForm(workDesired(gw)));
    assert.deepEqual(gw.mock.repo.history.get(ours.id).at(-1).actor, { id: gw.apps.inventory.appId, type: 'Integration' });
    // installer-1b: the journal keeps the merge queue parameters riftseal wrote (its defaults, MERGE_QUEUE)
    assert.deepEqual(journalOf(m).rulesets.work, { id: ours.id, name: RULESET_NAMES.work, digest: rulesetDigest(ours), by: 'riftseal', merge_queue_written: { ...MERGE_QUEUE } });
    // installer-1c: a new ruleset's required check policy is strict, do_not_enforce_on_create false
    assert.deepEqual(ours.rules.find((x) => x.type === 'required_status_checks').parameters, { strict_required_status_checks_policy: true, do_not_enforce_on_create: false, required_status_checks: [{ context: 'riftseal', integration_id: gw.apps.check.appId }] });
    const writes = () => gw.mock.calls('POST', /\/rulesets$/).length + gw.mock.calls('PUT', /\/rulesets\/\d+$/).length;
    assert.equal(writes(), 1);
    exits(await run(gw, m, ['rulesets']), 0);
    assert.equal(writes(), 1, 'the rerun writes nothing');
    // someone changes riftseal's ruleset: a diff first, "yes" required
    const squash = { ...ours, rules: ours.rules.map((x) => (x.type === 'merge_queue' ? { ...x, parameters: { ...x.parameters, merge_method: 'SQUASH' } } : x)) };
    gw.mock.putRuleset(squash);
    const no = await run(gw, m, ['rulesets'], { answers: { 'Type "yes"': 'no' } });
    assert.equal(no.code, 1, said(no));
    assert.match(no.err, /^E_NOT_CONFIRMED: the ruleset of o\/r is not changed/);
    // installer-1c: only the differing field is shown
    assert.match(no.out, /differs in these fields \(- current, \+ written; the others stay as they are\):\n- rules\[merge_queue\]\.parameters\.merge_method: "SQUASH"\n\+ rules\[merge_queue\]\.parameters\.merge_method: "MERGE"\n/);
    assert.equal(writes(), 1);
    const yes = await run(gw, m, ['rulesets'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(yes.code, 0, yes.err);
    assert.equal(writes(), 2);
    assert.deepEqual(rulesetForm(rulesetOf(gw, gw.mock.repo, RULESET_NAMES.work)), rulesetForm(workDesired(gw)));
    // a form riftseal wrote earlier (the journal's digest of what is on GitHub): replaced without a question
    gw.mock.putRuleset(squash);
    const path = join(m.runtimeDir, JOURNAL_FILE);
    const j = journalOf(m);
    writeFileSync(path, JSON.stringify({ ...j, rulesets: { ...j.rulesets, work: { ...j.rulesets.work, digest: rulesetDigest(squash) } } }));
    const silent = await run(gw, m, ['rulesets']);
    assert.equal(silent.code, 0, silent.err);
    assert.deepEqual([silent.asked, writes()], [[], 3]);
    assert.match(silent.out, /^rulesets: o\/r: riftseal wrote riftseal-work \(id \d+\) and it is unchanged since \(the journal's digest\); it is replaced with the required form without a question$/m);
    // the same form again: adopted, nothing written, no question (whoever wrote it)
    const same = await run(gw, m, ['rulesets']);
    assert.deepEqual([same.code, same.asked, writes()], [0, [], 3]);
  } finally { m.cleanup(); await gw.close(); }
  // someone else's ruleset (the world's protect-main-1) with a bypass actor: updated in place, its name kept, after "yes"
  const gw2 = await githubWorld();
  const m2 = await machine(gw2);
  try {
    exits(await provision(gw2, m2, ['keys', '--owner-key', m2.ownerKey]), 0);
    exits(await provision(gw2, m2, ['apps']), 0);
    gw2.mock.putRuleset({ ...gw2.mock.repo.rulesets.get(1), bypass_actors: [{ actor_id: 5, actor_type: 'Integration', bypass_mode: 'always' }] });
    const r = await run(gw2, m2, ['rulesets'], { answers: { 'Type "yes" to replace the ruleset protect-main-1 of o\\/r': 'yes' } });
    assert.equal(r.code, 0, r.err);
    // installer-1b: the question names the bypass actor it removes, next to the diff
    assert.deepEqual(r.asked, ['Type "yes" to replace the ruleset protect-main-1 of o/r with the form above; this replaces the bypass actor Integration 5 (always) with none: ']);
    assert.match(r.out, /the others stay as they are\):\n\+ bypass_actors: \[\]\n- bypass_actors\[0\]\.actor_id: 5\n- bypass_actors\[0\]\.actor_type: "Integration"\n- bypass_actors\[0\]\.bypass_mode: "always"\n/);
    const after = gw2.mock.repo.rulesets.get(1);
    assert.deepEqual([after.name, after.bypass_actors], ['protect-main-1', []]);
    assert.equal(journalOf(m2).rulesets.work.by, 'riftseal');
  } finally { m2.cleanup(); await gw2.close(); }
});

test('installer-1 rulesets: a refused write (HTTP 403) prints the JSON and the settings page; the ruleset the operator saves is measured (by: operator); none saved is E_RULESETS', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    exits(await provision(gw, m, ['apps']), 0);
    gw.mock.repo.rulesets.delete(1);
    gw.mock.faults = { refuse: (e) => (['POST', 'PUT'].includes(e.method) && /\/rulesets/.test(e.path) ? 403 : null) };
    const none = await run(gw, m, ['rulesets'], { answers: { 'Press Enter when the ruleset is saved on o\\/r': '' } });
    assert.equal(none.code, 1, said(none));
    assert.match(none.out, /^rulesets: o\/r: save this ruleset by hand on https:\/\/github\.com\/o\/r\/settings\/rules\/new \(Import a ruleset takes this JSON\):$/m);
    assert.match(none.err, /^E_RULESETS: o\/r: the ruleset read back is not the one required \(none names the ref\)/);
    const saved = await run(gw, m, ['rulesets'], { answers: { 'Press Enter when the ruleset is saved on o\\/r': () => { gw.mock.putRuleset({ id: 60, ...workDesired(gw), source_type: 'Repository', source: 'o/r' }); return ''; } } });
    assert.equal(saved.code, 0, saved.err);
    assert.match(saved.out, /^rulesets: o\/r: riftseal-work \(id 60\) saved by the operator and measured$/m);
    assert.equal(journalOf(m).rulesets.work.by, 'operator');
  } finally { m.cleanup(); await gw.close(); }
});

/** provision-fix-1: a tunnel's UUID, and the operator's home (HOME of the environment) with its credentials file. */
const TUNNEL_UUID = '6f9619ff-8b86-4d01-b42d-00c04fc964ff';
function cloudflaredHome(m, ...ids) {
  const home = join(m.baseDir, 'operator-home');
  mkdirSync(join(home, '.cloudflared'), { recursive: true });
  for (const id of ids) writeFileSync(join(home, '.cloudflared', `${id}.json`), '{"AccountTag":"test","TunnelID":"test"}\n', { mode: 0o600 });
  m.env.HOME = home;
  // the public URL is the webhook listen address: the step's probe is answered by its own listener (no tunnel in a test)
  m.env[PUBLIC_URL] ??= `https://${m.env.RIFTSEAL_GITHUB_WEBHOOK_LISTEN}/webhook`;
  return home;
}
/** A fake cloudflared (no process runs): --version, and tunnel list --name <n> --output json from `tunnels` (name → UUID). */
const cloudflaredExec = (calls, tunnels = {}) => (cmd, args = []) => {
  calls.push([cmd, ...args]);
  if (cmd !== 'cloudflared') return macTrustExec()(cmd, args);
  if (args[0] === '--version') return { status: 0, stdout: 'cloudflared version 2026.11.1 (built 2026-11-17T13:28:58Z)\n', stderr: '' };
  if (args[0] === 'tunnel' && args[1] === 'list') {
    const name = args[args.indexOf('--name') + 1];
    const rows = tunnels[name] ? [{ id: tunnels[name], name, created_at: '2026-12-07T00:00:00Z', deleted_at: '0001-01-01T00:00:00Z', connections: [] }] : [];
    return { status: 0, stdout: JSON.stringify(rows), stderr: '' };
  }
  return { status: 1, stdout: '', stderr: 'unexpected cloudflared call' };
};

test('provision-fix-1 (1) tunnel: the config names the credentials file (credentials-file, the absolute path ~/.cloudflared/<UUID>.json of the operator); a name is resolved with cloudflared tunnel list --name <name> --output json, a UUID is taken as it is (no list); a missing credentials file, a name the list does not name, cloudflared not on the PATH and a list past its time limit are E_TUNNEL before the config is written', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    exits(await provision(gw, m, ['apps']), 0);
    const configPath = join(m.runtimeDir, TUNNEL_CONFIG);
    const calls = [];
    const exec = cloudflaredExec(calls, { 'riftseal-hook': TUNNEL_UUID, 'other-hook': '0b5c4f3e-1d2a-4b6c-8e9f-a1b2c3d4e5f6' });
    // the credentials file is missing: E_TUNNEL with its full path, nothing written
    const home = cloudflaredHome(m);
    const credentials = join(home, '.cloudflared', `${TUNNEL_UUID}.json`);
    const missing = await run(gw, m, ['tunnel'], { exec, answers: { 'Cloudflare Tunnel name': 'riftseal-hook' } });
    exits(missing, 1);
    assert.equal(missing.err, `E_TUNNEL: the tunnel's credentials file ${credentials} is missing (cloudflared tunnel create writes it in the operator's ~/.cloudflared; the config names it with credentials-file so the root service reads it); nothing was written\n`);
    assert.equal(existsSync(configPath), false);
    // a name the list does not name (another tunnel's row is not taken), a list that is not JSON, a failed list: E_TUNNEL
    assert.throws(() => tunnelId('nobody-hook', cloudflaredExec([], { 'riftseal-hook': TUNNEL_UUID })), (e) => e.code === 'E_TUNNEL' && /named 0 tunnel\(s\) of that name with a UUID, not one; give the UUID/.test(e.message));
    assert.throws(() => tunnelId('riftseal-hook', () => ({ status: 0, stdout: 'not json', stderr: '' })), (e) => e.code === 'E_TUNNEL' && /did not answer JSON/.test(e.message));
    assert.throws(() => tunnelId('riftseal-hook', () => ({ status: 1, stdout: '', stderr: 'You need to login' })), (e) => e.code === 'E_TUNNEL' && /failed \(status 1\)/.test(e.message));
    // the list past its time limit: named as the --version one is (hygiene-2 (7))
    const timedOutRun = { status: null, signal: 'SIGTERM', stdout: '', stderr: '', error: Object.assign(new Error('spawnSync cloudflared ETIMEDOUT'), { code: 'ETIMEDOUT' }) };
    assert.throws(() => tunnelId('riftseal-hook', () => timedOutRun), (e) => e.code === 'E_TUNNEL' && /^E_TUNNEL: cloudflared tunnel list gave no answer within 15 s \(the time limit, then SIGTERM\)/.test(e.message));
    assert.equal(existsSync(configPath), false);
    // cloudflared not on the PATH with a name: E_TUNNEL (the name cannot be resolved), nothing written
    const notInstalled = await run(gw, m, ['tunnel'], { exec: (cmd, args) => (cmd === 'cloudflared' ? { status: null, stdout: '', stderr: '', error: Object.assign(new Error('spawnSync cloudflared ENOENT'), { code: 'ENOENT' }) } : macTrustExec()(cmd, args)) });
    exits(notInstalled, 1);
    assert.match(notInstalled.err, /^E_TUNNEL: cloudflared is not on the PATH, so the tunnel name riftseal-hook is not resolved to its UUID/);
    assert.equal(existsSync(configPath), false);
    // the file there: the name resolved by the list, the config names the file; the step measures the public URL (its own listener)
    cloudflaredHome(m, TUNNEL_UUID);
    calls.length = 0;
    const ok = await run(gw, m, ['tunnel'], { exec });
    exits(ok, 0);
    assert.match(readFileSync(configPath, 'utf8'), new RegExp(`^tunnel: riftseal-hook\ncredentials-file: ${credentials.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}\nprotocol: http2\n`, 'm'));
    assert.deepEqual(calls.filter(([c]) => c === 'cloudflared'), [['cloudflared', '--version'], ['cloudflared', 'tunnel', 'list', '--name', 'riftseal-hook', '--output', 'json']]);
    // a UUID (any case) is the id itself: no list, the credentials file of that UUID
    calls.length = 0;
    const byId = await run(gw, { ...m, env: { ...m.env, cloudflare_tunnel: TUNNEL_UUID.toUpperCase() } }, ['tunnel'], { exec });
    exits(byId, 0);
    assert.match(readFileSync(configPath, 'utf8'), new RegExp(`^tunnel: ${TUNNEL_UUID.toUpperCase()}\ncredentials-file: ${credentials.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}\n`, 'm'));
    assert.deepEqual(calls.filter(([c]) => c === 'cloudflared'), [['cloudflared', '--version']]);
    assert.equal(tunnelId(TUNNEL_UUID.toUpperCase(), () => { throw new Error('no cloudflared call for a UUID'); }), TUNNEL_UUID);
  } finally { m.cleanup(); await gw.close(); }
});

test('provision-fix-1 (2) tunnel on macOS: provision-fix-1-f1: the PlistBuddy Add of --config /etc/cloudflared/config.yml tunnel run <name> and the daemon\'s reload are one conditional line, run only when the plist was read and holds no <string>tunnel</string> (the binary alone, as the 2026-12-07 live re-provision measured with cloudflared 2026.11.1); then the plist\'s ProgramArguments printed; the foreground run stays the alternative; the step runs none of them (no sudo, no grep, no PlistBuddy, no launchctl)', async () => {
  const cmds = tunnelCommands('darwin', '/b/runtime/cloudflared/config.yml', 'riftseal-hook');
  const P = MAC_DAEMON_PLIST;
  assert.deepEqual(cmds, [
    'sudo mkdir -p /etc/cloudflared', 'sudo cp /b/runtime/cloudflared/config.yml /etc/cloudflared/config.yml', 'sudo cloudflared service install',
    `grep -q '<string>tunnel</string>' ${P}; [ $? -eq 1 ] && { sudo /usr/libexec/PlistBuddy -c 'Add :ProgramArguments: string --config' -c 'Add :ProgramArguments: string /etc/cloudflared/config.yml' -c 'Add :ProgramArguments: string tunnel' -c 'Add :ProgramArguments: string run' -c 'Add :ProgramArguments: string riftseal-hook' ${P} && { sudo launchctl bootout system ${P}; sudo launchctl bootstrap system ${P}; }; }`,
    `/usr/libexec/PlistBuddy -c 'Print :ProgramArguments' ${P}`,
    '(or in the foreground: cloudflared tunnel --config /b/runtime/cloudflared/config.yml run riftseal-hook)',
  ]);
  assert.equal(MAC_DAEMON_PLIST, '/Library/LaunchDaemons/com.cloudflare.cloudflared.plist');
  // linux unchanged: the service install reads the config with --config
  assert.deepEqual(tunnelCommands('linux', '/b/c.yml', 'h'), ['sudo cloudflared --config /b/c.yml service install', 'sudo systemctl start cloudflared', '(or in the foreground: cloudflared tunnel --config /b/c.yml run h)']);
  // the step on darwin prints them and runs only cloudflared --version and tunnel list
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    exits(await provision(gw, m, ['apps']), 0);
    cloudflaredHome(m, TUNNEL_UUID);
    const calls = [];
    const r = await run(gw, m, ['tunnel'], { exec: cloudflaredExec(calls, { 'riftseal-hook': TUNNEL_UUID }), answers: { 'Cloudflare Tunnel name': 'riftseal-hook' } });
    exits(r, 0);
    const printed = tunnelCommands('darwin', join(m.runtimeDir, TUNNEL_CONFIG), 'riftseal-hook').map((c) => `    ${c}`).join('\n');
    assert.ok(r.out.includes(`this step runs nothing as root):\n${printed}\n`), r.out);
    assert.deepEqual([...new Set(calls.map(([c]) => c))].filter((c) => c !== 'security' && c !== 'plutil'), ['cloudflared']);
    assert.deepEqual(calls.filter(([c]) => c === 'cloudflared').map((c) => c.slice(1, 3).join(' ')), ['--version', 'tunnel list']);
  } finally { m.cleanup(); await gw.close(); }
});

/**
 * A TCP forwarder: the "tunnel" from the public port to the webhook listen address. audit-5 F1 (M23): it listens on port 0 from the
 * start (its port is the public URL's, so nothing takes it in between) and refuses every connection until `run(toPort)` (the tunnel
 * runs); `stop()` closes it. @returns { port, run, stop }
 */
async function forwarder() {
  const open = new Set();
  let toPort = null;
  const srv = createServer((sock) => {
    open.add(sock);
    if (toPort === null) { sock.destroy(); return; }
    const up = connect(toPort, '127.0.0.1');
    open.add(up);
    sock.pipe(up).pipe(sock);
    up.on('error', () => sock.destroy()); sock.on('error', () => up.destroy());
  });
  const port = await listenZero(srv);
  // a keep-alive client socket would hold close() open: every piped socket is destroyed
  return { port, run: (to) => { toPort = to; }, stop: () => new Promise((r) => { for (const x of open) x.destroy(); srv.close(() => r()); }) };
}

test('installer-1 tunnel: the config.yml (http2, the hostname, the listen address, the webhook certificate as the origin CA) in the runtime directory; cloudflared only asked its version, the sudo service install printed for the operator; a public URL not reached waits for the Enter and is probed again; a second failure is E_TUNNEL', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  let tunnel = null;
  try {
    tunnel = await forwarder();
    m.env[PUBLIC_URL] = `https://127.0.0.1:${tunnel.port}/webhook`;
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    exits(await provision(gw, m, ['apps']), 0);
    // provision-fix-1: the operator's home with the tunnel's credentials file; cloudflared tunnel list names the tunnel's UUID
    const home = cloudflaredHome(m, TUNNEL_UUID);
    const calls = [];
    const exec = cloudflaredExec(calls, { 'riftseal-hook': TUNNEL_UUID });
    const down = await run(gw, m, ['tunnel'], { exec, answers: { 'Cloudflare Tunnel name': 'riftseal-hook', 'Press Enter when the tunnel runs': '' } });
    assert.equal(down.code, 1, said(down));
    assert.match(down.err, /^E_TUNNEL: /);
    const hookPort = m.env.RIFTSEAL_GITHUB_WEBHOOK_LISTEN.split(':')[1];
    const up = await run(gw, m, ['tunnel'], { exec, answers: { 'Press Enter when the tunnel runs': () => { tunnel.run(Number(hookPort)); return ''; } } });
    assert.equal(up.code, 0, up.err);
    assert.match(up.out, /^tunnel: not reached yet: /m);
    assert.match(up.out, /^tunnel: measured: the public URL reached this runtime \(401 to an unsigned probe\)/m);
    const configPath = join(m.runtimeDir, TUNNEL_CONFIG);
    assert.equal(readFileSync(configPath, 'utf8'), ['# Cloudflare Tunnel of the RiftSeal webhook, written by riftseal-provision tunnel', 'tunnel: riftseal-hook', `credentials-file: ${join(home, '.cloudflared', `${TUNNEL_UUID}.json`)}`, 'protocol: http2', 'ingress:',
      '  - hostname: 127.0.0.1', `    service: https://127.0.0.1:${hookPort}`, '    originRequest:', `      caPool: ${join(m.baseDir, '.coderifts/keys/github-webhook.cert.pem')}`, '      originServerName: localhost', '  - service: http_status:404', ''].join('\n'));
    assert.match(up.out, new RegExp(`^ {4}sudo cp ${configPath.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')} /etc/cloudflared/config\\.yml$`, 'm'));
    assert.match(up.out, /^ {4}sudo cloudflared service install$/m);
    // nothing was run but the version question and (provision-fix-1) the tunnel list: no install, no sudo, no service
    const list = ['cloudflared', 'tunnel', 'list', '--name', 'riftseal-hook', '--output', 'json'];
    assert.deepEqual(calls.filter(([c]) => c !== 'security' && c !== 'plutil'), [['cloudflared', '--version'], list, ['cloudflared', '--version'], list]);
    assert.equal(journalOf(m).tunnel.hostname, '127.0.0.1');
    assert.match((await provision(gw, m, ['status'])).out, new RegExp(`^tunnel: 127\\.0\\.0\\.1 → https://127\\.0\\.0\\.1:${hookPort} measured`, 'm'));
  } finally { await tunnel?.stop(); m.cleanup(); await gw.close(); }
});

test('installer-1 the RP ID: credentials registered for another RP ID are E_CREDENTIALS_RP_ID with the re-enrollment; after an RP ID change the mandate signed for the old one is not adopted, the approver step says what moves, and credentials enrolled for the new RP ID are signed', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    const old = Object.values(m.creds).map((c) => ({ ...c.entry, rp_id: 'approve.old.invalid' }));
    writeFileSync(join(m.baseDir, 'credentials-old.json'), JSON.stringify(old));
    const r = await provision(gw, m, ['run', '--credentials', 'credentials-old.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(r.code, 1, said(r));
    assert.match(r.err, /^E_CREDENTIALS_RP_ID: credentials \[0\] \(approve\.old\.invalid\), \[1\] \(approve\.old\.invalid\), \[2\] \(approve\.old\.invalid\) are registered for another RP ID than approve\.riftseal\.invalid; a WebAuthn key signs only for the RP ID it was registered for: enroll the keys again \(riftseal-provision approver, then riftseal-provision env, then node bin\/riftseal-approver\.js serve --env runtime\/riftseal\.env \(restarted with the new environment\), then node bin\/riftseal-approver\.js enroll --env runtime\/riftseal\.env/);
    // signed for the D2 RP ID (the entries name none: the RP ID it is signed with)
    const ok = await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(ok.code, 0, ok.err);
    assert.equal(journalOf(m).steps.sign.result.rp_id, 'approve.riftseal.invalid');
    // a real name: the operator's new RP ID and origin (the hosts lines for it in place)
    const port = new URL(m.env.RIFTSEAL_APPROVAL_ORIGIN).port;
    Object.assign(m.env, { RIFTSEAL_RP_ID: 'approve.example.test', RIFTSEAL_APPROVAL_ORIGIN: `https://approve.example.test:${port}` });
    appendFileSync(m.hostsFile, '127.0.0.1 approve.example.test\n::1 approve.example.test\n');
    const stale = await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(stale.code, 1, said(stale));
    assert.match(stale.err, /^E_CREDENTIALS_RP_ID: the mandate is signed with credentials registered for approve\.riftseal\.invalid, and the RP ID is now approve\.example\.test; /);
    const ap = await provision(gw, m, ['approver']);
    assert.equal(ap.code, 0, ap.err);
    assert.match(ap.out, /^approver: the RP ID changes from approve\.riftseal\.invalid to approve\.example\.test: the approval origin is now https:\/\/approve\.example\.test:\d+, the page certificate is issued again for approve\.example\.test/m);
    assert.match(ap.out, /^approver page certificate: issued: .*self-signed leaf for approve\.example\.test/m);
    assert.match(ap.out, /^ {4}riftseal-provision run --credentials runtime\/approver-credentials\.json$/m);
    const fresh = [credential('approver'), credential('approver'), credential('owner')].map((c) => ({ ...c.entry, rp_id: 'approve.example.test' }));
    writeFileSync(join(m.baseDir, 'credentials-new.json'), JSON.stringify(fresh));
    const signed = await provision(gw, m, ['run', '--credentials', 'credentials-new.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(signed.code, 0, signed.err);
    assert.match(signed.out, /^sign: credentials-new\.json is not the credentials file signed before; the mandate is signed again with it$/m);
    assert.deepEqual([journalOf(m).steps.sign.result.rp_id, journalOf(m).steps.sign.result.mandate_version], ['approve.example.test', 2]);
  } finally { m.cleanup(); await gw.close(); }
});

test('installer-1 status: the steps left in the operator\'s order (apps create while an App ID is missing, then the STEPS, the rulesets and the tunnel)', async () => {
  const gw = await githubWorld();
  const m = await bareMachine(gw);
  try {
    const st = await provision(gw, m, ['status']);
    assert.match(st.out, /^steps left, in order: keys, apps create, apps, writers, sign, store, approver, env, rulesets, tunnel\nnext step: keys$/m);
    assert.match(st.out, /^ {2}- Apps: riftseal-provision apps create posts each manifest from a local page; on GitHub you confirm "Create GitHub App" and install it/m);
  } finally { m.cleanup(); await gw.close(); }
});

// the chain ruleset form is the Permit repo's two exact branch names (the preflight's chain-ruleset line reads exactly these)
test('installer-1 rulesets: the Permit repo ruleset names refs/heads/coderifts/permits and refs/heads/coderifts/receipts, non_fast_forward and deletion, no bypass actor', () => {
  assert.deepEqual(chainRuleset().conditions.ref_name.include, ['refs/heads/coderifts/permits', 'refs/heads/coderifts/receipts']);
  assert.deepEqual([chainRuleset().rules.map((x) => x.type), chainRuleset().bypass_actors], [['non_fast_forward', 'deletion'], []]);
});

test('installer-1b the RP ID: an entry without rp_id inherits nothing (E_CREDENTIALS_RP_ID by its index, with the one-time migration); a sign record without rp_id is not adopted; the software authenticator\'s line says its key signs for any RP ID', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    // an enrollment from before installer-1: entries [0] and [2] without rp_id
    const list = Object.values(m.creds).map((c, i) => (i === 1 ? c.entry : Object.fromEntries(Object.entries(c.entry).filter(([k]) => k !== 'rp_id'))));
    writeFileSync(join(m.baseDir, 'credentials-pre.json'), JSON.stringify(list));
    const pre = await provision(gw, m, ['run', '--credentials', 'credentials-pre.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(pre.code, 1, said(pre));
    assert.match(pre.err, /^E_CREDENTIALS_RP_ID: credentials \[0\], \[2\] name no RP ID \("rp_id", written by the enrollment since installer-1\); a WebAuthn key signs only for the RP ID it was registered for, and an entry without it is not taken for approve\.riftseal\.invalid: once, for each entry without "rp_id": if the key was enrolled at the approver page of approve\.riftseal\.invalid, add "rp_id": "approve\.riftseal\.invalid" to its entry in the credentials file; otherwise enroll it again \(riftseal-provision approver, then /);
    assert.equal(journalOf(m).steps.sign, undefined, 'nothing signed');
    // the migration as printed: rp_id added by hand, then the same command signs
    writeFileSync(join(m.baseDir, 'credentials-pre.json'), JSON.stringify(list.map((e) => ({ ...e, rp_id: 'approve.riftseal.invalid' }))));
    const migrated = await provision(gw, m, ['run', '--credentials', 'credentials-pre.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(migrated.code, 0, migrated.err);
    // a sign record of an earlier version (no rp_id): not adopted
    const path = join(m.runtimeDir, JOURNAL_FILE);
    const j = journalOf(m);
    const { rp_id: dropped, ...result } = j.steps.sign.result;
    assert.equal(dropped, 'approve.riftseal.invalid');
    writeFileSync(path, JSON.stringify({ ...j, steps: { ...j.steps, sign: { ...j.steps.sign, result } } }));
    const legacy = await provision(gw, m, ['sign', '--credentials', 'credentials-pre.json']);
    assert.equal(legacy.code, 1, said(legacy));
    assert.match(legacy.err, /^E_CREDENTIALS_RP_ID: the journal's record of the signed mandate names no RP ID \(signed before the RP ID was recorded\), so it is not known that its credentials are for approve\.riftseal\.invalid; once, for each entry without "rp_id": /);
    assert.doesNotMatch(legacy.out, /adopting the existing result/);
  } finally { m.cleanup(); await gw.close(); }
  // the software authenticator: said, not checked
  const gw2 = await githubWorld();
  const m2 = await machine(gw2);
  const stateDir = mkdtempSync(join(tmpdir(), 'rs-authenticator-'));
  try {
    exits(await provision(gw2, m2, ['keys', '--owner-key', m2.ownerKey]), 0);
    exits(await provision(gw2, m2, ['credentials', '--software-authenticator', '--state', join(stateDir, 'sa.json')]), 0);
    const sw = await provision(gw2, m2, ['run'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(sw.code, 0, sw.err);
    assert.match(sw.out, /^approver credentials: software authenticator, not a passkey; a software key signs for any RP ID, so no RP ID is checked \(the RP ID recorded for this signature: approve\.riftseal\.invalid\)$/m);
  } finally { rmSync(stateDir, { recursive: true, force: true }); m2.cleanup(); await gw2.close(); }
});

/** Whether a TCP port on 127.0.0.1 accepts a connection. */
const accepts = (port) => new Promise((resolve) => { const s = connect(port, '127.0.0.1'); s.on('connect', () => { s.destroy(); resolve(true); }); s.on('error', () => resolve(false)); });

test('installer-1b apps create: the page\'s port stays open while the step waits for the Enter (no timer); a SIGINT closes it, then the signal is raised again: the process ends by SIGINT, the handler removed', async () => {
  const mod = new URL('../src/provision/apps-create.js', import.meta.url).href;
  const child = (body) => trackChild(spawn(process.execPath, ['--input-type=module', '-e', `import { manifestServer } from ${JSON.stringify(mod)};\n${body}`], { stdio: ['ignore', 'pipe', 'pipe'] }));
  const portOf = (c) => new Promise((resolve) => { let b = ''; c.stdout.on('data', (d) => { b += d; const mm = /^port (\d+)$/m.exec(b); if (mm) resolve(Number(mm[1])); }); });
  const exit = (c) => new Promise((resolve) => c.on('exit', (code, signal) => resolve({ code, signal })));
  // the close measured before the signal is raised again: the injected reraise reports what it sees, then exits 130
  const a = child(`const before = process.listenerCount('SIGINT'); const p = await manifestServer({ reraise: async () => { const { connect } = await import('node:net'); const open = await new Promise((r) => { const s = connect(p.port, '127.0.0.1'); s.on('connect', () => { s.destroy(); r(true); }); s.on('error', () => r(false)); }); console.log('reraised open=' + open + ' listeners=' + process.listenerCount('SIGINT') + ' before=' + before); process.exit(130); } }); console.log('port ' + p.port); setInterval(() => {}, 1000);`);
  const out = []; a.stdout.on('data', (d) => out.push(String(d)));
  const port = await portOf(a);
  await new Promise((r) => setTimeout(r, 1500));
  assert.equal(await accepts(port), true, 'open while waiting (1500 ms)');
  const ended = exit(a);
  a.kill('SIGINT');
  assert.deepEqual(await ended, { code: 130, signal: null });
  assert.match(out.join(''), /^reraised open=false listeners=0 before=0$/m);
  assert.equal(await accepts(port), false);
  // the default reraise: the process ends by the signal
  const b = child('const p = await manifestServer(); console.log(\'port \' + p.port); setInterval(() => {}, 1000);');
  const port2 = await portOf(b);
  const ended2 = exit(b);
  b.kill('SIGINT');
  assert.deepEqual(await ended2, { code: null, signal: 'SIGINT' });
  assert.equal(await accepts(port2), false);
});

/** The work ruleset of the world (protect-main-1) with these required checks and status check parameters. */
function workWith(gw, checks, params = { strict_required_status_checks_policy: true, do_not_enforce_on_create: false }) {
  const s = gw.mock.repo.rulesets.get(1);
  gw.mock.putRuleset({ ...s, rules: s.rules.map((x) => (x.type === 'required_status_checks' ? { ...x, parameters: { ...params, required_status_checks: checks } } : x)) });
}
const FOREIGN = [{ context: 'CodeRifts / issuer integration', integration_id: 2860592 }, { context: 'CodeRifts / contract-gate', integration_id: 15368 }];

test('installer-1c rulesets: the other required checks of the repo stay: two foreign checks without riftseal → one PUT that keeps both (their order, strict, do_not_enforce_on_create) and adds riftseal, the diff only the added check; three checks with riftseal → adopted, no write; a missing merge queue parameter is filled and shown, an existing one kept', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    exits(await provision(gw, m, ['apps']), 0);
    const writes = () => gw.mock.calls('POST', /\/rulesets$/).length + gw.mock.calls('PUT', /\/rulesets\/\d+$/).length;
    workWith(gw, FOREIGN);
    const r = await run(gw, m, ['rulesets'], { answers: { 'Type "yes" to replace the ruleset protect-main-1 of o\\/r with the form above: $': 'yes' } });
    assert.equal(r.code, 0, r.err);
    assert.equal(writes(), 1);
    const id = gw.apps.check.appId;
    assert.match(r.out, new RegExp(`differs in these fields \\(- current, \\+ written; the others stay as they are\\):\\n\\+ rules\\[required_status_checks\\]\\.parameters\\.required_status_checks\\[riftseal\\]\\.context: "riftseal"\\n\\+ rules\\[required_status_checks\\]\\.parameters\\.required_status_checks\\[riftseal\\]\\.integration_id: ${id}\\n`));
    assert.deepEqual(gw.mock.repo.rulesets.get(1).rules.find((x) => x.type === 'required_status_checks').parameters,
      { strict_required_status_checks_policy: true, do_not_enforce_on_create: false, required_status_checks: [...FOREIGN, { context: 'riftseal', integration_id: id }] });
    // three checks, riftseal among them (another order): adopted, nothing written
    workWith(gw, [FOREIGN[0], { context: 'riftseal', integration_id: id }, FOREIGN[1]]);
    const three = await run(gw, m, ['rulesets']);
    assert.deepEqual([three.code, three.asked, writes()], [0, [], 1]);
    assert.match(three.out, /^rulesets: o\/r: the ruleset protect-main-1 \(id 1\) is the one required, adopted, nothing written$/m);
    // riftseal bound to another App: replaced in its place, the foreign checks kept
    workWith(gw, [FOREIGN[0], { context: 'riftseal', integration_id: 1 }, FOREIGN[1]]);
    const moved = await run(gw, m, ['rulesets'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(moved.code, 0, moved.err);
    assert.match(moved.out, new RegExp(`\\n- rules\\[required_status_checks\\]\\.parameters\\.required_status_checks\\[riftseal\\]\\.integration_id: 1\\n\\+ rules\\[required_status_checks\\]\\.parameters\\.required_status_checks\\[riftseal\\]\\.integration_id: ${id}\\n`));
    assert.deepEqual(gw.mock.repo.rulesets.get(1).rules.find((x) => x.type === 'required_status_checks').parameters.required_status_checks, [FOREIGN[0], { context: 'riftseal', integration_id: id }, FOREIGN[1]]);
    // the merge queue: an existing grouping_strategy kept, a missing timeout filled with riftseal's default (and shown)
    const s = gw.mock.repo.rulesets.get(1);
    gw.mock.putRuleset({ ...s, rules: s.rules.map((x) => (x.type === 'merge_queue' ? { ...x, parameters: Object.fromEntries(Object.entries({ ...x.parameters, grouping_strategy: 'HEADGREEN' }).filter(([k]) => k !== 'check_response_timeout_minutes')) } : x)) });
    const mq = await run(gw, m, ['rulesets'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(mq.code, 0, mq.err);
    assert.match(mq.out, /the others stay as they are\):\n\+ rules\[merge_queue\]\.parameters\.check_response_timeout_minutes: 60\n/);
    assert.deepEqual(gw.mock.repo.rulesets.get(1).rules.find((x) => x.type === 'merge_queue').parameters, { ...MERGE_QUEUE, grouping_strategy: 'HEADGREEN' });
    assert.deepEqual(journalOf(m).rulesets.work.merge_queue_written, { ...MERGE_QUEUE, grouping_strategy: 'HEADGREEN' });
  } finally { m.cleanup(); await gw.close(); }
});

// ---- installer-2: the issuer endpoint's address and certificate names from the journal ----

const runtimeEnv = (listen) => ({ RIFTSEAL_RUNTIME_DIR: 'runtime', RIFTSEAL_RUNTIME_STORE_BACKEND: 'soft', RIFTSEAL_RUNTIME_PROFILE: 'solo', RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: 'https://approve.riftseal.invalid:8444', RIFTSEAL_RUNTIME_RP_ID: 'approve.riftseal.invalid', RIFTSEAL_RUNTIME_WORKLOAD_ID: 'spiffe://riftseal.test/x', ...(listen === undefined ? {} : { RIFTSEAL_ISSUER_LISTEN: listen }) });

test('installer-2b parseSan, isLoopback, one journal save, approver address', () => {
  assert.deepEqual(parseSan('LocalHost, localhost, Issuer.Example.Test, issuer.example.test').list, ['localhost', 'issuer.example.test']);
  assert.deepEqual(parseSan('192.0.2.10, 127.0.0.1').list, ['192.0.2.10', '127.0.0.1']);
  for (const bad of ['0.0.0.0', '192.168.001.001', '192.168.1', '256.1.2.3', '1.2.3.4.5']) {
    assert.equal(parseSan(bad).error, `${bad}: not an IPv4 address`);
  }
  assert.equal(isLoopback('127.0.0.1'), true);
  assert.equal(isLoopback('127.0.0.2'), true);
  assert.equal(isLoopback('127.999.999.999'), false);
  assert.equal(isLoopback('localhost'), true);
  assert.equal(isLoopback('::1'), true);
  assert.equal(isLoopback('0.0.0.0'), false);
  assert.deepEqual([approverIssuerAddress('0.0.0.0:8443'), approverIssuerAddress('[::]:8443'), approverIssuerAddress('192.0.2.10:9443'), approverIssuerAddress(null)], ['127.0.0.1:8443', '[::]:8443', '192.0.2.10:9443', '']);
  const dir = mkdtempSync(join(tmpdir(), 'rs-issuer-journal-'));
  try {
    const j = new Journal(dir);
    j.recordIssuer({ listen: '127.0.0.1:8443', san: [], at: 1 });
    j.remember({ RIFTSEAL_ISSUER_LISTEN: '127.0.0.1:8443', other: 'kept' });
    const before = readFileSync(j.path);
    assert.throws(() => j.recordIssuerDecision({ listen: '192.0.2.10:9443', san: ['issuer.example.test'], at: 2 }, () => { throw new Error('after record'); }), /after record/);
    assert.deepEqual(readFileSync(j.path), before);
    const again = new Journal(dir);
    assert.deepEqual([again.issuer().listen, again.answer('RIFTSEAL_ISSUER_LISTEN'), again.answer('other')], ['127.0.0.1:8443', '127.0.0.1:8443', 'kept']);
    again.recordIssuerDecision({ listen: '192.0.2.10:9443', san: ['issuer.example.test'], at: 2 });
    assert.deepEqual([again.issuer().listen, again.issuer().san, again.answer('RIFTSEAL_ISSUER_LISTEN')], ['192.0.2.10:9443', ['issuer.example.test'], '192.0.2.10:9443']);
  } finally { rmSync(dir, { recursive: true, force: true }); }
  const writes = [];
  const fake = (record, env) => ({ journal: { issuer: () => record, result: (s) => (s === 'keys' ? { issuer_listen: record ? null : env.RIFTSEAL_ISSUER_LISTEN } : null), answer: () => undefined, recordIssuer: (e) => writes.push(e) }, options: {}, env, now: () => 1, out: () => {} });
  assert.throws(() => issuerRecord(fake({ listen: '127.0.0.1:8443', san: [] }, { RIFTSEAL_ISSUER_LISTEN: '[::1]:8443' }), (c, k) => c.env[k]), (e) => e.code === 'E_OPERATOR_INPUT' && /\[::1\]:8443 is an IPv6 address: the certificate carries IPv4 addresses and DNS names/.test(e.message));
  assert.throws(() => issuerRecord(fake(null, { RIFTSEAL_ISSUER_LISTEN: '[::]:8443' }), (c, k) => c.env[k]), (e) => e.code === 'E_OPERATOR_INPUT' && /\[::\]:8443 is an IPv6 address/.test(e.message));
  assert.equal(writes.length, 0);
});

const certNames = (m) => certSan(readFileSync(join(m.baseDir, '.coderifts/keys/issuer-tls.cert.pem')));
const certKey = (m) => new X509Certificate(readFileSync(join(m.baseDir, '.coderifts/keys/issuer-tls.cert.pem'))).publicKey.export({ type: 'spki', format: 'der' }).toString('hex');

test('installer-2 keys: a new provisioning asked without an answer records 127.0.0.1:8443 and no extra name, the certificate names 127.0.0.1 and localhost; given a wildcard listen address with a name and an IP, it records them, the certificate names them, agent.json names the DNS name, the status says network', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    delete m.env.RIFTSEAL_ISSUER_LISTEN; delete m.env.RIFTSEAL_ISSUER_SAN;
    const r = await provision(gw, m, ['keys', '--owner-key', m.ownerKey], { answers: { 'Issuer endpoint listen address': '', 'Names the agents of other machines': '' } });
    assert.equal(r.code, 0, r.err);
    assert.deepEqual(r.asked.map((q) => q.replace(/ \(Enter: .*$/, '')).slice(-2), [
      'Issuer endpoint listen address for the agents (host:port; another machine\'s agent needs a non-loopback address)',
      'Names the agents of other machines reach the issuer under, for its certificate (DNS names and IPv4 addresses, comma-separated)']);
    const j = journalOf(m);
    assert.deepEqual([j.issuer.listen, j.issuer.san, j.steps.keys.result.issuer_listen], ['127.0.0.1:8443', [], '127.0.0.1:8443']);
    assert.deepEqual(certNames(m), ['IP:127.0.0.1', 'DNS:localhost']);
    assert.match((await provision(gw, m, ['status'])).out, /^issuer endpoint: 127\.0\.0\.1:8443 \(loopback: agents on this machine only\); certificate names IP:127\.0\.0\.1, DNS:localhost$/m);
  } finally { m.cleanup(); await gw.close(); }
  const gw2 = await githubWorld();
  const m2 = await machine(gw2);
  try {
    const port = await freePort();
    Object.assign(m2.env, { RIFTSEAL_ISSUER_LISTEN: `0.0.0.0:${port}`, RIFTSEAL_ISSUER_SAN: 'issuer.example.test, 192.0.2.10' });
    exits(await provision(gw2, m2, ['keys', '--owner-key', m2.ownerKey]), 0);
    assert.deepEqual(journalOf(m2).issuer.san, ['issuer.example.test', '192.0.2.10']);
    assert.deepEqual(certNames(m2), ['IP:127.0.0.1', 'DNS:localhost', 'DNS:issuer.example.test', 'IP:192.0.2.10']);
    exits(await provision(gw2, m2, ['apps']), 0);
    const e = await enroll(m2);
    const ok = await provision(gw2, m2, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m2.agentHome]);
    assert.equal(ok.code, 0, ok.err);
    assert.equal(JSON.parse(readFileSync(join(m2.agentHome, 'agent.json'), 'utf8')).issuer, `issuer.example.test:${port}`);
    assert.match((await provision(gw2, m2, ['status'])).out, new RegExp(`^issuer endpoint: 0\\.0\\.0\\.0:${port} \\(network: agents reach it at issuer\\.example\\.test:${port}\\); certificate names IP:127\\.0\\.0\\.1, DNS:localhost, DNS:issuer\\.example\\.test, IP:192\\.0\\.2\\.10$`, 'm'));
    // a wildcard listen address without a name: refused (no address an agent could use)
    const bare = await machine(gw2);
    try {
      Object.assign(bare.env, { RIFTSEAL_ISSUER_LISTEN: `0.0.0.0:${port}` });
      const w = await provision(gw2, bare, ['keys', '--owner-key', bare.ownerKey]);
      assert.equal(w.code, 1, said(w));
      assert.match(w.err, /^E_OPERATOR_INPUT: RIFTSEAL_ISSUER_LISTEN 0\.0\.0\.0:\d+ is a wildcard address: RIFTSEAL_ISSUER_SAN names the address the agents use/);
      for (const listen of ['[::1]:8443', '[::]:8443']) {
        bare.env.RIFTSEAL_ISSUER_LISTEN = listen;
        const v6 = await provision(gw2, bare, ['keys', '--owner-key', bare.ownerKey]);
        assert.equal(v6.code, 1, said(v6));
        assert.match(v6.err, new RegExp(`^E_OPERATOR_INPUT: RIFTSEAL_ISSUER_LISTEN: ${listen.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} is an IPv6 address: the certificate carries IPv4 addresses and DNS names; an IPv6 listen address is not supported`));
      }
      assert.equal(journalOf(bare).issuer, undefined);
    } finally { bare.cleanup(); }
  } finally { m2.cleanup(); await gw2.close(); }
});

test('installer-2 env: an earlier journal without the issuer record adopts its listen address, no extra name, with one journal write and nothing else (the environment file unchanged); the status names it; a SAN that differs from the certificate is shown as a difference, "no" changes nothing, "yes" issues it again for the same TLS key', async () => {
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw);
  try {
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    exits(await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } }), 0);
    // the journal of an earlier version: no issuer record
    const path = join(m.runtimeDir, JOURNAL_FILE);
    const { issuer: _dropped, ...earlier } = journalOf(m);
    writeFileSync(path, JSON.stringify(earlier));
    const envBefore = readFileSync(join(m.runtimeDir, 'riftseal.env'));
    const certBefore = readFileSync(join(m.baseDir, '.coderifts/keys/issuer-tls.cert.pem'));
    const a = await provision(gw, m, ['env']);
    assert.equal(a.code, 0, a.err);
    assert.match(a.out, new RegExp(`^issuer endpoint: adopted from the earlier journal: ${m.env.RIFTSEAL_ISSUER_LISTEN.replace(/\./g, '\\.')}, no extra names \\(recorded once; `, 'm'));
    assert.match(a.out, /^env: done \(\d+\), inputs unchanged, adopting the existing result$/m);
    const after = journalOf(m);
    const { issuer, ...rest } = after;
    assert.deepEqual(rest, earlier, 'the only journal change is the issuer record');
    assert.deepEqual([issuer.listen, issuer.san, issuer.adopted], [m.env.RIFTSEAL_ISSUER_LISTEN, [], true]);
    assert.deepEqual(readFileSync(join(m.runtimeDir, 'riftseal.env')), envBefore);
    assert.deepEqual(readFileSync(join(m.baseDir, '.coderifts/keys/issuer-tls.cert.pem')), certBefore);
    assert.match(readFileSync(join(m.runtimeDir, 'riftseal.env'), 'utf8'), new RegExp(`^RIFTSEAL_ISSUER_LISTEN=${m.env.RIFTSEAL_ISSUER_LISTEN.replace(/\./g, '\\.')}$`, 'm'));
    assert.match((await provision(gw, m, ['status'])).out, /^issuer endpoint: 127\.0\.0\.1:\d+ \(loopback: agents on this machine only\); certificate names IP:127\.0\.0\.1, DNS:localhost; adopted from the earlier journal/m);
    const again = await provision(gw, m, ['env']);
    assert.doesNotMatch(again.out, /adopted from the earlier journal/);
    // another name: the difference, "no" leaves the certificate and the record as they are
    m.env.RIFTSEAL_ISSUER_SAN = 'issuer.example.test';
    const no = await provision(gw, m, ['env'], { answers: { 'Type "yes" to issue the issuer endpoint certificate again': 'no' } });
    assert.equal(no.code, 1, said(no));
    assert.match(no.out, /names IP:127\.0\.0\.1, DNS:localhost; the record needs \(- in the certificate only, \+ to add\):\n\+ DNS:issuer\.example\.test\n/);
    assert.match(no.err, /^E_NOT_CONFIRMED: the issuer endpoint certificate is not issued again/);
    assert.deepEqual(readFileSync(join(m.baseDir, '.coderifts/keys/issuer-tls.cert.pem')), certBefore);
    assert.deepEqual(journalOf(m).issuer.san, []);
    const keyBefore = certKey(m);
    const journalBefore = readFileSync(path);
    const crashed = await provision(gw, m, ['env'], { faults: { crashAt: 'issuer:after-record' }, answers: { 'Type "yes" to issue the issuer endpoint certificate again': 'yes' } });
    assert.equal(crashed.code, 'interrupted');
    assert.deepEqual(readFileSync(path), journalBefore, 'a throw after the record is staged leaves the old journal');
    assert.deepEqual(certNames(m), ['IP:127.0.0.1', 'DNS:localhost', 'DNS:issuer.example.test']);
    assert.equal(certKey(m), keyBefore, 'the same TLS key');
    delete m.env.RIFTSEAL_ISSUER_SAN;
    const dropped = await provision(gw, m, ['env'], { answers: { 'Type "yes" to issue the issuer endpoint certificate again': 'no' } });
    assert.equal(dropped.code, 1, said(dropped));
    assert.match(dropped.out, /- DNS:issuer\.example\.test/);
    assert.deepEqual(readFileSync(path), journalBefore);
    m.env.RIFTSEAL_ISSUER_SAN = 'issuer.example.test';
    const yes = await provision(gw, m, ['env']);
    assert.equal(yes.code, 0, yes.err);
    assert.deepEqual(certNames(m), ['IP:127.0.0.1', 'DNS:localhost', 'DNS:issuer.example.test']);
    assert.equal(certKey(m), keyBefore, 'the same TLS key');
    assert.deepEqual([journalOf(m).issuer.listen, journalOf(m).issuer.san, journalOf(m).answers.RIFTSEAL_ISSUER_LISTEN], [m.env.RIFTSEAL_ISSUER_LISTEN, ['issuer.example.test'], m.env.RIFTSEAL_ISSUER_LISTEN]);
    const port = m.env.RIFTSEAL_ISSUER_LISTEN.split(':')[1];
    m.env.RIFTSEAL_ISSUER_LISTEN = `192.0.2.10:${port}`;
    const moved = await provision(gw, m, ['env'], { answers: { 'Type "yes" to issue the issuer endpoint certificate again': 'yes' } });
    assert.equal(moved.code, 0, moved.err);
    assert.deepEqual([journalOf(m).issuer.listen, journalOf(m).answers.RIFTSEAL_ISSUER_LISTEN], [`192.0.2.10:${port}`, `192.0.2.10:${port}`]);
    assert.match(readFileSync(join(m.runtimeDir, 'riftseal.env'), 'utf8'), new RegExp(`^RIFTSEAL_ISSUER_LISTEN=192\\.0\\.2\\.10:${port}$`, 'm'));
    const rerun = await provision(gw, m, ['env']);
    assert.equal(rerun.code, 0, rerun.err);
    assert.match(rerun.out, /adopting the existing result/);
    assert.doesNotMatch(rerun.out, /issuer endpoint: recorded/);
    assert.equal(journalOf(m).issuer.listen, `192.0.2.10:${port}`);
    assert.doesNotMatch(yes.out + yes.err, /PRIVATE KEY/);
    assert.doesNotMatch(readFileSync(path, 'utf8'), /PRIVATE KEY/);
  } finally { m.cleanup(); await gw.close(); }
});

test('installer-2 serve: without RIFTSEAL_ISSUER_LISTEN in the environment the runtime configuration stops with E_ISSUER_LISTEN (no loopback fallback); the preflight line fails the same way', async () => {
  assert.throws(() => runtimeConfig(runtimeEnv(), tmpdir()),
    (e) => e instanceof Error && e.code === undefined && e.message.startsWith('E_ISSUER_LISTEN: RIFTSEAL_ISSUER_LISTEN is not in the environment'));
  for (const bad of ['', '8443', ':8443', '*:8443', '127.0.0.1', '127.0.0.1:8443 ']) {
    assert.throws(() => runtimeConfig(runtimeEnv(bad), tmpdir()), (e) => e.message.startsWith('E_ISSUER_LISTEN:'), bad);
  }
  assert.throws(() => runtimeConfig(runtimeEnv('not a host'), tmpdir()), (e) => e.message === 'E_ISSUER_LISTEN: RIFTSEAL_ISSUER_LISTEN must be "host:port" (the issuer endpoint)');
  for (const listen of ['[::1]:8443', '[::]:8443']) {
    assert.throws(() => runtimeConfig(runtimeEnv(listen), tmpdir()), (e) => e.message === `E_ISSUER_LISTEN: RIFTSEAL_ISSUER_LISTEN ${listen} is an IPv6 address: the certificate carries IPv4 addresses and DNS names; an IPv6 listen address is not supported`, listen);
  }
  const line = await issuerEndpointCheck({ RIFTSEAL_RUNTIME_DIR: 'runtime' }, tmpdir());
  assert.deepEqual([line.ok, line.detail.startsWith('E_ISSUER_LISTEN: ')], [false, true]);
});

/** The first non-loopback IPv4 address of this machine (the second machine's view of the deployment), or null. */
const lanAddress = () => Object.values(networkInterfaces()).flat().find((i) => i && !i.internal && i.family === 'IPv4')?.address ?? null;

test('installer-2 agent over the network: the issuer listens on every address, its certificate names this machine\'s network address; the agent\'s request reaches the issuer there (the SAN checked against that address with the pinned deployment CA); after the name is taken out of the certificate the same agent stops with E_ISSUER_SAN before any request; the preflight line compares the running endpoint', async (t) => {
  const lan = lanAddress();
  if (!lan) { t.skip('no non-loopback IPv4 interface on this machine'); return; }
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw);
  try {
    const port = await freePort();
    Object.assign(m.env, { RIFTSEAL_ISSUER_LISTEN: `0.0.0.0:${port}`, RIFTSEAL_ISSUER_SAN: lan });
    exits(await provision(gw, m, ['keys', '--owner-key', m.ownerKey]), 0);
    exits(await provision(gw, m, ['apps']), 0);
    const e = await enroll(m);
    exits(await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome]), 0);
    exits(await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } }), 0);
    assert.equal(JSON.parse(readFileSync(join(m.agentHome, 'agent.json'), 'utf8')).issuer, `${lan}:${port}`);
    // serve without the approver service: the agent's first call (the deployment) is answered, then it stops on the approver
    const env = Object.fromEntries(Object.entries(envFile(m)).filter(([k]) => !k.startsWith('RIFTSEAL_RUNTIME_APPROVER_')));
    const agent = async () => { let out = ''; let err = ''; const code = await runAgentCli(['request', '--agent-dir', m.agentHome, '--tree', m.env.RIFTSEAL_GITHUB_AGENT_WORKDIRS], { baseDir: m.baseDir, out: (x) => { out += x; }, err: (x) => { err += x; } }); return { code, out, err }; };
    let through = null; let line = null;
    const s1 = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env, async () => {
      through = await agent();
      line = await issuerEndpointCheck(env, m.baseDir);
    });
    assert.equal(s1.code, 0, s1.err);
    assert.equal(through.code, 1, said(through));
    assert.match(through.err, /^request: the deployment has no approver service/m, 'the deployment call was answered over the network address');
    assert.doesNotMatch(through.err, /E_ISSUER_SAN/);
    assert.equal(line.ok, true, line.detail);
    assert.match(line.detail, new RegExp(`^0\\.0\\.0\\.0:${port} is the journal's; the certificate of the endpoint listening on 0\\.0\\.0\\.0:${port} \\(branch: the running endpoint presented a certificate\\) names IP:127\\.0\\.0\\.1, DNS:localhost, IP:${lan.replace(/\./g, '\\.')}$`));
    // the network address taken out of the certificate (another name instead); agent.json still names the address
    m.env.RIFTSEAL_ISSUER_SAN = 'issuer.example.test';
    exits(await provision(gw, m, ['env'], { answers: { 'Type "yes" to issue the issuer endpoint certificate again': 'yes' } }), 0);
    const env2 = Object.fromEntries(Object.entries(envFile(m)).filter(([k]) => !k.startsWith('RIFTSEAL_RUNTIME_APPROVER_')));
    let refused = null;
    const s2 = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env2, async () => { refused = await agent(); });
    assert.equal(s2.code, 0, s2.err);
    assert.equal(refused.code, 1, said(refused));
    assert.match(refused.err, new RegExp(`^request: E_ISSUER_SAN: the issuer endpoint's certificate does not name ${lan.replace(/\./g, '\\.')} `, 'm'));
    assert.doesNotMatch(refused.out, /^deployment: /m);
  } finally { m.cleanup(); await gw.close(); }
});

test('ci-flake-2 said(): an exit-code assert names the call\'s err and the last 20 lines of its out', () => {
  const out = Array.from({ length: 30 }, (_, i) => `line ${i + 1}`).join('\n') + '\n';
  const r = { code: 1, err: 'E_SOMETHING: the reason\n', out };
  assert.throws(() => exits(r, 0), (e) => e.message.startsWith('exit 1; err:\nE_SOMETHING: the reason') && e.message.includes('line 11\n') && !e.message.includes('line 10\n') && e.message.includes('line 30'));
});

test('installer-2 preflight issuer-endpoint: an environment listen address other than the journal\'s, and a certificate that lacks a recorded name, fail by name', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-issuer-line-'));
  try {
    mkdirSync(join(dir, 'runtime')); mkdirSync(join(dir, '.coderifts/keys'), { recursive: true });
    writeFileSync(join(dir, '.coderifts/keys/issuer-tls.cert.pem'), pem('server.cert.pem'));
    const port = await freePort();
    const journal = (issuer) => writeFileSync(join(dir, 'runtime', JOURNAL_FILE), JSON.stringify({ format: 'riftseal-provision-journal/1', steps: {}, agents: [], answers: {}, issuer }));
    const env = { RIFTSEAL_RUNTIME_DIR: 'runtime', RIFTSEAL_ISSUER_LISTEN: `127.0.0.1:${port}` };
    journal({ listen: `127.0.0.1:${port}`, san: [] });
    assert.equal((await issuerEndpointCheck(env, dir)).ok, true);
    journal({ listen: `127.0.0.1:${port + 1}`, san: [] });
    assert.match((await issuerEndpointCheck(env, dir)).detail, new RegExp(`^RIFTSEAL_ISSUER_LISTEN is 127\\.0\\.0\\.1:${port}, the journal records 127\\.0\\.0\\.1:${port + 1}`));
    journal({ listen: `127.0.0.1:${port}`, san: ['issuer.example.test'] });
    const l = await issuerEndpointCheck(env, dir);
    assert.equal(l.ok, false);
    assert.match(l.detail, /^the certificate of \.coderifts\/keys\/issuer-tls\.cert\.pem \(branch: connection refused, nothing listens on 127\.0\.0\.1:\d+\) does not name DNS:issuer\.example\.test \(it names DNS:localhost, IP:127\.0\.0\.1\)/);
    const open = new Set();
    const tcp = createServer((socket) => { open.add(socket); socket.on('close', () => open.delete(socket)); socket.end('hello'); });
    await new Promise((resolve) => tcp.listen(0, '127.0.0.1', resolve));
    try {
      const busy = tcp.address().port;
      journal({ listen: `127.0.0.1:${busy}`, san: [] });
      const accepted = await issuerEndpointCheck({ ...env, RIFTSEAL_ISSUER_LISTEN: `127.0.0.1:${busy}` }, dir);
      assert.equal(accepted.ok, false);
      assert.match(accepted.detail, new RegExp(`^something listens on the address and does not present a certificate \\(127\\.0\\.0\\.1:${busy}; branch: accepted, no peer certificate`));
    } finally { for (const socket of open) socket.destroy(); tcp.close(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('installer-2c preflight issuer-endpoint, the branches without a certificate: a connector that neither refuses nor accepts before the timeout (timeout branch); an error before the connection is accepted (unreachable, not "something listens"); a listener that accepts and stays silent (accepted, no peer certificate; timeout)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-issuer-branches-'));
  const silent = new Set();
  const quiet = createServer((socket) => { silent.add(socket); socket.on('close', () => silent.delete(socket)); });
  await new Promise((resolve) => quiet.listen(0, '127.0.0.1', resolve));
  try {
    mkdirSync(join(dir, 'runtime'));
    const listenOn = (port) => { writeFileSync(join(dir, 'runtime', JOURNAL_FILE), JSON.stringify({ format: 'riftseal-provision-journal/1', steps: {}, agents: [], answers: {}, issuer: { listen: `127.0.0.1:${port}`, san: [] } })); return { RIFTSEAL_RUNTIME_DIR: 'runtime', RIFTSEAL_ISSUER_LISTEN: `127.0.0.1:${port}` }; };
    // a socket of a mock connector: the connection is still being opened when its timeout fires (a mock server cannot hold a
    // connection between "not refused" and "not accepted": the kernel completes the handshake of a listening socket)
    const fakeSocket = (act) => (opts) => { const s = new EventEmitter(); s.readyState = 'opening'; s.destroy = () => { s.destroyed = true; }; s.opts = opts; queueMicrotask(() => act(s)); return s; };
    const timedOut = await issuerEndpointCheck(listenOn(9), dir, { connect: fakeSocket((s) => s.emit('timeout')) });
    assert.deepEqual([timedOut.ok, timedOut.detail], [false, 'no peer certificate from 127.0.0.1:9 (branch: timeout before the connection was refused or accepted)']);
    const unreachable = await issuerEndpointCheck(listenOn(9), dir, { connect: fakeSocket((s) => s.emit('error', Object.assign(new Error('connect EHOSTUNREACH'), { code: 'EHOSTUNREACH' }))) });
    assert.deepEqual([unreachable.ok, unreachable.detail], [false, 'no peer certificate from 127.0.0.1:9 (branch: the connection failed before it was accepted; EHOSTUNREACH)']);
    // the connector gets the probe's options: the wildcard target, the timeout, no client certificate
    let seen = null;
    await issuerEndpointCheck(listenOn(9), dir, { timeoutMs: 123, connect: fakeSocket((s) => { seen = s.opts; s.emit('timeout'); }) });
    assert.deepEqual([seen.host, seen.port, seen.timeout, seen.rejectUnauthorized, seen.key, seen.cert], ['127.0.0.1', 9, 123, false, undefined, undefined]);
    // a real listener that accepts and says nothing: the open socket's timeout is the accepted branch
    const port = quiet.address().port;
    const silentLine = await issuerEndpointCheck(listenOn(port), dir, { timeoutMs: 300 });
    assert.deepEqual([silentLine.ok, silentLine.detail], [false, `something listens on the address and does not present a certificate (127.0.0.1:${port}; branch: accepted, no peer certificate; timeout)`]);
  } finally { for (const s of silent) s.destroy(); quiet.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('installer-2c journal: a decision whose save is refused (beforeSave throws) is in neither the file nor the journal in memory; a later save in the same process does not write it', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-issuer-staged-'));
  try {
    const j = new Journal(dir);
    j.recordIssuer({ listen: '127.0.0.1:8443', san: [], at: 1 });
    j.remember({ RIFTSEAL_ISSUER_LISTEN: '127.0.0.1:8443' });
    assert.throws(() => j.recordIssuerDecision({ listen: '192.0.2.10:9443', san: ['issuer.example.test'], at: 2 }, () => { throw new Error('refused'); }), /refused/);
    assert.deepEqual([j.issuer().listen, j.answer('RIFTSEAL_ISSUER_LISTEN')], ['127.0.0.1:8443', '127.0.0.1:8443']);
    j.remember({ other: 'later' });
    const disk = new Journal(dir);
    assert.deepEqual([disk.issuer().listen, disk.issuer().san, disk.answer('RIFTSEAL_ISSUER_LISTEN'), disk.answer('other')], ['127.0.0.1:8443', [], '127.0.0.1:8443', 'later']);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
