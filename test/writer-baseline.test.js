// Covers: MIP-CONF-861 (MIP-GIT-18, MIP 1.2as U-188): the owner-signed writer baseline of the work repo inventory: an App
// installation with `repository_selection: all` is a writer; one with `selected` is not a writer only when the baseline records it as
// not reaching the work repo and its `updated_at` is unchanged; everything else (a missing baseline, a changed `updated_at`,
// `reaches_work_repo`, an installation the baseline does not name) counts as a writer; a baseline not signed by the owner is
// rejected. Also `riftseal-provision writers` (the owner's own token, the 403 fix, an existing baseline not overwritten) and the
// preflight inventory line (slug, selection and the fix) against the mock.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { chmodSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createPublicKey } from 'node:crypto';
import { githubWorld, SCOPE } from './p3/github-world.js';
import { Inventory } from '../src/issuer/github/inventory.js';
import { openWriterBaseline, WriterBaselineError, WRITER_BASELINE_FILE } from '../src/issuer/github/writer-baseline.js';
import { signerOf } from '../src/issuer/github/runtime.js';
import { signObject } from '../src/provision/objects.js';
import { preflight, formatLine } from '../src/issuer/github/preflight.js';
import { machine, provision } from './p5/provisioned.js';
import { boundedAfter } from './bounded-after.js';

const M = (e) => new Map(e);
const T1 = '2026-11-19T09:00:00Z';
const T2 = '2026-11-19T10:30:00Z';
// the messages give both updated_at values in ISO UTC (U-188: compared as an instant)
const iso = (t) => new Date(Date.parse(t)).toISOString();
const SAAS = { id: 7001, app_id: 700001, app_slug: 'saas-linter', permissions: { contents: 'write' }, repository_selection: 'selected', repos: ['o/elsewhere'], updated_at: T1 };

function baseline(K, entries, { signer = K.owner } = {}) {
  const payload = M([[6, 1794355200], ['work_repository_id', SCOPE.repositoryId], ['chain_repository_id', SCOPE.chain.repositoryId], ['installations', entries.map((e) => M([
    ['installation_id', e.id], ['app_id', e.app_id], ['app_slug', e.app_slug], ['repository_selection', e.repository_selection], ['updated_at', e.updated_at],
    ['reaches_work_repo', e.work ?? false], ['reaches_chain_repo', e.chain ?? false],
  ]))]]);
  return signObject(signerOf(signer.privateKey), 'writer-baseline', payload);
}

async function writersOf(gw, writerBaseline) {
  const inv = new Inventory({
    inventoryApp: gw.gh.inventory, issuerApp: gw.gh.issuer, scope: SCOPE, checkAppId: gw.apps.check.appId, ownerLogin: 'owner-admin',
    executorAppIds: [gw.apps.executor.appId], writerBaseline,
  });
  assert.equal(await inv.refresh(), 'clean');
  return { list: inv.writerList, apps: inv.appWriters };
}

test('MIP-CONF-861: a selected App installation is a writer without a baseline, with a changed updated_at, and when the baseline records it as reaching the work repo; with the owner-signed baseline and an unchanged updated_at (compared as an instant: +01:00 and Z of the same instant are equal, one second apart or an unparseable value is a writer) it is not; repository_selection all is always a writer; a baseline not signed by the owner is rejected', async () => {
  const gw = await githubWorld();
  try {
    const K = gw.K;
    gw.mock.otherInstallations.push({ ...SAAS });
    const open = (bytes) => openWriterBaseline(bytes, { ownerKey: K.owner.publicKey, scope: SCOPE });
    // no baseline: a writer
    let w = await writersOf(gw, null);
    assert.deepEqual(w.list, ['app:700001']);
    assert.equal(w.apps[0].reason, 'no owner-signed writer baseline');
    // the owner-signed baseline, not reaching the work repo, updated_at unchanged: not a writer
    const good = open(baseline(K, [SAAS]));
    w = await writersOf(gw, good);
    assert.deepEqual(w.list, []);
    // updated_at as an instant (measured 2026-11-19: a user token gets the user's time zone, an App token UTC): the same instant
    // written as +01:00 in the baseline and read as Z by the inventory's App token is not a change
    w = await writersOf(gw, open(baseline(K, [{ ...SAAS, updated_at: '2026-11-19T10:00:00.000+01:00' }])));
    assert.deepEqual(w.list, [], 'the same instant in +01:00 and in Z');
    // one second apart: a writer; the message gives both values in ISO UTC
    w = await writersOf(gw, open(baseline(K, [{ ...SAAS, updated_at: '2026-11-19T10:00:01+01:00' }])));
    assert.deepEqual([w.list, w.apps[0].reason], [['app:700001'], 'updated_at changed since the writer baseline (2026-11-19T09:00:01.000Z → 2026-11-19T09:00:00.000Z)']);
    // an updated_at that is not a timestamp: a writer (fail closed)
    w = await writersOf(gw, open(baseline(K, [{ ...SAAS, updated_at: 'yesterday-ish' }])));
    assert.deepEqual([w.list, w.apps[0].reason], [['app:700001'], 'updated_at changed since the writer baseline (unparseable "yesterday-ish" → 2026-11-19T09:00:00.000Z)']);
    // the baseline records it as reaching the work repo: a writer
    w = await writersOf(gw, open(baseline(K, [{ ...SAAS, work: true }])));
    assert.deepEqual([w.list, w.apps[0].reason], [['app:700001'], 'the writer baseline records it as reaching the work repo']);
    // the installation's repository selection changes, so does updated_at: a writer again until the owner measures and signs again
    gw.mock.setInstallationRepos(SAAS.id, ['o/elsewhere', 'o/r'], T2);
    w = await writersOf(gw, good);
    assert.deepEqual([w.list, w.apps[0].reason], [['app:700001'], `updated_at changed since the writer baseline (${iso(T1)} → ${iso(T2)})`]);
    // repository_selection all: a writer, whatever the baseline says
    gw.mock.setInstallationRepos(SAAS.id, 'all', T1);
    w = await writersOf(gw, good);
    assert.deepEqual([w.list, w.apps[0].reason], [['app:700001'], 'repository_selection all']);
    // an installation the baseline does not name: a writer
    gw.mock.setInstallationRepos(SAAS.id, ['o/elsewhere'], T1);
    gw.mock.otherInstallations.push({ ...SAAS, id: 7002, app_id: 700002, app_slug: 'saas-other' });
    w = await writersOf(gw, good);
    assert.deepEqual([w.list, w.apps.map((a) => a.reason)], [['app:700002'], ['not in the writer baseline']]);
    // a baseline signed by another key, or for other repositories: rejected
    assert.throws(() => open(baseline(K, [SAAS], { signer: K.rogueOwner })), (e) => e instanceof WriterBaselineError && e.code === 'E_WRITER_BASELINE_SIGNATURE');
    const other = signObject(signerOf(K.owner.privateKey), 'writer-baseline', M([[6, 1], ['work_repository_id', 1], ['chain_repository_id', 2], ['installations', []]]));
    assert.throws(() => open(other), (e) => e.code === 'E_WRITER_BASELINE_SCOPE');
  } finally { await gw.close(); }
});

test('U-188 provision writers: measured with the owner token and signed; the preflight passes with it, fails with the slug and the fix after a change; an App token gets the 403 fix; an existing baseline is not overwritten', async () => {
  const gw = await githubWorld({ setup: (mock) => { mock.otherInstallations.push({ ...SAAS }, { id: 7003, app_id: 700003, app_slug: 'saas-deployer', permissions: { contents: 'write' }, repository_selection: 'all', updated_at: T1 }, { id: 7004, app_id: 700004, app_slug: 'saas-reader', permissions: { contents: 'read' }, repository_selection: 'all', updated_at: T1 }); } });
  const m = await machine(gw);
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    // an App installation token instead of the owner's: the user endpoint answers 403, the fix is printed
    const appToken = (await gw.gh.inventory.token()).token;
    const bad = await provision(gw, { ...m, env: { ...m.env, GH_TOKEN: appToken } }, ['writers']);
    assert.equal(bad.code, 1);
    assert.match(bad.err, /^E_WRITER_BASELINE: GET \/user\/installations\/7001\/repositories \(saas-linter, repository_selection: selected\): HTTP 403 \(Resource not accessible by integration\); the repository list of another App's installation is readable only with a GitHub App user access token \(Metadata: read\) or a personal access token \(classic\) of the owner, not with an OAuth app token/);
    assert.doesNotMatch(bad.err, /read:user/);
    assert.equal(`${bad.out}${bad.err}`.includes(appToken), false, 'the token is never printed');
    // the owner's token: two contents: write installations measured, the reader is not one
    const ok = await provision(gw, m, ['writers']);
    assert.equal(ok.code, 0, ok.err);
    assert.match(ok.out, /writer baseline \(the owner signs it\): 2 other App installation\(s\) with contents: write in o/);
    assert.match(ok.out, /not writer saas-linter: selected, not reaching the repo per the writer baseline, updated_at unchanged/);
    assert.match(ok.out, /writer {5}saas-deployer: repository_selection all/);
    assert.equal(`${ok.out}${ok.err}`.includes(m.env.GH_TOKEN), false, 'the token is never printed');
    const baselineFile = join(m.runtimeDir, WRITER_BASELINE_FILE);
    const opened = openWriterBaseline(new Uint8Array(readFileSync(baselineFile)), { ownerKey: createPublicKey(readFileSync(join(m.runtimeDir, 'owner-public.pem'))), scope: SCOPE });
    assert.deepEqual(opened.payload.get('installations').map((e) => [e.get('app_slug'), e.get('repository_selection'), e.get('reaches_work_repo'), e.get('reaches_chain_repo')]), [['saas-linter', 'selected', false, false], ['saas-deployer', 'all', true, true]]);
    // the baseline keeps updated_at as the owner's token got it (the user's time zone); the inventory reads Z with its App token
    assert.deepEqual(opened.payload.get('installations').map((e) => e.get('updated_at')), ['2026-11-19T10:00:00.000+01:00', '2026-11-19T10:00:00.000+01:00']);
    assert.match((await provision(gw, m, ['status'])).out, /writer baseline: signed by the owner \(runtime\/writer-baseline\.cose, digest [0-9a-f]{64}; writers: saas-deployer\)/);
    // the preflight with the baseline: saas-deployer (all) is still a writer, named by slug with the fix; saas-linter is not
    gw.mock.otherInstallations.splice(gw.mock.otherInstallations.findIndex((x) => x.id === 7003), 1);
    const env = { ...m.env, RIFTSEAL_GITHUB_LIVE: '1', RIFTSEAL_RUNTIME_DIR: 'runtime', RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: gw.mock.hookUrls.get(gw.apps.check.appId) };
    const pf = async () => formatLine((await preflight({ env, baseDir: m.baseDir, uid: process.getuid(), now: gw.now, transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca } })).lines.find((l) => l.check === 'inventory'));
    assert.equal(await pf(), 'PASS inventory: clean, no writer outside the executor, mode enforce, writer baseline signed by the owner');
    gw.mock.setInstallationRepos(SAAS.id, ['o/elsewhere', 'o/r'], T2);
    assert.equal(await pf(), `FAIL inventory: 1 writer(s) outside the executor. App writers: saas-linter (repository_selection selected: updated_at changed since the writer baseline (${iso(T1)} → ${iso(T2)})). Narrow each installation to "Only select repositories" without the work repository at https://github.com/organizations/o/settings/installations, then run riftseal-provision writers again.`);
    // a baseline file that this journal did not write is not replaced
    const fresh = await machine(gw);
    try {
      assert.equal((await provision(gw, fresh, ['keys', '--owner-key', fresh.ownerKey])).code, 0);
      assert.equal((await provision(gw, fresh, ['apps'])).code, 0);
      writeFileSync(join(fresh.runtimeDir, WRITER_BASELINE_FILE), 'not ours');
      const ex = await provision(gw, fresh, ['writers']);
      assert.equal(ex.code, 1);
      assert.match(ex.err, /^E_WRITER_BASELINE_EXISTS: .*writer-baseline\.cose exists and this journal did not write it/);
    } finally { fresh.cleanup(); }
  } finally {
    m.cleanup();
    await gw.close();
  }
});

test('live-pr-app-1 provision writers (l10): the owner\'s gh OAuth app token reads the organization\'s installations but not a selected installation\'s repositories: the step fails closed by name (the endpoint, the slug, GitHub\'s message, the token it needs), with no read:user diagnosis and no baseline written; a GitHub App user access token or a classic PAT of the owner measures it', async () => {
  const gw = await githubWorld({ setup: (mock) => { mock.otherInstallations.push({ ...SAAS }); } });
  const m = await machine(gw);
  const owner = { login: 'owner-admin', permissions: { metadata: 'read', organization_administration: 'read' } };
  gw.mock.addUserToken('gho_owner-oauth-test', { ...owner, kind: 'oauth' });
  gw.mock.addUserToken('ghu_owner-app-user-test', { ...owner, kind: 'app-user' });
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const bad = await provision(gw, { ...m, env: { ...m.env, GH_TOKEN: 'gho_owner-oauth-test' } }, ['writers']);
    assert.equal(bad.code, 1);
    assert.match(bad.err, /^E_WRITER_BASELINE: GET \/user\/installations\/7001\/repositories \(saas-linter, repository_selection: selected\): HTTP 403 \(You must authenticate with an access token authorized to a GitHub App, a personal access token, or basic auth in order to list repositories for an installation\.\); the repository list of another App's installation is readable only with a GitHub App user access token \(Metadata: read\) or a personal access token \(classic\) of the owner, not with an OAuth app token \(the one `gh auth token` gives\) or an App installation token: export GH_TOKEN as such a token for this step \(read once, never stored\) and run riftseal-provision writers again$/m);
    assert.doesNotMatch(bad.err, /read:user|gh auth refresh/);
    assert.equal(`${bad.out}${bad.err}`.includes('gho_owner-oauth-test'), false, 'the token is never printed');
    assert.throws(() => readFileSync(join(m.runtimeDir, WRITER_BASELINE_FILE)), /ENOENT/, 'fail closed: no baseline');
    for (const token of ['ghu_owner-app-user-test', m.env.GH_TOKEN]) {
      // live-pr-app-2: each token measures on a fresh journal step (an unchanged inventory would adopt the first one's baseline)
      if (token === m.env.GH_TOKEN) gw.mock.otherInstallations[0].updated_at = '2026-11-20T10:00:00Z';
      const ok = await provision(gw, { ...m, env: { ...m.env, GH_TOKEN: token } }, ['writers']);
      assert.equal(ok.code, 0, ok.err);
      assert.match(ok.out, /not writer saas-linter: selected, not reaching the repo per the writer baseline, updated_at unchanged/);
    }
  } finally { m.cleanup(); await gw.close(); }
});

test('live-pr-app-2 provision writers (l16): an unchanged inventory (the installations and their updated_at, read with the inventory App) adopts the signed baseline: no owner token, no new signature, the same digest, and the env step is not rewritten; a change measures and signs again; a journal without a recorded inventory measures (fail closed)', async () => {
  const gw = await githubWorld({ setup: (mock) => { mock.otherInstallations.push({ ...SAAS }); } });
  const m = await machine(gw);
  const yes = { answers: { 'Type "yes"': 'yes' } };
  const runArgs = ['run', '--credentials', 'credentials.json'];
  const baselineFile = join(m.runtimeDir, WRITER_BASELINE_FILE);
  const journalFile = join(m.runtimeDir, 'provision-journal.json');
  const userCalls = (from) => gw.mock.log.slice(from).filter((c) => c.auth === 'user');
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    let r = await provision(gw, m, runArgs, yes);
    assert.equal(r.code, 0, r.err);
    const first = readFileSync(baselineFile);
    const digest = JSON.parse(readFileSync(journalFile, 'utf8')).steps.writers.result.digest;
    // the same inventory: adopted, with a token the mock does not know (a use of it would fail the step)
    let from = gw.mock.log.length;
    r = await provision(gw, { ...m, env: { ...m.env, GH_TOKEN: 'not-a-token-of-the-mock' } }, runArgs, yes);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, new RegExp(`^writers: done \\(\\d+\\), the 1 other App installation\\(s\\) unchanged \\(updated_at unchanged\\), adopting the signed writer baseline \\(digest ${digest}\\); no owner token needed$`, 'm'));
    assert.deepEqual(userCalls(from), [], 'no call with a user token');
    assert.ok(readFileSync(baselineFile).equals(first), 'not signed again');
    assert.match(r.out, /^env: done \(\d+\), inputs unchanged, adopting the existing result$/m);
    // the owner narrows the installation (its updated_at moves): measured with the owner token and signed again
    gw.mock.setInstallationRepos(SAAS.id, ['o/other'], '2026-11-22T10:00:00Z');
    from = gw.mock.log.length;
    r = await provision(gw, m, runArgs, yes);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /^writers: the installations changed since the signed writer baseline; measured again$/m);
    assert.ok(userCalls(from).length > 0, 'measured with the owner token');
    const second = JSON.parse(readFileSync(journalFile, 'utf8')).steps.writers.result.digest;
    assert.notEqual(second, digest);
    assert.match(r.out, /^env: inputs changed \(header writer baseline\)/m);
    // a journal of an earlier version (no recorded inventory): measured, not adopted
    const j = JSON.parse(readFileSync(journalFile, 'utf8'));
    delete j.steps.writers.result.inventory;
    writeFileSync(journalFile, JSON.stringify(j));
    from = gw.mock.log.length;
    r = await provision(gw, m, ['writers']);
    assert.equal(r.code, 0, r.err);
    assert.doesNotMatch(r.out, /adopting the signed writer baseline/);
    assert.ok(userCalls(from).length > 0);
  } finally { m.cleanup(); await gw.close(); }
});

test('provision-fix-1 (3) provision writers: the owner signing key file missing and no GH_TOKEN: writers and run stop with E_OWNER_KEY naming the key file, before the owner token is asked for (gh is not run, no call with a user token), with the inventory unchanged (the adoption opens the baseline with the owner key) and changed; with the key back the step goes on', async () => {
  const gw = await githubWorld({ setup: (mock) => { mock.otherInstallations.push({ ...SAAS }); } });
  const m = await machine(gw);
  const yes = { answers: { 'Type "yes"': 'yes' } };
  const runArgs = ['run', '--credentials', 'credentials.json'];
  const userCalls = (from) => gw.mock.log.slice(from).filter((c) => c.auth === 'user');
  // a gh first on the PATH that leaves a marker and prints a token: a run of `gh auth token` would show
  const fakeBin = mkdtempSync(join(tmpdir(), 'rs-fakegh-'));
  const marker = join(fakeBin, 'gh-was-run');
  writeFileSync(join(fakeBin, 'gh'), `#!/bin/sh\ntouch '${marker}'\necho not-a-token-of-the-mock\n`);
  chmodSync(join(fakeBin, 'gh'), 0o755);
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    let r = await provision(gw, m, runArgs, yes);
    assert.equal(r.code, 0, r.err);
    renameSync(m.ownerKey, `${m.ownerKey}.away`);
    const { GH_TOKEN, ...noToken } = m.env;
    assert.ok(GH_TOKEN);
    const env = { ...noToken, PATH: `${fakeBin}:${process.env.PATH}` };
    const ownerKeyMissing = `E_OWNER_KEY: the owner signing key ${m.ownerKey} cannot be read (it is needed to sign; bring it back to this path for the step)\n`;
    let from = gw.mock.log.length;
    for (const args of [['writers'], runArgs]) {
      r = await provision(gw, { ...m, env }, args, yes);
      assert.deepEqual([r.code, r.err], [1, ownerKeyMissing], args.join(' '));
    }
    // a changed inventory (the token would be asked for the measurement): the owner key first as well
    gw.mock.setInstallationRepos(SAAS.id, ['o/other'], '2026-11-22T10:00:00Z');
    r = await provision(gw, { ...m, env }, ['writers']);
    assert.deepEqual([r.code, r.err], [1, ownerKeyMissing]);
    assert.match(r.out, /^writers: the installations changed since the signed writer baseline; measured again$/m);
    assert.deepEqual([existsSync(marker), userCalls(from)], [false, []], 'gh not run, no user-token call');
    // the key back (and the owner token): measured and signed again
    renameSync(`${m.ownerKey}.away`, m.ownerKey);
    from = gw.mock.log.length;
    r = await provision(gw, m, ['writers']);
    assert.equal(r.code, 0, r.err);
    assert.ok(userCalls(from).length > 0, 'measured with the owner token');
  } finally { m.cleanup(); rmSync(fakeBin, { recursive: true, force: true }); await gw.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
