// Covers: no CONF row; the self-test's own GitHub credential (src/selftest/selftest.js appCredential, agentClient) against the mock:
// agent-auth-3 removed the account token (RIFTSEAL_SELFTEST_GITHUB_TOKEN, envTokenCredential) and the GET /user identity line; the
// executor PR App's installation token is the self-test's credential, and its identity is the installation and the App's slug.
// The inventory's writer rule for a login (src/issuer/github/inventory.js loginWriterStatus over readWriteCollaborators) stays,
// with its own test below.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld, SCOPE, addPrApp } from './p3/github-world.js';
import { restClient } from '../src/issuer/github/rest.js';
import { GithubApp } from '../src/issuer/github/app.js';
import * as selftest from '../src/selftest/selftest.js';
import { collaboratorCounts, loginWriterStatus, readWriteCollaborators, writerKeys } from '../src/issuer/github/inventory.js';
import { boundedAfter } from './bounded-after.js';

const { agentClient, appCredential, NO_PR_APP } = selftest;
const OWNER = 'owner-admin';

test('agent-auth-3 the self-test credential: the PR App installation token on every call, its identity the installation and the slug; the account token and its error are gone', async () => {
  const gw = await githubWorld();
  try {
    const pr = addPrApp(gw);
    const rest = restClient({ baseUrl: gw.mock.baseUrl, ca: gw.mock.ca });
    const app = new GithubApp({ name: 'pr', slug: pr.slug, appId: pr.appId, installationId: pr.installationId, privateKey: pr.privateKey, rest, now: gw.now });
    const cred = appCredential(app);
    assert.equal(cred.kind, 'app');
    assert.deepEqual(await cred.identity(), { installationId: 990111, slug: 'riftseal-pr-test' });
    const from = gw.mock.log.length;
    const r = await agentClient(rest, cred).call('GET', '/repos/o/r/git/ref/heads/main');
    assert.equal(r.status, 200);
    assert.deepEqual(gw.mock.log.slice(from).filter((e) => e.path === '/repos/o/r/git/ref/heads/main').map((e) => [e.auth, e.installationId]), [['token', 990111]]);
    assert.equal(['TOKEN_ENV', 'envTokenCredential', 'agentIdentity'].filter((k) => k in selftest).length, 0, 'the account-token path is removed');
    assert.match(NO_PR_APP, /^no executor PR App is configured \(RIFTSEAL_GITHUB_PR_APP_ID, RIFTSEAL_GITHUB_PR_INSTALLATION_ID\): .*there is no account-token fallback$/);
  } finally { await gw.close(); }
});

test('agent-auth-1 the inventory\'s own rule for a login: the same collaborators, and a login counted by loginWriterStatus is exactly one that writerKeys lists', async () => {
  const gw = await githubWorld();
  try {
    gw.mock.repo.collaborators.push({ login: 'agent-bot', role_name: 'write', permissions: { admin: false, maintain: false, push: true, triage: true, pull: true } });
    const collab = await readWriteCollaborators(gw.gh.inventory, SCOPE);
    assert.equal(collab.ok, true);
    assert.deepEqual(collab.collaborators.map((c) => c.login).sort(), ['agent-bot', OWNER]);
    const snapshot = { rulesets: [], collaborators: collab.collaborators, teams: [], keys: [], installations: [] };
    const listed = writerKeys(snapshot, { ownAppIds: [], ownerLogin: OWNER });
    for (const login of [OWNER, 'agent-bot', 'stranger']) {
      const status = loginWriterStatus(login, { collaborators: collab.collaborators, ownerLogin: OWNER });
      assert.equal(status === 'counted', listed.includes(`collaborator:${login}`), login);
    }
    assert.equal(collaboratorCounts({ login: OWNER }, OWNER), false);
  } finally { await gw.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
