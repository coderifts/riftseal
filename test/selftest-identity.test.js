// Covers: no CONF row; agent-auth-1: the self-test's agent credential and the measured agent identity of its (a) line
// (src/selftest/selftest.js agentIdentity, envTokenCredential, agentClient), against the mock GitHub. The identity is GET /user; its
// place in the writer count comes from the inventory's own rule (src/issuer/github/inventory.js loginWriterStatus over
// readWriteCollaborators, read with the inventory App): the owner login (exempt), a collaborator with write access (counted), or
// neither. A measurement that fails is said in the line, never a failure of the step.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld, SCOPE } from './p3/github-world.js';
import { restClient } from '../src/issuer/github/rest.js';
import { agentClient, agentIdentity, envTokenCredential, SelftestError, TOKEN_ENV } from '../src/selftest/selftest.js';
import { collaboratorCounts, loginWriterStatus, readWriteCollaborators, writerKeys } from '../src/issuer/github/inventory.js';

const OWNER = 'owner-admin';

/** The deployment fields agentIdentity reads, with a user token of the mock for `login`. */
function deploymentFor(gw, login, token = `tok-${login}`) {
  gw.mock.addUserToken(token, { login, permissions: { metadata: 'read', contents: 'write', pull_requests: 'write' } });
  const credential = envTokenCredential({ [TOKEN_ENV]: token });
  return { credential, agentGh: agentClient(restClient({ baseUrl: gw.mock.baseUrl, ca: gw.mock.ca }), credential), clients: { inventory: gw.gh.inventory }, config: { scope: { ...SCOPE, ownerLogin: OWNER } } };
}

test('agent-auth-1 identity: the owner login (exempt), a collaborator with write access (counted), neither (not counted); the texts', async () => {
  const gw = await githubWorld();
  try {
    assert.equal(await agentIdentity(deploymentFor(gw, OWNER)), 'agent identity: owner-admin, the installation\'s owner login (exempt from the writer count)');
    gw.mock.repo.collaborators.push({ login: 'agent-bot', role_name: 'write', permissions: { admin: false, maintain: false, push: true, triage: true, pull: true } });
    gw.mock.repo.collaborators.push({ login: 'reader', role_name: 'read', permissions: { admin: false, maintain: false, push: false, triage: false, pull: true } });
    assert.equal(await agentIdentity(deploymentFor(gw, 'agent-bot')), 'agent identity: agent-bot, a collaborator with write access (counted as a writer outside the executor)');
    assert.equal(await agentIdentity(deploymentFor(gw, 'reader')), 'agent identity: reader, not a collaborator with write access (not counted as a writer)');
    assert.equal(await agentIdentity(deploymentFor(gw, 'stranger')), 'agent identity: stranger, not a collaborator with write access (not counted as a writer)');
  } finally { await gw.close(); }
});

test('agent-auth-1 identity uses the inventory\'s own rule: the same collaborators, and a login counted by loginWriterStatus is exactly one that writerKeys lists', async () => {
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

test('agent-auth-1 identity: a GET /user that fails, an unreadable collaborator list and an App credential are said in the line; a missing token is the old error', async () => {
  const gw = await githubWorld();
  try {
    // an installation token passed as an account token: GitHub answers 403 on GET /user
    const t = await gw.gh.check.token();
    const asUser = { kind: 'user', authorization: async () => `token ${t.token}` };
    const rest = restClient({ baseUrl: gw.mock.baseUrl, ca: gw.mock.ca });
    assert.equal(await agentIdentity({ credential: asUser, agentGh: agentClient(rest, asUser), clients: { inventory: gw.gh.inventory }, config: { scope: { ...SCOPE, ownerLogin: OWNER } } }), 'agent identity: not measured (GET /user answered 403)');
    // the inventory App cannot read the collaborators (its installation answers 503): the login stays, its place is not measured
    const d = deploymentFor(gw, 'agent-bot');
    gw.mock.installations.get(gw.apps.inventory.installationId).down = true;
    assert.match(await agentIdentity(d), /^agent identity: agent-bot; its place in the writer count is not measured \(collaborators: HTTP 503\)$/);
    gw.mock.installations.get(gw.apps.inventory.installationId).down = false;
    // an App installation credential names the installation (GET /user is not called)
    const app = { kind: 'app', authorization: async () => 'token x', identity: async () => ({ installationId: 7, slug: 'riftseal-agent' }) };
    assert.equal(await agentIdentity({ credential: app, agentGh: { call: async () => { throw new Error('not called'); } } }), 'agent identity: the App installation 7 (riftseal-agent), an installation token, not an account\'s');
    // the default provider: the environment variable, unchanged name and error
    assert.throws(() => envTokenCredential({}), (e) => e instanceof SelftestError && e.message === 'RIFTSEAL_SELFTEST_GITHUB_TOKEN is not set: the agent pushes the canary tree and opens the PR with its own GitHub access');
    assert.equal(await envTokenCredential({ [TOKEN_ENV]: 'abc' }).authorization(), 'token abc');
  } finally { await gw.close(); }
});
