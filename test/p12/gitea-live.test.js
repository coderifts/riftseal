// gitea-gate-1 (MIP 1.2bd): the Gitea gate against a real Gitea the operator runs (this test starts no container and runs no docker
// command). It reads RIFTSEAL_GITEA_URL (an https URL), RIFTSEAL_GITEA_TOKEN (a token of a user that may create repositories) and
// RIFTSEAL_GITEA_TLS_KEY (the path of the server's public key or certificate, PEM: the gate pins it); without them it is SKIP by name.
// It creates a repository with an initial commit and a branch protection with the status check "riftseal" (a webhook to the gate's
// loopback listener is not created here), a branch with one file and a pull request in the token's name, then measures the Gitea side
// the gate reads and writes: the repository's id, the protection's fields, the PR's head sha from GET, the status POST (201) and its
// read back with the creator, and the head's tree over its pages. The gate's own path is measured on the mock (test/gitea-gate.test.js).
// The creating routes (POST /user/repos, POST branch_protections, POST contents, POST pulls) are not measured against the swagger
// in this release (only the GET routes and POST hooks and statuses are); a refusal names the route. Run: npm run test:gitea-live (node --test test/p12/gitea-live.test.js)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { GiteaClient, spkiOf } from '../../src/forge/gitea/client.js';

const URL_ = process.env.RIFTSEAL_GITEA_URL;
const TOKEN = process.env.RIFTSEAL_GITEA_TOKEN;
const KEY = process.env.RIFTSEAL_GITEA_TLS_KEY;
// gitea-gate-2: the SKIP names the three variables and the docs section of a local Gitea for a trial
const LOCAL_DOC = 'docs/gitea-gate.md#a-local-gitea-for-a-trial';
const skip = !URL_ || !TOKEN || !KEY ? `RIFTSEAL_GITEA_URL, RIFTSEAL_GITEA_TOKEN and RIFTSEAL_GITEA_TLS_KEY are not all set: no live Gitea (see ${LOCAL_DOC})`
  : !URL_.startsWith('https://') ? `RIFTSEAL_GITEA_URL is not https: the gate talks to Gitea only over https with a pinned key (see ${LOCAL_DOC})` : false;

test('gitea-live: the Gitea gate against a real Gitea (MIP-FORGE-1…MIP-FORGE-7)', { skip }, async () => {
  const spki = spkiOf(readFileSync(KEY, 'utf8'));
  const admin = new GiteaClient({ base: URL_, token: TOKEN, spki, owner: '-', repo: '-' });
  const ok = (r, what) => { assert.ok([200, 201, 204].includes(r.status), `${what}: HTTP ${r.status} ${JSON.stringify(r.body)}`); return r.body; };
  const me = ok(await admin.call('GET', '/user'), 'GET /user').login;
  const name = `riftseal-live-${randomBytes(4).toString('hex')}`;
  ok(await admin.call('POST', '/user/repos', { body: { name, auto_init: true, default_branch: 'main', private: true } }), 'POST /user/repos');
  const c = new GiteaClient({ base: URL_, token: TOKEN, spki, owner: me, repo: name });
  const repo = await c.repository();
  assert.ok(Number.isSafeInteger(repo.id));
  ok(await c.call('POST', `/repos/${me}/${name}/branch_protections`, { body: { rule_name: 'main', enable_status_check: true, status_check_contexts: ['riftseal'], block_admin_merge_override: true } }), 'POST branch_protections');
  const p = await c.protection('main');
  assert.equal(p.enable_status_check, true);
  assert.deepEqual(p.status_check_contexts, ['riftseal']);
  ok(await c.call('POST', `/repos/${me}/${name}/contents/live.txt`, { body: { content: Buffer.from('live\n').toString('base64'), message: 'live', new_branch: 'feature' } }), 'POST contents');
  const pr = ok(await c.call('POST', `/repos/${me}/${name}/pulls`, { body: { head: 'feature', base: 'main', title: 'riftseal live' } }), 'POST pulls');
  const got = await c.pull(pr.number);
  assert.match(got.head.sha, /^[0-9a-f]{40}$/);
  // the status, the read back and the creator (U-230)
  assert.equal((await c.createStatus(got.head.sha, { context: 'riftseal', state: 'pending', description: 'RiftSeal: awaiting an operator decision' })).status, 201);
  const combined = await c.combinedStatus(got.head.sha);
  assert.equal(combined.statuses.find((s) => s.context === 'riftseal')?.creator?.login, me);
  // the tree of the head, read in pages
  const commit = await c.commit(got.head.sha);
  assert.ok((await c.tree(commit.tree)).some((e) => e.path === 'live.txt'));
});
