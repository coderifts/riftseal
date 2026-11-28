// P3, the writer inventory against the mock (MIP-GIT-18, MIP-GIT-19, MIP-GIT-20, MIP-GIT-28): the inventory App and the issuer App
// check each other; `tainted` (ruleset mutation by either App, unreported difference), `unknown` (outage, missing permission,
// ruleset event without re-read), and `tainted` is cleared only by a signed reattestation of the owner.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld, openPr } from './p3/github-world.js';
import { protectedRuleset } from './p3/github-mock.js';
import { reattestation } from './p2a/world.js';
import { boundedAfter } from './bounded-after.js';

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}

const inv = (gw) => gw.integ.inventory;
const actorOf = (gw, name) => ({ id: gw.apps[name].appId, type: 'Integration' });
const owner = { id: 1, type: 'User' };
const ruleset = (gw, o = {}) => ({ ...protectedRuleset({ checkAppId: gw.apps.check.appId }), ...o });
const rulesetEvent = (gw, senderLogin, action = 'edited') => gw.mock.deliver('repository_ruleset', { action, repository_ruleset: { id: 1 }, repository: { id: 424242 }, sender: { login: senderLogin, type: senderLogin.endsWith('[bot]') ? 'Bot' : 'User' } });
/** Fault in the inventory App report: the given part stays as in the previous report (the change is omitted). */
const omitting = (gw, part) => { const prev = structuredClone(inv(gw).prevReport[part]); inv(gw).faults = { omit: (s) => ({ ...s, [part]: prev }) }; };

test('MIP-CONF-478: ruleset written by the inventory identity (repository_ruleset.* actor = inventory App): tainted, no enforce, no new Permit for the target, and no recovery without reattestation', async () => {
  await withGw({}, async (gw) => {
    assert.equal(inv(gw).current(), 'clean');
    gw.mock.putRuleset(ruleset(gw, { name: 'by-inventory' }), actorOf(gw, 'inventory'));
    await rulesetEvent(gw, `${gw.apps.inventory.slug}[bot]`);
    assert.equal(inv(gw).current(), 'tainted');
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.equal(gw.integ.enforceAllowed(), false);
    const pr = openPr(gw);
    assert.equal(pr.rejection.code, 'E_PRECONDITION_FAILED');
    assert.match(pr.rejection.hint, /tainted/);
    assert.throws(() => inv(gw).clearTaint(null), /E_REATTESTATION/);
    assert.equal(inv(gw).current(), 'tainted');
    inv(gw).clearTaint(reattestation(gw.K.owner, { counterId: new Uint8Array(32), chainId: new Uint8Array(32) }));
    assert.equal(inv(gw).current(), 'unknown'); // after reattestation a re-read is needed
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'clean');
    assert.ok(openPr(gw).permit);
    assert.equal(gw.iss.alerts.filter((a) => a.kind === 'inventory_tainted').length, 1);
  });
});

test('MIP-CONF-479: ruleset event since the last inventory, without re-read: the inventory is unknown (clean after the re-read)', async () => {
  await withGw({}, async (gw) => {
    gw.mock.putRuleset(ruleset(gw, { name: 'renamed' }), owner);
    await rulesetEvent(gw, 'owner-admin');
    assert.equal(inv(gw).current(), 'unknown');
    assert.equal(openPr(gw).permit.payload.get('inventory_state'), 'unknown');
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'clean');
  });
});

test('MIP-CONF-521: inherited organization ruleset, the inventory App has no Administration (organization, write) permission: the inventory is unknown', async () => {
  await withGw({
    permissions: { inventory: { organization_administration: 'read' } },
    setup: (mock, apps) => mock.putRuleset({ ...protectedRuleset({ id: 7, checkAppId: apps.check.appId, sourceType: 'Organization', source: 'o' }) }, owner),
  }, async (gw) => {
    assert.equal(inv(gw).current(), 'unknown');
    assert.match(inv(gw).reason, /inventory App: ruleset 7 history \(inherited from organization; Administration \(organization, write\)\): HTTP 403/);
    assert.equal(gw.mock.calls('GET', /^\/orgs\/o\/rulesets\/7\/history$/).filter((e) => e.status === 403).length, 1);
  });
});

test('MIP-CONF-546: lost webhook, the ruleset history shows the change by the inventory identity: tainted', async () => {
  await withGw({}, async (gw) => {
    gw.mock.putRuleset(ruleset(gw, { name: 'silent' }), actorOf(gw, 'inventory'));
    assert.deepEqual(await gw.mock.deliver('repository_ruleset', {}, { lose: true }), { lost: true });
    assert.equal(inv(gw).current(), 'clean'); // the webhook did not arrive
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /inventory App installation performed a ruleset mutation \(issuer App history diff: 1:2\)/);
  });
});

test('MIP-CONF-574: the inventory App omits a ruleset change from its report; the issuer App snapshot diff sees it, the inventory is tainted', async () => {
  await withGw({}, async (gw) => {
    omitting(gw, 'rulesets');
    const s = ruleset(gw); s.rules = s.rules.filter((r) => r.type !== 'deletion');
    gw.mock.putRuleset(s, owner);
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /unreported difference: ruleset:1/);
  });
});

test('MIP-CONF-592: the inventory App omits a bypass_actors change; the issuer App (Administration write) snapshot diff catches it, tainted', async () => {
  await withGw({}, async (gw) => {
    omitting(gw, 'rulesets');
    gw.mock.putRuleset(ruleset(gw, { bypass_actors: [{ actor_id: 5, actor_type: 'RepositoryRole', bypass_mode: 'exempt' }] }), owner);
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /ruleset:1/);
    assert.equal(inv(gw).protections.bypass_actors, 1);
    assert.equal(inv(gw).mode, 'observe');
  });
});

test('MIP-CONF-593: both the inventory App and the issuer App are down (no read): the inventory is unknown', async () => {
  await withGw({}, async (gw) => {
    for (const n of ['inventory', 'issuer']) gw.mock.installations.get(gw.apps[n].installationId).down = true;
    for (const n of ['inventory', 'issuer']) gw.gh[n].lease = null;
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'unknown');
    assert.match(inv(gw).reason, /inventory App: .*; issuer App: /);
    assert.equal(gw.mock.calls('POST', /access_tokens$/).filter((e) => e.status === 503).length, 2);
  });
});

test('MIP-CONF-596: the inventory App or the issuer App has no Contents (read) permission, the compare API is not readable: the inventory is unknown', async () => {
  for (const n of ['inventory', 'issuer']) {
    await withGw({}, async (gw) => {
      gw.mock.installations.get(gw.apps[n].installationId).permissions.contents = 'none';
      await inv(gw).refresh();
      assert.equal(inv(gw).current(), 'unknown', n);
      assert.match(inv(gw).reason, /HTTP 403/);
    });
  }
});

test('MIP-CONF-597: the issuer App installation as actor performs a bypass_actors mutation; the inventory App history diff sees it, the inventory is tainted', async () => {
  await withGw({}, async (gw) => {
    gw.mock.putRuleset(ruleset(gw, { bypass_actors: [{ actor_id: gw.apps.issuer.appId, actor_type: 'Integration', bypass_mode: 'always' }] }), actorOf(gw, 'issuer'));
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /issuer App installation performed a ruleset mutation \(inventory App history diff: 1:2\)/);
  });
});

test('MIP-CONF-598: the inventory App installation as actor performs a ruleset mutation; the issuer App diff sees it, the inventory is tainted', async () => {
  await withGw({}, async (gw) => {
    const s = ruleset(gw); s.conditions = { ref_name: { include: ['refs/heads/main', 'refs/heads/dev'], exclude: [] } };
    gw.mock.putRuleset(s, actorOf(gw, 'inventory'));
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /inventory App installation performed a ruleset mutation/);
  });
});

test('MIP-CONF-608: the inventory App adds a deploy key and omits it from its report; the issuer App writer-list diff sees it, the inventory is tainted', async () => {
  await withGw({}, async (gw) => {
    omitting(gw, 'keys');
    gw.mock.repo.keys.push({ id: 31, title: 'added-by-inventory', read_only: false });
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /key:31/);
  });
});

test('MIP-CONF-627: the inventory App omits a team write permission from its report; the issuer App team diff sees it, the inventory is tainted', async () => {
  await withGw({}, async (gw) => {
    omitting(gw, 'teams');
    gw.mock.repo.teams.push({ slug: 'platform', permission: 'push' });
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /team:platform/);
  });
});

test('P3 inventory: clean when the two App reports match, the enforce conditions (force push and deletion ban, merge queue 1/1/MERGE, required check, zero bypass) hold; every read is logged on the mock', async () => {
  await withGw({}, async (gw) => {
    assert.equal(inv(gw).current(), 'clean');
    assert.deepEqual(inv(gw).protections, { non_fast_forward: true, deletion: true, merge_queue: true, required_check: true, bypass_actors: 0, chain_non_fast_forward: true, chain_deletion: true, chain_unprotected: [], work_repo_coderifts_refs: 0, mode: 'enforce' });
    for (const n of ['inventory', 'issuer']) {
      const calls = gw.mock.log.filter((e) => e.installationId === gw.apps[n].installationId).map((e) => e.path);
      for (const p of ['/repos/o/r/rulesets', '/repos/o/r/rulesets/1', '/repos/o/r/rulesets/1/history', '/repos/o/r/collaborators', '/repos/o/r/keys', '/repos/o/r/teams', '/orgs/o/installations']) assert.ok(calls.includes(p), `${n}: ${p}`);
    }
    const s = ruleset(gw); s.rules = s.rules.map((r) => (r.type === 'merge_queue' ? { ...r, parameters: { ...r.parameters, max_entries_to_merge: 5 } } : r));
    gw.mock.putRuleset(s, owner);
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'clean');
    assert.equal(inv(gw).mode, 'observe'); // merge queue allowing several PRs: the target is observe (MIP-GIT-18)
  });
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
