// P3, az író-leltár a mock ellen (MIP-GIT-18, MIP-GIT-19, MIP-GIT-20, MIP-GIT-28): a leltár-App és a kibocsátó-App egymás ellenőrei;
// `tainted` (a két App ruleset-mutációja, be nem jelentett eltérés), `unknown` (kiesés, hiányzó jog, újraolvasás nélküli
// ruleset-esemény), és a `tainted` csak a tulajdonos aláírt újraattesztálásával áll vissza.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld, openPr } from './p3/github-world.js';
import { protectedRuleset } from './p3/github-mock.js';
import { reattestation } from './p2a/world.js';

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}

const inv = (gw) => gw.integ.inventory;
const actorOf = (gw, name) => ({ id: gw.apps[name].appId, type: 'Integration' });
const owner = { id: 1, type: 'User' };
const ruleset = (gw, o = {}) => ({ ...protectedRuleset({ checkAppId: gw.apps.check.appId }), ...o });
const rulesetEvent = (gw, senderLogin, action = 'edited') => gw.mock.deliver('repository_ruleset', { action, repository_ruleset: { id: 1 }, repository: { id: 424242 }, sender: { login: senderLogin, type: senderLogin.endsWith('[bot]') ? 'Bot' : 'User' } });
/** A leltár-App jelentésének hibája: a megadott rész az előző jelentés szerinti marad (a módosítást kihagyja). */
const omitting = (gw, part) => { const prev = structuredClone(inv(gw).prevReport[part]); inv(gw).faults = { omit: (s) => ({ ...s, [part]: prev }) }; };

test('MIP-CONF-478: a leltár-identitás által írt ruleset (repository_ruleset.* actor = leltár-App): tainted, nincs enforce, a célra új Permit nincs, és újraattesztálás nélkül nem áll vissza', async () => {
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
    assert.equal(inv(gw).current(), 'unknown'); // az újraattesztálás után újraolvasás kell
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'clean');
    assert.ok(openPr(gw).permit);
    assert.equal(gw.iss.alerts.filter((a) => a.kind === 'inventory_tainted').length, 1);
  });
});

test('MIP-CONF-479: ruleset-esemény az utolsó leltár óta, újraolvasás nélkül: a leltár unknown (az újraolvasás után clean)', async () => {
  await withGw({}, async (gw) => {
    gw.mock.putRuleset(ruleset(gw, { name: 'renamed' }), owner);
    await rulesetEvent(gw, 'owner-admin');
    assert.equal(inv(gw).current(), 'unknown');
    assert.equal(openPr(gw).permit.payload.get('inventory_state'), 'unknown');
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'clean');
  });
});

test('MIP-CONF-521: örökölt szervezeti ruleset, a leltár-Appnak nincs Administration (organization, write) joga: a leltár unknown', async () => {
  await withGw({
    permissions: { inventory: { organization_administration: 'read' } },
    setup: (mock, apps) => mock.putRuleset({ ...protectedRuleset({ id: 7, checkAppId: apps.check.appId, sourceType: 'Organization', source: 'o' }) }, owner),
  }, async (gw) => {
    assert.equal(inv(gw).current(), 'unknown');
    assert.match(inv(gw).reason, /leltár-App: ruleset 7 history \(örökölt szervezeti; Administration \(organization, write\)\): HTTP 403/);
    assert.equal(gw.mock.calls('GET', /^\/orgs\/o\/rulesets\/7\/history$/).filter((e) => e.status === 403).length, 1);
  });
});

test('MIP-CONF-546: elveszett webhook, a ruleset history-ban látható a leltár-identitás módosítása: tainted', async () => {
  await withGw({}, async (gw) => {
    gw.mock.putRuleset(ruleset(gw, { name: 'silent' }), actorOf(gw, 'inventory'));
    assert.deepEqual(await gw.mock.deliver('repository_ruleset', {}, { lose: true }), { lost: true });
    assert.equal(inv(gw).current(), 'clean'); // a webhook nem jött meg
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /leltár-App telepítése ruleset-mutációt végzett \(a kibocsátó-App history-diffje: 1:2\)/);
  });
});

test('MIP-CONF-574: a leltár-App egy ruleset-módosítást kihagy a jelentéséből; a kibocsátó-App pillanatkép-diffje látja, a leltár tainted', async () => {
  await withGw({}, async (gw) => {
    omitting(gw, 'rulesets');
    const s = ruleset(gw); s.rules = s.rules.filter((r) => r.type !== 'deletion');
    gw.mock.putRuleset(s, owner);
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /be nem jelentett eltérés: ruleset:1/);
  });
});

test('MIP-CONF-592: a leltár-App egy bypass_actors-módosítást kihagy; a kibocsátó-App (Administration write) pillanatkép-diffje fogja, tainted', async () => {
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

test('MIP-CONF-593: a leltár-App és a kibocsátó-App is kiesik (nincs olvasás): a leltár unknown', async () => {
  await withGw({}, async (gw) => {
    for (const n of ['inventory', 'issuer']) gw.mock.installations.get(gw.apps[n].installationId).down = true;
    for (const n of ['inventory', 'issuer']) gw.gh[n].lease = null;
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'unknown');
    assert.match(inv(gw).reason, /leltár-App: .*; kibocsátó-App: /);
    assert.equal(gw.mock.calls('POST', /access_tokens$/).filter((e) => e.status === 503).length, 2);
  });
});

test('MIP-CONF-596: a leltár-Appnak vagy a kibocsátó-Appnak nincs Contents (read) joga, a compare API nem olvasható: a leltár unknown', async () => {
  for (const n of ['inventory', 'issuer']) {
    await withGw({}, async (gw) => {
      gw.mock.installations.get(gw.apps[n].installationId).permissions.contents = 'none';
      await inv(gw).refresh();
      assert.equal(inv(gw).current(), 'unknown', n);
      assert.match(inv(gw).reason, /HTTP 403/);
    });
  }
});

test('MIP-CONF-597: a kibocsátó-App telepítése actor-ként bypass_actors-mutációt végez; a leltár-App history-diffje látja, a leltár tainted', async () => {
  await withGw({}, async (gw) => {
    gw.mock.putRuleset(ruleset(gw, { bypass_actors: [{ actor_id: gw.apps.issuer.appId, actor_type: 'Integration', bypass_mode: 'always' }] }), actorOf(gw, 'issuer'));
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /kibocsátó-App telepítése ruleset-mutációt végzett \(a leltár-App history-diffje: 1:2\)/);
  });
});

test('MIP-CONF-598: a leltár-App telepítése actor-ként ruleset-mutációt végez; a kibocsátó-App diffje látja, a leltár tainted', async () => {
  await withGw({}, async (gw) => {
    const s = ruleset(gw); s.conditions = { ref_name: { include: ['refs/heads/main', 'refs/heads/dev'], exclude: [] } };
    gw.mock.putRuleset(s, actorOf(gw, 'inventory'));
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /leltár-App telepítése ruleset-mutációt végzett/);
  });
});

test('MIP-CONF-608: a leltár-App deploy keyt vesz fel, és a jelentéséből kihagyja; a kibocsátó-App írólista-diffje látja, a leltár tainted', async () => {
  await withGw({}, async (gw) => {
    omitting(gw, 'keys');
    gw.mock.repo.keys.push({ id: 31, title: 'added-by-inventory', read_only: false });
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /key:31/);
  });
});

test('MIP-CONF-627: egy csapat írási jogát a leltár-App kihagyja a jelentéséből; a kibocsátó-App csapat-diffje látja, a leltár tainted', async () => {
  await withGw({}, async (gw) => {
    omitting(gw, 'teams');
    gw.mock.repo.teams.push({ slug: 'platform', permission: 'push' });
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'tainted');
    assert.match(inv(gw).tainted.reason, /team:platform/);
  });
});

test('P3 leltár: a két App egyező jelentése mellett clean, az enforce-feltételek (force push- és törlés-tiltás, merge queue 1/1/MERGE, required check, nulla bypass) teljesülnek; minden olvasás a mockon naplózott', async () => {
  await withGw({}, async (gw) => {
    assert.equal(inv(gw).current(), 'clean');
    assert.deepEqual(inv(gw).protections, { non_fast_forward: true, deletion: true, merge_queue: true, required_check: true, bypass_actors: 0, chain_non_fast_forward: true, chain_deletion: true, work_repo_coderifts_refs: 0, mode: 'enforce' });
    for (const n of ['inventory', 'issuer']) {
      const calls = gw.mock.log.filter((e) => e.installationId === gw.apps[n].installationId).map((e) => e.path);
      for (const p of ['/repos/o/r/rulesets', '/repos/o/r/rulesets/1', '/repos/o/r/rulesets/1/history', '/repos/o/r/collaborators', '/repos/o/r/keys', '/repos/o/r/teams', '/orgs/o/installations']) assert.ok(calls.includes(p), `${n}: ${p}`);
    }
    const s = ruleset(gw); s.rules = s.rules.map((r) => (r.type === 'merge_queue' ? { ...r, parameters: { ...r.parameters, max_entries_to_merge: 5 } } : r));
    gw.mock.putRuleset(s, owner);
    await inv(gw).refresh();
    assert.equal(inv(gw).current(), 'clean');
    assert.equal(inv(gw).mode, 'observe'); // több PR-t engedő merge queue: a cél observe (MIP-GIT-18)
  });
});
