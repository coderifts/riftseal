// P3, a post-merge egyeztetés a mock ellen (MIP-GIT-29): a receipt nélküli commit riaszt és felfüggeszt (feloldás csak utólagos
// emberi jóváhagyású receipttel vagy visszavonással), a compare API teljes lapozással, a Commit List API a 250 fölött, a
// policy-korlát fölött `unknown`, a ruleset-history szerint megszakított tiltás nem igazolt intervallum, a GHEC audit log
// kiegészítő forrás, és a MERGE-ág PR-commitjai a receiptes merge második szülőjének ősei.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld, openPr, deliverPush } from './p3/github-world.js';
import { protectedRuleset } from './p3/github-mock.js';
import { completenessError } from '../src/issuer/github/reconcile.js';

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}

const owner = { id: 1, type: 'User' };
/** n lineáris commit a main tipjére (az admin `exempt` bypassa: receipt nélkül), a tip a végére lép. @returns a commitok */
function pushLinear(gw, n, { tag = 'c' } = {}) {
  const out = [];
  let parent = gw.mock.ref('refs/heads/main');
  for (let i = 0; i < n; i += 1) {
    parent = gw.mock.addCommit({ parents: [parent], files: [{ path: 'README.md', content: `${tag}${i}\n` }], message: `${tag} ${i}` });
    out.push(parent);
  }
  gw.mock.setRef('refs/heads/main', parent);
  return out;
}
const alerts = (gw, kind) => gw.iss.alerts.filter((a) => a.kind === kind);

test('MIP-CONF-520: receipt nélküli commit a védett ágon (az admin ideiglenes exempt-bypassa): riasztás, a cél enforce-a felfüggesztve, új Permit nincs', async () => {
  await withGw({}, async (gw) => {
    const s = protectedRuleset({ checkAppId: gw.apps.check.appId }); s.bypass_actors = [{ actor_id: 5, actor_type: 'RepositoryRole', bypass_mode: 'exempt' }];
    gw.mock.putRuleset(s, owner);
    const [c] = pushLinear(gw, 1);
    s.bypass_actors = []; gw.mock.putRuleset(s, owner);
    await gw.integ.inventory.refresh();
    assert.equal(gw.integ.enforceAllowed(), true);
    const r = await gw.integ.reconcile();
    assert.equal(r.state, 'receiptless');
    assert.deepEqual(r.receiptless, [c]);
    assert.equal(alerts(gw, 'receiptless_commit').length, 1);
    assert.equal(gw.integ.enforceAllowed(), false);
    assert.match(openPr(gw).rejection.hint, /receipt nélküli commit/);
  });
});

test('MIP-CONF-543: késleltetett vagy elmaradt push webhook: a receipt nélküli commitot a teljes lapozású compare API találja meg, riasztás', async () => {
  await withGw({}, async (gw) => {
    const base = gw.mock.ref('refs/heads/main');
    const [c] = pushLinear(gw, 1);
    assert.deepEqual(await deliverPush(gw, base, c, { lose: true }), { lost: true });
    assert.equal(alerts(gw, 'receiptless_commit').length, 0);
    const r = await gw.integ.reconcile(); // az időszakos egyeztetés, webhook nélkül
    assert.deepEqual(r.receiptless, [c]);
    assert.equal(alerts(gw, 'receiptless_commit').length, 1);
    const cmp = gw.mock.calls('GET', new RegExp(`^/repos/o/r/compare/${base}\\.\\.\\.${c}$`));
    assert.ok(cmp.length >= 1 && cmp.every((e) => e.query.per_page === '100'));
  });
});

test('MIP-CONF-544: a GIT-29 felfüggesztés feloldása utólagos receipt vagy visszavonás nélkül: elutasítva, a cél felfüggesztett marad', async () => {
  await withGw({}, async (gw) => {
    const [c] = pushLinear(gw, 1);
    await gw.integ.reconcile();
    await assert.rejects(gw.integ.resolve(c), (e) => e.code === 'E_UNRESOLVED');
    assert.ok(gw.integ.suspended.has(c));
    assert.ok(openPr(gw).rejection);
    await assert.rejects(gw.integ.resolve('0'.repeat(40)), (e) => e.code === 'E_NOT_SUSPENDED');
  });
});

test('MIP-CONF-558: hosztolt giten két egyeztetés között receipt nélküli commit került a védett ágra; a teljes lapozású compare API (base…head) alapján riasztás', async () => {
  await withGw({}, async (gw) => {
    const first = await gw.integ.reconcile();
    assert.equal(first.state, 'verified');
    const base = gw.integ.lastHead;
    const cs = pushLinear(gw, 3);
    const r = await gw.integ.reconcile();
    assert.deepEqual(r.receiptless.sort(), [...cs].sort());
    assert.equal(r.total, 3);
    assert.equal(gw.mock.calls('GET', new RegExp(`^/repos/o/r/compare/${base}\\.\\.\\.${cs.at(-1)}$`)).length, 1);
    assert.equal(alerts(gw, 'receiptless_commit').length, 3);
  });
});

test('MIP-CONF-572: hibainjektálás: a compare API csak az első oldalt olvassa, a további oldalon lévő receipt nélküli commit kimarad; hiba (E_COMPARE_INCOMPLETE), a cél nem igazolt', async () => {
  for (const fault of [true, false]) {
    await withGw({ faults: { reconcile: { firstPageOnly: fault } } }, async (gw) => {
      const cs = pushLinear(gw, 130);
      for (const s of cs.slice(0, 129)) gw.integ.receipted.set(s, 'x'); // csak a 130. (a 2. oldalon) receipt nélküli
      const r = await gw.integ.reconcile();
      if (fault) {
        assert.equal(r.state, 'error');
        assert.match(r.reason, /^E_COMPARE_INCOMPLETE: 100 commit beolvasva a 130 közül/);
        assert.equal(alerts(gw, 'reconcile_incomplete').length, 1);
        assert.ok(openPr(gw).rejection); // nem igazolt intervallum
      } else {
        assert.equal(completenessError(r), null);
        assert.deepEqual(r.receiptless, [cs[129]]);
        assert.equal(gw.mock.calls('GET', /^\/repos\/o\/r\/compare\//).filter((e) => e.query.page === '2').length, 1);
      }
    });
  }
});

test('MIP-CONF-589: GitHub Enterprise Cloud szervezet: a leltár-App installation access tokennel olvassa az audit logot (include=git), a force-pushsal eltüntetett, receipt nélküli commit git.push eseménye riasztást ad', async () => {
  for (const ghec of [true, false]) {
    await withGw({ ghec }, async (gw) => {
      const base = gw.mock.ref('refs/heads/main');
      const gone = gw.mock.addCommit({ parents: [base], files: [{ path: 'x', content: 'gone\n' }], message: 'force-pushed away' });
      gw.mock.audit.push({ action: 'git.push', repo: 'o/r', before: base, after: gone, actor: 'owner-admin', created_at: gw.now() * 1000 + 1000 });
      gw.clock.t += 2;
      const r = await gw.integ.reconcile();
      assert.equal(r.state, 'verified'); // a tip nem mozdult: a compare nem látja
      const audit = gw.mock.calls('GET', /^\/orgs\/o\/audit-log$/);
      assert.equal(alerts(gw, 'audit_push_without_receipt').length, ghec ? 1 : 0, `ghec=${ghec}`);
      if (!ghec) { assert.equal(audit.length, 0); return; } // más szervezeten audit log nincs: a forrás a compare és a ruleset-tiltás
      assert.equal(audit.length, 1);
      assert.deepEqual([audit[0].query.include, audit[0].auth, audit[0].status, audit[0].installationId], ['git', 'token', 200, gw.apps.inventory.installationId]);
    });
  }
});

test('MIP-CONF-607: a tulajdonos kikapcsolja a tiltást (vagy disabled-re állítja a rulesetet), force-pushol, visszaállítja a tipet, visszakapcsolja; a history-ban látszó kikapcsolt állapot miatt az intervallum nem igazolt, riasztás, a cél observe', async () => {
  for (const variant of ['rules', 'disabled']) {
    await withGw({}, async (gw) => {
      gw.clock.t += 1;
      const tip = gw.mock.ref('refs/heads/main');
      const on = protectedRuleset({ checkAppId: gw.apps.check.appId });
      const off = variant === 'disabled' ? { ...on, enforcement: 'disabled' } : { ...on, rules: on.rules.filter((x) => !['non_fast_forward', 'deletion'].includes(x.type)) };
      gw.mock.putRuleset(off, owner);
      const other = gw.mock.addCommit({ parents: [], files: [{ path: 'evil', content: 'x\n' }], message: 'force' });
      gw.mock.setRef('refs/heads/main', other); // force push (a tiltás kikapcsolva)
      gw.mock.setRef('refs/heads/main', tip); // a tip visszaállítva
      gw.mock.putRuleset(on, owner);
      const r = await gw.integ.reconcile();
      assert.equal(r.state, 'unverified', variant);
      assert.match(r.reason, variant === 'disabled' ? /ruleset disabled/ : /non_fast_forward vagy deletion tiltás kikapcsolva/);
      assert.equal(alerts(gw, 'reconcile_unverified').length, 1);
      assert.equal(gw.integ.enforceAllowed(), false);
      assert.match(openPr(gw).rejection.hint, /nem igazolt intervallum/);
    });
  }
});

test('MIP-CONF-609: MERGE merge-method mellett a PR commitjai egy receiptes merge második szülőjének ősei: nem jelzettek receipt nélküliként', async () => {
  await withGw({}, async (gw) => {
    const base = gw.mock.ref('refs/heads/main');
    const p1 = gw.mock.addCommit({ parents: [base], files: [{ path: 'a', content: '1\n' }], message: 'pr commit 1' });
    const p2 = gw.mock.addCommit({ parents: [p1], files: [{ path: 'a', content: '2\n' }], message: 'pr commit 2' });
    const merge = gw.mock.addCommit({ parents: [base, p2], files: [{ path: 'a', content: '2\n' }], message: 'Merge pull request #9' });
    gw.mock.setRef('refs/heads/main', merge);
    gw.integ.receipted.set(merge, 'jti');
    const r = await gw.integ.reconcile();
    assert.equal(r.state, 'verified');
    assert.deepEqual(r.receiptless, []);
    assert.equal(r.total, 3);
    gw.integ.receipted.delete(merge); gw.integ.lastHead = base;
    assert.deepEqual((await gw.integ.reconcile()).receiptless.sort(), [merge, p1, p2].sort()); // a merge receipt nélkül: mind receipt nélküli
  });
});

test('MIP-CONF-610: a tartomány nagyobb a policy korlátjánál (a total_commits meghaladja a Commit List API-val bejárható részt): unknown, az intervallum nem igazolt, riasztás, a cél observe', async () => {
  await withGw({ limit: 50 }, async (gw) => {
    gw.mock.compareCap = 30;
    pushLinear(gw, 60);
    const r = await gw.integ.reconcile();
    assert.equal(r.state, 'unknown');
    assert.match(r.reason, /total_commits \(60\) a policy korlátja \(50\) fölött/);
    assert.equal(alerts(gw, 'reconcile_unknown').length, 1);
    assert.equal(gw.integ.enforceAllowed(), false);
    assert.match(openPr(gw).rejection.hint, /unknown/);
  });
});

test('MIP-CONF-628: a korlát alatti tartományban a total_commits nagyobb a visszaadottnál, és a receipt nélküli commit a 250. fölött áll; a Commit List API bejárása megtalálja, receipt nélküli commit, riasztás', async () => {
  await withGw({}, async (gw) => {
    gw.mock.compareCap = 250;
    const cs = pushLinear(gw, 300);
    for (const [i, s] of cs.entries()) if (i !== 279) gw.integ.receipted.set(s, 'x');
    const r = await gw.integ.reconcile();
    assert.equal(r.total, 300);
    assert.equal(r.read, 300);
    assert.deepEqual(r.receiptless, [cs[279]]);
    assert.ok(gw.mock.calls('GET', /^\/repos\/o\/r\/commits$/).length >= 3);
    assert.equal(alerts(gw, 'receiptless_commit').length, 1);
  });
});
