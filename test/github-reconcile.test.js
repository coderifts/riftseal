// P3, post-merge reconciliation against the mock (MIP-GIT-29): a receiptless commit alerts and suspends (resolved only by a later
// human-approved receipt or a revocation), the compare API with full paging, the Commit List API above 250, `unknown` above the
// policy limit, a prohibition interrupted per the ruleset history is an unverified interval, the GHEC audit log is a
// supplementary source, and the PR commits of a MERGE branch are ancestors of the second parent of the receipted merge.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld, openPr, deliverPush } from './p3/github-world.js';
import { protectedRuleset } from './p3/github-mock.js';
import { completenessError } from '../src/issuer/github/reconcile.js';
import { boundedAfter } from './bounded-after.js';

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}

const owner = { id: 1, type: 'User' };
/** n linear commits on the main tip (the admin `exempt` bypass: no receipt), the tip moves to the end. @returns the commits */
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

test('MIP-CONF-520: receiptless commit on the protected branch (the temporary admin exempt bypass): alert, enforce of the target suspended, no new Permit', async () => {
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
    assert.match(openPr(gw).rejection.hint, /receiptless commit/);
  });
});

test('MIP-CONF-543: delayed or lost push webhook: the receiptless commit is found by the fully paged compare API, alert', async () => {
  await withGw({}, async (gw) => {
    const base = gw.mock.ref('refs/heads/main');
    const [c] = pushLinear(gw, 1);
    assert.deepEqual(await deliverPush(gw, base, c, { lose: true }), { lost: true });
    assert.equal(alerts(gw, 'receiptless_commit').length, 0);
    const r = await gw.integ.reconcile(); // the periodic reconciliation, without a webhook
    assert.deepEqual(r.receiptless, [c]);
    assert.equal(alerts(gw, 'receiptless_commit').length, 1);
    const cmp = gw.mock.calls('GET', new RegExp(`^/repos/o/r/compare/${base}\\.\\.\\.${c}$`));
    assert.ok(cmp.length >= 1 && cmp.every((e) => e.query.per_page === '100'));
  });
});

test('MIP-CONF-544: lifting the GIT-29 suspension without a later receipt or revocation: rejected, the target stays suspended', async () => {
  await withGw({}, async (gw) => {
    const [c] = pushLinear(gw, 1);
    await gw.integ.reconcile();
    await assert.rejects(gw.integ.resolve(c), (e) => e.code === 'E_UNRESOLVED');
    assert.ok(gw.integ.suspended.has(c));
    assert.ok(openPr(gw).rejection);
    await assert.rejects(gw.integ.resolve('0'.repeat(40)), (e) => e.code === 'E_NOT_SUSPENDED');
  });
});

test('MIP-CONF-558: on hosted git a receiptless commit reached the protected branch between two reconciliations; alert based on the fully paged compare API (base…head)', async () => {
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

test('MIP-CONF-572: fault injection: the compare API reads only the first page, the receiptless commit on a later page is missed; error (E_COMPARE_INCOMPLETE), the target is not verified', async () => {
  for (const fault of [true, false]) {
    await withGw({ faults: { reconcile: { firstPageOnly: fault } } }, async (gw) => {
      const cs = pushLinear(gw, 130);
      for (const s of cs.slice(0, 129)) gw.integ.receipted.set(s, 'x'); // only the 130th (on page 2) is receiptless
      const r = await gw.integ.reconcile();
      if (fault) {
        assert.equal(r.state, 'error');
        assert.match(r.reason, /^E_COMPARE_INCOMPLETE: 100 of 130 commits read/);
        assert.equal(alerts(gw, 'reconcile_incomplete').length, 1);
        assert.ok(openPr(gw).rejection); // unverified interval
      } else {
        assert.equal(completenessError(r), null);
        assert.deepEqual(r.receiptless, [cs[129]]);
        assert.equal(gw.mock.calls('GET', /^\/repos\/o\/r\/compare\//).filter((e) => e.query.page === '2').length, 1);
      }
    });
  }
});

test('MIP-CONF-589: GitHub Enterprise Cloud organization: the inventory App reads the audit log with an installation access token (include=git), the git.push event of a receiptless commit removed by force push gives an alert', async () => {
  for (const ghec of [true, false]) {
    await withGw({ ghec }, async (gw) => {
      const base = gw.mock.ref('refs/heads/main');
      const gone = gw.mock.addCommit({ parents: [base], files: [{ path: 'x', content: 'gone\n' }], message: 'force-pushed away' });
      gw.mock.audit.push({ action: 'git.push', repo: 'o/r', before: base, after: gone, actor: 'owner-admin', created_at: gw.now() * 1000 + 1000 });
      gw.clock.t += 2;
      const r = await gw.integ.reconcile();
      assert.equal(r.state, 'verified'); // the tip did not move: compare does not see it
      const audit = gw.mock.calls('GET', /^\/orgs\/o\/audit-log$/);
      assert.equal(alerts(gw, 'audit_push_without_receipt').length, ghec ? 1 : 0, `ghec=${ghec}`);
      if (!ghec) { assert.equal(audit.length, 0); return; } // other organizations have no audit log: the sources are compare and the ruleset prohibition
      assert.equal(audit.length, 1);
      assert.deepEqual([audit[0].query.include, audit[0].auth, audit[0].status, audit[0].installationId], ['git', 'token', 200, gw.apps.inventory.installationId]);
    });
  }
});

test('MIP-CONF-607: the owner turns off the prohibition (or sets the ruleset to disabled), force-pushes, restores the tip, turns it back on; because of the off state visible in the history the interval is unverified, alert, the target is observe', async () => {
  for (const variant of ['rules', 'disabled']) {
    await withGw({}, async (gw) => {
      gw.clock.t += 1;
      const tip = gw.mock.ref('refs/heads/main');
      const on = protectedRuleset({ checkAppId: gw.apps.check.appId });
      const off = variant === 'disabled' ? { ...on, enforcement: 'disabled' } : { ...on, rules: on.rules.filter((x) => !['non_fast_forward', 'deletion'].includes(x.type)) };
      gw.mock.putRuleset(off, owner);
      const other = gw.mock.addCommit({ parents: [], files: [{ path: 'evil', content: 'x\n' }], message: 'force' });
      gw.mock.setRef('refs/heads/main', other); // force push (the prohibition turned off)
      gw.mock.setRef('refs/heads/main', tip); // the tip restored
      gw.mock.putRuleset(on, owner);
      const r = await gw.integ.reconcile();
      assert.equal(r.state, 'unverified', variant);
      assert.match(r.reason, variant === 'disabled' ? /ruleset disabled/ : /non_fast_forward or deletion prohibition turned off/);
      assert.equal(alerts(gw, 'reconcile_unverified').length, 1);
      assert.equal(gw.integ.enforceAllowed(), false);
      assert.match(openPr(gw).rejection.hint, /unverified interval/);
    });
  }
});

test('MIP-CONF-609: with the MERGE merge method the PR commits are ancestors of the second parent of a receipted merge: not flagged as receiptless', async () => {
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
    assert.deepEqual((await gw.integ.reconcile()).receiptless.sort(), [merge, p1, p2].sort()); // the merge without a receipt: all are receiptless
  });
});

test('MIP-CONF-610: the range is larger than the policy limit (total_commits exceeds the part the Commit List API can walk): unknown, the interval is unverified, alert, the target is observe', async () => {
  await withGw({ limit: 50 }, async (gw) => {
    gw.mock.compareCap = 30;
    pushLinear(gw, 60);
    const r = await gw.integ.reconcile();
    assert.equal(r.state, 'unknown');
    assert.match(r.reason, /total_commits \(60\) is above the policy limit \(50\)/);
    assert.equal(alerts(gw, 'reconcile_unknown').length, 1);
    assert.equal(gw.integ.enforceAllowed(), false);
    assert.match(openPr(gw).rejection.hint, /unknown/);
  });
});

test('issuer-sweep-1 (11) a compare whose pages are always full and never end (no total_commits): the reconciliation reads at most MAX_COMPARE_PAGES pages, the result is truncated, and the policy limit holds for it: unknown, named, the target is observe', async () => {
  const { MAX_COMPARE_PAGES } = await import('../src/executor/github-hook/hosted-check.js');
  await withGw({ limit: 5000 }, async (gw) => {
    pushLinear(gw, 3);
    let calls = 0;
    const isCompare = (e) => e.method === 'GET' && /\/compare\//.test(e.path);
    gw.mock.faults = {
      // a bound for the tree without the ceiling: after 200 pages the mock answers 500, so that the test ends there too
      refuse: (e) => (isCompare(e) && ++calls > 200 ? 500 : null),
      compare: (body, query) => { const { total_commits: _t, ...rest } = body; return { ...rest, commits: Array.from({ length: 100 }, (_, i) => ({ sha: `${String(query.page).padStart(4, '0')}${String(i).padStart(36, '0')}`, parents: [{ sha: 'f'.repeat(40) }] })) }; },
    };
    const r = await gw.integ.reconcile();
    assert.equal(calls, MAX_COMPARE_PAGES, `${calls} compare pages read`);
    assert.equal(r.state, 'unknown');
    assert.equal(r.reason, `compare: lists ${MAX_COMPARE_PAGES * 100} commits on ${MAX_COMPARE_PAGES} pages (MAX_COMPARE_PAGES) without an end and without total_commits: the range is not known to be complete (policy limit 5000)`);
    assert.equal(alerts(gw, 'reconcile_unknown').length, 1);
    assert.equal(gw.integ.enforceAllowed(), false);
  });
});

test('MIP-CONF-628: in a range below the limit total_commits is larger than the returned count, and the receiptless commit is above the 250th; walking the Commit List API finds it, receiptless commit, alert', async () => {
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

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
