// Covers: MIP-CONF-229.
// P11: the complementary window measurement of MIP-GIT-21 in the observer summary, computed from the `protected_branch.policy_override`
// and `git.push` events of the mock GitHub Enterprise Cloud audit log (read with the inventory App's installation token, MIP-GIT-29);
// the summary states that the measurement is not sufficient (no audit entry under `bypass_mode: exempt`).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld } from './p3/github-world.js';
import { auditWindow } from '../src/issuer/github/audit-window.js';
import { boundedAfter } from './bounded-after.js';

const scope = { org: 'o', owner: 'o', repo: 'r' };

test('MIP-CONF-229: the window measurement computed from the `protected_branch.policy_override` and `git.push` audit events in the observer summary', async () => {
  for (const ghec of [true, false]) {
    const gw = await githubWorld({ ghec });
    try {
      const t = gw.now();
      const ev = (action, dt, o = {}) => gw.mock.audit.push({ action, repo: 'o/r', actor: 'owner-admin', created_at: (t + dt) * 1000, ...o });
      ev('protected_branch.policy_override', 10, { branch: 'main' });
      ev('git.push', 20, { before: 'a'.repeat(40), after: 'b'.repeat(40) });
      ev('git.push', 30, { before: 'b'.repeat(40), after: 'c'.repeat(40) });
      ev('protected_branch.policy_override', 100); // outside the window
      ev('git.push', 40, { repo: 'o/other', after: 'd'.repeat(40) }); // another repo
      const s = await auditWindow(gw.integ.inventory.inventoryApp, { scope, since: t, until: t + 60, receipted: new Set(['b'.repeat(40)]) });
      if (!ghec) {
        assert.deepEqual([s.available, s.status, s.sufficient, s.policy_override], [false, 404, false, null], 'without an audit log the window cannot be measured');
        continue;
      }
      assert.deepEqual([s.available, s.policy_override, s.git_push, s.push_without_receipt, s.sufficient], [true, 1, 2, 1, false]);
      assert.match(s.gap, /bypass_mode: exempt/);
      const call = gw.mock.calls('GET', /^\/orgs\/o\/audit-log$/).at(-1);
      assert.deepEqual([call.query.include, call.auth, call.installationId], ['git', 'token', gw.apps.inventory.installationId]);
    } finally { await gw.close(); }
  }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
