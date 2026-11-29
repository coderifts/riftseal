// Covers: no new CONF row; audit-2-hosted (H8, the audit of f4a486a): the writer inventory reads every page of the GitHub lists it
// counts (MIP-GIT-18, MIP-GIT-20): the mock GitHub pages its lists as GitHub does (per_page default 30, a Link header with
// rel="next"), so a writer on the second page is a writer outside the executor, not a clean inventory.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld } from './p3/github-world.js';
import { boundedAfter } from './bounded-after.js';

const READER = (i) => ({ login: `reader-${i}`, role_name: 'read', permissions: { pull: true } });
const LATE_WRITER = { login: 'late-writer', role_name: 'write', permissions: { push: true, pull: true } };

test('audit-2 H8 (MIP-GIT-18, MIP-GIT-20) a write collaborator on the second page of the collaborators list (30 readers before it) is counted: the inventory is not clean, the writer is outside the executor', async () => {
  const gw = await githubWorld();
  try {
    for (let i = 0; i < 30; i += 1) gw.mock.repo.collaborators.push(READER(i));
    gw.mock.repo.collaborators.push(LATE_WRITER);
    await gw.integ.inventory.refresh();
    const w = gw.integ.writersAtConsumption();
    assert.equal(w.count, 1, `writers outside the executor: ${JSON.stringify(w)}`);
    assert.ok(w.keys.some((k) => k.includes('late-writer')), JSON.stringify(w.keys));
    assert.equal(gw.integ.observeAllowed(), false, 'a writer outside the executor: observe consumes only with none (MIP-GIT-23)');
  } finally { await gw.close(); }
});

test('audit-2 H8 (MIP-GIT-28) a ruleset on the second page of the ruleset list (30 rulesets before it) is read: its history is part of the inventory', async () => {
  const gw = await githubWorld();
  try {
    const ids = [];
    for (let i = 0; i < 31; i += 1) {
      const id = 5000 + i;
      ids.push(id);
      gw.mock.putRuleset({ id, name: `extra-${i}`, target: 'branch', source_type: 'Repository', source: 'o/r', enforcement: 'evaluate', conditions: { ref_name: { include: ['refs/heads/other'], exclude: [] } }, rules: [], bypass_actors: [] });
    }
    await gw.integ.inventory.refresh();
    const seen = new Set((gw.integ.inventory.prevReport?.rulesets ?? []).map((r) => r.id));
    assert.ok(seen.size > 0, 'the inventory snapshot is readable');
    assert.ok(seen.has(ids.at(-1)), `the 31st extra ruleset (${ids.at(-1)}) is in the inventory: ${[...seen].length} seen`);
  } finally { await gw.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js)
boundedAfter();
