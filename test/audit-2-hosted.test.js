// Covers: no new CONF row; audit-2-hosted (H8, the audit of f4a486a): the writer inventory reads every page of the GitHub lists it
// counts (MIP-GIT-18, MIP-GIT-20): the mock GitHub pages its lists as GitHub does (per_page default 30, a Link header with
// rel="next"), so a writer on the second page is a writer outside the executor, not a clean inventory. audit-3 F1 (H8b): the
// lists are longer than one page of listAll (101 rows and more), and the tests assert that page=2 was asked for.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { githubWorld } from './p3/github-world.js';
import { boundedAfter } from './bounded-after.js';

const READER = (i) => ({ login: `reader-${i}`, role_name: 'read', permissions: { pull: true } });
// audit-3 F1 (H8b): more rows than one page of listAll (per_page 100), so the second page is asked for; the GETs of a path are
// recorded (the mock's request hook, which refuses nothing here)
const ROWS = 101;
const pagesAsked = (gw, path) => { const pages = []; gw.mock.faults = { refuse: (e) => { if (e.method === 'GET' && e.path === path) pages.push(e.query?.page ?? null); return null; } }; return pages; };
const LATE_WRITER = { login: 'late-writer', role_name: 'write', permissions: { push: true, pull: true } };

test('audit-2 H8 (MIP-GIT-18, MIP-GIT-20) a write collaborator on the second page of the collaborators list (101 readers before it: the page of 100 is full) is counted: page=2 is asked for, the inventory is not clean, the writer is outside the executor', async () => {
  const gw = await githubWorld();
  try {
    for (let i = 0; i < ROWS; i += 1) gw.mock.repo.collaborators.push(READER(i));
    gw.mock.repo.collaborators.push(LATE_WRITER);
    const pages = pagesAsked(gw, '/repos/o/r/collaborators');
    await gw.integ.inventory.refresh();
    assert.ok(pages.includes('2'), `the second page of the collaborators list is asked for: pages ${JSON.stringify(pages)}`);
    const w = gw.integ.writersAtConsumption();
    assert.equal(w.count, 1, `writers outside the executor: ${JSON.stringify(w)}`);
    assert.ok(w.keys.some((k) => k.includes('late-writer')), JSON.stringify(w.keys));
    assert.equal(gw.integ.observeAllowed(), false, 'a writer outside the executor: observe consumes only with none (MIP-GIT-23)');
  } finally { await gw.close(); }
});

test('audit-2 H8 (MIP-GIT-28) a ruleset on the second page of the ruleset list (101 rulesets before it: the page of 100 is full) is read: page=2 is asked for, the 101st extra ruleset is in the inventory', async () => {
  const gw = await githubWorld();
  try {
    const ids = [];
    for (let i = 0; i < ROWS; i += 1) {
      const id = 5000 + i;
      ids.push(id);
      gw.mock.putRuleset({ id, name: `extra-${i}`, target: 'branch', source_type: 'Repository', source: 'o/r', enforcement: 'evaluate', conditions: { ref_name: { include: ['refs/heads/other'], exclude: [] } }, rules: [], bypass_actors: [] });
    }
    const pages = pagesAsked(gw, '/repos/o/r/rulesets');
    await gw.integ.inventory.refresh();
    assert.ok(pages.includes('2'), `the second page of the ruleset list is asked for: pages ${JSON.stringify(pages)}`);
    const seen = new Set((gw.integ.inventory.prevReport?.rulesets ?? []).map((r) => r.id));
    assert.ok(seen.size > 0, 'the inventory snapshot is readable');
    assert.ok(seen.has(ids.at(-1)), `the ${ROWS}st extra ruleset (${ids.at(-1)}) is in the inventory: ${[...seen].length} seen`);
  } finally { await gw.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js)
boundedAfter();
