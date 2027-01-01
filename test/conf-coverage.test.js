// Covers: no CONF row; report consistency for docs/reports/conf-coverage.md (the MIP 1.2at 783-row coverage table: the 1.2ap 747 − 3
// deleted (252, 267, 338) + 7 new in 1.2aq (850–856) + 14 new in 1.2as (857–870) − 1 retired in 1.2as (212, U-181) + 11 new in 1.2at
// (871–881, U-200) + 8 new in 1.2at (882–889, U-201); since semakor-a-2 the MIP 1.2av table with the 5 new rows 899–903, semakor-a-3b the 6 rows 904–909, semakor-a-4 the 5 rows 910–914;
// since release-030-prep the MIP 1.2aw table with the 12 rows 915–926 of semakor-b-2 and semakor-b-3b; since t6b-sidecar-f1 the MIP 1.2ax table with the 5 rows 927–931 of t6b-sidecar; t6d-sidecar-verify the 10 rows 932–941).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { confCoverage, confCoverageMarkdown, namedIds, COMPONENTS } from '../src/fixtures/conf-coverage.js';

test('docs/reports/conf-coverage.md is the current generator output; the 1035 rows (MIP 1.2bj; gate-provision-1 added MIP-CONF-1130 to 1139, release-085-prep MIP-CONF-1140 and 1141; semakor-1 added MIP-CONF-896 to 898, semakor-a-2 MIP-CONF-899 to 903, semakor-a-3b MIP-CONF-904 to 909, semakor-a-4 MIP-CONF-910 to 914, semakor-b-2 and semakor-b-3b MIP-CONF-915 to 926, t6b-sidecar (1.2ax) MIP-CONF-927 to 931, t6d-sidecar-verify MIP-CONF-932 to 941, fix-041 (1.2ay) MIP-CONF-942 to 946, deploy-gate-1 (1.2az) MIP-CONF-947 to 956, fix-050 (1.2ba) MIP-CONF-957 to 967, hook-gate-1 and hook-gate-2 (1.2bb) MIP-CONF-968 to 994, fix-060 (1.2bc) MIP-CONF-995 to 1006, gitea-gate-1 (1.2bd) MIP-CONF-1007 to 1026, tool-gate-1, tool-gate-2 and release-080-prep (1.2be) MIP-CONF-1027 to 1054) add up per component', () => {
  assert.equal(readFileSync(new URL('../docs/reports/conf-coverage.md', import.meta.url), 'utf8'), confCoverageMarkdown());
  const c = confCoverage();
  assert.equal(c.total, 1035);
  assert.equal(COMPONENTS.reduce((n, k) => n + c.counts[k].total, 0), 1035);
  assert.equal(COMPONENTS.reduce((n, k) => n + c.counts[k].covered, 0), c.covered);
});

test('CONF detection in test titles: the comma list at the title start, with an optional short prefix; a later id in the title does not count', () => {
  assert.deepEqual(namedIds('MIP-CONF-816, MIP-CONF-442, MIP-CONF-453: x'), ['MIP-CONF-816', 'MIP-CONF-442', 'MIP-CONF-453']);
  assert.deepEqual(namedIds('verifier: MIP-CONF-117 per Permit field'), ['MIP-CONF-117']);
  assert.deepEqual(namedIds('MIP-CONF-826: with another key (pattern of MIP-CONF-699)'), ['MIP-CONF-826']);
  assert.deepEqual(namedIds('P5c 2.4: the same jti twice'), []);
});
