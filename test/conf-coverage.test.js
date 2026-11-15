// Covers: no CONF row; report consistency for docs/reports/conf-coverage.md (the MIP 1.2aq 751-row coverage table: the 1.2ap 747 − 3
// deleted (252, 267, 338) + 7 new (850–856)).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { confCoverage, confCoverageMarkdown, namedIds, COMPONENTS } from '../src/fixtures/conf-coverage.js';

test('docs/reports/conf-coverage.md a generátor mostani kimenete; a 751 sor (MIP 1.2aq) komponensenként összeadódik', () => {
  assert.equal(readFileSync(new URL('../docs/reports/conf-coverage.md', import.meta.url), 'utf8'), confCoverageMarkdown());
  const c = confCoverage();
  assert.equal(c.total, 751);
  assert.equal(COMPONENTS.reduce((n, k) => n + c.counts[k].total, 0), 751);
  assert.equal(COMPONENTS.reduce((n, k) => n + c.counts[k].covered, 0), c.covered);
});

test('a tesztcím CONF-felismerése: a cím eleji vesszős lista, opcionális rövid előtaggal; a cím későbbi azonosítója nem számít', () => {
  assert.deepEqual(namedIds('MIP-CONF-816, MIP-CONF-442, MIP-CONF-453: x'), ['MIP-CONF-816', 'MIP-CONF-442', 'MIP-CONF-453']);
  assert.deepEqual(namedIds('verifier: MIP-CONF-117 Permit-mezőnként'), ['MIP-CONF-117']);
  assert.deepEqual(namedIds('MIP-CONF-826: más kulccsal (MIP-CONF-699 mintája)'), ['MIP-CONF-826']);
  assert.deepEqual(namedIds('P5c 2.4: ugyanaz a jti kétszer'), []);
});
