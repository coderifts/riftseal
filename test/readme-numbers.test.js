// Covers: no CONF row; sweep-1 (6), sweep-1b: the README "Numbers" table carries the numbers of their sources (src/fixtures/readme-numbers.js):
// the MIP rule rows of the current release, the CONF rows and the measured ones of the coverage generator, the bundle directories and
// the bundle files; a typed number that differs from its source fails.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { confCounts, isRuleRow, mipRuleCount, mipRules, readmeNumbers, withNumbers } from '../src/fixtures/readme-numbers.js';
import { confCoverage } from '../src/fixtures/conf-coverage.js';
import { MIP_BJ_FILE as MIP_AZ_FILE } from '../src/fixtures/mip-pin.js'; // gate-provision-1: the current edition 1.2bj; fix-083: the Numbers rows count MIP 1.2bi; fix-082: the Numbers rows count MIP 1.2bh; fix-081: the Numbers rows count MIP 1.2bg; fix-080: the Numbers rows count MIP 1.2bf; tool-gate-1: the Numbers rows count MIP 1.2be; gitea-gate-1: the Numbers rows count MIP 1.2bd; fix-060: the Numbers rows count MIP 1.2bc; hook-gate-1: the Numbers rows count MIP 1.2bb; fix-050: the Numbers rows count MIP 1.2ba; deploy-gate-1: the Numbers rows count MIP 1.2az; fix-041: the Numbers rows count MIP 1.2ay; t6b-sidecar-f1: the Numbers rows count MIP 1.2ax; release-030-prep: the README names MIP 1.2aw (release-020-prep: 1.2av, hotfix-011-b2: 1.2au)

const ROOT = new URL('../', import.meta.url);
const README = readFileSync(new URL('README.md', ROOT), 'utf8');
const row = (label) => {
  const l = README.split('\n').find((x) => x.startsWith(`| ${label} | `));
  assert.ok(l, `README Numbers: no row "${label}"`);
  return Number(/^\| [^|]+ \| (\d+)/.exec(l)[1]);
};

test('sweep-1 README Numbers: the generated rows are the current output of src/fixtures/readme-numbers.js (node src/fixtures/readme-numbers.js rewrites them)', () => {
  assert.equal(README, withNumbers(README));
});

test('sweep-1 README Numbers: each number is its source\'s, counted independently of the README', () => {
  const mip = readFileSync(new URL(MIP_AZ_FILE, ROOT), 'utf8');
  assert.equal(row('MIP rules'), mipRuleCount(mip));
  const cov = confCoverage();
  assert.deepEqual([row('MIP conformance tests (CONF)'), row('CONF tests measured by this repository')], [cov.total, cov.covered], 'the coverage generator itself, not only its report');
  assert.deepEqual(confCounts(readFileSync(new URL('docs/reports/conf-coverage.md', ROOT), 'utf8')), { rows: cov.total, covered: cov.covered });
  assert.equal(row('Verifier bundles'), readdirSync(new URL('conformance/bundles/', ROOT)).filter((d) => readdirSync(new URL(`conformance/bundles/${d}/`, ROOT)).includes('expect.json')).length);
  assert.equal(row('Bundle files'), readdirSync(new URL('conformance/bundle-files/', ROOT)).filter((f) => f.endsWith('.bundle.cbor')).length);
  assert.equal(readmeNumbers().length, 5);
});

test('sweep-1 README Numbers: a typed number that differs from its source is replaced, the run counts (JS, Python) are kept as they stand', () => {
  const stale = README.replace(/^\| Verifier bundles \| \d+/m, '| Verifier bundles | 158');
  assert.notEqual(stale, README);
  assert.equal(withNumbers(stale), README);
  const runs = README.split('\n').filter((l) => /^\| (JS|Python) tests \| /.test(l));
  assert.equal(runs.length, 2);
  for (const l of runs) assert.ok(withNumbers(README).includes(l));
});

test('sweep-1b the MIP rule count: every rule row (identifier and keyword) outside the tests and the trace of 12.1–12.9, the MUST rows of 13 MEAS and 14 DIV included; none is left out, none twice', () => {
  const text = readFileSync(new URL(MIP_AZ_FILE, ROOT), 'utf8');
  const lines = text.split('\n');
  const from = lines.findIndex((l) => l.startsWith('### 12.1 '));
  const to = lines.findIndex((l) => l.startsWith('## 13.'));
  // counted independently: every rule row of the document, less those of the test rows and the trace (12.1 up to 13)
  const all = lines.map((l, i) => ({ l, i })).filter(({ l }) => isRuleRow(l));
  const outside = all.filter(({ i }) => i < from || i >= to);
  const r = mipRules(text);
  assert.equal(r.count, outside.length);
  assert.equal(new Set(r.ids).size, r.count, 'each rule once');
  // no identifier that has a rule row anywhere (the 12.9 trace included) is missing from the count
  const id = (l) => l.trim().replace(/^\||\|$/g, '').split(' | ')[0].trim();
  const missing = [...new Set(all.map(({ l }) => id(l)))].filter((x) => !r.ids.includes(x));
  assert.deepEqual(missing, []);
  for (const n of [1, 9]) assert.ok(r.ids.includes(`MIP-MEAS-${n}`), `MIP-MEAS-${n}`);
  for (const n of [1, 22]) assert.ok(r.ids.includes(`MIP-DIV-${n}`), `MIP-DIV-${n}`);
  assert.deepEqual(r.sections.filter((x) => ['13', '14'].includes(x)), ['13', '14']);
  assert.ok(README.includes(`| MIP rules | ${r.count} (\`${MIP_AZ_FILE}\`, the rule rows, identifier and keyword, of sections 1–12.0, 13, 14; not the tests and the trace of 12.1–12.9) |`));
  // a synthetic text: the test and trace rows (12.1–12.9) and a row without a keyword (DEF) are not rules; 13 and 14 are
  const synthetic = ['## 1. OBJ', '| MIP-OBJ-1 | MUST | a |', '| MIP-OBJ-2 | MUST NOT | b |', '| MIP-UI-1 | SHOULD | c |', '## 12. CONF', '### 12.1 Positive',
    '| MIP-OBJ-1 | MUST | trace |', '| MIP-CONF-1 | positive |', '## 13. MEAS', '| MIP-MEAS-1 | MUST | m |', '## 14. DIV', '| MIP-DIV-1 | MUST | d |',
    '## 15. Definitions', '| MIP-DEF-1 | x |'].join('\n');
  assert.equal(mipRuleCount(synthetic), 5);
});
