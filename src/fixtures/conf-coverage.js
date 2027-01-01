// The 729-row CONF coverage table (docs/reports/conf-coverage.md), by MIP 1.2ao 12.9 component (the majority of the
// referencing rules' components, integration on a tie). A row is covered if a test under test/ names it, or the verifier
// coverage (src/fixtures/coverage.js: bundle, vector, dynamic test) covers it and it is not pending. A test names a row if its
// title starts with one or more comma-separated MIP-CONF ids, optionally after a short "<word>: " prefix, followed by ":" or a
// space; an id later in the title (for example "(modelled on MIP-CONF-699)") does not count. Up to P5b the count only knew the
// `test('MIP-CONF-` start; the prefixed form (e.g. "verifier: MIP-CONF-117 ...") was added in P5c.
// `node src/fixtures/conf-coverage.js` writes the report.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { MIP_BJ_FILE as MIP_FILE, MIP_BJ_SHA256 as MIP_SHA256 } from './mip-pin.js'; // gate-provision-1: the current edition 1.2bj; fix-083 (MIP 1.2bi); fix-082 (MIP 1.2bh); fix-081 (MIP 1.2bg); fix-080 (MIP 1.2bf); tool-gate-1 (MIP 1.2be); gitea-gate-1 (MIP 1.2bd); fix-060 (MIP 1.2bc); hook-gate-1 (MIP 1.2bb); fix-050 (MIP 1.2ba); deploy-gate-1 (MIP 1.2az); fix-041 (MIP 1.2ay); t6b-sidecar-f1 (MIP 1.2ax); release-030-prep (MIP 1.2aw; semakor-a-2: 1.2av): 12.9 comes from the current edition
import { componentsOf } from './issuer-conf.js';
import { coverage } from './coverage.js';

const ROOT = new URL('../../', import.meta.url);
export const COMPONENTS = Object.freeze(['verifier', 'issuer', 'store', 'anchor', 'other', 'consumption point', 'broker', 'integration']); // 1.2ap U-35: broker
const TITLE = /\btest\((?:'((?:[^'\\]|\\.)*)'|`([^`]*)`)/g;
const NAMED = /^(?:[A-Za-z0-9 ]{1,24}: )?(MIP-CONF-\d+(?:, MIP-CONF-\d+)*)(?=[: ])/;
const byNum = (a, b) => Number(a.slice(9)) - Number(b.slice(9));

/** CONF ids named by a test title (see the header). */
export function namedIds(title) {
  const m = NAMED.exec(title);
  return m ? m[1].split(', ') : [];
}

/** Every CONF id named by a test title under test/, with the file name. */
export function testNames() {
  const out = new Map();
  for (const f of readdirSync(new URL('test/', ROOT)).filter((x) => x.endsWith('.test.js')).sort()) {
    for (const m of readFileSync(new URL(`test/${f}`, ROOT), 'utf8').matchAll(TITLE)) {
      for (const id of namedIds(m[1] ?? m[2])) out.set(id, [...(out.get(id) ?? []), f]);
    }
  }
  return out;
}

export function confCoverage() {
  const text = readFileSync(new URL(MIP_FILE, ROOT), 'utf8');
  const comp = componentsOf(text);
  // MIP 1.2ap U-47: the 12.9 test-component exceptions (the MIP marker line, MIP-CONF-n → `component`)
  const ex = /Test-component exception \([^)]*\): ([^;]*);/.exec(text);
  for (const m of (ex?.[1] ?? '').matchAll(/(MIP-CONF-\d+) → `([a-z ]+)`/g)) if (comp.has(m[1])) comp.set(m[1], m[2]);
  const names = testNames();
  const ver = new Map(coverage().map((r) => [r.id, r.tests.length > 0 && !r.pending]));
  const rows = [...comp].map(([id, c]) => ({ id, component: c, test: names.has(id), verifier: ver.get(id) === true })).sort((a, b) => byNum(a.id, b.id));
  const counts = Object.fromEntries(COMPONENTS.map((c) => {
    const r = rows.filter((x) => x.component === c);
    return [c, { total: r.length, covered: r.filter((x) => x.test || x.verifier).length }];
  }));
  const covered = rows.filter((x) => x.test || x.verifier).length;
  return { total: rows.length, covered, counts, open: rows.filter((x) => !x.test && !x.verifier) };
}

export function confCoverageMarkdown() {
  const c = confCoverage();
  const lines = [
    `# CONF coverage (${c.total} rows)`, '',
    `Output of \`node src/fixtures/conf-coverage.js\` (${MIP_FILE}, sha256 ${MIP_SHA256}); do not edit by hand.`, '',
    `Covered: **${c.covered} / ${c.total}**.`, '',
    '| Component | Rows | Covered | Open |', '|---|---|---|---|',
    ...COMPONENTS.map((k) => `| ${k} | ${c.counts[k].total} | ${c.counts[k].covered} | ${c.counts[k].total - c.counts[k].covered} |`),
    '', '## Open rows', '',
    ...COMPONENTS.flatMap((k) => {
      const ids = c.open.filter((x) => x.component === k).map((x) => x.id.slice(9));
      return ids.length ? [`- ${k} (${ids.length}): ${ids.join(', ')}`] : [];
    }),
    '',
  ];
  return lines.join('\n');
}

if (import.meta.url === `file://${process.argv[1]}`) {
  writeFileSync(new URL('docs/reports/conf-coverage.md', ROOT), confCoverageMarkdown());
  const c = confCoverage();
  console.log(`docs/reports/conf-coverage.md written: ${c.covered}/${c.total}`);
}
