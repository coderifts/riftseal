// sweep-1 (6): the README "Numbers" rows that the repository's generated files carry, taken from them, not typed: the MIP rules (the
// rule rows of the current release, an identifier and a keyword, everywhere but the tests and the trace table of 12.1–12.9; sweep-1b:
// with the MUST rows of 13 MEAS and 14 DIV, which the 1–12.0 count left out), the CONF
// rows and the measured ones (the header of docs/reports/conf-coverage.md, the generator's output), the verifier bundles (the
// directories of conformance/bundles/) and the bundle files (conformance/bundle-files/*.bundle.cbor). The JS and Python test counts
// come from a run, not from a file: their rows are kept as they stand. `node src/fixtures/readme-numbers.js` rewrites the generated
// rows; test/readme-numbers.test.js measures that the README carries the sources' numbers.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { MIP_BJ_FILE as MIP_AZ_FILE } from './mip-pin.js'; // gate-provision-1: the current edition 1.2bj; fix-083: the Numbers rows count the current edition (MIP 1.2bi); fix-082: the Numbers rows count the current edition (MIP 1.2bh); fix-081: the Numbers rows count the current edition (MIP 1.2bg); fix-080: the Numbers rows count the current edition (MIP 1.2bf); tool-gate-1: the Numbers rows count the current edition (MIP 1.2be); gitea-gate-1: the Numbers rows count the current edition (MIP 1.2bd); fix-060: the Numbers rows count the current edition (MIP 1.2bc); hook-gate-1: the Numbers rows count the current edition (MIP 1.2bb); fix-050: the Numbers rows count the current edition (MIP 1.2ba); deploy-gate-1: the Numbers rows count the current edition (MIP 1.2az); fix-041: the Numbers rows count the current edition (MIP 1.2ay); t6b-sidecar-f1: the Numbers rows count the current edition (MIP 1.2ax); release-030-prep: the edition the release names (MIP 1.2aw; release-020-prep: 1.2av, hotfix-011-b2: 1.2au)

const ROOT = new URL('../../', import.meta.url);
const KEYWORDS = new Set(['MUST', 'MUST NOT', 'SHOULD', 'SHOULD NOT', 'MAY']);
const CONF_REPORT = 'docs/reports/conf-coverage.md';

const cells = (l) => l.trim().replace(/^\||\|$/g, '').split(' | ').map((x) => x.trim());
/** A rule row: an identifier MIP-<AREA>-<n> and a keyword. */
export const isRuleRow = (l) => l.startsWith('| ') && /^MIP-[A-Z]+-\d+$/.test(cells(l)[0]) && KEYWORDS.has(cells(l)[1]);

/**
 * The rule rows of a MIP text outside 12.1–12.9 (the test rows of 12.1–12.8 and the trace of 12.9 repeat the rules, they are not
 * rules), and the numbers of the sections that hold them. @returns { count, ids, sections }
 */
export function mipRules(text) {
  const lines = text.split('\n');
  const from = lines.findIndex((l) => l.startsWith('### 12.1 '));
  const to = lines.findIndex((l, i) => i > from && /^## \d+\./.test(l));
  const ids = []; const sections = new Set(); let section = null;
  lines.forEach((l, i) => {
    const h = /^## (\d+)\./.exec(l);
    if (h) section = h[1];
    if (isRuleRow(l) && (i < from || i >= to)) { ids.push(cells(l)[0]); sections.add(section === '12' ? '1–12.0' : section); }
  });
  return { count: ids.length, ids, sections: [...sections] };
}

export const mipRuleCount = (text) => mipRules(text).count;

/** The sections as the README names them: 1–12.0 for the run of 1…12, then the others. */
function sectionNames(sections) {
  const rest = sections.filter((x) => !/^([1-9]|1[01])$/.test(x) && x !== '1–12.0');
  return [sections.some((x) => /^([1-9]|1[01])$/.test(x) || x === '1–12.0') ? '1–12.0' : null, ...rest].filter(Boolean).join(', ');
}

/** The rows and the covered rows of the CONF coverage report (its generated header). */
export function confCounts(report) {
  const rows = /^# CONF coverage \((\d+) rows\)$/m.exec(report);
  const covered = /^Covered: \*\*(\d+) \/ (\d+)\*\*\.$/m.exec(report);
  if (!rows || !covered || rows[1] !== covered[2]) throw new Error(`${CONF_REPORT}: no generated header (rows and covered)`);
  return { rows: Number(rows[1]), covered: Number(covered[1]) };
}

function ruleLabel(text) {
  const r = mipRules(text);
  return `${r.count} (\`${MIP_AZ_FILE}\`, the rule rows, identifier and keyword, of sections ${sectionNames(r.sections)}; not the tests and the trace of 12.1–12.9)`;
}

/** The generated rows of the README table, label → value. */
export function readmeNumbers(root = ROOT) {
  const read = (p) => readFileSync(new URL(p, root), 'utf8');
  const conf = confCounts(read(CONF_REPORT));
  const bundles = readdirSync(new URL('conformance/bundles/', root), { withFileTypes: true }).filter((d) => d.isDirectory()).length;
  const bundleFiles = readdirSync(new URL('conformance/bundle-files/', root)).filter((f) => f.endsWith('.bundle.cbor')).length;
  return [
    ['MIP rules', ruleLabel(read(MIP_AZ_FILE))],
    ['MIP conformance tests (CONF)', `${conf.rows} (\`${CONF_REPORT}\`)`],
    ['CONF tests measured by this repository', `${conf.covered} (\`${CONF_REPORT}\`)`],
    ['Verifier bundles', `${bundles} (\`conformance/bundles/\`)`],
    ['Bundle files', `${bundleFiles} (\`conformance/bundle-files/\`)`],
  ];
}

/** The README with the generated rows of the Numbers table replaced (a missing generated row is added before the first other row). */
export function withNumbers(readme, rows = readmeNumbers()) {
  const start = readme.indexOf('## Numbers\n');
  const end = readme.indexOf('\n## ', start + 1);
  if (start < 0 || end < 0) throw new Error('README.md: no "## Numbers" section');
  const section = readme.slice(start, end).split('\n');
  const own = new Set(rows.map(([label]) => label));
  const head = section.findIndex((l) => l === '|---|---|');
  if (head < 0) throw new Error('README.md: the Numbers section has no table');
  const kept = section.slice(head + 1).filter((l) => l.startsWith('| ') && !own.has(l.slice(2).split(' | ')[0]));
  const rest = section.slice(head + 1).filter((l) => !l.startsWith('| '));
  const table = [...section.slice(0, head + 1), ...rows.map(([label, value]) => `| ${label} | ${value} |`), ...kept, ...rest];
  return readme.slice(0, start) + table.join('\n') + readme.slice(end);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const file = new URL('README.md', ROOT);
  writeFileSync(file, withNumbers(readFileSync(file, 'utf8')));
  console.log(readmeNumbers().map(([l, v]) => `${l}: ${v}`).join('\n'));
}
