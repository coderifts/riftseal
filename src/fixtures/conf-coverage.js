// A 729 soros CONF-lefedettségi tábla (docs/reports/conf-coverage.md), a MIP 1.2ao 12.9 komponense szerint (a hivatkozó szabályok
// komponenseinek többsége, döntetlennél integration). Egy sor fedett, ha a test/ alatti teszt nevezi, vagy a verifier-coverage
// (src/fixtures/coverage.js: bundle, vektor, dinamikus teszt) fedi és nem pending. Egy teszt akkor nevez egy sort, ha a címe egy vagy
// több vesszővel elválasztott MIP-CONF azonosítóval kezdődik, opcionálisan egy rövid „<szó>: ” előtag után, és utána „:” vagy szóköz
// áll; a cím későbbi részében álló azonosító (például „(a MIP-CONF-699 mintája)”) nem számít. A P5b-ig a számlálás csak a
// `test('MIP-CONF-` kezdetet ismerte; az előtagos alak (pl. „verifier: MIP-CONF-117 …”) a P5c-ben került be.
// `node src/fixtures/conf-coverage.js` kiírja a riportot.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { MIP_NEXT_FILE as MIP_FILE, MIP_NEXT_SHA256 as MIP_SHA256 } from './mip-pin.js'; // MIP 1.2ap: a 12.9 az 1.2ap-ból
import { componentsOf } from './issuer-conf.js';
import { coverage } from './coverage.js';

const ROOT = new URL('../../', import.meta.url);
export const COMPONENTS = Object.freeze(['verifier', 'issuer', 'store', 'anchor', 'other', 'consumption point', 'broker', 'integration']); // 1.2ap U-35: broker
const TITLE = /\btest\((?:'((?:[^'\\]|\\.)*)'|`([^`]*)`)/g;
const NAMED = /^(?:[A-Za-z0-9 ]{1,24}: )?(MIP-CONF-\d+(?:, MIP-CONF-\d+)*)(?=[: ])/;
const byNum = (a, b) => Number(a.slice(9)) - Number(b.slice(9));

/** A teszt címe által nevezett CONF-azonosítók (lásd a fejlécet). */
export function namedIds(title) {
  const m = NAMED.exec(title);
  return m ? m[1].split(', ') : [];
}

/** A test/ alatti tesztcímek által nevezett minden CONF-azonosító, a fájlnévvel. */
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
  // MIP 1.2ap U-47: a 12.9 teszt-komponens kivételei („Teszt-komponens kivétel (…): MIP-CONF-n → `komponens`”)
  const ex = /Teszt-komponens kivétel \([^)]*\): ([^;]*);/.exec(text);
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
    `# CONF-lefedettség (${c.total} sor)`, '',
    `A \`node src/fixtures/conf-coverage.js\` kimenete (${MIP_FILE}, sha256 ${MIP_SHA256}); kézzel nem szerkesztendő.`, '',
    `Fedett: **${c.covered} / ${c.total}**.`, '',
    '| Komponens | Sor | Fedett | Nyitott |', '|---|---|---|---|',
    ...COMPONENTS.map((k) => `| ${k} | ${c.counts[k].total} | ${c.counts[k].covered} | ${c.counts[k].total - c.counts[k].covered} |`),
    '', '## Nyitott sorok', '',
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
  console.log(`docs/reports/conf-coverage.md írva: ${c.covered}/${c.total}`);
}
