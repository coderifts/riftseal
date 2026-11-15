// Covers: MIP-CONF-385, MIP-CONF-386, MIP-CONF-387.
// P11: the MIP generator's meta checks as conformance tests. The test runs spec/mip/generator (gen.py, copy.py) twice with
// python3 into temporary directories and measures: deterministic output equal to the published 1.2ap files, every CONF test row
// referenced by a rule in 12.9, every T row (T1–T60 and the solo variants) with a negative, fault-injection or measurement test,
// every MUST / MUST NOT rule with a test and not only positive ones (except the two "positive is enough" rules, MIP-VER-25 and
// MIP-CONF-5; the deployment obligation of MIP-SEAL-27 is marked), unique rule identifiers, and zero forbidden words in the review
// copy. Without python3 the test is skipped.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { MIP_NEXT_FILE, MIP_NEXT_SHA256 } from '../src/fixtures/mip-pin.js';

const ROOT = new URL('../', import.meta.url).pathname;
const GEN = join(ROOT, 'spec/mip/generator');
const REVIEW = join(ROOT, 'spec/mip/review/hatasengedelyezo-mip-v1.2ap-biralati.md');

function findPython() {
  for (const p of ['/usr/bin/python3', 'python3']) {
    if (p.startsWith('/') && !existsSync(p)) continue;
    try { execFileSync(p, ['--version'], { stdio: 'ignore' }); return p; } catch { /* a következő */ }
  }
  return null;
}
const PY = findPython();
const T = { skip: PY ? false : 'nincs python3: a generátor meta-tesztjei skip-pel futnak' };
const sha = (b) => createHash('sha256').update(b).digest('hex');

/** Egy generálás egy ideiglenes könyvtárba: { mip, review, stats, copy }. */
function generate() {
  const out = mkdtempSync(join(tmpdir(), 'rs-mipgen-'));
  try {
    const env = { ...process.env, MIP_OUTDIR: out, PYTHONDONTWRITEBYTECODE: '1' };
    const stats = JSON.parse(execFileSync(PY, ['gen.py'], { cwd: GEN, env, encoding: 'utf8' }));
    const copy = JSON.parse(execFileSync(PY, ['copy.py'], { cwd: GEN, env, encoding: 'utf8' }));
    return { mip: readFileSync(join(out, 'riftseal-mip-v1.2ap.md')), review: readFileSync(join(out, 'hatasengedelyezo-mip-v1.2ap-biralati.md')), stats, copy };
  } finally { rmSync(out, { recursive: true, force: true }); }
}

let RUN = null;
const run = () => (RUN ??= [generate(), generate()]);
const cells = (l) => l.trim().replace(/^\||\|$/g, '').split(' | ').map((c) => c.trim());

/** A MIP szerkezete: szabályok (1–12.0), CONF-tesztek típussal, T-sorok, a 12.9 sorai, törölt tesztek. */
function parse(text) {
  const lines = text.split('\n');
  const at = (prefix) => lines.findIndex((l) => l.startsWith(prefix));
  const s12 = at('### 12.1 '); const s128 = at('### 12.8 '); const s129 = at('### 12.9 '); const s13 = at('## 13.');
  const ruleRows = []; const tests = new Map(); const tRows = []; const trace = [];
  lines.forEach((l, i) => {
    if (!l.startsWith('| ')) return;
    const c = cells(l);
    if (i < s12 && /^MIP-[A-Z]+-\d+$/.test(c[0]) && ['MUST', 'MUST NOT', 'SHOULD', 'MAY'].includes(c[1])) ruleRows.push({ id: c[0], kw: c[1], ref: c[3] ?? '' });
    else if (i > s12 && i < s128 && /^MIP-CONF-\d+$/.test(c[0])) tests.set(c[0], c[1]);
    else if (i > s128 && i < s129 && /^T\d+/.test(c[0])) tRows.push({ id: c[0], tests: c[2].match(/MIP-CONF-\d+/g) ?? [] });
    else if (i > s129 && i < s13 && /^MIP-[A-Z]+-\d+$/.test(c[0])) trace.push({ id: c[0], kw: c[1], tests: c[2].match(/MIP-CONF-\d+/g) ?? [], cell: c[2] });
  });
  const deleted = new Set((text.match(/Törölt tesztazonosítók[^\n]*/)?.[0] ?? '').match(/MIP-CONF-\d+/g) ?? []);
  return { ruleRows, tests, tRows, trace, deleted };
}

test('MIP-CONF-385: Meta: minden CONF-tesztnek van szabálya (a generátor ellenőrzése a conformance-készlet részeként)', T, () => {
  const [a, b] = run();
  // determinisztikus és a közzétett 1.2ap-val bájtra azonos
  assert.equal(sha(a.mip), sha(b.mip));
  assert.equal(sha(a.review), sha(b.review));
  assert.equal(sha(a.mip), MIP_NEXT_SHA256, MIP_NEXT_FILE);
  assert.equal(sha(a.review), sha(readFileSync(REVIEW)));
  // a bírálati másolat tiltott-szó száma 0
  assert.deepEqual(Object.entries(a.copy.forbidden).filter(([, n]) => n !== 0), []);
  const m = parse(a.mip.toString('utf8'));
  const referenced = new Set(m.trace.flatMap((r) => r.tests));
  const orphans = [...m.tests.keys()].filter((id) => !m.deleted.has(id) && !referenced.has(id));
  assert.deepEqual(orphans, [], 'minden (nem törölt) CONF-teszt legalább egy szabály tesztlistáján');
  assert.deepEqual(a.stats.unused_tests, [], 'a generátor saját mérése is');
  assert.ok(m.tests.size > 700, `${m.tests.size} CONF-teszt`);
});

test('MIP-CONF-386: Meta: minden T-sorhoz (T1–T60 és a szóló változatok) van negatív, hibainjektálási vagy mérés-ellenőrző teszt', T, () => {
  const m = parse(run()[0].mip.toString('utf8'));
  const ids = m.tRows.map((t) => t.id);
  for (let n = 1; n <= 60; n += 1) assert.ok(ids.includes(`T${n}`), `T${n}`);
  assert.ok(ids.some((x) => x.endsWith('-szóló')), 'a szóló változatok is');
  const NEG = ['negatív', 'hibainjektálás', 'mérés'];
  const bare = m.tRows.filter((t) => !t.tests.some((id) => NEG.includes(m.tests.get(id))));
  assert.deepEqual(bare.map((t) => t.id), []);
  assert.deepEqual(run()[0].stats.uncovered_T, []);
});

test('MIP-CONF-387: Meta: minden MUST és MUST NOT szabályhoz van teszt, és egyikhez sem csak pozitív, kivéve a két „pozitív elég” jelölésűt: MIP-VER-25 és MIP-CONF-5', T, () => {
  const m = parse(run()[0].mip.toString('utf8'));
  // minden szabály-azonosító egyedi
  const seen = new Map();
  for (const r of m.ruleRows) seen.set(r.id, (seen.get(r.id) ?? 0) + 1);
  assert.deepEqual([...seen].filter(([, n]) => n > 1), [], 'egyedi szabály-azonosítók');
  const must = m.ruleRows.filter((r) => r.kw === 'MUST' || r.kw === 'MUST NOT');
  const traceOf = new Map(m.trace.map((r) => [r.id, r]));
  assert.deepEqual(must.filter((r) => !traceOf.has(r.id)).map((r) => r.id), [], 'minden MUST / MUST NOT a 12.9-ben');
  const noTest = must.filter((r) => traceOf.get(r.id).tests.length === 0);
  assert.deepEqual(noTest.map((r) => [r.id, /telepítési kötelezettség/.test(traceOf.get(r.id).cell)]), [['MIP-SEAL-27', true]], 'teszt nélkül csak a telepítési kötelezettség');
  // döntő teszt: negatív, hibainjektálás, mérés, meta, visszajátszás (a pozitív és az interop nem dönt)
  const DECIDING = ['negatív', 'hibainjektálás', 'mérés', 'meta', 'visszajátszás'];
  const positiveOnly = must.filter((r) => { const t = traceOf.get(r.id).tests; return t.length > 0 && !t.some((id) => DECIDING.includes(m.tests.get(id))); }).map((r) => r.id);
  assert.deepEqual(positiveOnly.sort(), ['MIP-CONF-5', 'MIP-VER-25']);
  for (const id of positiveOnly) assert.match(must.find((r) => r.id === id).ref, /pozitív elég/, id);
});
