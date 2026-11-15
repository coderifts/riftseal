// Covers: MIP-CONF-385, MIP-CONF-386, MIP-CONF-387, MIP-CONF-855.
// P11: the MIP generator's meta checks as conformance tests. The test runs spec/mip/generator (gen.py, copy.py) twice with
// python3 into temporary directories and measures: deterministic output equal to the published 1.2aq files, every CONF test row
// referenced by a rule in 12.9, every T row (T1–T60 and the solo variants) with a negative, fault-injection or measurement test,
// every MUST / MUST NOT rule with a test and not only positive ones (except the two "positive is enough" rules, MIP-VER-25 and
// MIP-CONF-5; the rules without a test are exactly the marked deployment obligations), unique rule identifiers, and zero forbidden
// words in the review copy. MIP 1.2aq (U-153, MIP-CONF-9): the annex of error codes by area equals a grep of `src/` (without
// `src/fixtures/`) done here independently of the generator. P13: the generated src/sealer/known-conf-ids.js equals the 12.9 trace
// table (the sealer reads no MIP file at run time). Without python3 the generator tests are skipped.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { MIP_AQ_FILE, MIP_AQ_SHA256, MIP_AQ_REVIEW_SHA256 } from '../src/fixtures/mip-pin.js';
import { knownConfIdsModule, KNOWN_CONF_IDS_FILE } from '../src/fixtures/known-conf-ids.js';
import { componentsOf } from '../src/fixtures/issuer-conf.js';
import { KNOWN_CONF_IDS } from '../src/sealer/known-conf-ids.js';

const ROOT = new URL('../', import.meta.url).pathname;
const GEN = join(ROOT, 'spec/mip/generator');
const REVIEW = join(ROOT, 'spec/mip/review/hatasengedelyezo-mip-v1.2aq-biralati.md');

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
    return { mip: readFileSync(join(out, 'riftseal-mip-v1.2aq.md')), review: readFileSync(join(out, 'hatasengedelyezo-mip-v1.2aq-biralati.md')), stats, copy };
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
  // determinisztikus és a közzétett 1.2aq-val bájtra azonos
  assert.equal(sha(a.mip), sha(b.mip));
  assert.equal(sha(a.review), sha(b.review));
  assert.equal(sha(a.mip), MIP_AQ_SHA256, MIP_AQ_FILE);
  assert.equal(sha(readFileSync(join(ROOT, MIP_AQ_FILE))), MIP_AQ_SHA256);
  assert.equal(sha(a.review), sha(readFileSync(REVIEW)));
  assert.equal(sha(a.review), MIP_AQ_REVIEW_SHA256);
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
  // MIP 1.2aq: a telepítési kötelezettségek (MIP-SEAL-27 és az 1.2aq új jelölései) teszt nélküliek, más MUST nem
  assert.deepEqual(noTest.map((r) => [r.id, /telepítési kötelezettség/.test(traceOf.get(r.id).cell)]).sort(),
    [['MIP-DB-16', true], ['MIP-PROTO-47', true], ['MIP-SEAL-27', true], ['MIP-SOLO-11', true], ['MIP-SOLO-2', true]], 'teszt nélkül csak a telepítési kötelezettség');
  // döntő teszt: negatív, hibainjektálás, mérés, meta, visszajátszás (a pozitív és az interop nem dönt)
  const DECIDING = ['negatív', 'hibainjektálás', 'mérés', 'meta', 'visszajátszás'];
  const positiveOnly = must.filter((r) => { const t = traceOf.get(r.id).tests; return t.length > 0 && !t.some((id) => DECIDING.includes(m.tests.get(id))); }).map((r) => r.id);
  assert.deepEqual(positiveOnly.sort(), ['MIP-CONF-5', 'MIP-VER-25']);
  for (const id of positiveOnly) assert.match(must.find((r) => r.id === id).ref, /pozitív elég/, id);
});

// a generátor grepje (spec/mip/generator/changes12aq.py error_codes) független újraírása: idézőjelek közti `E_…` azonosító
const CODE = /['"`](E_[A-Z0-9_]+)['"`]/g;

/** A `src/` (a `src/fixtures/` nélkül) .js fájljai bájtlexikografikus sorrendben, `src/…` útvonallal. */
function srcFiles(dir = 'src') {
  const out = [];
  for (const e of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
    const rel = `${dir}/${e.name}`;
    if (e.isDirectory()) { if (rel !== 'src/fixtures') out.push(...srcFiles(rel)); } else if (e.name.endsWith('.js')) out.push(rel);
  }
  return out;
}

/** { kód → [az első előfordulás fájlja `src/…` (sorszám nélkül, MIP 1.2aq-b), előfordulások száma] } */
function errorCodes() {
  const out = new Map();
  for (const f of srcFiles().sort((x, y) => Buffer.compare(Buffer.from(x), Buffer.from(y)))) {
    readFileSync(join(ROOT, f), 'utf8').split('\n').forEach((line) => {
      for (const m of line.matchAll(CODE)) {
        const [first, n] = out.get(m[1]) ?? [f, 0];
        out.set(m[1], [first, n + 1]);
      }
    });
  }
  return out;
}

test('MIP-CONF-855: Meta: a 18. melléklet (hibakódok területenként) a `src/` mostani hibakódjaival azonos (rendezve, az első fájllal és a darabszámmal, sorszám nélkül); eltérésnél a teszt bukik', () => {
  const text = readFileSync(join(ROOT, MIP_AQ_FILE), 'utf8');
  const at = text.indexOf('\n## 18. Melléklet: hibakódok területenként (nem normatív)\n');
  assert.ok(at > 0, 'a 18. melléklet');
  const annex = text.slice(at).split('\n').filter((l) => /^\| `E_/.test(l)).map((l) => cells(l)).map(([c, first, n]) => [c.replace(/`/g, ''), first.replace(/`/g, ''), Number(n)]);
  const code = [...errorCodes()].map(([c, [first, n]]) => [c, first, n]);
  // a melléklet területenként, azon belül kód szerint rendezett; a halmaz és a sorok tartalma a kóddal azonos
  const byCode = (x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0);
  assert.deepEqual([...annex].sort(byCode), [...code].sort(byCode));
  assert.equal(new Set(annex.map((r) => r[0])).size, annex.length, 'minden kód egyszer');
  // sorszám nincs: a cella `src/…` fájlút
  assert.ok(annex.every((r) => /^src\/[^:]+\.js$/.test(r[1])), 'a melléklet sorszám nélküli');
  const area = (first) => { const p = first.split('/'); return p.length > 2 ? p.slice(0, 2).join('/') : `${p[0]}/${p[1].split('.')[0]}`; };
  const areas = annex.map((r) => area(r[1]));
  const key = (r) => `${area(r[1])}\u0000${r[0]}`;
  assert.deepEqual(annex, [...code].sort((x, y) => Buffer.compare(Buffer.from(key(x)), Buffer.from(key(y)))), 'területenként, azon belül kód szerint rendezve');
  // az összesítő sor a kód mostani számaival
  assert.match(text, new RegExp(`Összesen ${code.length} kód, ${new Set(areas).size} terület \\(MIP-CONF-9\\)`));
});

test('P13 (MIP-SEAL-28): a generált src/sealer/known-conf-ids.js a MIP 1.2aq 12.9 minden nem törölt CONF-azonosítója, és a generátor mostani kimenete', () => {
  assert.equal(readFileSync(join(ROOT, KNOWN_CONF_IDS_FILE), 'utf8'), knownConfIdsModule(), 'futtasd: npm run fixtures');
  // független olvasás: a CONF-lefedettség sorai (componentsOf) ugyanazt a halmazt adják
  const text = readFileSync(join(ROOT, MIP_AQ_FILE), 'utf8');
  assert.deepEqual([...KNOWN_CONF_IDS].sort(), [...componentsOf(text).keys()].sort());
  assert.equal(new Set(KNOWN_CONF_IDS).size, KNOWN_CONF_IDS.length);
  assert.ok(Object.isFrozen(KNOWN_CONF_IDS));
  const deleted = parse(text).deleted;
  assert.deepEqual(KNOWN_CONF_IDS.filter((id) => deleted.has(id)), [], 'törölt azonosító nincs benne');
});
