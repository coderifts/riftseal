// Covers: no CONF row; the structural identity of MIP 1.2ar (English edition) with MIP 1.2aq (Hungarian source).
// MIP 1.2ar is the translation of the generated 1.2aq text (spec/mip/generator/base12ar.md, composed by changes12ar.py). This test
// measures, for every section already in the English base, that nothing but language changed: the rule identifiers and their
// keywords, the line-for-line shape (table cells, headings, blank lines), the identifiers and backticked spans, the MIP-OBJ-45
// transitions, the 2.1 field tables (field, key, type per object), the 2.2 prefix table, the 2.3 endpoint table, the external
// quotations, the numbers of the introduction, and that no Hungarian word remains. A section not yet translated must be
// byte-identical to 1.2aq; the checks that live only in such a section are skipped with the reason "pending".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { MIP_AQ_FILE, MIP_AR_FILE } from '../src/fixtures/mip-pin.js';
import { TRANSITIONS } from '../src/issuer/state-table.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const AQ = read(MIP_AQ_FILE);
const AR = read(MIP_AR_FILE);
const BASE = new URL('spec/mip/generator/base12ar.md', ROOT);

/** [[key, lines]]: "pre" before the first `## N.` heading, then one entry per top-level section (the same split as changes12ar.py). */
function sections(text) {
  const out = [['pre', []]];
  for (const line of text.replace(/\n$/, '').split('\n')) {
    const m = /^## (\d+)\. /.exec(line);
    if (m) out.push([m[1], []]);
    out.at(-1)[1].push(line);
  }
  return out;
}
const aq = new Map(sections(AQ));
const ar = new Map(sections(AR));
const translated = existsSync(BASE) ? new Set(sections(readFileSync(BASE, 'utf8')).filter(([k, l]) => k !== 'pre' || l.length).map(([k]) => k)) : new Set();
const pending = (...keys) => (keys.every((k) => translated.has(k)) ? false : `pending: section ${keys.filter((k) => !translated.has(k)).join(', ')} not yet translated`);
const both = (k) => [aq.get(k).join('\n'), ar.get(k).join('\n')];

// --- normalization of the translated Hungarian markers (RULES of the 1.2ar translation) ---
const TYPE_WORDS = [[/, opcionális$/, ', optional'], [/JSON-szöveg/g, 'JSON text'], [/(?<![\wÀ-ž])szöveg(?![\wÀ-ž])/g, 'text'], [/(?<![\wÀ-ž])egész(?![\wÀ-ž])/g, 'integer'], [/(?<![\wÀ-ž])hex-jegy(?![\wÀ-ž])/g, 'hex digits']];
const normType = (t) => TYPE_WORDS.reduce((s, [a, b]) => s.replace(a, b), t.trim());
// Hungarian words inside backticks that the translation replaced (they are table labels, not identifiers)
const SPAN_MAP = {
  'bármely': 'any',
  'MIP-<TERÜLET>-<szám>': 'MIP-<AREA>-<number>',
  'MIP-CONF-<szám>': 'MIP-CONF-<number>',
  'postgresql://<kisbetűs hoszt>:<port>/<adatbázis>': 'postgresql://<lowercase host>:<port>/<database>',
  '<séma>://<kisbetűs hoszt[:port]><útvonal>': '<scheme>://<lowercase host[:port]><path>',
  'refs/heads/<név>': 'refs/heads/<name>',
  '<wire-id>/<digestfajta>': '<wire-id>/<digest-kind>',
  '{"iat":<most−60>,"exp":<most+540>,"iss":"<app_id>"}': '{"iat":<now−60>,"exp":<now+540>,"iss":"<app_id>"}',
  'base64url(fejléc).base64url(törzs)': 'base64url(header).base64url(payload)',
  // round 2 (sections 3–8)
  'riftseal: push elutasítva (<ok>): <részlet>': 'riftseal: push rejected (<reason>): <detail>',
  'CodeRifts-Package: <csomag-hash>': 'CodeRifts-Package: <package-hash>',
  'CodeRifts-Permit-Digest: <a Permit 2.2 ': 'CodeRifts-Permit-Digest: <the 2.2 ',
  '-je, 64 kisbetűs hex>': ' of the Permit, 64 lowercase hex>',
  '--force-with-lease=<ág>:<OID>': '--force-with-lease=<branch>:<OID>',
  'schemas/<objektum>.v1.cddl': 'schemas/<object>.v1.cddl',
  'schemas/<objektum>.v1.schema.json': 'schemas/<object>.v1.schema.json',
  'conformance/vectors/<objektum>.v1.json': 'conformance/vectors/<object>.v1.json',
  '<objektum>': '<object>',
  ', opcionális': ', optional',
  'riftseal-verify/<verzió>': 'riftseal-verify/<version>',
  // round 3 (sections 9–17)
  'normatív': 'normative', // the MIP column value of annex 18
  "nem teljesen modellezett": "not fully modeled",
  "adatmódosító CTE": "data-modifying CTE",
  "volatilis függvény subquery-ben": "volatile function in a subquery",
  "mellékhatásos vagy volatilis függvény": "function with a side effect or volatile function",
  "tárolt eljárás": "stored procedure",
  "session-változó": "session variable",
};
// spans the English edition adds on purpose (1.2ar-3 consistency pass f: the consume record `outcome` field named in MIP-PROTO-19 (c))
const ADDED_SPANS = { 3: { outcome: 4 } };
// the rationale markers are replaced, not translated (`v5.6a §x`, `EM-térkép §x` → internal rationale), and the version line is new
const NOT_COMPARED = /^(v5\.6a|EM-térkép|internal rationale)/;
const ACC = /[áéíóöőúüűÁÉÍÓÖŐÚÜŰ]/;
const HU_WORD = /\b(és|nem|vagy|nincs|hogy|csak|szerint|ezért|kell|mert|amely|ahol|mellett|nélkül|egy|az|ha|mint|minden|után|előtt|teszt|mező)\b/i;
const cells = (l) => l.trim().replace(/^\||\|$/g, '').split(' | ').map((c) => c.trim());

test('MIP 1.2ar: the sections are the same, in the same order; every not yet translated section is byte-identical to 1.2aq', () => {
  assert.deepEqual([...ar.keys()], [...aq.keys()]);
  for (const k of aq.keys()) if (!translated.has(k)) assert.equal(ar.get(k).join('\n'), aq.get(k).join('\n'), `section ${k}`);
  assert.ok(translated.size > 0, 'at least one section is translated');
});

test('MIP 1.2ar: the header names the English edition of MIP 1.2aq', () => {
  assert.equal(AR.split('\n')[0], '# RiftSeal Minimal Integration Profile (MIP)');
  assert.equal(AR.split('\n')[2], 'RiftSeal Minimal Integration Profile (MIP) — version 1.2ar — wire identifier riftseal-mip/1.0 — English edition of MIP 1.2aq; rules, tests, fields and codes are unchanged');
});

test('MIP 1.2ar: the translated sections keep the line-for-line shape (line count, table cells, headings, blank lines)', () => {
  for (const k of translated) {
    const [a, b] = [aq.get(k), ar.get(k)];
    assert.equal(b.length, a.length, `section ${k}: line count`);
    a.forEach((x, i) => {
      const y = b[i];
      assert.equal(y.split('|').length, x.split('|').length, `section ${k} line ${i + 1}: table cells`);
      assert.equal(y.trim() === '', x.trim() === '', `section ${k} line ${i + 1}: blank`);
      if (k !== 'pre' || i > 2) assert.equal(/^#+ [\d.]*/.exec(y)?.[0], /^#+ [\d.]*/.exec(x)?.[0], `section ${k} line ${i + 1}: heading`);
    });
  }
});

const RULE_ROW = /^\| (MIP-[A-Z]+-\d+) \| (MUST NOT|MUST|SHOULD|MAY) \| /;
const ruleRows = (text) => text.split('\n').filter((l) => RULE_ROW.test(l) && cells(l).length === 4).map((l) => RULE_ROW.exec(l).slice(1, 3).join(' '));

test('MIP 1.2ar: the rule identifiers and their keywords per translated section, and the keyword counts of the whole document', () => {
  for (const k of translated) assert.deepEqual(ruleRows(both(k)[1]), ruleRows(both(k)[0]), `section ${k}`);
  const count = (text) => ruleRows(text).reduce((m, r) => { const kw = r.split(' ').slice(1).join(' '); m[kw] = (m[kw] ?? 0) + 1; return m; }, {});
  assert.deepEqual(count(AR), count(AQ));
  assert.deepEqual(count(AR), { MUST: 258, 'MUST NOT': 48, SHOULD: 4, MAY: 2 });
});

const ID = /MIP-[A-Z]+-\d+|\bE_[A-Z0-9_]+|\bU-\d+\b|\bT\d+(?:-szóló|-solo)?(?![\wÀ-ž-])|\bRFC \d+|\b[0-9a-f]{16,}\b|https?:\/\/[^\s)|>]+|riftseal-mip\/1\.0(?:\/[a-z-]+)?|application\/vnd\.[a-z.+-]+/g;
const multiset = (xs) => xs.reduce((m, x) => m.set(x, (m.get(x) ?? 0) + 1), new Map());
const sameMultiset = (a, b, msg) => assert.deepEqual([...multiset(b)].sort(), [...multiset(a)].sort(), msg);

test('MIP 1.2ar: identifiers (rule and CONF ids, codes, U-items, T-rows, RFCs, digests, URLs, prefixes, media types) per translated section', () => {
  for (const k of translated) {
    const [a, b] = both(k);
    const ids = (t) => (t.match(ID) ?? []).map((x) => x.replace(/-szóló$/, '-solo'));
    sameMultiset(ids(a), ids(b), `section ${k}`);
  }
});

test('MIP 1.2ar: backticked spans per translated section (Hungarian label words mapped)', () => {
  for (const k of translated) {
    const [a, b] = both(k);
    const body = (t) => (k === 'pre' ? t.split('\n').filter((_, i) => i !== 2).join('\n') : t);
    const spans = (t) => [...body(t).matchAll(/`([^`]+)`/g)].map((m) => m[1]).filter((x) => !NOT_COMPARED.test(x));
    const added = Object.entries(ADDED_SPANS[k] ?? {}).flatMap(([x, n]) => Array(n).fill(x));
    sameMultiset([...spans(a).map((x) => normType(SPAN_MAP[x] ?? x)), ...added], spans(b).map((x) => normType(x)), `section ${k}`);
  }
});

test('MIP 1.2ar: no Hungarian word remains in a translated section', () => {
  for (const k of translated) {
    const bad = both(k)[1].split('\n').map((l, i) => [i + 1, l]).filter(([, l]) => ACC.test(l) || HU_WORD.test(l.replace(/`[^`]*`/g, '')));
    assert.deepEqual(bad.map(([i, l]) => `${i}: ${l.slice(0, 80)}`), [], `section ${k}`);
  }
});

test('MIP 1.2ar: the external quotations (English text inside „…” in 1.2aq) are verbatim in the translated sections', () => {
  for (const k of translated) {
    const [a, b] = both(k);
    const quotes = [...a.matchAll(/„([^”]+)”/g)].map((m) => m[1]).filter((q) => !ACC.test(q) && !HU_WORD.test(q) && q.includes(' ') && q.length >= 12);
    for (const q of quotes) assert.ok(b.includes(q), `section ${k}: ${q.slice(0, 60)}`);
  }
});

test('MIP 1.2ar: the numbers of the introduction', { skip: pending('pre') }, () => {
  const nums = (t) => (t.match(/\d+(?:\.\d+)*/g) ?? []);
  const intro = (m) => m.get('pre').find((l) => l.length > 200);
  const a = multiset(nums(intro(aq))); const b = multiset(nums(intro(ar)));
  for (const [n, c] of a) assert.ok((b.get(n) ?? 0) >= c, `number ${n}`);
});

test('MIP 1.2ar: the MIP-OBJ-45 transitions (id, states, allowed, code, rules), and the table equals TRANSITIONS of the code', { skip: pending('1') }, () => {
  const rows = (m) => m.get('1').filter((l) => /^\| [PBR]\d+ \| /.test(l)).map(cells);
  const STATE = /\b[A-Z][A-Z_]{2,}\b|`[a-z_]+`|\bjti\d\b|\bstore_conflict\b/g;
  const norm = (r) => [r[0], (r[2].match(STATE) ?? []).join(','), (r[4].match(STATE) ?? []).join(','), { igen: true, yes: true, nem: false, no: false }[r[5]], r[6], r[7]];
  const a = rows(aq).map(norm); const b = rows(ar).map(norm);
  assert.equal(a.length, 24);
  assert.deepEqual(b, a);
  // MIP 1.2as: the condition texts of the code are the English ones; the 1.2ar table equals TRANSITIONS cell by cell
  const MACHINE = { package: 'package (MIP-OBJ-33)', binding: 'binding (MIP-PROTO-13)', record: 'consume record (MIP-OBJ-26, MIP-OBJ-34)' };
  const code = TRANSITIONS.map((t) => [t.id, MACHINE[t.machine], t.from, t.event, t.to ?? '—', t.allowed ? 'yes' : 'no', t.code ? `\`${t.code}\`` : '—', t.rules.join(', ')]);
  assert.deepEqual(rows(ar), code);
});

/** { block title index: { typ, fields: [[field, key, type]] } } of section 2.1 (titles are compared by position, typ by value). */
function table21(lines) {
  const sec = lines.slice(lines.findIndex((l) => l.startsWith('### 2.1')), lines.findIndex((l) => l.startsWith('### 2.2')));
  const out = [];
  for (const l of sec) {
    const h = /^\*\*(.+?)\*\*(?: — `typ` `([^`]+)`)?/.exec(l);
    if (h) { out.push({ typ: h[2] ?? null, rows: [] }); continue; }
    if (out.length && /^\| `[^`]+` \| /.test(l)) { const c = cells(l); out.at(-1).rows.push([c[0], normType(c[1]), normType(c[2])]); }
  }
  return out;
}

test('MIP 1.2ar: the 2.1 field tables, object by object (typ, field, key, CBOR type)', { skip: pending('2') }, () => {
  const a = table21(aq.get('2')); const b = table21(ar.get('2'));
  assert.ok(a.length > 30, `${a.length} objects`);
  assert.deepEqual(b, a);
});

test('MIP 1.2ar: the 2.2 prefix table (prefix and rules per row) and the 2.3 endpoint table (endpoint, field names, rules)', { skip: pending('2') }, () => {
  const sub = (m, from, to) => { const l = m.get('2'); return l.slice(l.findIndex((x) => x.startsWith(from)), to ? l.findIndex((x) => x.startsWith(to)) : undefined); };
  const p22 = (m) => sub(m, '### 2.2', '### 2.3').filter((l) => l.includes('`riftseal-mip/1.0/')).map(cells).map((c) => [c[1], c[3]]);
  assert.ok(p22(aq).length >= 17);
  assert.deepEqual(p22(ar), p22(aq));
  const names = (c) => [...c.matchAll(/`([^`]+)`/g)].map((m) => m[1]).join(' ');
  const p23 = (m) => sub(m, '### 2.3').filter((l) => /^\| `(GET|POST) /.test(l)).map(cells).map((c) => [c[0], names(c[1]), names(c[2]), c[3]]);
  assert.ok(p23(aq).length >= 8);
  assert.deepEqual(p23(ar), p23(aq));
});

test('MIP 1.2ar: the PROTO-8 code list', { skip: pending('3') }, () => {
  const codes = (m) => m.get('3').filter((l) => l.startsWith('| MIP-PROTO-8 |')).join('').match(/E_[A-Z_]+/g);
  assert.deepEqual(codes(ar), codes(aq));
});

test('MIP 1.2ar: the verdict names and the 5.1 output fields', { skip: pending('5') }, () => {
  const fields = (m) => m.get('5').filter((l) => /^\| `[a-z_]+` \| /.test(l)).map((l) => cells(l)[0]);
  assert.deepEqual(fields(ar), fields(aq));
});

const TYPES = { pozitív: 'positive', negatív: 'negative', hibainjektálás: 'fault injection', mérés: 'measurement', meta: 'meta', visszajátszás: 'replay', interop: 'interop', törölve: 'retired' };
test('MIP 1.2ar: the CONF identifiers with type and T-rows, and the 12.9 rule → tests mapping', { skip: pending('12') }, () => {
  const s12 = (m) => m.get('12');
  const at = (m, h) => s12(m).findIndex((l) => l.startsWith(h));
  // 12.1–12.7: id, type (the closed vocabulary translated), T rows
  const conf = (m, map) => s12(m).slice(0, at(m, '### 12.8 ')).filter((l) => /^\| MIP-CONF-\d+ \| /.test(l)).map(cells)
    .filter((c) => c.length === 5).map((c) => [c[0], map ? (TYPES[c[1]] ?? c[1]) : c[1], c[3]]);
  const a = conf(aq, true); const b = conf(ar, false);
  assert.ok(a.length > 750, `${a.length} CONF rows`);
  assert.deepEqual(b, a);
  // 12.9: rule, keyword, tests, T rows, component
  const trace = (m) => s12(m).slice(at(m, '### 12.9 ')).filter((l) => /^\| MIP-[A-Z]+-\d+ \| MUST/.test(l)).map(cells).map((c) => [c[0], c[1], c[2].match(/MIP-CONF-\d+/g) ?? [], c[5], c[6]]);
  assert.ok(trace(aq).length > 300, `${trace(aq).length} trace rows`);
  assert.deepEqual(trace(ar), trace(aq));
  // the retired test identifiers line: the same ids
  const retired = (m) => (s12(m).find((l) => /^(Törölt tesztazonosítók|Retired test identifiers)/.test(l)) ?? '').match(/MIP-CONF-\d+/g);
  assert.ok(retired(aq).length >= 6);
  assert.deepEqual(retired(ar), retired(aq));
});

test('MIP 1.2ar: the annex 18 (code, file, count, normative mark)', { skip: pending('18') }, () => {
  const rows = (m) => m.get('18').filter((l) => /^\| `E_/.test(l)).map(cells).map((c) => [c[0], c[1], c[2], c[3] === '—' ? '—' : 'N']);
  assert.equal(rows(ar).length, 385);
  assert.deepEqual(rows(ar), rows(aq));
});
