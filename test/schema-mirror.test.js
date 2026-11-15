// Covers: MIP-CONF-192, MIP-CONF-795.
// MIP-SEAL-24: a 2.1 mezőtábla dönt. A teszt a MIP-fájlból saját, a generátortól független olvasással veszi ki
// objektumonként a mezőút + kulcs + típus listát, és a schemas/*.v1.cddl sorait ehhez méri; a JSON Schema
// kulcsait a vetítési szabállyal (egész kulcs → decimális szöveg); a fájlok tartalmát a generátor kimenetével.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateSchemas, SCHEMA_OBJECTS, NEXT_SCHEMA_OBJECTS } from '../src/fixtures/schemas.js';
import { MIP_AQ_FILE } from '../src/fixtures/mip-pin.js';
import { readdirSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { projectCddl, structural, normalize } from './p11/cddl-projection.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const NAMES = { EffectPackage: 'effect-package', ActionBinding: 'action-binding', SealRequest: 'seal-request', 'Adapter-útlevél (az adapter deklarációja, nem aláírt)': 'adapter-passport' };
// MIP 1.2aq: a sémák forrása az 1.2aq 2.1 mezőtáblája (U-163: zárt enumok, opcionális mezők)
const OBJECTS = [...SCHEMA_OBJECTS, ...NEXT_SCHEMA_OBJECTS];

function table21() {
  const text = read(MIP_AQ_FILE);
  const sec = text.slice(text.indexOf('### 2.1'), text.indexOf('### 2.2'));
  const out = {};
  let cur = null;
  for (const line of sec.split('\n')) {
    if (line.startsWith('**')) {
      const typ = /`application\/vnd\.riftseal\.([a-z-]+)\.v1\+cwt`/.exec(line);
      const name = /^\*\*(.+?)\*\*/.exec(line)[1];
      const slug = typ ? typ[1] : NAMES[name] || (name.startsWith('Broker-transzformáció') ? 'broker-transform' : null);
      cur = slug ? (out[slug] = []) : null;
      continue;
    }
    const cells = line.split('|').slice(1, -1).map((c) => c.trim());
    if (!cur || cells.length !== 4 || !cells[0].startsWith('`')) continue;
    const key = /^-?\d+/.test(cells[1]) ? cells[1].match(/^-?\d+/)[0] : `"${cells[1].match(/^`([^`]+)`/)[1]}"`;
    cur.push({ path: cells[0].replace(/`/g, ''), key, type: cells[2] });
  }
  return out;
}

function expectedCddl(slug, row, rows) {
  const hasKids = rows.some((r) => r.path.startsWith(`${row.path}.`) || r.path.startsWith(`${row.path}[].`));
  const ref = `${slug}-${row.path.replace(/\[\]/g, '').replace(/[._]/g, '-')}`;
  const plain = row.type.replace(/, opcionális$/, '');
  const nullable = plain.endsWith(' / null');
  const t = plain.replace(/ \/ null$/, '');
  const one = (s) => {
    let m;
    if ((m = /^tstr ∈ \{(.+)\}$/.exec(s))) {
      const vs = [...m[1].matchAll(/`([^`]+)`/g)].map((x) => `"${x[1]}"`);
      return vs.length === 1 ? vs[0] : `(${vs.join(' / ')})`;
    }
    if ((m = /^bstr, ≥ (\d+)$/.exec(s))) return `bstr .size (${m[1]}..18446744073709551615)`;
    if ((m = /^bstr, (\d+)$/.exec(s))) return `bstr .size ${m[1]}`;
    if ((m = /^map \(tstr → (\w+)\)$/.exec(s))) return `{ * tstr => ${m[1]} }`;
    if (s === 'map') return hasKids ? ref : '{ * (tstr / int) => any }';
    if (s === 'array (map)') return hasKids ? `[* ${ref}-elem]` : '[* { * (tstr / int) => any }]';
    if ((m = /^array \((.+)\)$/.exec(s))) return `[* ${one(m[1])}]`;
    if (s === 'array') return '[* any]';
    return s;
  };
  return nullable ? `(${one(t)} / null)` : one(t);
}

function cddlRows(src) {
  const rows = [];
  for (const line of src.split('\n')) {
    const m = /^ {2}(?:\? )?(\S+): (.+),  ; (\S+) \(2\.1: .+\)$/.exec(line);
    if (m) rows.push({ key: m[1], type: m[2], path: m[3] });
  }
  return rows;
}

const t21 = table21();

test('a 2.1 tábla minden 2. pontbeli objektumot tartalmaz', () => {
  for (const slug of OBJECTS) assert.ok(t21[slug]?.length > 0, slug);
});

for (const slug of OBJECTS) {
  test(`${slug}.v1.cddl = a 2.1 mező+kulcs+típus listája`, () => {
    const rows = t21[slug];
    const got = cddlRows(read(`schemas/${slug}.v1.cddl`));
    assert.deepEqual(got.map((r) => r.path).sort(), rows.map((r) => r.path).sort(), 'mezőlista');
    for (const r of rows) {
      const c = got.find((g) => g.path === r.path);
      assert.equal(c.key, r.key, `${r.path} kulcs`);
      assert.equal(c.type, expectedCddl(slug, r, rows), `${r.path} típus`);
    }
  });

  test(`${slug}.v1.schema.json kulcsai = a 2.1 kulcsainak vetítése`, () => {
    const schema = JSON.parse(read(`schemas/${slug}.v1.schema.json`));
    const top = t21[slug].filter((r) => !r.path.includes('.')).map((r) => r.key.replace(/"/g, ''));
    assert.deepEqual(Object.keys(schema.properties).sort(), top.sort());
    for (const r of t21[slug].filter((x) => !x.path.includes('.') && x.type.startsWith('bstr'))) {
      const p = schema.properties[r.key.replace(/"/g, '')];
      const s = p.anyOf ? p.anyOf[0] : p;
      assert.equal(s.type, 'string', r.path);
      assert.equal(s.contentEncoding, 'base64url', r.path);
    }
  });
}

test('MIP-CONF-795: a schemas/ fájljai a generátor mostani kimenetével azonosak', () => {
  for (const [p, content] of Object.entries(generateSchemas())) assert.equal(read(p), content, p);
});

/** P11: a schemas/ generált párjai (a 2.1-ből, src/fixtures/schemas.js); a horgony és a verifier-kimenet külön alakú (schemas-special.js). */
function generatedPairs() {
  const dir = new URL('schemas/', ROOT);
  return readdirSync(dir).filter((f) => f.endsWith('.v1.cddl')).sort().map((f) => {
    const cddl = readFileSync(new URL(f, dir), 'utf8');
    return { f, cddl, json: JSON.parse(readFileSync(new URL(f.replace('.cddl', '.schema.json'), dir), 'utf8')), generated: /mezőtáblájából generálva \(src\/fixtures\/schemas\.js\)/.test(cddl.split('\n')[0]) };
  });
}

test('MIP-CONF-192: a JSON Schema nem a CDDL-objektum JSON-vetítésével egyezik (a MIP-SEAL-24 vetítési szabálya szerint) ugyanarra az objektumra; a CI elutasítja', () => {
  const pairs = generatedPairs();
  assert.deepEqual(pairs.filter((p) => !p.generated).map((p) => p.f), ['anchor.v1.cddl', 'verifier-output.v1.cddl']);
  const generated = pairs.filter((p) => p.generated);
  assert.equal(generated.length, 17, 'a 2.1-ből generált párok (1.2aq: az adapter-útlevél is)');
  // a generátortól független vetítés (egész kulcs → decimális szöveg, bstr → base64url, .size n → ⌈4n/3⌉) minden párra egyezik
  const diffs = generated.filter((p) => !isDeepStrictEqual(normalize(projectCddl(p.cddl)), structural(p.json))).map((p) => p.f);
  assert.deepEqual(diffs, []);
  // a mért eltérés-fajták mind elutasítva: más értéktípus, hiányzó mező, rossz base64url-hossz, egész kulcs szövegesítés nélkül
  const ep = generated.find((p) => p.f === 'effect-package.v1.cddl');
  const mutants = [
    (j) => { j.properties.base_versions.additionalProperties = { type: 'integer', minimum: 0 }; },
    (j) => { delete j.properties.reads; },
    (j) => { j.properties.policy_digest.maxLength = 44; },
  ];
  for (const mutate of mutants) {
    const j = structuredClone(ep.json); mutate(j);
    assert.ok(!isDeepStrictEqual(normalize(projectCddl(ep.cddl)), structural(j)), mutate.toString());
  }
  const permit = generated.find((p) => p.f === 'permit.v1.cddl');
  const j = structuredClone(permit.json); j.properties.jti7 = j.properties['7']; delete j.properties['7'];
  assert.ok(!isDeepStrictEqual(normalize(projectCddl(permit.cddl)), structural(j)), 'az egész map-kulcs decimális szöveg-kulcs');
});
