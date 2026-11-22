// Covers: MIP-CONF-192, MIP-CONF-795 (also: every file a 4.1 row names exists, 1.2as U-197), MIP-CONF-867 (the versioned tables).
// MIP-SEAL-24: the 2.1 field table is normative. The test extracts the field path + key + type list per object from the MIP file
// with its own read, independent of the generator, and measures the schemas/*.v1.cddl rows against it; the JSON Schema
// keys with the projection rule (integer key → decimal text); the file contents against the generator output.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateSchemas, SCHEMA_OBJECTS, NEXT_SCHEMA_OBJECTS, TABLE41_SCHEMA_OBJECTS, TABLE_SOURCES } from '../src/fixtures/schemas.js';
import { SCHEMA21, SCHEMA21_BY_VERSION } from '../src/verifier/schema21.js';
import { LEGACY_SPEC_VERSION, SPEC_VERSIONS } from '../src/spec-version.js';
import { MIP_AR_FILE, MIP_AS_FILE } from '../src/fixtures/mip-pin.js';
import { readdirSync, existsSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { projectCddl, structural, normalize } from './p11/cddl-projection.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const NAMES = { EffectPackage: 'effect-package', ActionBinding: 'action-binding', SealRequest: 'seal-request', 'Adapter passport (the adapter declaration, not signed)': 'adapter-passport' };
// MIP 1.2as: the source of the schemas is the 2.1 field table of the current English edition (U-163: closed enums, optional fields)
const OBJECTS = [...SCHEMA_OBJECTS, ...NEXT_SCHEMA_OBJECTS, ...TABLE41_SCHEMA_OBJECTS];

function table21() {
  const text = read(MIP_AS_FILE);
  const sec = text.slice(text.indexOf('### 2.1'), text.indexOf('### 2.2'));
  const out = {};
  let cur = null;
  for (const line of sec.split('\n')) {
    if (line.startsWith('**')) {
      const typ = /`application\/vnd\.riftseal\.([a-z-]+)\.v1\+cwt`/.exec(line);
      const name = /^\*\*(.+?)\*\*/.exec(line)[1];
      const slug = typ ? typ[1] : NAMES[name] || (name.startsWith('Broker transform') ? 'broker-transform' : null);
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
  const plain = row.type.replace(/, optional$/, '');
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

test('the 2.1 table contains every object of section 2', () => {
  for (const slug of OBJECTS) assert.ok(t21[slug]?.length > 0, slug);
});

for (const slug of OBJECTS) {
  test(`${slug}.v1.cddl = the 2.1 field+key+type list`, () => {
    const rows = t21[slug];
    const got = cddlRows(read(`schemas/${slug}.v1.cddl`));
    assert.deepEqual(got.map((r) => r.path).sort(), rows.map((r) => r.path).sort(), 'field list');
    for (const r of rows) {
      const c = got.find((g) => g.path === r.path);
      assert.equal(c.key, r.key, `${r.path} key`);
      assert.equal(c.type, expectedCddl(slug, r, rows), `${r.path} type`);
    }
  });

  test(`${slug}.v1.schema.json keys = the projection of the 2.1 keys`, () => {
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

test('MIP-CONF-795: the schemas/ files equal the current generator output', () => {
  for (const [p, content] of Object.entries(generateSchemas())) assert.equal(read(p), content, p);
});

/** The 4.1 table rows of the current MIP: the object name and the file paths of its schema and golden cells (backticked paths). */
function table41Rows() {
  const text = read(MIP_AS_FILE);
  const sec = text.slice(text.indexOf('### 4.1'), text.indexOf('## 5.'));
  return sec.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| Object') && !l.startsWith('|---')).map((l) => {
    const cells = l.split('|').slice(1, -1).map((c) => c.trim());
    const paths = (c) => [...c.matchAll(/`((?:schemas|conformance\/vectors)\/[^`]+)`/g)].map((m) => m[1]);
    return { object: cells[0], schemas: paths(cells[1]), golden: paths(cells[2]), schemaCell: cells[1], goldenCell: cells[2], valid: cells[3] };
  });
}

test('MIP-CONF-795 (1.2as U-197): every schema file a 4.1 row names exists under that name, and every golden file but the three of the measured remainder (server statement, mandate history, anchor); the head assertion row names no CDDL file and points to the 2.2 prefix and the TPMS_ATTEST structure; the configuration change row is marked as not emitted', () => {
  const rows = table41Rows();
  assert.equal(rows.length, 23);
  // the measured remainder (schema-2): three golden files the 4.1 table names and the generator does not write yet; the next step of
  // the schema round (1.2as U-197). The list is exact: a new absence and a file that appears both fail here.
  const missing = rows.flatMap((r) => [...r.schemas, ...r.golden].filter((p) => !existsSync(new URL(p, ROOT))));
  assert.deepEqual(missing, ['conformance/vectors/server-statement.v1.json', 'conformance/vectors/mandate-history.v1.json', 'conformance/vectors/anchor.v1.json']);
  for (const slug of TABLE41_SCHEMA_OBJECTS) {
    const r = rows.find((x) => x.schemas.includes(`schemas/${slug}.v1.cddl`));
    assert.ok(r, slug);
    assert.deepEqual([r.schemas, r.golden], [[`schemas/${slug}.v1.cddl`, `schemas/${slug}.v1.schema.json`], [`conformance/vectors/${slug}.v1.json`]], slug);
  }
  const head = rows.find((r) => r.object.startsWith('Head assertion'));
  assert.deepEqual(head.schemas, []);
  assert.match(head.schemaCell, /no CDDL file/);
  assert.match(head.schemaCell, /2\.2 `head-assertion`/);
  assert.match(head.schemaCell, /TPMS_ATTEST/);
  assert.equal(existsSync(new URL('schemas/head-assertion.v1.cddl', ROOT)), false);
  assert.match(rows.find((r) => r.object === 'Configuration change').valid, /defined by the profile; not emitted by this implementation/);
});

/** P11: the generated pairs of schemas/ (from 2.1, src/fixtures/schemas.js); the anchor and the verifier output have their own form (schemas-special.js). */
function generatedPairs() {
  const dir = new URL('schemas/', ROOT);
  return readdirSync(dir).filter((f) => f.endsWith('.v1.cddl')).sort().map((f) => {
    const cddl = readFileSync(new URL(f, dir), 'utf8');
    return { f, cddl, json: JSON.parse(readFileSync(new URL(f.replace('.cddl', '.schema.json'), dir), 'utf8')), generated: /field table \(src\/fixtures\/schemas\.js\)/.test(cddl.split('\n')[0]) };
  });
}

test('MIP-CONF-192: the JSON Schema does not match the JSON projection of the CDDL object (per the MIP-SEAL-24 projection rule) for the same object; CI rejects it', () => {
  const pairs = generatedPairs();
  assert.deepEqual(pairs.filter((p) => !p.generated).map((p) => p.f), ['anchor.v1.cddl', 'verifier-output.v1.cddl']);
  const generated = pairs.filter((p) => p.generated);
  assert.equal(generated.length, 23, 'the pairs generated from 2.1 (1.2aq: the adapter passport too; 1.2as U-197: the six 4.1 objects without a schema file)');
  // the projection independent of the generator (integer key → decimal text, bstr → base64url, .size n → ⌈4n/3⌉) matches for every pair
  const diffs = generated.filter((p) => !isDeepStrictEqual(normalize(projectCddl(p.cddl)), structural(p.json))).map((p) => p.f);
  assert.deepEqual(diffs, []);
  // the measured kinds of difference are all rejected: other value type, missing field, wrong base64url length, integer key without conversion to text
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
  assert.ok(!isDeepStrictEqual(normalize(projectCddl(permit.cddl)), structural(j)), 'the integer map key is a decimal text key');
});

test('MIP 1.2as U-196 (MIP-CONF-867): the 2.1 field tables are versioned: the 1.2as 2.1 object headings and field rows are byte-identical to 1.2ar (so a 1.2as object uses table version 1.2ar, the 2.1 prose may differ), the 5.1 output table is byte-identical; every table version is generated from its own MIP file, and the provenance label names that source', () => {
  const block = (text, from, to) => text.slice(text.indexOf(from), text.indexOf(to, text.indexOf(from)));
  const out51 = block(read(MIP_AR_FILE), '\n### 5.1 ', '\n## 6. ');
  assert.ok(out51.length > 1000);
  assert.equal(block(read(MIP_AS_FILE), '\n### 5.1 ', '\n## 6. '), out51, '5.1 unchanged (the verifier output version stays)');
  const rows = (text) => block(text, '\n### 2.1 ', '\n### 2.2 ').split('\n').filter((l) => l.startsWith('|') || l.startsWith('**')).join('\n');
  const ar = rows(read(MIP_AR_FILE));
  assert.ok(ar.split('\n').length > 168, 'the 2.1 rows found');
  assert.equal(rows(read(MIP_AS_FILE)), ar, 'the 1.2as 2.1 table is the 1.2ar table');
  // the versions of the tables and their sources
  assert.deepEqual(SPEC_VERSIONS, ['1.2ar']);
  assert.deepEqual(Object.keys(TABLE_SOURCES), SPEC_VERSIONS);
  assert.equal(TABLE_SOURCES['1.2ar'], MIP_AR_FILE);
  assert.deepEqual(Object.keys(SCHEMA21_BY_VERSION), SPEC_VERSIONS);
  assert.equal(SCHEMA21, SCHEMA21_BY_VERSION[LEGACY_SPEC_VERSION]);
  const files = generateSchemas();
  assert.match(files['src/verifier/schema21.js'], /^\/\/ version \(MIP 1\.2as U-196\): 1\.2ar from the MIP 1\.2ar 2\.1 field table \(spec\/mip\/riftseal-mip-v1\.2ar\.md\)\.$/m);
  assert.match(files["schemas/receipt.v1.cddl"], /^; receipt\.v1\.cddl: generated from the MIP 1\.2ar 2\.1 field table/m);
});
