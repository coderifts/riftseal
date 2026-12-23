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
import { MIP_AR_FILE, MIP_AS_FILE, MIP_AT_FILE, MIP_AV_FILE } from '../src/fixtures/mip-pin.js';
import { readdirSync, existsSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { projectCddl, structural, normalize } from './p11/cddl-projection.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const NAMES = { EffectPackage: 'effect-package', ActionBinding: 'action-binding', SealRequest: 'seal-request', 'Adapter passport (the adapter declaration, not signed)': 'adapter-passport' };
// MIP 1.2as: the source of the schemas is the 2.1 field table of the current English edition (U-163: closed enums, optional fields);
// schema-4 (1.2at U-200): the 1.2at table, with the key change row; semakor-a-3b: the 1.2av table (the Permit decision, the pattern element)
const OBJECTS = [...SCHEMA_OBJECTS, ...NEXT_SCHEMA_OBJECTS, ...TABLE41_SCHEMA_OBJECTS];

function table21() {
  const text = read(MIP_AV_FILE);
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
  const text = read(MIP_AT_FILE);
  const sec = text.slice(text.indexOf('### 4.1'), text.indexOf('## 5.'));
  return sec.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| Object') && !l.startsWith('|---')).map((l) => {
    const cells = l.split('|').slice(1, -1).map((c) => c.trim());
    const paths = (c) => [...c.matchAll(/`((?:schemas|conformance\/vectors)\/[^`]+)`/g)].map((m) => m[1]);
    return { object: cells[0], schemas: paths(cells[1]), golden: paths(cells[2]), schemaCell: cells[1], goldenCell: cells[2], valid: cells[3] };
  });
}

test('MIP-CONF-795 (1.2as U-197, U-198): every schema file and golden file a 4.1 row names exists under that name; the head assertion row names no CDDL file and points to the 2.2 prefix and the TPMS_ATTEST structure; the configuration change row is marked as not emitted', () => {
  const rows = table41Rows();
  assert.equal(rows.length, 25); // schema-4 (1.2at U-200): + the owner key change; receipt-ref-2 (U-201): + the bundle file
  // schema-3 (1.2as U-198): the three golden files of the schema-2 remainder (server statement, mandate history, anchor) are written
  const missing = rows.flatMap((r) => [...r.schemas, ...r.golden].filter((p) => !existsSync(new URL(p, ROOT))));
  assert.deepEqual(missing, []);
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
  assert.equal(generated.length, 24, 'the pairs generated from 2.1 (1.2aq: the adapter passport too; 1.2as U-197: the six 4.1 objects without a schema file; 1.2at U-200: the key change)');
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

test('MIP 1.2as U-196, U-198 (MIP-CONF-867, MIP-CONF-869): the 2.1 field tables are versioned: the 1.2as 2.1 rows are the 1.2ar rows with exactly the four receipt rows of D8, the five optional failure report fields and the writer-baseline bundle element heading (U-198), the 5.1 output table is byte-identical; every table version is generated from its own MIP file, and the provenance label names that source', () => {
  const block = (text, from, to) => text.slice(text.indexOf(from), text.indexOf(to, text.indexOf(from)));
  const out51 = block(read(MIP_AR_FILE), '\n### 5.1 ', '\n## 6. ');
  assert.ok(out51.length > 1000);
  assert.equal(block(read(MIP_AS_FILE), '\n### 5.1 ', '\n## 6. '), out51, '5.1 unchanged (the verifier output version stays)');
  const rows = (text) => block(text, '\n### 2.1 ', '\n### 2.2 ').split('\n').filter((l) => l.startsWith('|') || l.startsWith('**'));
  const ar = rows(read(MIP_AR_FILE));
  assert.ok(ar.length > 168, 'the 2.1 rows found');
  const as = rows(read(MIP_AS_FILE));
  const added = ['writers_outside_executor_at_consumption', 'observed_tip_oid', 'observed_via', 'writer_baseline_digest'];
  const isAdded = (l) => added.some((f) => l.startsWith(`| \`${f}\` | \`${f}\` (tstr) |`)) || l.startsWith('**Bundle `writer-baseline` element (COSE)**');
  assert.equal(as.filter(isAdded).length, 5, 'four receipt rows and the bundle element heading');
  const optional = as.filter((l) => /, optional \| .*not mandatory/.test(l)).map((l) => l.split(' | ')[0]);
  assert.deepEqual(optional, ['| `package_digest`', '| `parents`', '| `expected_tree_sha256`', '| `observed_tree_sha256`', '| `check_run_id`']);
  const back = as.filter((l) => !isAdded(l)).map((l) => (/not mandatory/.test(l) ? l.replace(', optional | ', ' | ') : l));
  assert.deepEqual(back, ar, 'without the U-198 rows the 1.2as 2.1 table is the 1.2ar table');
  // schema-4 (1.2at U-200): the 1.2at 2.1 rows are the 1.2as rows with exactly the key change block (its heading, the header and its
  // six rows) before the sampling record; the 5.1 output table is byte-identical
  // receipt-ref-2 (1.2at U-201): 5.1 gains the paragraph of the one-file bundle (a bundle format, not a 2.1 row); the output table is
  // unchanged
  const at51 = block(read(MIP_AT_FILE), '\n### 5.1 ', '\n## 6. ');
  const bundleFile = at51.split('\n').find((l) => l.startsWith('The bundle in one file (1.2at U-201, MIP-VER-31): `bundle.cbor`'));
  assert.ok(bundleFile, 'the one-file bundle paragraph');
  assert.equal(at51.replace(`\n${bundleFile}\n`, ''), out51, '5.1 otherwise unchanged in 1.2at');
  const at = rows(read(MIP_AT_FILE));
  const kc = at.indexOf(at.find((l) => l.startsWith('**Owner key change** — `typ` `application/vnd.riftseal.key-change.v1+cwt`')));
  assert.ok(kc > 0);
  assert.deepEqual(at.slice(kc + 3, kc + 9).map((l) => l.split(' | ')[0]), ['| `iat`', '| `generation`', '| `previous_change_digest`', '| `successor_public_key`', '| `reason`', '| `mandate_history_head`']);
  assert.ok(at[kc + 9].startsWith('**Sampling post-verification record**'));
  // mip-window-1 (1.2at U-206): the one wording change of a row, the description of merge_group_size (its type, uint / null, and so
  // the generated schemas stay the same)
  const mgs = (l) => l.startsWith('| `merge_group_size` |');
  const atRows = [...at.slice(0, kc), ...at.slice(kc + 9)];
  assert.deepEqual(atRows.filter(mgs), ['| `merge_group_size` | `merge_group_size` (tstr) | uint / null | the number of PRs in the hosted merge group, informational (the binding is the tree and the parent); 1 with `required_check_post`; null when not measured: on a non-hosted path, or after a truncated compare of the hosted check (MIP-OBJ-23, MIP-DIV-8, 1.2at U-206) |']);
  assert.deepEqual(as.filter(mgs), ['| `merge_group_size` | `merge_group_size` (tstr) | uint / null | the number of PRs in the hosted merge group; 1 with `required_check_post`; null on a non-hosted path (MIP-OBJ-23, MIP-DIV-8) |']);
  assert.deepEqual(atRows.map((l) => (mgs(l) ? as.find(mgs) : l)), as, 'without the key change block and the merge_group_size wording the 1.2at 2.1 table is the 1.2as table');
  // the versions of the tables and their sources
  assert.deepEqual(SPEC_VERSIONS, ['1.2ar', '1.2as', '1.2at', '1.2av']);
  assert.deepEqual(Object.keys(TABLE_SOURCES), SPEC_VERSIONS);
  assert.equal(TABLE_SOURCES['1.2ar'], MIP_AR_FILE);
  assert.equal(TABLE_SOURCES['1.2as'], MIP_AS_FILE);
  assert.equal(TABLE_SOURCES['1.2at'], MIP_AT_FILE);
  assert.equal(TABLE_SOURCES['1.2av'], MIP_AV_FILE);
  // semakor-a-3b (1.2av, MIP-VER-33): the 1.2av 2.1 rows are the 1.2at rows with the two Permit rows after approvals_satisfied and
  // the nine interactive pattern element rows after interactive_patterns (whose description gains the three fields)
  const avAll = rows(read(MIP_AV_FILE));
  // semakor-a-2 (MIP-VER-32): the receipt_chain_head pin element (its heading, the header and three rows) is pin material, not a 2.1 object
  const pinHead = avAll.findIndex((l) => l.startsWith('**`receipt_chain_head` element of the pin material (JSON)**'));
  assert.ok(pinHead > 0);
  const av = [...avAll.slice(0, pinHead), ...avAll.slice(pinHead + 6)];
  const isNew = (l) => l.startsWith('| `decision` | `decision` (tstr) | tstr ∈ {`human`, `auto`}') || /^\| `(auto_pattern|interactive_patterns\[\]\.[a-z_]+)` \|/.test(l);
  assert.equal(av.filter(isNew).length, 11, 'two Permit rows and nine element rows');
  const ipAt = at.find((l) => l.startsWith('| `interactive_patterns` |'));
  assert.deepEqual(av.filter((l) => !isNew(l)).map((l) => (l.startsWith('| `interactive_patterns` |') ? ipAt : l)), at, 'without them the 1.2av 2.1 table is the 1.2at table');
  assert.deepEqual(Object.keys(SCHEMA21_BY_VERSION['1.2av']).filter((k) => !isDeepStrictEqual(SCHEMA21_BY_VERSION['1.2av'][k], SCHEMA21_BY_VERSION['1.2at'][k])), ['permit', 'policy']);
  assert.deepEqual(Object.keys(SCHEMA21_BY_VERSION), SPEC_VERSIONS);
  assert.equal(SCHEMA21, SCHEMA21_BY_VERSION[LEGACY_SPEC_VERSION]);
  assert.equal(SCHEMA21_BY_VERSION['1.2ar'].receipt.fields.length + 4, SCHEMA21_BY_VERSION['1.2as'].receipt.fields.length);
  const files = generateSchemas();
  assert.match(files['src/verifier/schema21.js'], /^\/\/ version \(MIP 1\.2as U-196\): 1\.2ar from the MIP 1\.2ar 2\.1 field table \(spec\/mip\/riftseal-mip-v1\.2ar\.md\); 1\.2as from the MIP 1\.2as 2\.1 field table \(spec\/mip\/riftseal-mip-v1\.2as\.md\); 1\.2at from the MIP 1\.2at 2\.1 field table \(spec\/mip\/riftseal-mip-v1\.2at\.md\); 1\.2av from the MIP 1\.2av 2\.1 field table \(spec\/mip\/riftseal-mip-v1\.2av\.md\)\.$/m);
  // schemas/ follows the newest table version: the first line of every generated pair names MIP 1.2av 2.1
  assert.match(files['schemas/receipt.v1.cddl'], /^; receipt\.v1\.cddl: generated from the MIP 1\.2av 2\.1 field table/m);
  assert.match(files['schemas/key-change.v1.cddl'], /^; key-change\.v1\.cddl: generated from the MIP 1\.2av 2\.1 field table/m);
});
