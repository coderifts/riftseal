// Generates the schema files from the MIP 2.1 field table (MIP-SEAL-24, 4.1): schemas/<object>.v1.cddl (normative for the
// CBOR object) and schemas/<object>.v1.schema.json (the JSON projection: integer key → decimal text key,
// bstr → unpadded base64url text, everything else unchanged). `node src/fixtures/schemas.js` writes them.
import { writeFileSync, mkdirSync } from 'node:fs';
import { readTable21 } from './mip21.js';
import { MIP_AR_FILE, MIP_AS_FILE, MIP_AT_FILE, MIP_AV_FILE } from './mip-pin.js';
import { LATEST_SPEC_VERSION, LEGACY_SPEC_VERSION, SPEC_VERSIONS } from '../spec-version.js';
import { specialSchemaFiles } from './schemas-special.js';

const ROOT = new URL('../../', import.meta.url);
export const SCHEMA_OBJECTS = ['permit', 'receipt', 'countersignature', 'mandate', 'policy', 'revocation-snapshot', 'key-register', 'key-status-snapshot', 'server-statement', 'mandate-history', 'key-change', 'effect-package', 'action-binding', 'broker-transform'];
export const NEXT_SCHEMA_OBJECTS = ['seal-request', 'hook-config', 'adapter-passport'];
// schema-2 (MIP 1.2as U-197): the six 2.1 objects of the 4.1 table that had no schema file (named since 1.2ai, never generated); not
// in the verifier's ten-object CWT table (VERIFIER_OBJECTS), so the verifier payload schema does not change
export const TABLE41_SCHEMA_OBJECTS = ['activation-evidence', 'failure-report', 'canary-blocklist', 'owner-reattestation', 'owner-config-change', 'sampling-record'];
// MIP 1.2ar: every schema comes from the 2.1 field table of the English edition 1.2ar (closed enums as enums, optional fields outside
// `required`, U-163)
// schema-1 (MIP 1.2as U-196): one closed 2.1 table per spec version, each generated from the MIP release of that version (its own
// file, so the provenance label is the actual source); the schemas/ files are the current version's. schema-3 (1.2as U-198): the
// 1.2as table is the 1.2ar table with the four receipt rows of D8 and the optional failure report fields (test/schema-mirror.test.js
// measures the difference), and schemas/ follows 1.2as.
// schema-4 (MIP 1.2at U-200): 1.2at adds the key change row of MIP-DEF-22 (the other rows are the 1.2as ones); schemas/ follows the
// newest table version, 1.2at, while the producers keep writing the other objects as 1.2as (an object carries its own table version)
// semakor-a-3b (MIP 1.2av, MIP-VER-33): 1.2av changes the Permit rows (decision, auto_pattern) and the policy's interactive pattern
// element; schemas/ follows 1.2av
export const TABLE_SOURCES = Object.freeze({ '1.2ar': MIP_AR_FILE, '1.2as': MIP_AS_FILE, '1.2at': MIP_AT_FILE, '1.2av': MIP_AV_FILE });
const sourceOf = (v) => `MIP ${v} 2.1`;
const SOURCE = sourceOf(LATEST_SPEC_VERSION);
const ANY_MAP = '{ * (tstr / int) => any }';
const BIG = '18446744073709551615';

// The DEF-20 assertion record (not in 2.1): in the same field-row form.
const DEF20 = [
  { path: 'assertion', key: { text: 'assertion' }, type: { base: 'map' }, raw: 'map' },
  { path: 'assertion.authenticatorData', key: { text: 'authenticatorData' }, type: { base: 'bstr' }, raw: 'bstr' },
  { path: 'assertion.clientDataJSON', key: { text: 'clientDataJSON' }, type: { base: 'bstr' }, raw: 'bstr' },
  { path: 'assertion.signature', key: { text: 'signature' }, type: { base: 'bstr' }, raw: 'bstr' },
  { path: 'assertion.credential_id', key: { text: 'credential_id' }, type: { base: 'bstr' }, raw: 'bstr' },
  { path: 'nonce', key: { text: 'nonce' }, type: { base: 'bstr', min: 16 }, raw: 'bstr, ≥ 16' },
  { path: 'content', key: { text: 'content' }, type: { base: 'array' }, raw: 'array' },
  { path: 'iat', key: { text: 'iat' }, type: { base: 'uint' }, raw: 'uint' },
];

const childrenOf = (fields, parent) => fields.filter((f) => f.path.startsWith(`${parent}.`) || f.path.startsWith(`${parent}[].`))
  .filter((f) => !f.path.slice(parent.length + (f.path.startsWith(`${parent}[].`) ? 3 : 1)).includes('.'));
const ruleName = (slug, path) => `${slug}-${path.replace(/\[\]/g, '').replace(/\./g, '-').replace(/_/g, '-')}`;

function cddlType(slug, f, fields, rules) {
  const t = f.type;
  let e;
  if (t.enum) e = t.enum.length === 1 ? `"${t.enum[0]}"` : `(${t.enum.map((v) => `"${v}"`).join(' / ')})`;
  else if (t.base === 'bstr') e = t.size !== undefined ? `bstr .size ${t.size}` : t.min !== undefined ? `bstr .size (${t.min}..${BIG})` : 'bstr';
  else if (t.base === 'map') {
    const kids = childrenOf(fields, f.path);
    if (kids.length) { e = ruleName(slug, f.path); rules.push([e, kids]); }
    else e = t.values ? `{ * tstr => ${t.values} }` : ANY_MAP;
  } else if (t.base === 'array') {
    const kids = childrenOf(fields, f.path);
    if (kids.length) { const n = `${ruleName(slug, f.path)}-elem`; rules.push([n, kids]); e = `[* ${n}]`; }
    else if (!t.of) e = '[* any]';
    else if (t.of.base === 'map') e = `[* ${ANY_MAP}]`;
    else e = `[* ${cddlType(slug, { ...f, type: t.of }, [], rules)}]`;
  } else e = t.base;
  return t.nullable ? `(${e} / null)` : e;
}

function cddlKey(k) { return k.int !== undefined ? `${k.int}` : `"${k.text}"`; }

export function cddlFor(slug, fields, source) {
  const top = fields.filter((f) => !f.path.includes('.'));
  const rules = [[slug, top]];
  const lines = [`; ${slug}.v1.cddl: generated from the ${source} field table (src/fixtures/schemas.js); 2.1 is normative (MIP-SEAL-24).`, ''];
  for (let i = 0; i < rules.length; i++) {
    const [name, flds] = rules[i];
    lines.push(`${name} = {`);
    for (const f of flds) lines.push(`  ${f.type.optional ? '? ' : ''}${cddlKey(f.key)}: ${cddlType(slug, f, fields, rules)},  ; ${f.path} (2.1: ${f.raw})`);
    lines.push('}', '');
  }
  return lines.join('\n');
}

const b64len = (n) => Math.ceil((4 * n) / 3);
function jsonType(f, fields) {
  const t = f.type;
  let s;
  if (t.enum) s = { type: 'string', enum: [...t.enum] };
  else if (t.base === 'tstr') s = { type: 'string' };
  else if (t.base === 'uint') s = { type: 'integer', minimum: 0 };
  else if (t.base === 'bool') s = { type: 'boolean' };
  else if (t.base === 'bstr') {
    s = { type: 'string', contentEncoding: 'base64url' };
    if (t.size !== undefined) { s.minLength = b64len(t.size); s.maxLength = b64len(t.size); }
    if (t.min !== undefined) s.minLength = b64len(t.min);
  } else if (t.base === 'map') {
    const kids = childrenOf(fields, f.path);
    // P11 (MIP-CONF-192): the map value type follows 2.1 (previously every valued map projected to uint: base_versions tstr → tstr)
    s = kids.length ? objectSchema(kids, fields) : t.values ? { type: 'object', additionalProperties: jsonType({ ...f, type: { base: t.values } }, []) } : { type: 'object' };
  } else {
    const kids = childrenOf(fields, f.path);
    s = { type: 'array', items: kids.length ? objectSchema(kids, fields) : t.of ? jsonType({ ...f, type: t.of }, []) : {} };
  }
  return t.nullable ? { anyOf: [s, { type: 'null' }] } : s;
}

function objectSchema(flds, fields) {
  const properties = {};
  for (const f of flds) properties[f.key.int !== undefined ? String(f.key.int) : f.key.text] = jsonType(f, fields);
  const required = flds.filter((f) => !f.type.optional).map((f) => (f.key.int !== undefined ? String(f.key.int) : f.key.text));
  return { type: 'object', properties, required, additionalProperties: false };
}

export function jsonSchemaFor(slug, fields, source) {
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: `schemas/${slug}.v1.schema.json`,
    title: `${slug} (JSON projection)`,
    description: `Generated from the ${source} field table; projection: integer map key → decimal text key, bstr → unpadded base64url text (MIP-SEAL-24). The CDDL is normative for the CBOR object.`,
    ...objectSchema(fields.filter((f) => !f.path.includes('.')), fields),
  };
}

// The verifier's payload schema (src/verifier/schema21.js): the 2.1 field rows of the 10 CWT-claims COSE objects in machine form.
export const VERIFIER_OBJECTS = ['permit', 'receipt', 'countersignature', 'mandate', 'policy', 'revocation-snapshot', 'key-register', 'key-status-snapshot', 'server-statement', 'mandate-history', 'key-change'];

function withoutEnum(t) {
  return Object.fromEntries(Object.entries(t).filter(([k]) => k !== 'enum').map(([k, v]) => [k, k === 'of' && v ? withoutEnum(v) : v]));
}

function schemaModule(tables) {
  const lines = [
    '// GENERATED FILE (src/fixtures/schemas.js): the 2.1 field tables for the verifier payload check, one closed table per spec',
    `// version (MIP 1.2as U-196): ${SPEC_VERSIONS.map((v) => `${v} from the ${sourceOf(v)} field table (${TABLE_SOURCES[v]})`).join('; ')}.`,
    '// 2.1 is normative (MIP-SEAL-24); test/schema-mirror.test.js measures each table against its MIP file.',
    'export const SCHEMA21_BY_VERSION = Object.freeze({',
  ];
  for (const v of SPEC_VERSIONS) {
    lines.push(`  '${v}': Object.freeze({`);
    // schema-4: an object without a row in a version (the key change before 1.2at) is not in that version's table
    for (const slug of VERIFIER_OBJECTS.filter((s) => Object.hasOwn(tables[v], s))) {
      const { typ, fields } = tables[v][slug];
      lines.push(`    '${slug}': { typ: '${typ}', fields: [`);
      // the verifier checks closed enums in its own rules (MIP-OBJ-34, MIP-OBJ-41): the payload schema does not carry the enum
      for (const f of fields) lines.push(`      ${JSON.stringify({ path: f.path, key: f.key, type: withoutEnum(f.type) })},`);
      lines.push('    ] },');
    }
    lines.push('  }),');
  }
  lines.push('});', `/** The table of an object without a spec version (${LEGACY_SPEC_VERSION}); the typ of every object is the same in every version. */`,
    `export const SCHEMA21 = SCHEMA21_BY_VERSION['${LEGACY_SPEC_VERSION}'];`,
    '/** schema-4 (1.2at U-200): every object of any version (the key change has a row only since 1.2at), by slug: its typ and newest rows. */',
    'export const SCHEMA21_ANY = Object.freeze(Object.assign({}, ...Object.values(SCHEMA21_BY_VERSION)));', '');
  return lines.join('\n');
}

export function generateSchemas() {
  const tables = Object.fromEntries(SPEC_VERSIONS.map((v) => [v, readTable21(TABLE_SOURCES[v])]));
  const t21 = tables[LATEST_SPEC_VERSION];
  const files = { 'src/verifier/schema21.js': schemaModule(tables) };
  for (const slug of [...SCHEMA_OBJECTS, ...NEXT_SCHEMA_OBJECTS, ...TABLE41_SCHEMA_OBJECTS]) {
    const { fields } = t21[slug];
    files[`schemas/${slug}.v1.cddl`] = cddlFor(slug, fields, SOURCE);
    files[`schemas/${slug}.v1.schema.json`] = JSON.stringify(jsonSchemaFor(slug, fields, SOURCE), null, 2) + '\n';
  }
  files['schemas/assertion-record.v1.cddl'] = cddlFor('assertion-record', DEF20, 'MIP 1.2ao DEF-20');
  files['schemas/assertion-record.v1.schema.json'] = JSON.stringify(jsonSchemaFor('assertion-record', DEF20, 'MIP 1.2ao DEF-20'), null, 2) + '\n';
  return { ...files, ...specialSchemaFiles() };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  mkdirSync(new URL('schemas/', ROOT), { recursive: true });
  mkdirSync(new URL('src/verifier/', ROOT), { recursive: true });
  const files = generateSchemas();
  for (const [p, c] of Object.entries(files)) writeFileSync(new URL(p, ROOT), c);
  console.log(`${Object.keys(files).length} schema files written`);
}
