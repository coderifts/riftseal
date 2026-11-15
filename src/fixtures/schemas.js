// A sémafájlok előállítása a MIP 2.1 mezőtáblájából (MIP-SEAL-24, 4.1): schemas/<objektum>.v1.cddl (normatív a
// CBOR-objektumra) és schemas/<objektum>.v1.schema.json (a JSON-vetítés: egész kulcs → decimális szöveg-kulcs,
// bstr → base64url szöveg kitöltés nélkül, minden más azonos). `node src/fixtures/schemas.js` kiírja őket.
import { writeFileSync, mkdirSync } from 'node:fs';
import { readTable21 } from './mip21.js';
import { MIP_AQ_FILE } from './mip-pin.js';
import { specialSchemaFiles } from './schemas-special.js';

const ROOT = new URL('../../', import.meta.url);
export const SCHEMA_OBJECTS = ['permit', 'receipt', 'countersignature', 'mandate', 'policy', 'revocation-snapshot', 'key-register', 'key-status-snapshot', 'server-statement', 'mandate-history', 'effect-package', 'action-binding', 'broker-transform'];
export const NEXT_SCHEMA_OBJECTS = ['seal-request', 'hook-config', 'adapter-passport'];
// MIP 1.2aq: minden séma az 1.2aq 2.1 mezőtáblájából (a zárt enumok enumként, az opcionális mezők a `required`-en kívül, U-163)
const SOURCE = 'MIP 1.2aq 2.1';
const ANY_MAP = '{ * (tstr / int) => any }';
const BIG = '18446744073709551615';

// A DEF-20 assertion-rekordja (nincs a 2.1-ben): ugyanabban a mezősor-alakban.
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
  const lines = [`; ${slug}.v1.cddl — a ${source} mezőtáblájából generálva (src/fixtures/schemas.js); a 2.1 dönt (MIP-SEAL-24).`, ''];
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
    // P11 (MIP-CONF-192): a map értéktípusa a 2.1 szerint (korábban minden értékes map uint-ra vetült: base_versions tstr → tstr)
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
    title: `${slug} (JSON-vetítés)`,
    description: `A ${source} mezőtáblájából generálva; vetítés: egész map-kulcs → decimális szöveg-kulcs, bstr → base64url szöveg kitöltés nélkül (MIP-SEAL-24). A CBOR-objektumra a CDDL a normatív.`,
    ...objectSchema(fields.filter((f) => !f.path.includes('.')), fields),
  };
}

// A verifier payload-sémája (src/verifier/schema21.js): a 10 CWT-claims COSE-objektum 2.1 mezősorai gépi alakban.
export const VERIFIER_OBJECTS = ['permit', 'receipt', 'countersignature', 'mandate', 'policy', 'revocation-snapshot', 'key-register', 'key-status-snapshot', 'server-statement', 'mandate-history'];

function withoutEnum(t) {
  return Object.fromEntries(Object.entries(t).filter(([k]) => k !== 'enum').map(([k, v]) => [k, k === 'of' && v ? withoutEnum(v) : v]));
}

function schemaModule(t21) {
  const lines = [
    '// GENERÁLT FÁJL (src/fixtures/schemas.js): a MIP 1.2aq 2.1 mezőtáblája a verifier payload-ellenőrzéséhez.',
    '// A 2.1 dönt (MIP-SEAL-24); a test/schema-mirror.test.js a MIP-fájlhoz méri.',
    'export const SCHEMA21 = Object.freeze({',
  ];
  for (const slug of VERIFIER_OBJECTS) {
    const { typ, fields } = t21[slug];
    lines.push(`  '${slug}': { typ: '${typ}', fields: [`);
    // a verifier a zárt enumokat a saját szabályaiban méri (MIP-OBJ-34, MIP-OBJ-41): a payload-séma az enumot nem hordozza
    for (const f of fields) lines.push(`    ${JSON.stringify({ path: f.path, key: f.key, type: withoutEnum(f.type) })},`);
    lines.push('  ] },');
  }
  lines.push('});', '');
  return lines.join('\n');
}

export function generateSchemas() {
  const t21 = readTable21(MIP_AQ_FILE);
  const files = { 'src/verifier/schema21.js': schemaModule(t21) };
  for (const slug of [...SCHEMA_OBJECTS, ...NEXT_SCHEMA_OBJECTS]) {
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
  console.log(`${Object.keys(files).length} sémafájl írva`);
}
