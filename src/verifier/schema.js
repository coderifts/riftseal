// Payload schema per the 2.1 table (MIP-WIRE-15): the field list and the key type are fixed; a missing or extra field,
// a text-keyed standard claim or an integer-keyed MIP field is a schema error; the type is the 2.1 CBOR type column.
import { SCHEMA21, SCHEMA21_ANY, SCHEMA21_BY_VERSION } from './schema21.js';

export class SchemaError extends Error {
  constructor(path, message) {
    super(`${path}: ${message}`);
    this.name = 'SchemaError';
    this.code = 'E_SCHEMA';
    this.path = path;
  }
}

// MIP 1.2ao 2.1: the absolute value of every uint and int field is at most 2^53 − 1; a larger one (BigInt in the decoder) is a schema error
const isUint = (v) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const keyOf = (k) => (k.int !== undefined ? k.int : k.text);

function children(fields, parent) {
  return fields.filter((f) => {
    for (const sep of ['.', '[].']) {
      const p = `${parent}${sep}`;
      if (f.path.startsWith(p) && !f.path.slice(p.length).includes('.')) return true;
    }
    return false;
  });
}

function checkType(path, t, v, fields, fieldPath) {
  if (v === null) {
    if (t.nullable) return;
    throw new SchemaError(path, 'null not allowed');
  }
  switch (t.base) {
    case 'tstr': if (typeof v !== 'string') throw new SchemaError(path, 'tstr expected'); return;
    case 'uint': if (!isUint(v)) throw new SchemaError(path, 'uint expected'); return;
    case 'bool': if (typeof v !== 'boolean') throw new SchemaError(path, 'bool expected'); return;
    case 'bstr':
      if (!(v instanceof Uint8Array)) throw new SchemaError(path, 'bstr expected');
      if (t.size !== undefined && v.length !== t.size) throw new SchemaError(path, `${t.size} bytes expected, got ${v.length}`);
      if (t.min !== undefined && v.length < t.min) throw new SchemaError(path, `at least ${t.min} bytes expected`);
      return;
    case 'map': {
      if (!(v instanceof Map)) throw new SchemaError(path, 'map expected');
      const kids = children(fields, fieldPath);
      if (kids.length) { checkMap(path, v, kids, fields); return; }
      if (t.values) {
        for (const [k, x] of v) {
          if (typeof k !== 'string') throw new SchemaError(path, 'tstr key expected');
          checkType(`${path}.${k}`, { base: t.values }, x, [], '');
        }
      }
      return;
    }
    case 'array': {
      if (!Array.isArray(v)) throw new SchemaError(path, 'array expected');
      const kids = children(fields, fieldPath);
      v.forEach((x, i) => {
        if (kids.length) {
          if (!(x instanceof Map)) throw new SchemaError(`${path}[${i}]`, 'map expected');
          checkMap(`${path}[${i}]`, x, kids, fields);
        } else if (t.of) checkType(`${path}[${i}]`, t.of, x, [], '');
      });
      return;
    }
    default: throw new SchemaError(path, `unknown type: ${t.base}`);
  }
}

function checkMap(path, map, flds, fields) {
  const expected = new Map(flds.map((f) => [keyOf(f.key), f]));
  for (const k of map.keys()) {
    if (!expected.has(k)) throw new SchemaError(path, `field or key type not in 2.1: ${String(k)}`);
  }
  for (const [k, f] of expected) {
    if (!map.has(k)) {
      if (f.type.optional) continue; // MIP 1.2aq: an optional field may be absent (marked optional in the 2.1 table)
      throw new SchemaError(path, `missing field: ${f.path} (${String(k)})`);
    }
    checkType(`${path}.${f.path.split('.').pop().replace('[]', '')}`, f.type, map.get(k), fields, f.path);
  }
}

/** Checks the payload (Map) against the field rows of a 2.1 object; throws SchemaError on failure. */
export function checkFields(slug, payload, fields) {
  if (!(payload instanceof Map)) throw new SchemaError(slug, 'the payload must be a CWT claims map');
  checkMap(slug, payload, fields.filter((f) => !f.path.includes('.')), fields);
}

/**
 * semakor-a-3b: the payload against the rows of its own table version (the protected header's spec version; null is the 1.2ar table),
 * for a producer that opens its own objects (an issuer Permit is written as 1.2av).
 */
export function checkPayloadAt(slug, payload, specVersion) {
  const v = SCHEMA21_BY_VERSION[specVersion ?? '1.2ar'];
  if (!v || !v[slug]) throw new SchemaError(slug, `no 2.1 table of version ${String(specVersion)}`);
  checkFields(slug, payload, v[slug].fields);
}

export function checkPayload(slug, payload) {
  const s = SCHEMA21[slug];
  if (!s) throw new Error(`no 2.1 schema: ${slug}`);
  checkFields(slug, payload, s.fields);
}

export const TYP = Object.freeze(Object.fromEntries(Object.entries(SCHEMA21_ANY).map(([slug, s]) => [slug, s.typ])));

/**
 * The typ (and the newest rows) of every checked object: the ten CWT claims objects of 2.1 (including the server statement and the
 * mandate history), and since 1.2at U-200 the key change; the rows a payload is checked with come from its own table version.
 */
export const SCHEMA_OF = SCHEMA21_ANY;
