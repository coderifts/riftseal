// Payload-séma a 2.1 tábla szerint (MIP-WIRE-15): a mezőlista és a kulcstípus kötött, hiányzó vagy többlet mező,
// szöveg-kulcsos szabványos claim vagy egész kulcsos MIP-mező séma-hiba; a típus a 2.1 CBOR-típus oszlopa.
import { SCHEMA21 } from './schema21.js';

export class SchemaError extends Error {
  constructor(path, message) {
    super(`${path}: ${message}`);
    this.name = 'SchemaError';
    this.code = 'E_SCHEMA';
    this.path = path;
  }
}

const isUint = (v) => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) || (typeof v === 'bigint' && v >= 0n);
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
    throw new SchemaError(path, 'null nem engedett');
  }
  switch (t.base) {
    case 'tstr': if (typeof v !== 'string') throw new SchemaError(path, 'tstr kell'); return;
    case 'uint': if (!isUint(v)) throw new SchemaError(path, 'uint kell'); return;
    case 'bool': if (typeof v !== 'boolean') throw new SchemaError(path, 'bool kell'); return;
    case 'bstr':
      if (!(v instanceof Uint8Array)) throw new SchemaError(path, 'bstr kell');
      if (t.size !== undefined && v.length !== t.size) throw new SchemaError(path, `${t.size} bájt kell, ${v.length} jött`);
      if (t.min !== undefined && v.length < t.min) throw new SchemaError(path, `legalább ${t.min} bájt kell`);
      return;
    case 'map': {
      if (!(v instanceof Map)) throw new SchemaError(path, 'map kell');
      const kids = children(fields, fieldPath);
      if (kids.length) { checkMap(path, v, kids, fields); return; }
      if (t.values) {
        for (const [k, x] of v) {
          if (typeof k !== 'string') throw new SchemaError(path, 'tstr kulcs kell');
          checkType(`${path}.${k}`, { base: t.values }, x, [], '');
        }
      }
      return;
    }
    case 'array': {
      if (!Array.isArray(v)) throw new SchemaError(path, 'array kell');
      const kids = children(fields, fieldPath);
      v.forEach((x, i) => {
        if (kids.length) {
          if (!(x instanceof Map)) throw new SchemaError(`${path}[${i}]`, 'map kell');
          checkMap(`${path}[${i}]`, x, kids, fields);
        } else if (t.of) checkType(`${path}[${i}]`, t.of, x, [], '');
      });
      return;
    }
    default: throw new SchemaError(path, `ismeretlen típus: ${t.base}`);
  }
}

function checkMap(path, map, flds, fields) {
  const expected = new Map(flds.map((f) => [keyOf(f.key), f]));
  for (const k of map.keys()) {
    if (!expected.has(k)) throw new SchemaError(path, `a 2.1-ben nem szereplő mező vagy kulcstípus: ${String(k)}`);
  }
  for (const [k, f] of expected) {
    if (!map.has(k)) throw new SchemaError(path, `hiányzó mező: ${f.path} (${String(k)})`);
    checkType(`${path}.${f.path.split('.').pop().replace('[]', '')}`, f.type, map.get(k), fields, f.path);
  }
}

/** A payload (Map) ellenőrzése egy 2.1 objektum mezősoraival; hibánál SchemaError. */
export function checkFields(slug, payload, fields) {
  if (!(payload instanceof Map)) throw new SchemaError(slug, 'a payload CWT-claims map');
  checkMap(slug, payload, fields.filter((f) => !f.path.includes('.')), fields);
}

export function checkPayload(slug, payload) {
  const s = SCHEMA21[slug];
  if (!s) throw new Error(`nincs 2.1 séma: ${slug}`);
  checkFields(slug, payload, s.fields);
}

export const TYP = Object.freeze(Object.fromEntries(Object.entries(SCHEMA21).map(([slug, s]) => [slug, s.typ])));

/**
 * Ideiglenes objektumok, amelyeknek a MIP 1.2ai-ban nincs 2.1 sora (ütközés, a riportban): a DEF-21 mandátum-történet
 * lánceleme és a DEF-18 szerver-állítás. A mezősor a 2.1 alakját követi.
 */
export const PROVISIONAL = Object.freeze({
  'mandate-history': {
    typ: 'application/vnd.riftseal.mandate-history.v1+cwt',
    fields: [
      { path: 'iat', key: { int: 6 }, type: { base: 'uint' } },
      { path: 'mandate_version', key: { text: 'mandate_version' }, type: { base: 'uint' } },
      { path: 'mandate_digest', key: { text: 'mandate_digest' }, type: { base: 'bstr', size: 32 } },
      { path: 'valid_from', key: { text: 'valid_from' }, type: { base: 'uint' } },
      { path: 'previous_mandate_digest', key: { text: 'previous_mandate_digest' }, type: { base: 'bstr', size: 32, nullable: true } },
    ],
  },
  'server-statement': {
    typ: 'application/vnd.riftseal.server-statement.v1+cwt',
    fields: [
      { path: 'iss', key: { int: 1 }, type: { base: 'tstr' } },
      { path: 'iat', key: { int: 6 }, type: { base: 'uint' } },
      { path: 'package_digest', key: { text: 'package_digest' }, type: { base: 'bstr', size: 32 } },
      { path: 'binding_index', key: { text: 'binding_index' }, type: { base: 'uint' } },
      { path: 'transition_observed', key: { text: 'transition_observed' }, type: { base: 'bool' } },
    ],
  },
});

/** Minden ellenőrzött objektum mezősora és typ-ja: a 2.1 nyolc objektuma és a két ideiglenes. */
export const SCHEMA_OF = Object.freeze({ ...SCHEMA21, ...PROVISIONAL });
