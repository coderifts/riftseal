// A schemas/*.v1.schema.json által használt JSON Schema 2020-12 részhalmaz minimális érvényesítője (type, enum, const,
// properties, required, additionalProperties, items, minItems, anyOf, minLength, maxLength). Csak teszt (MIP-CONF-185): a séma
// enumon kívüli értéket elutasít. A hibák listája üres, ha az érték érvényes.
const TYPES = {
  string: (v) => typeof v === 'string',
  integer: (v) => Number.isInteger(v),
  boolean: (v) => typeof v === 'boolean',
  null: (v) => v === null,
  array: (v) => Array.isArray(v),
  object: (v) => v !== null && typeof v === 'object' && !Array.isArray(v),
};

/** @returns string[] a hibák útvonallal */
export function validate(schema, v, path = '$') {
  if (schema.anyOf) return schema.anyOf.some((s) => validate(s, v, path).length === 0) ? [] : [`${path}: egyik anyOf-ág sem illeszkedik`];
  if (schema.const !== undefined && v !== schema.const) return [`${path}: nem ${schema.const}`];
  if (schema.type && !TYPES[schema.type](v)) return [`${path}: nem ${schema.type}`];
  const out = [];
  if (schema.enum && !schema.enum.includes(v)) out.push(`${path}: az enumon kívül (${JSON.stringify(v)})`);
  if (schema.minimum !== undefined && v < schema.minimum) out.push(`${path}: < ${schema.minimum}`);
  if (schema.minLength !== undefined && v.length < schema.minLength) out.push(`${path}: rövid`);
  if (schema.maxLength !== undefined && v.length > schema.maxLength) out.push(`${path}: hosszú`);
  if (schema.type === 'array') {
    if (schema.minItems !== undefined && v.length < schema.minItems) out.push(`${path}: kevés elem`);
    if (schema.items) v.forEach((x, i) => out.push(...validate(schema.items, x, `${path}[${i}]`)));
  }
  if (schema.type === 'object') {
    for (const k of schema.required ?? []) if (!(k in v)) out.push(`${path}.${k}: hiányzik`);
    for (const [k, x] of Object.entries(v)) {
      if (schema.properties?.[k]) out.push(...validate(schema.properties[k], x, `${path}.${k}`));
      else if (schema.additionalProperties === false) out.push(`${path}.${k}: nem engedett kulcs`);
      else if (typeof schema.additionalProperties === 'object') out.push(...validate(schema.additionalProperties, x, `${path}.${k}`));
    }
  }
  return out;
}
