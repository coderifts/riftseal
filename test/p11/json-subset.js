// A minimal validator for the JSON Schema 2020-12 subset used by schemas/*.v1.schema.json (type, enum, const,
// properties, required, additionalProperties, items, minItems, anyOf, minLength, maxLength). Test only (MIP-CONF-185): the schema
// rejects a value outside the enum. The error list is empty when the value is valid.
const TYPES = {
  string: (v) => typeof v === 'string',
  integer: (v) => Number.isInteger(v),
  boolean: (v) => typeof v === 'boolean',
  null: (v) => v === null,
  array: (v) => Array.isArray(v),
  object: (v) => v !== null && typeof v === 'object' && !Array.isArray(v),
};

/** @returns string[] the errors with path */
export function validate(schema, v, path = '$') {
  if (schema.anyOf) return schema.anyOf.some((s) => validate(s, v, path).length === 0) ? [] : [`${path}: no anyOf branch matches`];
  if (schema.const !== undefined && v !== schema.const) return [`${path}: not ${schema.const}`];
  if (schema.type && !TYPES[schema.type](v)) return [`${path}: not ${schema.type}`];
  const out = [];
  if (schema.enum && !schema.enum.includes(v)) out.push(`${path}: outside the enum (${JSON.stringify(v)})`);
  if (schema.minimum !== undefined && v < schema.minimum) out.push(`${path}: < ${schema.minimum}`);
  if (schema.minLength !== undefined && v.length < schema.minLength) out.push(`${path}: too short`);
  if (schema.maxLength !== undefined && v.length > schema.maxLength) out.push(`${path}: too long`);
  if (schema.type === 'array') {
    if (schema.minItems !== undefined && v.length < schema.minItems) out.push(`${path}: too few items`);
    if (schema.items) v.forEach((x, i) => out.push(...validate(schema.items, x, `${path}[${i}]`)));
  }
  if (schema.type === 'object') {
    for (const k of schema.required ?? []) if (!(k in v)) out.push(`${path}.${k}: missing`);
    for (const [k, x] of Object.entries(v)) {
      if (schema.properties?.[k]) out.push(...validate(schema.properties[k], x, `${path}.${k}`));
      else if (schema.additionalProperties === false) out.push(`${path}.${k}: key not allowed`);
      else if (typeof schema.additionalProperties === 'object') out.push(...validate(schema.additionalProperties, x, `${path}.${k}`));
    }
  }
  return out;
}
