// The broker transform (2.1; broker configuration, not a signed MIP object, MIP-WIRE-2, MIP-WIRE-4, MIP-WIRE-11): the Permit
// `broker_transform` {transform_id, transform_version} pair points to it; the broker fills only the declared secret and time fields.
export class TransformError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'TransformError'; this.code = code; }
}

export const TRANSFORM_FIELDS = Object.freeze(['transform_id', 'transform_version', 'secret_query_fields', 'secret_header_fields', 'time_query_fields', 'time_header_fields', 'hosts']);
const LISTS = TRANSFORM_FIELDS.slice(2);

/** The 2.1 field set: exactly these keys, tstr identifiers and tstr arrays; header names are lowercase. */
export function checkTransform(t) {
  if (!(t instanceof Map)) throw new TransformError('E_TRANSFORM_SHAPE', 'the broker transform is a map');
  for (const k of t.keys()) if (!TRANSFORM_FIELDS.includes(k)) throw new TransformError('E_TRANSFORM_SHAPE', `unknown field: ${String(k)}`);
  for (const k of ['transform_id', 'transform_version']) if (typeof t.get(k) !== 'string' || !t.get(k)) throw new TransformError('E_TRANSFORM_SHAPE', `${k} is a non-empty tstr`);
  for (const k of LISTS) {
    const v = t.get(k);
    if (!Array.isArray(v) || !v.every((x) => typeof x === 'string' && x.length > 0)) throw new TransformError('E_TRANSFORM_SHAPE', `${k} is a tstr array`);
  }
  for (const k of ['secret_header_fields', 'time_header_fields']) {
    if (t.get(k).some((h) => h !== h.toLowerCase())) throw new TransformError('E_TRANSFORM_SHAPE', `the header names of ${k} are lowercase`);
  }
  return t;
}

/** The broker's transform set, keyed by (transform_id, transform_version). */
export class TransformRegistry {
  constructor(list) {
    this.byRef = new Map(list.map((t) => { checkTransform(t); return [`${t.get('transform_id')}@${t.get('transform_version')}`, t]; }));
  }

  /** @param ref the Permit `broker_transform` map; @param host the request host (must be on the transform `hosts` list) */
  resolve(ref, host) {
    const t = ref instanceof Map ? this.byRef.get(`${ref.get('transform_id')}@${ref.get('transform_version')}`) : undefined;
    if (!t) throw new TransformError('E_TRANSFORM_UNKNOWN', 'the Permit broker_transform points to an unknown transform');
    if (!t.get('hosts').includes(String(host).toLowerCase())) throw new TransformError('E_TRANSFORM_HOST', `the transform does not apply to host ${host}`);
    return t;
  }
}
