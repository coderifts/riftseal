// A broker-transzformáció (2.1; a broker konfigurációja, nem aláírt MIP-objektum, MIP-WIRE-2, MIP-WIRE-4, MIP-WIRE-11): a Permit
// `broker_transform` {transform_id, transform_version} párja erre mutat; a broker kizárólag a deklarált titok- és időmezőket tölti ki.
export class TransformError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'TransformError'; this.code = code; }
}

export const TRANSFORM_FIELDS = Object.freeze(['transform_id', 'transform_version', 'secret_query_fields', 'secret_header_fields', 'time_query_fields', 'time_header_fields', 'hosts']);
const LISTS = TRANSFORM_FIELDS.slice(2);

/** A 2.1 mezőkészlet: pontosan ezek a kulcsok, tstr-azonosítók és tstr-tömbök; a fejlécnevek kisbetűsek. */
export function checkTransform(t) {
  if (!(t instanceof Map)) throw new TransformError('E_TRANSFORM_SHAPE', 'a broker-transzformáció map');
  for (const k of t.keys()) if (!TRANSFORM_FIELDS.includes(k)) throw new TransformError('E_TRANSFORM_SHAPE', `ismeretlen mező: ${String(k)}`);
  for (const k of ['transform_id', 'transform_version']) if (typeof t.get(k) !== 'string' || !t.get(k)) throw new TransformError('E_TRANSFORM_SHAPE', `a ${k} nem üres tstr`);
  for (const k of LISTS) {
    const v = t.get(k);
    if (!Array.isArray(v) || !v.every((x) => typeof x === 'string' && x.length > 0)) throw new TransformError('E_TRANSFORM_SHAPE', `a ${k} tstr-tömb`);
  }
  for (const k of ['secret_header_fields', 'time_header_fields']) {
    if (t.get(k).some((h) => h !== h.toLowerCase())) throw new TransformError('E_TRANSFORM_SHAPE', `a ${k} fejlécnevei kisbetűsek`);
  }
  return t;
}

/** A broker transzformáció-készlete (transform_id, transform_version) szerint. */
export class TransformRegistry {
  constructor(list) {
    this.byRef = new Map(list.map((t) => { checkTransform(t); return [`${t.get('transform_id')}@${t.get('transform_version')}`, t]; }));
  }

  /** @param ref a Permit `broker_transform` mapje; @param host a kérés hosztja (a transzformáció `hosts` listáján kell állnia) */
  resolve(ref, host) {
    const t = ref instanceof Map ? this.byRef.get(`${ref.get('transform_id')}@${ref.get('transform_version')}`) : undefined;
    if (!t) throw new TransformError('E_TRANSFORM_UNKNOWN', 'a Permit broker_transform-ja nem ismert transzformációra mutat');
    if (!t.get('hosts').includes(String(host).toLowerCase())) throw new TransformError('E_TRANSFORM_HOST', `a transzformáció nem áll a(z) ${host} hosztra`);
    return t;
  }
}
