// A bundle objektumainak megnyitása: aláíró kiválasztása a kid szerint a megadott kulcskészletből, boríték,
// payload, séma; a hibák indokként (reason) gyűlnek. Az 5.1 `inputs` listája minden bemeneti COSE-objektumot
// rögzít {typ, digest} alakban (typ a bemenet helyének typ-ja, digest a 2.2 `input`-digest).
import { digest } from '../digest.js';
import { peek, open, openStructure, EnvelopeError } from './envelope.js';
import { SCHEMA_OF } from './schema.js';
import { findByKid } from './keys.js';

export function createState(asOf) {
  return { asOf, reasons: [], inputs: [] };
}

export function reason(st, object, code, message = '') {
  st.reasons.push({ object, code, message });
}

export function recordInput(st, slug, bytes) {
  st.inputs.push({ typ: SCHEMA_OF[slug].typ, digest: Buffer.from(digest('input', bytes)).toString('hex') });
}

/**
 * Aláírt objektum megnyitása. Eredmény: { ok, payload?, payloadBytes?, kid?, entry?, unprotected?, signatureField?,
 * sigValid, unknownSigner, structural }. `structural`: a boríték vagy a séma hibás (a payload nem használható).
 */
export function openSigned(st, slug, bytes, candidates, { object = slug, unknownCode = 'E_SIGNER_UNKNOWN' } = {}) {
  recordInput(st, slug, bytes);
  let head;
  try { head = peek(bytes); } catch (e) {
    if (!(e instanceof EnvelopeError)) throw e;
    reason(st, object, e.code, e.message);
    return { ok: false, structural: true, sigValid: false, unknownSigner: false };
  }
  const entry = findByKid(candidates, head.kid);
  const base = { kid: head.kid, entry, signatureField: head.signatureField };
  if (!entry) {
    reason(st, object, unknownCode, 'az aláíró kid-je nincs a pinelt / regisztrált kulcsok között');
    try {
      const s = openStructure(bytes, slug);
      return { ...base, ok: false, structural: false, sigValid: false, unknownSigner: true, payload: s.payload, payloadBytes: s.payloadBytes, unprotected: head.unprotected };
    } catch (e) {
      if (!(e instanceof EnvelopeError)) throw e;
      reason(st, object, e.code, e.message);
      return { ...base, ok: false, structural: true, sigValid: false, unknownSigner: true };
    }
  }
  try {
    const o = open(bytes, slug, entry.key);
    return { ...base, ok: true, structural: false, sigValid: true, unknownSigner: false, ...o };
  } catch (e) {
    if (!(e instanceof EnvelopeError)) throw e;
    reason(st, object, e.code, e.message);
    if (!e.signature) return { ...base, ok: false, structural: true, sigValid: false, unknownSigner: false };
    const s = openStructure(bytes, slug);
    return { ...base, ok: false, structural: false, sigValid: false, unknownSigner: false, payload: s.payload, payloadBytes: s.payloadBytes, unprotected: head.unprotected };
  }
}
