// Opens the bundle objects: selects the signer by kid from the given key set, then envelope, payload, schema;
// errors are collected as reasons. The 5.1 `inputs` list records every input COSE object as {typ, digest}
// (typ is the typ of the input slot, digest is the 2.2 `input` digest in base64url).
import { digest } from '../digest.js';
import { peek, open, openStructure, EnvelopeError } from './envelope.js';
import { SCHEMA_OF } from './schema.js';
import { findByKid } from './keys.js';

export function createState(asOf) {
  // `unsupportedSpec`: an input carries a spec version this verifier does not know (U-196): the bundle is UNKNOWN_PROFILE_VERSION
  return { asOf, reasons: [], inputs: [], unsupportedSpec: false };
}

/** An envelope error as a reason; an unknown spec version also marks the state (U-196). */
function envelopeReason(st, object, e) {
  reason(st, object, e.code, e.message);
  if (e.unsupported) st.unsupportedSpec = true;
}

export function reason(st, object, code, message = '') {
  st.reasons.push({ object, code, message });
}

/** Adds an input object to the 5.1 `inputs`: typ and the 2.2 `input` digest (base64url in the JSON projection, 4.1). */
export function recordInputTyp(st, typ, bytes) {
  const d = digest('input', bytes);
  st.inputs.push({ typ, digest: Buffer.from(d).toString('base64url'), raw: d });
}

export function recordInput(st, slug, bytes) {
  recordInputTyp(st, SCHEMA_OF[slug].typ, bytes);
}

/**
 * Opens a signed object. Result: { ok, payload?, payloadBytes?, kid?, entry?, unprotected?, signatureField?,
 * sigValid, unknownSigner, structural }. `structural`: the envelope or the schema is invalid (the payload is unusable).
 */
export function openSigned(st, slug, bytes, candidates, { object = slug, unknownCode = 'E_SIGNER_UNKNOWN' } = {}) {
  recordInput(st, slug, bytes);
  let head;
  try { head = peek(bytes); } catch (e) {
    if (!(e instanceof EnvelopeError)) throw e;
    envelopeReason(st, object, e);
    return { ok: false, structural: true, sigValid: false, unknownSigner: false };
  }
  const entry = findByKid(candidates, head.kid);
  const base = { kid: head.kid, entry, signatureField: head.signatureField, specVersion: head.specVersion }; // semakor-a-3b: the object's table version
  if (!entry) {
    reason(st, object, unknownCode, 'the signer kid is not among the pinned / registered keys');
    try {
      const s = openStructure(bytes, slug);
      return { ...base, ok: false, structural: false, sigValid: false, unknownSigner: true, payload: s.payload, payloadBytes: s.payloadBytes, unprotected: head.unprotected };
    } catch (e) {
      if (!(e instanceof EnvelopeError)) throw e;
      envelopeReason(st, object, e);
      return { ...base, ok: false, structural: true, sigValid: false, unknownSigner: true };
    }
  }
  try {
    const o = open(bytes, slug, entry.key);
    return { ...base, ok: true, structural: false, sigValid: true, unknownSigner: false, ...o };
  } catch (e) {
    if (!(e instanceof EnvelopeError)) throw e;
    envelopeReason(st, object, e);
    if (!e.signature) return { ...base, ok: false, structural: true, sigValid: false, unknownSigner: false };
    // an object with a bad signature may also have a schema-invalid payload: then it is a structural error (P1b: caught by Python parity)
    let s;
    try { s = openStructure(bytes, slug); } catch (e2) {
      if (!(e2 instanceof EnvelopeError)) throw e2;
      envelopeReason(st, object, e2);
      return { ...base, ok: false, structural: true, sigValid: false, unknownSigner: false };
    }
    return { ...base, ok: false, structural: false, sigValid: false, unknownSigner: false, payload: s.payload, payloadBytes: s.payloadBytes, unprotected: head.unprotected };
  }
}
