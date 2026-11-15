// The MIP object envelope (MIP-WIRE-15/16/17) and payload: a preliminary read of the protected header for the kid,
// then the full P1-1 COSE layer check with the selected key, deterministic CBOR decoding of the payload,
// and the schema per the 2.1 (or provisional) field row.
import { decode, CborError } from '../cbor.js';
import { generateKeyPairSync } from 'node:crypto';
import { verify, CoseError } from '../cose.js';
import { checkFields, SchemaError, SCHEMA_OF } from './schema.js';

export class EnvelopeError extends Error {
  constructor(code, message, { signature = false } = {}) {
    super(message);
    this.name = 'EnvelopeError';
    this.code = code;
    this.signature = signature; // true: the signature is invalid (verdict branch), false: structural error
  }
}

/** The kid and typ of the protected header, read up front (without signature verification) to select the key. */
export function peek(bytes) {
  let msg;
  try { msg = decode(bytes); } catch (e) {
    if (e instanceof CborError) throw new EnvelopeError('E_CBOR', e.message);
    throw e;
  }
  if (!Array.isArray(msg) || msg.length !== 4 || !(msg[0] instanceof Uint8Array)) throw new EnvelopeError('E_STRUCTURE', 'not a COSE_Sign1');
  let ph;
  try { ph = decode(msg[0]); } catch (e) {
    if (e instanceof CborError) throw new EnvelopeError('E_CBOR', `protected: ${e.message}`);
    throw e;
  }
  if (!(ph instanceof Map)) throw new EnvelopeError('E_STRUCTURE', 'the protected header must be a map');
  return { kid: ph.get(4), typ: ph.get(16), alg: ph.get(1), unprotected: msg[1], signatureField: msg[3] };
}

/**
 * Full check: envelope with `key` and the expected typ, payload decoding, schema.
 * @returns {{ payload: Map, payloadBytes: Uint8Array, alg: number, kid: Uint8Array, unprotected: Map }}
 */
export function open(bytes, slug, key) {
  let v;
  try {
    v = verify(bytes, key, { expectedTyp: SCHEMA_OF[slug].typ });
  } catch (e) {
    if (e instanceof CoseError) throw new EnvelopeError(e.code, e.message, { signature: e.code === 'E_SIGNATURE' });
    throw e;
  }
  let payload;
  try { payload = decode(v.payload); } catch (e) {
    if (e instanceof CborError) throw new EnvelopeError(e.code, `payload: ${e.message}`);
    throw e;
  }
  try { checkFields(slug, payload, SCHEMA_OF[slug].fields); } catch (e) {
    if (e instanceof SchemaError) throw new EnvelopeError('E_SCHEMA', e.message);
    throw e;
  }
  return { payload, payloadBytes: v.payload, alg: v.alg, kid: v.kid, unprotected: v.unprotected };
}

// Throwaway keys for the keyless structural check: the P1-1 verify checks every structural condition
// before the kid–key match, so E_KID here means "structure OK, key unknown".
const THROWAWAY = {
  [-19]: generateKeyPairSync('ed25519').publicKey,
  [-9]: generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey,
};

/**
 * Structural check without signature verification (for an unknown signing key): envelope, typ, payload, schema.
 * @returns {{ payload: Map, payloadBytes: Uint8Array }}
 */
export function openStructure(bytes, slug) {
  const { alg } = peek(bytes);
  const key = THROWAWAY[alg] ?? THROWAWAY[-19];
  try {
    return open(bytes, slug, key);
  } catch (e) {
    if (!(e instanceof EnvelopeError) || (e.code !== 'E_KID' && e.code !== 'E_SIGNATURE')) throw e;
  }
  const payloadBytes = decode(bytes)[2];
  let payload;
  try { payload = decode(payloadBytes); } catch (e) {
    if (e instanceof CborError) throw new EnvelopeError(e.code, `payload: ${e.message}`);
    throw e;
  }
  try { checkFields(slug, payload, SCHEMA_OF[slug].fields); } catch (e) {
    if (e instanceof SchemaError) throw new EnvelopeError('E_SCHEMA', e.message);
    throw e;
  }
  return { payload, payloadBytes };
}
