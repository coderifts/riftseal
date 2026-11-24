// The MIP object envelope (MIP-WIRE-15/16/17) and payload: a preliminary read of the protected header for the kid,
// then the full P1-1 COSE layer check with the selected key, deterministic CBOR decoding of the payload,
// and the schema per the 2.1 (or provisional) field row. schema-1 (MIP 1.2as U-196): the spec version of the protected header
// selects the closed table; an object without it uses the 1.2ar table; an unknown version is E_SPEC_VERSION_UNSUPPORTED, never a
// schema error (the verdict UNKNOWN_PROFILE_VERSION, MIP-VER-21).
import { decode, CborError } from '../cbor.js';
import { generateKeyPairSync } from 'node:crypto';
import { verify, CoseError, protectedSpecVersion } from '../cose.js';
import { checkFields, SchemaError, SCHEMA_OF } from './schema.js';
import { SCHEMA21_BY_VERSION } from './schema21.js';
import { E_SPEC_VERSION_UNSUPPORTED, LEGACY_SPEC_VERSION, unsupportedMessage } from '../spec-version.js';

export class EnvelopeError extends Error {
  constructor(code, message, { signature = false, unsupported = false } = {}) {
    super(message);
    this.name = 'EnvelopeError';
    this.code = code;
    this.signature = signature; // true: the signature is invalid (verdict branch), false: structural error
    this.unsupported = unsupported; // true: the spec version is unknown (UNKNOWN_PROFILE_VERSION, not MALFORMED)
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
  let specVersion;
  try { specVersion = protectedSpecVersion(ph); } catch (e) {
    if (e instanceof CoseError) throw new EnvelopeError(e.code, e.message);
    throw e;
  }
  return { kid: ph.get(4), typ: ph.get(16), alg: ph.get(1), unprotected: msg[1], signatureField: msg[3], specVersion };
}

/** The closed field rows of `slug` for the object's spec version (null: the 1.2ar table); unknown: E_SPEC_VERSION_UNSUPPORTED. */
export function fieldsFor(slug, specVersion) {
  const v = specVersion ?? LEGACY_SPEC_VERSION;
  if (!Object.hasOwn(SCHEMA21_BY_VERSION, v)) throw new EnvelopeError(E_SPEC_VERSION_UNSUPPORTED, unsupportedMessage(`the ${slug} protected header`, specVersion), { unsupported: true });
  // schema-4 (1.2at U-200): an object whose row is not in that version's table (the key change before 1.2at) is a schema error
  if (!Object.hasOwn(SCHEMA21_BY_VERSION[v], slug)) throw new EnvelopeError('E_SCHEMA', `the 2.1 table of version ${v} has no ${slug} row (the ${slug} object carries spec version 1.2at or later)`);
  return SCHEMA21_BY_VERSION[v][slug].fields;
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
  const fields = fieldsFor(slug, v.specVersion);
  let payload;
  try { payload = decode(v.payload); } catch (e) {
    if (e instanceof CborError) throw new EnvelopeError(e.code, `payload: ${e.message}`);
    throw e;
  }
  try { checkFields(slug, payload, fields); } catch (e) {
    if (e instanceof SchemaError) throw new EnvelopeError('E_SCHEMA', e.message);
    throw e;
  }
  return { payload, payloadBytes: v.payload, alg: v.alg, kid: v.kid, unprotected: v.unprotected, specVersion: v.specVersion };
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
  const { alg, specVersion } = peek(bytes);
  const key = THROWAWAY[alg] ?? THROWAWAY[-19];
  try {
    return open(bytes, slug, key);
  } catch (e) {
    if (!(e instanceof EnvelopeError) || (e.code !== 'E_KID' && e.code !== 'E_SIGNATURE')) throw e;
  }
  // the version's table after the envelope's structural checks (the same order as open(): envelope, then the table)
  const fields = fieldsFor(slug, specVersion);
  const payloadBytes = decode(bytes)[2];
  let payload;
  try { payload = decode(payloadBytes); } catch (e) {
    if (e instanceof CborError) throw new EnvelopeError(e.code, `payload: ${e.message}`);
    throw e;
  }
  try { checkFields(slug, payload, fields); } catch (e) {
    if (e instanceof SchemaError) throw new EnvelopeError('E_SCHEMA', e.message);
    throw e;
  }
  return { payload, payloadBytes };
}
