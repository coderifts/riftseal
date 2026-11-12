// A MIP-objektum borítéka (MIP-WIRE-15/16/17) és payloadja: a protected fejléc előzetes olvasása a kid-hez,
// majd a P1-1 COSE-réteg teljes ellenőrzése a kiválasztott kulccsal, a payload determinisztikus CBOR-dekódolása
// és a 2.1 (vagy ideiglenes) mezősor szerinti séma.
import { decode, CborError } from '../cbor.js';
import { generateKeyPairSync } from 'node:crypto';
import { verify, CoseError } from '../cose.js';
import { checkFields, SchemaError, SCHEMA_OF } from './schema.js';

export class EnvelopeError extends Error {
  constructor(code, message, { signature = false } = {}) {
    super(message);
    this.name = 'EnvelopeError';
    this.code = code;
    this.signature = signature; // true: az aláírás érvénytelen (verdikt-ág), false: szerkezeti hiba
  }
}

/** A protected fejléc kid-je és typ-ja előzetesen (aláírás-ellenőrzés nélkül), a kulcs kiválasztásához. */
export function peek(bytes) {
  let msg;
  try { msg = decode(bytes); } catch (e) {
    if (e instanceof CborError) throw new EnvelopeError('E_CBOR', e.message);
    throw e;
  }
  if (!Array.isArray(msg) || msg.length !== 4 || !(msg[0] instanceof Uint8Array)) throw new EnvelopeError('E_STRUCTURE', 'nem COSE_Sign1');
  let ph;
  try { ph = decode(msg[0]); } catch (e) {
    if (e instanceof CborError) throw new EnvelopeError('E_CBOR', `protected: ${e.message}`);
    throw e;
  }
  if (!(ph instanceof Map)) throw new EnvelopeError('E_STRUCTURE', 'a protected fejléc map');
  return { kid: ph.get(4), typ: ph.get(16), alg: ph.get(1), unprotected: msg[1], signatureField: msg[3] };
}

/**
 * Teljes ellenőrzés: boríték a `key`-jel és a várt typ-pal, payload-dekódolás, séma.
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

// Eldobható kulcsok a kulcs nélküli szerkezeti ellenőrzéshez: a P1-1 verify az összes szerkezeti feltételt
// a kid–kulcs egyeztetés előtt méri, így az E_KID itt a „szerkezet rendben, kulcs ismeretlen” jele.
const THROWAWAY = {
  [-19]: generateKeyPairSync('ed25519').publicKey,
  [-9]: generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey,
};

/**
 * Szerkezeti ellenőrzés aláírás-ellenőrzés nélkül (ismeretlen aláírókulcsnál): boríték, typ, payload, séma.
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
