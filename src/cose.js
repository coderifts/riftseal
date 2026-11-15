// Untagged COSE_Sign1 (MIP-WIRE-16, MIP-WIRE-17, MIP-OBJ-1): [protected bstr, unprotected map, payload bstr, signature bstr].
// protected = {1: alg, 4: kid, 16: typ}; unprotected only with the MIP-OBJ-28 anchor keys; embedded payload;
// external_aad empty bstr; Sig_structure ["Signature1", protected, external_aad, payload] (RFC 9052 §4.4).
// alg: -19 Ed25519, -9 ESP256 (P-256, SHA-256, signature r ‖ s, 64 bytes); every other alg is rejected.
import { sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { encode, decode, CborError } from './cbor.js';
import { thumbprint, coseKeyFromKeyObject } from './thumbprint.js';

export const ALG = { Ed25519: -19, ESP256: -9 };
export const ALLOWED_ALGS = Object.freeze([ALG.Ed25519, ALG.ESP256]);
// Algorithms rejected by name in MIP-OBJ-1 and MIP-CONF-328 (others are rejected too).
export const REJECTED_ALGS = Object.freeze([-7, -8, -35, -36, -257, -37, -51]);
export const HEADER = { alg: 1, kid: 4, typ: 16 };
// MIP-OBJ-28: the anchor keys of the unprotected header: 3161-ctt (270, RFC 9921) and vdp (396, RFC 9942).
export const ANCHOR_UNPROTECTED_KEYS = Object.freeze([270, 396]);
const KID_LENGTH = 32; // RFC 9679 SHA-256 thumbprint (MIP-WIRE-16)

export class CoseError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'CoseError';
    this.code = code;
  }
}

export function sigStructure(protectedBytes, payload, externalAad = new Uint8Array(0)) {
  return encode(['Signature1', protectedBytes, externalAad, payload]);
}

function checkAlg(alg) {
  if (!ALLOWED_ALGS.includes(alg)) {
    const named = REJECTED_ALGS.includes(alg) ? ' (rejected by MIP-OBJ-1)' : '';
    throw new CoseError('E_ALG', `alg not allowed: ${alg}${named}`);
  }
}

function checkKeyForAlg(alg, key) {
  const t = key.asymmetricKeyType;
  if (alg === ALG.Ed25519 && t !== 'ed25519') throw new CoseError('E_KEY', 'alg -19 requires an Ed25519 key');
  if (alg === ALG.ESP256 && !(t === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1')) {
    throw new CoseError('E_KEY', 'alg -9 requires a P-256 key');
  }
}

function rawSign(alg, tbs, privateKey) {
  if (alg === ALG.Ed25519) return new Uint8Array(cryptoSign(null, tbs, privateKey));
  return new Uint8Array(cryptoSign('sha256', tbs, { key: privateKey, dsaEncoding: 'ieee-p1363' }));
}

function rawVerify(alg, tbs, publicKey, sig) {
  if (alg === ALG.Ed25519) return sig.length === 64 && cryptoVerify(null, tbs, publicKey, sig);
  return sig.length === 64 && cryptoVerify('sha256', tbs, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sig);
}

function checkUnprotected(u) {
  if (!(u instanceof Map)) throw new CoseError('E_STRUCTURE', 'the unprotected header must be a map');
  for (const k of u.keys()) {
    if (!ANCHOR_UNPROTECTED_KEYS.includes(k)) throw new CoseError('E_UNPROTECTED', `foreign unprotected key: ${String(k)}`);
  }
}

/**
 * Builds a COSE_Sign1. The `kid` is the RFC 9679 thumbprint of the key (MIP-WIRE-16), computed from the private key.
 * @returns {Uint8Array} the deterministic CBOR bytes of the untagged COSE_Sign1
 */
export function sign({ alg, typ, payload, unprotected = new Map() }, privateKey) {
  checkAlg(alg);
  checkKeyForAlg(alg, privateKey);
  if (typeof typ !== 'string' || typ.length === 0) throw new CoseError('E_TYP', 'typ is required and must be a non-empty tstr');
  if (!(payload instanceof Uint8Array)) throw new CoseError('E_PAYLOAD', 'the payload must be an embedded bstr');
  checkUnprotected(unprotected);
  const kid = thumbprint(coseKeyFromKeyObject(privateKey));
  const protectedBytes = encode(new Map([[HEADER.alg, alg], [HEADER.kid, kid], [HEADER.typ, typ]]));
  const signature = rawSign(alg, sigStructure(protectedBytes, payload), privateKey);
  return encode([protectedBytes, unprotected, payload, signature]);
}

/**
 * Builds a COSE_Sign1 with an externally supplied signing function (for the deterministic fixture generator):
 * `signFn(toBeSigned)` returns the signature bytes. The caller supplies the `kid`; the protected header
 * is the {1: alg, 4: kid, 16: typ} map, the alg comes from the MIP-OBJ-1 list.
 */
export function signWith({ alg, kid, typ, payload, unprotected = new Map() }, signFn) {
  checkAlg(alg);
  if (typeof typ !== 'string' || typ.length === 0) throw new CoseError('E_TYP', 'typ is required and must be a non-empty tstr');
  if (!(payload instanceof Uint8Array)) throw new CoseError('E_PAYLOAD', 'the payload must be an embedded bstr');
  if (!(kid instanceof Uint8Array) || kid.length !== KID_LENGTH) throw new CoseError('E_KID', 'kid must be a 32-byte bstr');
  checkUnprotected(unprotected);
  const protectedBytes = encode(new Map([[HEADER.alg, alg], [HEADER.kid, kid], [HEADER.typ, typ]]));
  const signature = signFn(sigStructure(protectedBytes, payload));
  return encode([protectedBytes, unprotected, payload, signature]);
}

/**
 * Verifies a COSE_Sign1. Rejects: a tag (via the CBOR decoder), an array that does not have 4 elements, a detached payload,
 * a disallowed alg, a protected header entry outside 1/4/16 or a missing one, a foreign unprotected key,
 * a kid that differs from the key thumbprint, a typ that differs from the expected typ, and an invalid signature.
 */
export function verify(bytes, publicKey, { expectedTyp } = {}) {
  let msg;
  try { msg = decode(bytes); } catch (e) {
    if (e instanceof CborError) throw new CoseError('E_CBOR', e.message);
    throw e;
  }
  if (!Array.isArray(msg) || msg.length !== 4) throw new CoseError('E_STRUCTURE', 'COSE_Sign1 must be a four-element array');
  const [protectedBytes, unprotected, payload, signature] = msg;
  if (!(protectedBytes instanceof Uint8Array) || protectedBytes.length === 0) throw new CoseError('E_STRUCTURE', 'the protected header must be a non-empty bstr');
  if (payload === null) throw new CoseError('E_DETACHED', 'detached payload not allowed');
  if (!(payload instanceof Uint8Array)) throw new CoseError('E_PAYLOAD', 'the payload must be a bstr');
  if (!(signature instanceof Uint8Array)) throw new CoseError('E_STRUCTURE', 'the signature must be a bstr');
  checkUnprotected(unprotected);
  let ph;
  try { ph = decode(protectedBytes); } catch (e) { throw new CoseError('E_CBOR', `protected: ${e.message}`); }
  if (!(ph instanceof Map)) throw new CoseError('E_STRUCTURE', 'the protected header must be a map');
  for (const k of ph.keys()) {
    if (![HEADER.alg, HEADER.kid, HEADER.typ].includes(k)) throw new CoseError('E_PROTECTED', `protected key not allowed: ${String(k)}`);
  }
  const alg = ph.get(HEADER.alg);
  const kid = ph.get(HEADER.kid);
  const typ = ph.get(HEADER.typ);
  checkAlg(alg);
  if (!(kid instanceof Uint8Array) || kid.length !== KID_LENGTH) throw new CoseError('E_KID', 'kid must be a 32-byte bstr (RFC 9679 thumbprint)');
  if (typeof typ !== 'string' || typ.length === 0) throw new CoseError('E_TYP', 'typ is required and must be a non-empty tstr');
  if (expectedTyp !== undefined && typ !== expectedTyp) throw new CoseError('E_TYP', `unexpected typ: ${typ}`);
  checkKeyForAlg(alg, publicKey);
  const tp = thumbprint(coseKeyFromKeyObject(publicKey));
  if (Buffer.compare(Buffer.from(tp), Buffer.from(kid)) !== 0) throw new CoseError('E_KID', 'kid is not the RFC 9679 thumbprint of the key');
  if (!rawVerify(alg, sigStructure(protectedBytes, payload), publicKey, signature)) throw new CoseError('E_SIGNATURE', 'invalid signature');
  return { alg, kid, typ, unprotected, payload };
}
