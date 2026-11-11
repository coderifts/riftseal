// Címkézetlen COSE_Sign1 (MIP-WIRE-16, MIP-WIRE-17, MIP-OBJ-1): [protected bstr, unprotected map, payload bstr, signature bstr].
// protected = {1: alg, 4: kid, 16: typ}; unprotected csak a MIP-OBJ-28 horgony-kulcsaival; beágyazott payload;
// external_aad üres bstr; Sig_structure ["Signature1", protected, external_aad, payload] (RFC 9052 §4.4).
// alg: -19 Ed25519, -9 ESP256 (P-256, SHA-256, az aláírás r ‖ s, 64 bájt); minden más alg elutasítva.
import { sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { encode, decode, CborError } from './cbor.js';
import { thumbprint, coseKeyFromKeyObject } from './thumbprint.js';

export const ALG = { Ed25519: -19, ESP256: -9 };
export const ALLOWED_ALGS = Object.freeze([ALG.Ed25519, ALG.ESP256]);
// A MIP-OBJ-1 és a MIP-CONF-328 által név szerint elutasított algoritmusok (más is el van utasítva).
export const REJECTED_ALGS = Object.freeze([-7, -8, -35, -36, -257, -37, -51]);
export const HEADER = { alg: 1, kid: 4, typ: 16 };
// MIP-OBJ-28: az unprotected fejléc horgony-kulcsai: 3161-ctt (270, RFC 9921) és vdp (396, RFC 9942).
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
    const named = REJECTED_ALGS.includes(alg) ? ' (a MIP-OBJ-1 elutasítja)' : '';
    throw new CoseError('E_ALG', `nem engedett alg: ${alg}${named}`);
  }
}

function checkKeyForAlg(alg, key) {
  const t = key.asymmetricKeyType;
  if (alg === ALG.Ed25519 && t !== 'ed25519') throw new CoseError('E_KEY', 'a -19 alg Ed25519 kulcsot kér');
  if (alg === ALG.ESP256 && !(t === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1')) {
    throw new CoseError('E_KEY', 'a -9 alg P-256 kulcsot kér');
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
  if (!(u instanceof Map)) throw new CoseError('E_STRUCTURE', 'az unprotected fejléc map');
  for (const k of u.keys()) {
    if (!ANCHOR_UNPROTECTED_KEYS.includes(k)) throw new CoseError('E_UNPROTECTED', `idegen unprotected kulcs: ${String(k)}`);
  }
}

/**
 * COSE_Sign1 előállítása. A `kid` a kulcs RFC 9679 thumbprintje (MIP-WIRE-16), a privát kulcsból számolva.
 * @returns {Uint8Array} a címkézetlen COSE_Sign1 determinisztikus CBOR-bájtja
 */
export function sign({ alg, typ, payload, unprotected = new Map() }, privateKey) {
  checkAlg(alg);
  checkKeyForAlg(alg, privateKey);
  if (typeof typ !== 'string' || typ.length === 0) throw new CoseError('E_TYP', 'a typ kötelező, nem üres tstr');
  if (!(payload instanceof Uint8Array)) throw new CoseError('E_PAYLOAD', 'a payload beágyazott bstr');
  checkUnprotected(unprotected);
  const kid = thumbprint(coseKeyFromKeyObject(privateKey));
  const protectedBytes = encode(new Map([[HEADER.alg, alg], [HEADER.kid, kid], [HEADER.typ, typ]]));
  const signature = rawSign(alg, sigStructure(protectedBytes, payload), privateKey);
  return encode([protectedBytes, unprotected, payload, signature]);
}

/**
 * COSE_Sign1 előállítása kívülről adott aláíró függvénnyel (a determinisztikus fixture-generátornak):
 * `signFn(toBeSigned)` → az aláírás bájtjai. A `kid`-et a hívó adja; a protected fejléc
 * a {1: alg, 4: kid, 16: typ} map, az alg a MIP-OBJ-1 listájából.
 */
export function signWith({ alg, kid, typ, payload, unprotected = new Map() }, signFn) {
  checkAlg(alg);
  if (typeof typ !== 'string' || typ.length === 0) throw new CoseError('E_TYP', 'a typ kötelező, nem üres tstr');
  if (!(payload instanceof Uint8Array)) throw new CoseError('E_PAYLOAD', 'a payload beágyazott bstr');
  if (!(kid instanceof Uint8Array) || kid.length !== KID_LENGTH) throw new CoseError('E_KID', 'a kid 32 bájtos bstr');
  checkUnprotected(unprotected);
  const protectedBytes = encode(new Map([[HEADER.alg, alg], [HEADER.kid, kid], [HEADER.typ, typ]]));
  const signature = signFn(sigStructure(protectedBytes, payload));
  return encode([protectedBytes, unprotected, payload, signature]);
}

/**
 * COSE_Sign1 ellenőrzése. Elutasítja: a tag-et (a CBOR-dekódoló), a nem 4 elemű tömböt, a leválasztott payloadot,
 * a nem engedett alg-ot, a protected fejléc 1/4/16-on kívüli vagy hiányzó elemét, az idegen unprotected kulcsot,
 * a kulcs thumbprintjétől eltérő kid-et, a várt typ-tól eltérő typ-ot és az érvénytelen aláírást.
 */
export function verify(bytes, publicKey, { expectedTyp } = {}) {
  let msg;
  try { msg = decode(bytes); } catch (e) {
    if (e instanceof CborError) throw new CoseError('E_CBOR', e.message);
    throw e;
  }
  if (!Array.isArray(msg) || msg.length !== 4) throw new CoseError('E_STRUCTURE', 'a COSE_Sign1 négy elemű tömb');
  const [protectedBytes, unprotected, payload, signature] = msg;
  if (!(protectedBytes instanceof Uint8Array) || protectedBytes.length === 0) throw new CoseError('E_STRUCTURE', 'a protected fejléc nem üres bstr');
  if (payload === null) throw new CoseError('E_DETACHED', 'leválasztott payload nem engedett');
  if (!(payload instanceof Uint8Array)) throw new CoseError('E_PAYLOAD', 'a payload bstr');
  if (!(signature instanceof Uint8Array)) throw new CoseError('E_STRUCTURE', 'az aláírás bstr');
  checkUnprotected(unprotected);
  let ph;
  try { ph = decode(protectedBytes); } catch (e) { throw new CoseError('E_CBOR', `protected: ${e.message}`); }
  if (!(ph instanceof Map)) throw new CoseError('E_STRUCTURE', 'a protected fejléc map');
  for (const k of ph.keys()) {
    if (![HEADER.alg, HEADER.kid, HEADER.typ].includes(k)) throw new CoseError('E_PROTECTED', `nem engedett protected kulcs: ${String(k)}`);
  }
  const alg = ph.get(HEADER.alg);
  const kid = ph.get(HEADER.kid);
  const typ = ph.get(HEADER.typ);
  checkAlg(alg);
  if (!(kid instanceof Uint8Array) || kid.length !== KID_LENGTH) throw new CoseError('E_KID', 'a kid 32 bájtos bstr (RFC 9679 thumbprint)');
  if (typeof typ !== 'string' || typ.length === 0) throw new CoseError('E_TYP', 'a typ kötelező, nem üres tstr');
  if (expectedTyp !== undefined && typ !== expectedTyp) throw new CoseError('E_TYP', `váratlan typ: ${typ}`);
  checkKeyForAlg(alg, publicKey);
  const tp = thumbprint(coseKeyFromKeyObject(publicKey));
  if (Buffer.compare(Buffer.from(tp), Buffer.from(kid)) !== 0) throw new CoseError('E_KID', 'a kid nem a kulcs RFC 9679 thumbprintje');
  if (!rawVerify(alg, sigStructure(protectedBytes, payload), publicKey, signature)) throw new CoseError('E_SIGNATURE', 'érvénytelen aláírás');
  return { alg, kid, typ, unprotected, payload };
}
