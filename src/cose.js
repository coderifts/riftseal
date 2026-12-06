// Untagged COSE_Sign1 (MIP-WIRE-16, MIP-WIRE-17, MIP-OBJ-1): [protected bstr, unprotected map, payload bstr, signature bstr].
// protected = {1: alg, 4: kid, 16: typ}, and on a 2.1 table object since MIP 1.2as U-196 also {2: ["spec_version"],
// "spec_version": tstr} (the spec version, must-understand by `crit`, RFC 9052 §3.1; src/spec-version.js); unprotected only with
// the MIP-OBJ-28 anchor keys; embedded payload;
// external_aad empty bstr; Sig_structure ["Signature1", protected, external_aad, payload] (RFC 9052 §4.4).
// alg: -19 Ed25519, -9 ESP256 (P-256, SHA-256, signature r ‖ s, 64 bytes); every other alg is rejected.
import { sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { encode, decode, CborError } from './cbor.js';
import { thumbprint, coseKeyFromKeyObject } from './thumbprint.js';
import { CRIT_LABEL, SPEC_VERSION_LABEL, TABLE_TYPS, defaultSpecVersion } from './spec-version.js';

export const ALG = { Ed25519: -19, ESP256: -9 };
export const ALLOWED_ALGS = Object.freeze([ALG.Ed25519, ALG.ESP256]);
// Algorithms rejected by name in MIP-OBJ-1 and MIP-CONF-328 (others are rejected too).
export const REJECTED_ALGS = Object.freeze([-7, -8, -35, -36, -257, -37, -51]);
export const HEADER = { alg: 1, crit: CRIT_LABEL, kid: 4, typ: 16, specVersion: SPEC_VERSION_LABEL };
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

// audit-9 (7): the P-256 group order; a signature's S above N/2 is written as N − S (low-S), the same signature for every verifier
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;

/** audit-9 (7): the low-S form of an r ‖ s P-256 signature (S ≤ N/2): S above N/2 becomes N − S; the verification is unchanged. */
export function lowS(sig) {
  const s = BigInt(`0x${Buffer.from(sig.subarray(32, 64)).toString('hex')}`);
  if (s <= P256_HALF_N) return sig;
  const out = new Uint8Array(sig);
  out.set(Buffer.from((P256_N - s).toString(16).padStart(64, '0'), 'hex'), 32);
  return out;
}

function rawSign(alg, tbs, privateKey) {
  if (alg === ALG.Ed25519) return new Uint8Array(cryptoSign(null, tbs, privateKey));
  return lowS(new Uint8Array(cryptoSign('sha256', tbs, { key: privateKey, dsaEncoding: 'ieee-p1363' })));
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
 * The protected header: {1: alg, 4: kid, 16: typ}, and with a spec version (U-196) also {2: ["spec_version"], "spec_version": v};
 * a spec version is written only on a 2.1 table object.
 */
function protectedHeader(alg, kid, typ, spec) {
  if (spec === null) return encode(new Map([[HEADER.alg, alg], [HEADER.kid, kid], [HEADER.typ, typ]]));
  if (typeof spec !== 'string' || spec.length === 0) throw new CoseError('E_PROTECTED', 'the spec version is a non-empty tstr');
  if (!TABLE_TYPS.includes(typ)) throw new CoseError('E_PROTECTED', `a spec version only on a 2.1 table object, not on ${typ}`);
  return encode(new Map([[HEADER.alg, alg], [HEADER.crit, [SPEC_VERSION_LABEL]], [HEADER.kid, kid], [HEADER.typ, typ], [SPEC_VERSION_LABEL, spec]]));
}

/**
 * Builds a COSE_Sign1. The `kid` is the RFC 9679 thumbprint of the key (MIP-WIRE-16), computed from the private key. `spec`: the
 * spec version of the protected header (default: the current one on a 2.1 table object, none on another; null: no field, an
 * object in the pre-U-196 form, as the golden corpus is).
 * @returns {Uint8Array} the deterministic CBOR bytes of the untagged COSE_Sign1
 */
export function sign({ alg, typ, payload, unprotected = new Map(), spec = defaultSpecVersion(typ) }, privateKey) {
  checkAlg(alg);
  checkKeyForAlg(alg, privateKey);
  if (typeof typ !== 'string' || typ.length === 0) throw new CoseError('E_TYP', 'typ is required and must be a non-empty tstr');
  if (!(payload instanceof Uint8Array)) throw new CoseError('E_PAYLOAD', 'the payload must be an embedded bstr');
  checkUnprotected(unprotected);
  const kid = thumbprint(coseKeyFromKeyObject(privateKey));
  const protectedBytes = protectedHeader(alg, kid, typ, spec);
  const signature = rawSign(alg, sigStructure(protectedBytes, payload), privateKey);
  return encode([protectedBytes, unprotected, payload, signature]);
}

/**
 * Builds a COSE_Sign1 with an externally supplied signing function (for the deterministic fixture generator):
 * `signFn(toBeSigned)` returns the signature bytes. The caller supplies the `kid`; the protected header
 * is the {1: alg, 4: kid, 16: typ} map (and the spec version as in `sign`), the alg comes from the MIP-OBJ-1 list.
 */
export function signWith({ alg, kid, typ, payload, unprotected = new Map(), spec = defaultSpecVersion(typ) }, signFn) {
  checkAlg(alg);
  if (typeof typ !== 'string' || typ.length === 0) throw new CoseError('E_TYP', 'typ is required and must be a non-empty tstr');
  if (!(payload instanceof Uint8Array)) throw new CoseError('E_PAYLOAD', 'the payload must be an embedded bstr');
  if (!(kid instanceof Uint8Array) || kid.length !== KID_LENGTH) throw new CoseError('E_KID', 'kid must be a 32-byte bstr');
  checkUnprotected(unprotected);
  const protectedBytes = protectedHeader(alg, kid, typ, spec);
  const signature = signFn(sigStructure(protectedBytes, payload));
  return encode([protectedBytes, unprotected, payload, signature]);
}

/**
 * Verifies a COSE_Sign1. Rejects: a tag (via the CBOR decoder), an array that does not have 4 elements, a detached payload,
 * a disallowed alg, a protected header entry outside 1/4/16 or a missing one (U-196: or the spec version pair 2/"spec_version",
 * both or neither, `crit` exactly ["spec_version"], only on a 2.1 table object), a foreign unprotected key,
 * a kid that differs from the key thumbprint, a typ that differs from the expected typ, and an invalid signature.
 * @returns { alg, kid, typ, unprotected, payload, specVersion (the tstr, or null without the field) }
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
  const specVersion = protectedSpecVersion(ph);
  const alg = ph.get(HEADER.alg);
  const kid = ph.get(HEADER.kid);
  const typ = ph.get(HEADER.typ);
  checkAlg(alg);
  if (!(kid instanceof Uint8Array) || kid.length !== KID_LENGTH) throw new CoseError('E_KID', 'kid must be a 32-byte bstr (RFC 9679 thumbprint)');
  if (typeof typ !== 'string' || typ.length === 0) throw new CoseError('E_TYP', 'typ is required and must be a non-empty tstr');
  if (expectedTyp !== undefined && typ !== expectedTyp) throw new CoseError('E_TYP', `unexpected typ: ${typ}`);
  if (specVersion !== null && !TABLE_TYPS.includes(typ)) throw new CoseError('E_PROTECTED', `a spec version only on a 2.1 table object, not on ${typ}`);
  checkKeyForAlg(alg, publicKey);
  const tp = thumbprint(coseKeyFromKeyObject(publicKey));
  if (Buffer.compare(Buffer.from(tp), Buffer.from(kid)) !== 0) throw new CoseError('E_KID', 'kid is not the RFC 9679 thumbprint of the key');
  if (!rawVerify(alg, sigStructure(protectedBytes, payload), publicKey, signature)) throw new CoseError('E_SIGNATURE', 'invalid signature');
  return { alg, kid, typ, unprotected, payload, specVersion };
}

/**
 * U-196: the protected header's keys and its spec version. Allowed: exactly {1, 4, 16} (null: no spec version), or exactly
 * {1, 2, 4, 16, "spec_version"} with `crit` = ["spec_version"] (RFC 9052 §3.1: the labels the recipient must understand; a crit
 * naming another label, an empty one, or a spec version without crit, is not accepted) and the spec version a non-empty tstr.
 * Whether this implementation knows the version is the caller's question (the verifier's table, E_SPEC_VERSION_UNSUPPORTED).
 */
export function protectedSpecVersion(ph) {
  const keys = [...ph.keys()];
  for (const k of keys) {
    if (![HEADER.alg, HEADER.crit, HEADER.kid, HEADER.typ, HEADER.specVersion].includes(k)) throw new CoseError('E_PROTECTED', `protected key not allowed: ${String(k)}`);
  }
  const hasCrit = ph.has(HEADER.crit); const hasSpec = ph.has(HEADER.specVersion);
  if (!hasCrit && !hasSpec) return null;
  if (!hasCrit || !hasSpec) throw new CoseError('E_PROTECTED', `the spec version and crit come together (RFC 9052 §3.1): ${hasSpec ? 'crit is missing' : 'crit without a spec version'}`);
  const crit = ph.get(HEADER.crit);
  if (!Array.isArray(crit) || crit.length !== 1 || crit[0] !== SPEC_VERSION_LABEL) throw new CoseError('E_PROTECTED', `crit must be exactly ["${SPEC_VERSION_LABEL}"]`);
  const v = ph.get(HEADER.specVersion);
  if (typeof v !== 'string' || v.length === 0) throw new CoseError('E_PROTECTED', 'the spec version must be a non-empty tstr');
  return v;
}
