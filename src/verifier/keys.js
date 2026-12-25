// COSE_Key → node:crypto public KeyObject (Ed25519 OKP, P-256 EC2), and loading of the pin-file keys.
import { createPublicKey } from 'node:crypto';
import { decode } from '../cbor.js';
import { thumbprint, KTY, CRV } from '../thumbprint.js';

const b64u = (b) => Buffer.from(b).toString('base64url');

/** COSE_Key (Map) → public KeyObject; null for an unknown shape. */
export function keyFromCose(coseKey) {
  if (!(coseKey instanceof Map)) return null;
  try {
    const kty = coseKey.get(1); const crv = coseKey.get(-1); const x = coseKey.get(-2); const y = coseKey.get(-3);
    if (kty === KTY.OKP && crv === CRV.Ed25519 && x instanceof Uint8Array && x.length === 32) {
      return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: b64u(x) }, format: 'jwk' });
    }
    if (kty === KTY.EC2 && crv === CRV.P256 && x instanceof Uint8Array && y instanceof Uint8Array && x.length === 32 && y.length === 32) {
      return createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: b64u(x), y: b64u(y) }, format: 'jwk' });
    }
  } catch {
    return null;
  }
  return null;
}

/** Key entry {kid, coseKey, key}; the kid is the RFC 9679 thumbprint of the COSE_Key (MIP-WIRE-16). */
export function keyEntry(coseKey) {
  const key = keyFromCose(coseKey);
  if (!key) return null;
  return { kid: thumbprint(coseKey), coseKey, key };
}

/**
 * semakor-b-2 (MIP-DEF-23): the key of an RFC 3161 TSA (the policy `anchor_sources` `kind: tsa` entry, the token's signer): the keys
 * of keyFromCose and, for this role only, EC2 P-384 (crv 2, x and y 48 bytes each). No other key role reads it: the issuer, owner,
 * executor and pin keys stay Ed25519 / P-256 (keyFromCose).
 */
export function tsaKeyFromCose(coseKey) {
  const key = keyFromCose(coseKey);
  if (key || !(coseKey instanceof Map)) return key;
  try {
    const kty = coseKey.get(1); const crv = coseKey.get(-1); const x = coseKey.get(-2); const y = coseKey.get(-3);
    if (kty === KTY.EC2 && crv === CRV.P384 && x instanceof Uint8Array && y instanceof Uint8Array && x.length === 48 && y.length === 48) {
      return createPublicKey({ key: { kty: 'EC', crv: 'P-384', x: b64u(x), y: b64u(y) }, format: 'jwk' });
    }
  } catch {
    return null;
  }
  return null;
}

/** semakor-b-2: the key entry of a TSA key (tsaKeyFromCose), {kid, coseKey, key}, or null. */
export function tsaKeyEntry(coseKey) {
  const key = tsaKeyFromCose(coseKey);
  if (!key) return null;
  return { kid: thumbprint(coseKey), coseKey, key };
}

/** audit-5 (M19): a hex string of whole bytes, either case (the pin's hexList rule); no prefix, no whitespace, not empty. */
export const HEX_BYTES = /^(?:[0-9a-fA-F]{2})+$/;

/**
 * The pin-file key list ([{ kid, cose_key }] in hex) → key entries; the kid must equal the thumbprint, otherwise an error. audit-5
 * (M19): an entry is an object, its cose_key a HEX_BYTES string (a hex that Buffer.from would cut short at its first non-hex digit
 * is refused, as the Python verifier refuses it), each with the same message as python/riftseal_verifier/keys.py.
 */
export function pinnedKeys(list, label) {
  if (!Array.isArray(list)) throw new Error(`pin: the ${label} list is missing`);
  return list.map((e, i) => {
    if (e === null || typeof e !== 'object' || Array.isArray(e)) throw new Error(`pin: ${label}[${i}] is not an object with kid and cose_key`);
    if (typeof e.cose_key !== 'string' || !HEX_BYTES.test(e.cose_key)) throw new Error(`pin: ${label}[${i}].cose_key is not a hex string of whole bytes`);
    const entry = keyEntry(decode(new Uint8Array(Buffer.from(e.cose_key, 'hex'))));
    if (!entry) throw new Error(`pin: ${label}[${i}] is not a supported COSE_Key`);
    if (Buffer.from(entry.kid).toString('hex') !== e.kid) throw new Error(`pin: ${label}[${i}] kid is not the RFC 9679 thumbprint of the key`);
    return entry;
  });
}

export const sameBytes = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

export function findByKid(entries, kid) {
  return entries.find((e) => sameBytes(e.kid, kid)) ?? null;
}
