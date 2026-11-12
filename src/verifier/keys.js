// COSE_Key → node:crypto nyilvános KeyObject (Ed25519 OKP, P-256 EC2), és a pin-fájl kulcsainak betöltése.
import { createPublicKey } from 'node:crypto';
import { decode } from '../cbor.js';
import { thumbprint, KTY, CRV } from '../thumbprint.js';

const b64u = (b) => Buffer.from(b).toString('base64url');

/** COSE_Key (Map) → nyilvános KeyObject; ismeretlen alaknál null. */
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

/** Kulcsbejegyzés {kid, coseKey, key}; a kid a COSE_Key RFC 9679 thumbprintje (MIP-WIRE-16). */
export function keyEntry(coseKey) {
  const key = keyFromCose(coseKey);
  if (!key) return null;
  return { kid: thumbprint(coseKey), coseKey, key };
}

/** A pin-fájl kulcslistája ([{ kid, cose_key }] hexben) → kulcsbejegyzések; a kid a thumbprinttel egyezik, különben hiba. */
export function pinnedKeys(list, label) {
  if (!Array.isArray(list)) throw new Error(`pin: a(z) ${label} lista hiányzik`);
  return list.map((e, i) => {
    const entry = keyEntry(decode(new Uint8Array(Buffer.from(e.cose_key, 'hex'))));
    if (!entry) throw new Error(`pin: ${label}[${i}] nem támogatott COSE_Key`);
    if (Buffer.from(entry.kid).toString('hex') !== e.kid) throw new Error(`pin: ${label}[${i}] a kid nem a kulcs RFC 9679 thumbprintje`);
    return entry;
  });
}

export const sameBytes = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

export function findByKid(entries, kid) {
  return entries.find((e) => sameBytes(e.kid, kid)) ?? null;
}
