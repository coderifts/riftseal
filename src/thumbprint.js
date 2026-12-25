// RFC 9679 COSE Key Thumbprint: SHA-256 over the deterministic CBOR of the key's COSE_Key form holding only the
// required parameters (RFC 9679 §3, §4.1 OKP: kty, crv, x; §4.2 EC2: kty, crv, x, y). The `kid` of MIP-WIRE-16.
import { createHash } from 'node:crypto';
import { encode, CborError } from './cbor.js';

export const KTY = { OKP: 1, EC2: 2 };
// semakor-b-2: P-384 (COSE crv 2) for the RFC 3161 TSA key only (src/verifier/keys.js tsaKeyFromCose); the other key roles stay P-256 / Ed25519
export const CRV = { P256: 1, P384: 2, Ed25519: 6 };

function bstr(v, name) {
  if (!(v instanceof Uint8Array)) throw new CborError('E_KEY', `the ${name} parameter must be a bstr`);
  return v;
}

/** The thumbprint input: the required parameters of the COSE_Key (Map); every other parameter is dropped. */
export function requiredParams(coseKey) {
  const get = (label) => (coseKey instanceof Map ? coseKey.get(label) : undefined);
  const kty = get(1);
  if (kty === KTY.OKP) return new Map([[1, 1], [-1, get(-1)], [-2, bstr(get(-2), 'x')]]);
  if (kty === KTY.EC2) {
    const y = get(-3);
    if (typeof y === 'boolean') throw new CborError('E_KEY', 'compressed EC point: RFC 9679 §4.2 requires the uncompressed form');
    return new Map([[1, 2], [-1, get(-1)], [-2, bstr(get(-2), 'x')], [-3, bstr(y, 'y')]]);
  }
  throw new CborError('E_KEY', `unsupported kty: ${kty}`);
}

export function thumbprint(coseKey) {
  return new Uint8Array(createHash('sha256').update(encode(requiredParams(coseKey))).digest());
}

function b64u(s) { return new Uint8Array(Buffer.from(s, 'base64url')); }

/** The COSE_Key form of a node:crypto public (or private) KeyObject (Ed25519 to OKP, P-256 and, semakor-b-2, P-384 to EC2). */
export function coseKeyFromKeyObject(keyObject) {
  const jwk = keyObject.export({ format: 'jwk' });
  if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') return new Map([[1, KTY.OKP], [-1, CRV.Ed25519], [-2, b64u(jwk.x)]]);
  if (jwk.kty === 'EC' && jwk.crv === 'P-256') return new Map([[1, KTY.EC2], [-1, CRV.P256], [-2, b64u(jwk.x)], [-3, b64u(jwk.y)]]);
  if (jwk.kty === 'EC' && jwk.crv === 'P-384') return new Map([[1, KTY.EC2], [-1, CRV.P384], [-2, b64u(jwk.x)], [-3, b64u(jwk.y)]]);
  throw new CborError('E_KEY', `unsupported key: ${jwk.kty}/${jwk.crv}`);
}
