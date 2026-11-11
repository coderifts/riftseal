// RFC 9679 COSE Key Thumbprint: SHA-256 a kulcs csak a kötelező paramétereket tartalmazó COSE_Key-alakjának
// determinisztikus CBOR-ján (RFC 9679 §3, §4.1 OKP: kty, crv, x; §4.2 EC2: kty, crv, x, y). A MIP-WIRE-16 `kid`-je.
import { createHash } from 'node:crypto';
import { encode, CborError } from './cbor.js';

export const KTY = { OKP: 1, EC2: 2 };
export const CRV = { P256: 1, Ed25519: 6 };

function bstr(v, name) {
  if (!(v instanceof Uint8Array)) throw new CborError('E_KEY', `a(z) ${name} paraméter bstr`);
  return v;
}

/** A thumbprint bemenete: a COSE_Key (Map) kötelező paraméterei; minden más paraméter kimarad. */
export function requiredParams(coseKey) {
  const get = (label) => (coseKey instanceof Map ? coseKey.get(label) : undefined);
  const kty = get(1);
  if (kty === KTY.OKP) return new Map([[1, 1], [-1, get(-1)], [-2, bstr(get(-2), 'x')]]);
  if (kty === KTY.EC2) {
    const y = get(-3);
    if (typeof y === 'boolean') throw new CborError('E_KEY', 'tömörített EC-pont: az RFC 9679 §4.2 a tömörítetlen alakot kéri');
    return new Map([[1, 2], [-1, get(-1)], [-2, bstr(get(-2), 'x')], [-3, bstr(y, 'y')]]);
  }
  throw new CborError('E_KEY', `nem támogatott kty: ${kty}`);
}

export function thumbprint(coseKey) {
  return new Uint8Array(createHash('sha256').update(encode(requiredParams(coseKey))).digest());
}

function b64u(s) { return new Uint8Array(Buffer.from(s, 'base64url')); }

/** A node:crypto nyilvános (vagy privát) KeyObject COSE_Key-alakja (Ed25519 → OKP, P-256 → EC2). */
export function coseKeyFromKeyObject(keyObject) {
  const jwk = keyObject.export({ format: 'jwk' });
  if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') return new Map([[1, KTY.OKP], [-1, CRV.Ed25519], [-2, b64u(jwk.x)]]);
  if (jwk.kty === 'EC' && jwk.crv === 'P-256') return new Map([[1, KTY.EC2], [-1, CRV.P256], [-2, b64u(jwk.x)], [-3, b64u(jwk.y)]]);
  throw new CborError('E_KEY', `nem támogatott kulcs: ${jwk.kty}/${jwk.crv}`);
}
