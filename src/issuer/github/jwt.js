// A GitHub App-azonosság JWT-je (RFC 7519, RS256 = RSASSA-PKCS1-v1_5 SHA-256, RFC 7518 §3.3): a GitHub „Generating a JSON Web
// Token (JWT) for a GitHub App” alakja: fejléc {alg: RS256, typ: JWT}, törzs {iat: most − 60, exp: most + 540, iss: app_id},
// a bájtsor `base64url(fejléc JSON) . base64url(törzs JSON) . base64url(aláírás)`. A JSON-kulcssorrend rögzített (alg, typ;
// iat, exp, iss), így két azonos bemenetű hívás bájtra azonos JWT-t ad (a PKCS1-v1_5 determinisztikus).
import { sign, verify } from 'node:crypto';

/** A GitHub legfeljebb 10 perces JWT-t fogad; a 60 s visszadátumozás az órakülönbségre (GitHub doksi). */
export const JWT_BACKDATE = 60;
export const JWT_LIFETIME = 540;

const b64u = (s) => Buffer.from(s).toString('base64url');

/** @returns { jwt, signingInput (bájtok), header, claims } */
export function appJwt({ appId, privateKey, now }) {
  const header = { alg: 'RS256', typ: 'JWT' };
  const claims = { iat: now - JWT_BACKDATE, exp: now + JWT_LIFETIME, iss: String(appId) };
  const signingInput = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
  const sig = sign('sha256', Buffer.from(signingInput), privateKey);
  return { jwt: `${signingInput}.${sig.toString('base64url')}`, signingInput, header, claims };
}

/**
 * A JWT ellenőrzése (a mock és a tesztek oldala): RS256 aláírás az App nyilvános kulcsával, `iss` = app_id, és
 * iat ≤ most ≤ exp, exp − iat ≤ 600. @returns { ok, reason?, claims? }
 */
export function verifyAppJwt(jwt, { publicKey, appId, now }) {
  const parts = typeof jwt === 'string' ? jwt.split('.') : [];
  if (parts.length !== 3) return { ok: false, reason: 'nem JWT' };
  let header; let claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch { return { ok: false, reason: 'nem JSON' }; }
  if (header.alg !== 'RS256') return { ok: false, reason: 'az alg nem RS256' };
  if (!verify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`), publicKey, Buffer.from(parts[2], 'base64url'))) return { ok: false, reason: 'rossz aláírás' };
  if (claims.iss !== String(appId)) return { ok: false, reason: 'idegen iss' };
  if (!(claims.iat <= now && now <= claims.exp && claims.exp - claims.iat <= 600)) return { ok: false, reason: 'lejárt vagy túl hosszú JWT' };
  return { ok: true, claims };
}
