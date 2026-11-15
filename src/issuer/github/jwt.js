// The GitHub App identity JWT (RFC 7519, RS256 = RSASSA-PKCS1-v1_5 SHA-256, RFC 7518 §3.3) in the shape of GitHub's "Generating a
// JSON Web Token (JWT) for a GitHub App": header {alg: RS256, typ: JWT}, body {iat: now − 60, exp: now + 540, iss: app_id}, the byte
// string `base64url(header JSON) . base64url(body JSON) . base64url(signature)`. The JSON key order is fixed (alg, typ; iat, exp,
// iss), so two calls with the same input give byte-identical JWTs (PKCS1-v1_5 is deterministic).
import { sign, verify } from 'node:crypto';

/** GitHub accepts a JWT of at most 10 minutes; the 60 s backdating covers clock drift (GitHub docs). */
export const JWT_BACKDATE = 60;
export const JWT_LIFETIME = 540;

const b64u = (s) => Buffer.from(s).toString('base64url');

/** @returns { jwt, signingInput (bytes), header, claims } */
export function appJwt({ appId, privateKey, now }) {
  const header = { alg: 'RS256', typ: 'JWT' };
  const claims = { iat: now - JWT_BACKDATE, exp: now + JWT_LIFETIME, iss: String(appId) };
  const signingInput = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
  const sig = sign('sha256', Buffer.from(signingInput), privateKey);
  return { jwt: `${signingInput}.${sig.toString('base64url')}`, signingInput, header, claims };
}

/**
 * Checks the JWT (mock and test side): RS256 signature with the App public key, `iss` = app_id, and
 * iat ≤ now ≤ exp, exp − iat ≤ 600. @returns { ok, reason?, claims? }
 */
export function verifyAppJwt(jwt, { publicKey, appId, now }) {
  const parts = typeof jwt === 'string' ? jwt.split('.') : [];
  if (parts.length !== 3) return { ok: false, reason: 'not a JWT' };
  let header; let claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch { return { ok: false, reason: 'not JSON' }; }
  if (header.alg !== 'RS256') return { ok: false, reason: 'alg is not RS256' };
  if (!verify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`), publicKey, Buffer.from(parts[2], 'base64url'))) return { ok: false, reason: 'bad signature' };
  if (claims.iss !== String(appId)) return { ok: false, reason: 'foreign iss' };
  if (!(claims.iat <= now && now <= claims.exp && claims.exp - claims.iat <= 600)) return { ok: false, reason: 'expired or too long JWT' };
  return { ok: true, claims };
}
