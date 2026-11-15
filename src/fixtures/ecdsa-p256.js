// Deterministic ECDSA P-256 / SHA-256 signing (RFC 6979 §3.2) for the fixture generator.
// node:crypto ECDSA signing uses a random nonce, so the output would differ per run; the fixtures are
// byte-fixed, so k comes from the key and the message per RFC 6979. Verification is done by
// node:crypto (an independent implementation). Test keys only: no constant-time guarantee.
import { createHash, createHmac } from 'node:crypto';

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const A = P - 3n;
const G = [
  0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
];

const mod = (a, m) => ((a % m) + m) % m;
function inv(a, m) {
  let [r0, r1] = [mod(a, m), m];
  let [s0, s1] = [1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return mod(s0, m);
}

function add(p1, p2) {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  const [x1, y1] = p1; const [x2, y2] = p2;
  if (x1 === x2 && mod(y1 + y2, P) === 0n) return null;
  const l = x1 === x2 && y1 === y2
    ? mod((3n * x1 * x1 + A) * inv(2n * y1, P), P)
    : mod((y2 - y1) * inv(x2 - x1, P), P);
  const x3 = mod(l * l - x1 - x2, P);
  return [x3, mod(l * (x1 - x3) - y1, P)];
}

function mul(k, pt) {
  let r = null; let q = pt;
  while (k > 0n) {
    if (k & 1n) r = add(r, q);
    q = add(q, q);
    k >>= 1n;
  }
  return r;
}

const toBig = (b) => BigInt('0x' + (Buffer.from(b).toString('hex') || '0'));
const to32 = (x) => Buffer.from(x.toString(16).padStart(64, '0'), 'hex');
const hmac = (k, ...parts) => { const h = createHmac('sha256', k); for (const p of parts) h.update(p); return h.digest(); };

function bits2int(b) { return toBig(b); } // qlen = hlen = 256
function bits2octets(b) { return to32(mod(bits2int(b), N)); }

/** RFC 6979 §3.2 k for the private scalar d and the hash h1 = SHA-256(message). */
export function rfc6979k(d, h1) {
  const x = to32(d);
  let V = Buffer.alloc(32, 0x01);
  let K = Buffer.alloc(32, 0x00);
  K = hmac(K, V, Buffer.from([0x00]), x, bits2octets(h1));
  V = hmac(K, V);
  K = hmac(K, V, Buffer.from([0x01]), x, bits2octets(h1));
  V = hmac(K, V);
  for (;;) {
    V = hmac(K, V);
    const k = bits2int(V);
    if (k >= 1n && k < N) return k;
    K = hmac(K, V, Buffer.from([0x00]));
    V = hmac(K, V);
  }
}

/** The public point of the private scalar d (x, y 32 bytes each); for the deterministic test certificates. */
export function publicPoint(d) {
  const [x, y] = mul(d, G);
  return { x: new Uint8Array(to32(x)), y: new Uint8Array(to32(y)) };
}

/** Deterministic P-256 private scalar from a label (1 ≤ d < n), test material only. */
export function scalarFromLabel(label) {
  return mod(bits2int(createHash('sha256').update(`riftseal-test-material/${label}`).digest()), N - 1n) + 1n;
}

export const scalarTo32 = (d) => new Uint8Array(to32(d));

/** Deterministic ECDSA P-256 / SHA-256. Output: r ‖ s (64 bytes, IEEE P1363). */
export function signP256(d, message) {
  const h1 = createHash('sha256').update(message).digest();
  const e = bits2int(h1);
  const k = rfc6979k(d, h1);
  const R = mul(k, G);
  const r = mod(R[0], N);
  const s = mod(inv(k, N) * (e + r * d), N);
  if (r === 0n || s === 0n) throw new Error('invalid signature (r or s = 0)');
  return new Uint8Array(Buffer.concat([to32(r), to32(s)]));
}

/** DER encoding of the r ‖ s (P1363) form (the WebAuthn ES256 signature form). */
export function p1363ToDer(sig) {
  const enc = (b) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    let v = b.subarray(i);
    if (v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
    return Buffer.concat([Buffer.from([0x02, v.length]), v]);
  };
  const body = Buffer.concat([enc(Buffer.from(sig.subarray(0, 32))), enc(Buffer.from(sig.subarray(32)))]);
  return new Uint8Array(Buffer.concat([Buffer.from([0x30, body.length]), body]));
}

/** The P-256 private scalar from the JWK `d` field. */
export function scalarFromJwk(jwk) {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.d) throw new Error('a P-256 private JWK is required');
  return toBig(Buffer.from(jwk.d, 'base64url'));
}
