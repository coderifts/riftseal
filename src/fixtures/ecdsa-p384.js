// semakor-b-2: deterministic ECDSA P-384 signing (RFC 6979 §3.2, HMAC-SHA-512 for k, qlen 384) for the fixture RFC 3161 tokens
// of the P-384 TSA test key (conformance/keys/ca/tsa-p384.key.pem). node:crypto ECDSA signing uses a random nonce, the fixtures are
// byte-fixed; verification is done by node:crypto (an independent implementation). The message hash is SHA-512 by default
// (ecdsa-with-SHA512), or the one named (the fixture's wrong-hash case). semakor-b-3b: with SHA-384 (ecdsa-with-SHA384) k comes from
// HMAC-SHA-384 (RFC 6979 §3.2 with the message hash, hlen 384); every other hash keeps HMAC-SHA-512, so the earlier fixtures keep
// their bytes. Test keys only: no constant-time guarantee.
import { createHash, createHmac } from 'node:crypto';

const P = 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n;
const N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
const A = P - 3n;
const G = [
  0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
  0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn,
];
const QLEN = 384;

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
const to48 = (x) => Buffer.from(x.toString(16).padStart(96, '0'), 'hex');
const hmacOf = (alg) => (k, ...parts) => { const h = createHmac(alg, k); for (const p of parts) h.update(p); return h.digest(); };

/** RFC 6979 §2.3.2: the leftmost qlen bits of the bit string. */
function bits2int(b) {
  const v = toBig(b); const blen = b.length * 8;
  return blen > QLEN ? v >> BigInt(blen - QLEN) : v;
}
const bits2octets = (b) => to48(mod(bits2int(b), N));

/** RFC 6979 §3.2 k for the private scalar d and the message hash h1 (HMAC-SHA-512, or `hmacHash`: sha384 for ecdsa-with-SHA384). */
export function rfc6979k(d, h1, hmacHash = 'sha512') {
  const hmac = hmacOf(hmacHash);
  const hlen = hmacHash === 'sha384' ? 48 : 64;
  const x = to48(d);
  let V = Buffer.alloc(hlen, 0x01);
  let K = Buffer.alloc(hlen, 0x00);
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

/** The P-384 private scalar from the JWK `d` field. */
export function scalarFromJwk384(jwk) {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-384' || !jwk.d) throw new Error('a P-384 private JWK is required');
  return toBig(Buffer.from(jwk.d, 'base64url'));
}

/** Deterministic ECDSA P-384 over the `hash` (sha512 by default) of the message. Output: r ‖ s (96 bytes, IEEE P1363). */
export function signP384(d, message, hash = 'sha512') {
  const h1 = createHash(hash).update(message).digest();
  const e = bits2int(h1);
  const k = rfc6979k(d, h1, hash === 'sha384' ? 'sha384' : 'sha512');
  const R = mul(k, G);
  const r = mod(R[0], N);
  const s = mod(inv(k, N) * (e + r * d), N);
  if (r === 0n || s === 0n) throw new Error('invalid signature (r or s = 0)');
  return new Uint8Array(Buffer.concat([to48(r), to48(s)]));
}

/** DER encoding (ECDSA-Sig-Value, RFC 5480) of the r ‖ s (P1363) form of a P-384 signature. */
export function p1363ToDer384(sig) {
  const enc = (b) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    let v = b.subarray(i);
    if (v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
    return Buffer.concat([Buffer.from([0x02, v.length]), v]);
  };
  const body = Buffer.concat([enc(Buffer.from(sig.subarray(0, 48))), enc(Buffer.from(sig.subarray(48)))]);
  return new Uint8Array(Buffer.concat([Buffer.from([0x30, body.length]), body]));
}
