// Deterministic RSA key pair from a label (TEST ONLY): the test App keys for the RS256 JWT of the GitHub App identity (P3). The
// primes start from the SHA-256 counter stream of the label (top two bits and lowest bit set) and step to the next
// probable prime (small-prime sieve, then Miller–Rabin with the first 24 primes as bases); e = 65537. Two runs give a
// byte-identical key. No production key can be made this way: the label is public.
import { createHash } from 'node:crypto';

const E = 65537n;
const SMALL = (() => {
  const out = [];
  for (let n = 3; out.length < 300; n += 2) if (out.every((p) => n % p !== 0)) out.push(n);
  return out.map(BigInt);
})();
const BASES = [2n, ...SMALL.slice(0, 23)];

function stream(label, bytes) {
  const out = [];
  for (let i = 0; out.length < bytes; i += 1) {
    const ctr = Buffer.alloc(4); ctr.writeUInt32BE(i);
    out.push(...createHash('sha256').update(`riftseal-test-rsa/${label}`).update(ctr).digest());
  }
  return Buffer.from(out.slice(0, bytes));
}

const toBig = (buf) => BigInt(`0x${buf.toString('hex')}`);

function modPow(b, e, m) {
  let r = 1n; let x = b % m; let k = e;
  while (k > 0n) {
    if (k & 1n) r = (r * x) % m;
    x = (x * x) % m; k >>= 1n;
  }
  return r;
}

function isProbablePrime(n) {
  for (const p of SMALL) if (n % p === 0n) return n === p;
  let d = n - 1n; let s = 0;
  while ((d & 1n) === 0n) { d >>= 1n; s += 1; }
  for (const a of BASES) {
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let composite = true;
    for (let i = 1; i < s; i += 1) {
      x = (x * x) % n;
      if (x === n - 1n) { composite = false; break; }
    }
    if (composite) return false;
  }
  return true;
}

function primeFrom(label, bits) {
  const buf = stream(label, bits / 8);
  buf[0] |= 0xc0; buf[buf.length - 1] |= 0x01;
  let n = toBig(buf);
  while (!(isProbablePrime(n) && (n - 1n) % E !== 0n)) n += 2n;
  return n;
}

function modInverse(a, m) {
  let [r0, r1, s0, s1] = [m, a % m, 0n, 1n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return ((s0 % m) + m) % m;
}

function b64u(n, len) {
  const hex = n.toString(16).padStart(len * 2, '0');
  return Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex').toString('base64url');
}

/** JWK of the RSA key pair (RFC 7518 §6.3) from the label. @param bits the modulus size (2048) */
export function rsaJwkFromLabel(label, bits = 2048) {
  const p = primeFrom(`${label}/p`, bits / 2);
  const q = primeFrom(`${label}/q`, bits / 2);
  const n = p * q;
  const phi = (p - 1n) * (q - 1n);
  const d = modInverse(E, phi);
  const bytes = bits / 8; const half = bits / 16;
  return {
    kty: 'RSA', n: b64u(n, bytes), e: b64u(E, 3), d: b64u(d, bytes),
    p: b64u(p, half), q: b64u(q, half), dp: b64u(d % (p - 1n), half), dq: b64u(d % (q - 1n), half), qi: b64u(modInverse(q, p), half),
  };
}
