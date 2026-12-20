// hotfix-011: AES-SIV-CMAC-256 (RFC 5297), the AEAD of NTS (RFC 8915 §5.1, AEAD algorithm 15), from node:crypto's AES-128-ECB and
// AES-128-CTR primitives and nothing else: CMAC (RFC 4493) over AES-ECB, S2V (RFC 5297 §2.4) with the doubling of §2.3, and the
// CTR encryption of §2.6 with the IV whose bits 63 and 31 are cleared (§2.5). The 256-bit key is two AES-128 keys: K1 (the first
// half) for S2V, K2 (the second half) for CTR. The associated data is a list of byte strings; the nonce, when given, is one more
// associated-data component before the plaintext (RFC 5297 §3). Decryption compares the synthetic IV in constant time and returns
// null on a mismatch, never a partial plaintext.
import { createCipheriv, timingSafeEqual } from 'node:crypto';

export const SIV_KEY_BYTES = 32;
export const SIV_TAG_BYTES = 16;
const BLOCK = 16;
const ZERO = new Uint8Array(BLOCK);

const bytes = (b) => (b instanceof Uint8Array ? b : new Uint8Array(b));

/** One AES-128 block encryption (ECB, no padding). */
function aesBlock(key, block) {
  const c = createCipheriv('aes-128-ecb', key, null);
  c.setAutoPadding(false);
  return new Uint8Array(Buffer.concat([c.update(block), c.final()]));
}

/** dbl(S): a left shift by one bit, xor 0x87 into the last byte when the shifted-out bit was 1 (RFC 5297 §2.3). */
export function dbl(s) {
  const out = new Uint8Array(BLOCK);
  for (let i = 0; i < BLOCK; i++) out[i] = ((s[i] << 1) | (i + 1 < BLOCK ? s[i + 1] >>> 7 : 0)) & 0xff;
  if (s[0] & 0x80) out[BLOCK - 1] ^= 0x87;
  return out;
}

const xor = (a, b) => { const out = new Uint8Array(a.length); for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i]; return out; };

/** AES-CMAC (RFC 4493) of `msg` under the 16-byte `key`. */
export function cmac(key, msg) {
  const m = bytes(msg);
  const l = aesBlock(key, ZERO);
  const k1 = dbl(l); const k2 = dbl(k1);
  const n = Math.max(1, Math.ceil(m.length / BLOCK));
  const complete = m.length > 0 && m.length % BLOCK === 0;
  const last = new Uint8Array(BLOCK);
  if (complete) last.set(m.subarray((n - 1) * BLOCK));
  else { const tail = m.subarray((n - 1) * BLOCK); last.set(tail); last[tail.length] = 0x80; }
  const lastBlock = xor(last, complete ? k1 : k2);
  let x = ZERO;
  for (let i = 0; i < n - 1; i++) x = aesBlock(key, xor(x, m.subarray(i * BLOCK, (i + 1) * BLOCK)));
  return aesBlock(key, xor(x, lastBlock));
}

/** S2V (RFC 5297 §2.4) over the strings S1..Sn under the 16-byte `key`; with no string at all, CMAC(K, <one>). */
export function s2v(key, strings) {
  if (strings.length === 0) { const one = new Uint8Array(BLOCK); one[BLOCK - 1] = 1; return cmac(key, one); }
  let d = cmac(key, ZERO);
  for (const s of strings.slice(0, -1)) d = xor(dbl(d), cmac(key, bytes(s)));
  const sn = bytes(strings.at(-1));
  let t;
  if (sn.length >= BLOCK) {
    t = new Uint8Array(sn);
    const off = sn.length - BLOCK;
    for (let i = 0; i < BLOCK; i++) t[off + i] ^= d[i];
  } else {
    const padded = new Uint8Array(BLOCK); padded.set(sn); padded[sn.length] = 0x80;
    t = xor(dbl(d), padded);
  }
  return cmac(key, t);
}

/** The CTR counter block Q: V with bits 63 and 31 cleared (RFC 5297 §2.5). */
function counterOf(v) {
  const q = new Uint8Array(v);
  q[8] &= 0x7f; q[12] &= 0x7f;
  return q;
}

function ctr(key, iv, data) {
  const c = createCipheriv('aes-128-ctr', key, iv);
  return new Uint8Array(Buffer.concat([c.update(data), c.final()]));
}

function splitKey(key) {
  const k = bytes(key);
  if (k.length !== SIV_KEY_BYTES) throw new RangeError(`AES-SIV-CMAC-256 takes a ${SIV_KEY_BYTES}-byte key, not ${k.length}`);
  return { k1: k.subarray(0, BLOCK), k2: k.subarray(BLOCK) };
}

const components = (ad, nonce) => [...(ad ?? []).map(bytes), ...(nonce === undefined || nonce === null ? [] : [bytes(nonce)])];

/** SIV-encrypt: V ‖ C (RFC 5297 §2.6). @param o { ad: [bytes] (associated data), nonce (bytes, optional) } */
export function sivEncrypt(key, plaintext, { ad = [], nonce = null } = {}) {
  const { k1, k2 } = splitKey(key);
  const p = bytes(plaintext);
  const v = s2v(k1, [...components(ad, nonce), p]);
  const c = ctr(k2, counterOf(v), p);
  const out = new Uint8Array(BLOCK + c.length);
  out.set(v); out.set(c, BLOCK);
  return out;
}

/** SIV-decrypt V ‖ C (RFC 5297 §2.7): the plaintext, or null when the synthetic IV does not match (no partial plaintext). */
export function sivDecrypt(key, ciphertext, { ad = [], nonce = null } = {}) {
  const { k1, k2 } = splitKey(key);
  const z = bytes(ciphertext);
  if (z.length < BLOCK) return null;
  const v = z.subarray(0, BLOCK);
  const p = ctr(k2, counterOf(v), z.subarray(BLOCK));
  const t = s2v(k1, [...components(ad, nonce), p]);
  return timingSafeEqual(Buffer.from(t), Buffer.from(v)) ? p : null;
}
