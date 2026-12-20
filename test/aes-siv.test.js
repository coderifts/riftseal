// hotfix-011: AES-SIV-CMAC-256 (src/time/aes-siv.js) against the known-answer vectors of RFC 5297 Appendix A (A.1 deterministic,
// A.2 nonce-based) and the AES-CMAC vectors of RFC 4493 §4; a changed byte of the ciphertext, the associated data or the nonce gives
// no plaintext.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cmac, dbl, s2v, sivEncrypt, sivDecrypt } from '../src/time/aes-siv.js';

const h = (s) => new Uint8Array(Buffer.from(s.replace(/\s+/g, ''), 'hex'));
const x = (b) => Buffer.from(b).toString('hex');

const A1 = {
  key: h('fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0 f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff'),
  ad: h('10111213 14151617 18191a1b 1c1d1e1f 20212223 24252627'),
  plaintext: h('11223344 55667788 99aabbcc ddee'),
  s2v: '85632d07c6e8f37f950acd320a2ecc93',
  output: '85632d07c6e8f37f950acd320a2ecc93 40c02b9690c4dc04daef7f6afe5c',
};
const A2 = {
  key: h('7f7e7d7c 7b7a7978 77767574 73727170 40414243 44454647 48494a4b 4c4d4e4f'),
  ad1: h('00112233 44556677 8899aabb ccddeeff deaddada deaddada ffeeddcc bbaa9988 77665544 33221100'),
  ad2: h('10203040 50607080 90a0'),
  nonce: h('09f91102 9d74e35b d84156c5 635688c0'),
  plaintext: h('74686973 20697320 736f6d65 20706c61 696e7465 78742074 6f20656e 63727970 74207573 696e6720 5349562d 414553'),
  output: '7bdb6e3b 432667eb 06f4d14b ff2fbd0f cb900f2f ddbe4043 26601965 c889bf17 dba77ceb 094fa663 b7a3f748 ba8af829 ea64ad54 4a272e9c 485b62a3 fd5c0d',
};
const hexOf = (s) => s.replace(/\s+/g, '');

test('hotfix-011 AES-CMAC: the four examples of RFC 4493 §4 (empty, 16, 40 and 64 bytes)', () => {
  const k = h('2b7e151628aed2a6abf7158809cf4f3c');
  const msg = h('6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51 30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710');
  assert.equal(x(cmac(k, new Uint8Array())), 'bb1d6929e95937287fa37d129b756746');
  assert.equal(x(cmac(k, msg.subarray(0, 16))), '070a16b46b4d4144f79bdd9dd04a287c');
  assert.equal(x(cmac(k, msg.subarray(0, 40))), 'dfa66747de9ae63030ca32611497c827');
  assert.equal(x(cmac(k, msg)), '51f0bebf7e3b9d92fc49741779363cfe');
});

test('hotfix-011 dbl: a shift without the carry bit, and with it the 0x87 reduction (RFC 5297 §2.3)', () => {
  assert.equal(x(dbl(h('00000000000000000000000000000001'))), '00000000000000000000000000000002');
  assert.equal(x(dbl(h('80000000000000000000000000000000'))), '00000000000000000000000000000087');
});

test('hotfix-011 AES-SIV-CMAC-256: RFC 5297 A.1 (deterministic), the S2V value, the output and its decryption', () => {
  assert.equal(x(s2v(A1.key.subarray(0, 16), [A1.ad, A1.plaintext])), A1.s2v);
  const out = sivEncrypt(A1.key, A1.plaintext, { ad: [A1.ad] });
  assert.equal(x(out), hexOf(A1.output));
  assert.equal(x(sivDecrypt(A1.key, out, { ad: [A1.ad] })), x(A1.plaintext));
});

test('hotfix-011 AES-SIV-CMAC-256: RFC 5297 A.2 (two associated-data strings and a nonce), the output and its decryption', () => {
  const out = sivEncrypt(A2.key, A2.plaintext, { ad: [A2.ad1, A2.ad2], nonce: A2.nonce });
  assert.equal(x(out), hexOf(A2.output));
  assert.equal(x(sivDecrypt(A2.key, out, { ad: [A2.ad1, A2.ad2], nonce: A2.nonce })), x(A2.plaintext));
});

test('hotfix-011 AES-SIV-CMAC-256: a changed ciphertext, tag, associated data or nonce gives no plaintext (null)', () => {
  const out = sivEncrypt(A2.key, A2.plaintext, { ad: [A2.ad1, A2.ad2], nonce: A2.nonce });
  const flip = (b, i) => { const c = new Uint8Array(b); c[i] ^= 1; return c; };
  assert.equal(sivDecrypt(A2.key, flip(out, 0), { ad: [A2.ad1, A2.ad2], nonce: A2.nonce }), null);
  assert.equal(sivDecrypt(A2.key, flip(out, out.length - 1), { ad: [A2.ad1, A2.ad2], nonce: A2.nonce }), null);
  assert.equal(sivDecrypt(A2.key, out, { ad: [flip(A2.ad1, 3), A2.ad2], nonce: A2.nonce }), null);
  assert.equal(sivDecrypt(A2.key, out, { ad: [A2.ad1, A2.ad2], nonce: flip(A2.nonce, 15) }), null);
  assert.equal(sivDecrypt(A2.key, out, { ad: [A2.ad2, A2.ad1], nonce: A2.nonce }), null, 'the order of the associated data counts');
  assert.equal(sivDecrypt(A2.key, out.subarray(0, 15), { ad: [A2.ad1, A2.ad2], nonce: A2.nonce }), null);
});

test('hotfix-011 AES-SIV-CMAC-256: an empty plaintext (the NTS client request) is the 16-byte tag only, and opens to empty', () => {
  const key = A1.key; const nonce = h('000102030405060708090a0b0c0d0e0f');
  const out = sivEncrypt(key, new Uint8Array(), { ad: [A1.ad], nonce });
  assert.equal(out.length, 16);
  assert.deepEqual(sivDecrypt(key, out, { ad: [A1.ad], nonce }), new Uint8Array());
  assert.throws(() => sivEncrypt(key.subarray(0, 16), new Uint8Array()), RangeError);
});
