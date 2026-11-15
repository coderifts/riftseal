import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createPublicKey } from 'node:crypto';
import { decode, encode, CborError } from '../src/cbor.js';
import { thumbprint, requiredParams, coseKeyFromKeyObject } from '../src/thumbprint.js';

const hex = (h) => new Uint8Array(Buffer.from(h.replace(/\s+/g, ''), 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');

// RFC 9679 §6 Example (https://www.rfc-editor.org/rfc/rfc9679.txt, retrieved 2026-11-11).
const RFC9679_FULL_KEY = hex(`A50102200121582065EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108D
E439C08551D2258201E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9
EECD0084D19C025820496BD8AFADF307E5B08C64B0421BF9DC01528A344A43BDA88FA
DD1669DA253EC`);
const RFC9679_REQUIRED = `A40102200121582065EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE
108DE439C08551D2258201E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0
CA7CA7E9EECD0084D19C`.replace(/\s+/g, '').toLowerCase();
const RFC9679_THUMBPRINT = '496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec';

test('RFC 9679 §6: the CBOR of the required parameters and the SHA-256 thumbprint, byte for byte', () => {
  // The full key of the example is not deterministically encoded: key 2 (kid) comes after -1, -2, -3; the decoder rejects it.
  assert.throws(() => decode(RFC9679_FULL_KEY), (e) => e instanceof CborError && e.code === 'E_KEY_ORDER');
  // The key built from the diagnostic form (RFC 9679 §6), including the kid parameter:
  const key = new Map([
    [1, 2], [-1, 1],
    [-2, hex('65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d')],
    [-3, hex('1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c')],
    [2, hex('496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec')],
  ]);
  assert.equal(toHex(encode(requiredParams(key))), RFC9679_REQUIRED);
  assert.deepEqual(decode(hex(RFC9679_REQUIRED)), requiredParams(key), 'the CBOR of the required parameters is deterministic');
  assert.equal(toHex(thumbprint(key)), RFC9679_THUMBPRINT);
});

test('OKP (Ed25519) and EC2 (P-256) key from a KeyObject; the private and the public key have the same thumbprint', () => {
  for (const type of ['ed25519', 'ec']) {
    const { privateKey, publicKey } = type === 'ec'
      ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
      : generateKeyPairSync('ed25519');
    const a = thumbprint(coseKeyFromKeyObject(privateKey));
    const b = thumbprint(coseKeyFromKeyObject(createPublicKey(privateKey)));
    assert.equal(a.length, 32);
    assert.deepEqual(a, b);
    assert.deepEqual(b, thumbprint(coseKeyFromKeyObject(publicKey)));
  }
});

test('unsupported kty and compressed EC point: rejected', () => {
  assert.throws(() => thumbprint(new Map([[1, 3]])), (e) => e instanceof CborError && e.code === 'E_KEY');
  assert.throws(() => thumbprint(new Map([[1, 2], [-1, 1], [-2, new Uint8Array(32)], [-3, true]])), (e) => e.code === 'E_KEY');
});
