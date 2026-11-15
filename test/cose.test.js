import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { encode, decode } from '../src/cbor.js';
import { sign, verify, sigStructure, ALG, REJECTED_ALGS, CoseError } from '../src/cose.js';
import { thumbprint, coseKeyFromKeyObject } from '../src/thumbprint.js';

const hex = (h) => new Uint8Array(Buffer.from(h.replace(/\s+/g, ''), 'hex'));
const TYP = 'application/vnd.riftseal.permit.v1+cwt';
const payload = encode(new Map([[1, 'issuer.example'], [7, new Uint8Array(16)], ['package_digest', new Uint8Array(32)]]));

const keys = {
  [ALG.Ed25519]: generateKeyPairSync('ed25519'),
  [ALG.ESP256]: generateKeyPairSync('ec', { namedCurve: 'P-256' }),
};
const isCose = (code) => (e) => e instanceof CoseError && e.code === code;

// Rebuilds a COSE_Sign1 with the given elements (for the negative cases).
function rebuild(bytes, mutate) {
  const msg = decode(bytes);
  mutate(msg);
  return encode(msg);
}

test('round trip: -19 (Ed25519) and -9 (ESP256), untagged, embedded payload, kid = RFC 9679 thumbprint', () => {
  for (const alg of [ALG.Ed25519, ALG.ESP256]) {
    const { privateKey, publicKey } = keys[alg];
    const bytes = sign({ alg, typ: TYP, payload }, privateKey);
    assert.equal(bytes[0], 0x84, 'untagged four-element array (not the 0xd2 tag 18)');
    const out = verify(bytes, publicKey, { expectedTyp: TYP });
    assert.equal(out.alg, alg);
    assert.deepEqual(out.payload, payload);
    assert.deepEqual(out.kid, thumbprint(coseKeyFromKeyObject(publicKey)));
    const [, , , sig] = decode(bytes);
    assert.equal(sig.length, 64, 'Ed25519 and ESP256 (r ‖ s) signatures are 64 bytes');
  }
});

test('-7, -8 and the other forbidden algs of MIP-OBJ-1 rejected (at signing and at verification)', () => {
  const { privateKey, publicKey } = keys[ALG.ESP256];
  for (const alg of REJECTED_ALGS) {
    assert.throws(() => sign({ alg, typ: TYP, payload }, privateKey), isCose('E_ALG'));
  }
  const good = sign({ alg: ALG.ESP256, typ: TYP, payload }, privateKey);
  for (const alg of [-7, -8]) {
    const bad = rebuild(good, (m) => {
      const ph = decode(m[0]); ph.set(1, alg); m[0] = encode(ph);
    });
    assert.throws(() => verify(bad, publicKey), isCose('E_ALG'));
  }
});

test('modified payload, modified protected header, missing typ, foreign unprotected key: rejected', () => {
  const { privateKey, publicKey } = keys[ALG.Ed25519];
  const good = sign({ alg: ALG.Ed25519, typ: TYP, payload }, privateKey);
  const tamperedPayload = rebuild(good, (m) => { const p = Uint8Array.from(m[2]); p[p.length - 1] ^= 1; m[2] = p; });
  assert.throws(() => verify(tamperedPayload, publicKey), isCose('E_SIGNATURE'));
  const tamperedProtected = rebuild(good, (m) => { const ph = decode(m[0]); ph.set(16, 'application/vnd.riftseal.receipt.v1+cwt'); m[0] = encode(ph); });
  assert.throws(() => verify(tamperedProtected, publicKey), isCose('E_SIGNATURE'));
  assert.throws(() => verify(tamperedProtected, publicKey, { expectedTyp: TYP }), isCose('E_TYP'));
  const noTyp = rebuild(good, (m) => { const ph = decode(m[0]); ph.delete(16); m[0] = encode(ph); });
  assert.throws(() => verify(noTyp, publicKey), isCose('E_TYP'));
  const foreignUnprotected = rebuild(good, (m) => { m[1] = new Map([[4, new Uint8Array(32)]]); });
  assert.throws(() => verify(foreignUnprotected, publicKey), isCose('E_UNPROTECTED'));
  assert.throws(() => sign({ alg: ALG.Ed25519, typ: TYP, payload, unprotected: new Map([[1, -19]]) }, privateKey), isCose('E_UNPROTECTED'));
  const anchored = sign({ alg: ALG.Ed25519, typ: TYP, payload, unprotected: new Map([[270, new Uint8Array([1, 2, 3])]]) }, privateKey);
  assert.equal(verify(anchored, publicKey).unprotected.get(270).length, 3, 'the MIP-OBJ-28 anchor key (270) is allowed');
});

test('tag, detached payload, other key, protected key not allowed, bad kid: rejected', () => {
  const { privateKey, publicKey } = keys[ALG.Ed25519];
  const good = sign({ alg: ALG.Ed25519, typ: TYP, payload }, privateKey);
  const tagged = new Uint8Array([0xd2, ...good]);
  assert.throws(() => verify(tagged, publicKey), isCose('E_CBOR'));
  const detached = rebuild(good, (m) => { m[2] = null; });
  assert.throws(() => verify(detached, publicKey), isCose('E_DETACHED'));
  const other = generateKeyPairSync('ed25519').publicKey;
  assert.throws(() => verify(good, other), isCose('E_KID'));
  const extraHeader = rebuild(good, (m) => { const ph = decode(m[0]); ph.set(3, 'application/cbor'); m[0] = encode(ph); });
  assert.throws(() => verify(extraHeader, publicKey), isCose('E_PROTECTED'));
  const shortKid = rebuild(good, (m) => { const ph = decode(m[0]); ph.set(4, new Uint8Array(2)); m[0] = encode(ph); });
  assert.throws(() => verify(shortKid, publicKey), isCose('E_KID'));
  assert.throws(() => verify(good, keys[ALG.ESP256].publicKey), isCose('E_KEY'));
});

// RFC 9052 C.2.1 Single ECDSA Signature and the C.7.1 '11' key (https://www.rfc-editor.org/rfc/rfc9052.txt,
// downloaded 2026-11-11). The RFC does not publish the ToBeSigned bytes; if the RFC signature is valid with the
// published key over our own Sig_structure, then the Sig_structure ["Signature1", protected, h'', payload]
// is byte-identical to what the RFC signed (the alg-independent part).
test('RFC 9052 C.2.1: the RFC signature is valid over the Sig_structure bytes (C.7.1 kid "11")', () => {
  const protectedBytes = hex('a10126');
  const p = new TextEncoder().encode('This is the content.');
  const signature = hex(`8eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4
d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5
a4c345cacb36`);
  const jwk = {
    kty: 'EC', crv: 'P-256',
    x: Buffer.from('bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff', 'hex').toString('base64url'),
    y: Buffer.from('20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e', 'hex').toString('base64url'),
  };
  const pub = createPublicKey({ key: jwk, format: 'jwk' });
  const tbs = sigStructure(protectedBytes, p);
  assert.equal(Buffer.from(tbs).toString('hex'), '846a5369676e61747572653143a101264054546869732069732074686520636f6e74656e742e');
  assert.ok(cryptoVerify('sha256', tbs, { key: pub, dsaEncoding: 'ieee-p1363' }, signature));
  // the full RFC message (tag 18, alg -7, unprotected kid) is not acceptable in the MIP envelope
  const rfcMessage = new Uint8Array([0xd2, ...encode([protectedBytes, new Map([[4, new TextEncoder().encode('11')]]), p, signature])]);
  assert.throws(() => verify(rfcMessage, pub), isCose('E_CBOR'));
});
