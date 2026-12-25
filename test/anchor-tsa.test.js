// RFC 3161 anchor (src/anchor-tsa.js): ESP256 and Ed25519 signer (RFC 8419), binding of the messageImprint to the receipt
// signature field (MIP-OBJ-28), the TSA pin of the policy anchor_sources, and the signature and structure errors.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyTsaToken } from '../src/anchor-tsa.js';
import { AnchorError } from '../src/verifier/anchor.js';
import { buildTsaToken, otherImprint } from '../src/fixtures/tsa-build.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { M, T0, fixed } from '../src/fixtures/build.js';

const keys = loadKeys();
const sig = fixed('receipt-signature-field', 64);
const source = (name, key) => M([['kind', 'tsa'], ['name', name], ['public_key', key.coseKey]]);
const sources = [source('tsa-test', keys.anchorTsa), source('tsa-ed25519', keys.def18), M([['kind', 'log'], ['name', 'log-test'], ['public_key', keys.anchorLog.coseKey]])];
const code = (fn) => { try { fn(); } catch (e) { if (e instanceof AnchorError) return e.code; throw e; } return null; };

test('ESP256 (ecdsa-with-SHA256) token: the genTime is the anchor time, the source is the policy TSA', () => {
  const r = verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0 + 200 }), sig, sources);
  assert.deepEqual([r.kind, r.time, r.source], ['tsa', T0 + 200, 'tsa-test']);
});

test('Ed25519 token (RFC 8419: id-sha512 digestAlgorithm, SHA-512 message-digest)', () => {
  const r = verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0 + 300, signer: 'def18' }), sig, sources);
  assert.deepEqual([r.time, r.source], [T0 + 300, 'tsa-ed25519']);
});

test('rejected: other imprint, other receipt, unlisted TSA, bad signature, the log key as TSA, garbage', () => {
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, imprint: otherImprint() }), sig, sources)), 'E_TSA_IMPRINT');
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0 }), fixed('other', 64), sources)), 'E_TSA_IMPRINT');
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, signer: 'rogueOwner' }), sig, sources)), 'E_ANCHOR_SOURCE');
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, badSignature: true }), sig, sources)), 'E_ANCHOR_SIGNATURE');
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, signer: 'anchorLog' }), sig, sources)), 'E_ANCHOR_SOURCE');
  assert.equal(code(() => verifyTsaToken(new Uint8Array([0x30, 0x80, 0, 0]), sig, sources)), 'E_ANCHOR_FORMAT');
});

// semakor-b-2 (MIP 1.2aw, MIP-DEF-23): the issuerAndSerialNumber sid, the certificate set, the P-384 signer and its role limit
import { generateKeyPairSync } from 'node:crypto';
import { parseToken } from '../src/anchor-tsa.js';
import { p384TsaSigner, caCertificate } from '../src/fixtures/tsa-build.js';
import { keyFromCose, keyEntry, tsaKeyEntry, pinnedKeys } from '../src/verifier/keys.js';
import { coseKeyFromSpki, certificateParts } from '../src/x509-min.js';
import { thumbprint } from '../src/thumbprint.js';
import { parse } from '../src/der.js';
import { encode } from '../src/cbor.js';

const P384 = p384TsaSigner();
const ANCHOR_CERT = caCertificate('anchor-tsa.cert.pem');
const hexOf = (b) => Buffer.from(b).toString('hex');

test('MIP-CONF-915 issuerAndSerialNumber sid: the kid is the RFC 9679 thumbprint of the one matching certificate\'s key; a subjectKeyIdentifier sid keeps its value', () => {
  const ias = parseToken(buildTsaToken(keys, sig, { genTime: T0, sid: 'ias', iasCertificate: ANCHOR_CERT, certificates: [ANCHOR_CERT, caCertificate('tsa.cert.pem')] }));
  assert.equal(hexOf(ias.kid), hexOf(keys.anchorTsa.kid));
  assert.equal(hexOf(parseToken(buildTsaToken(keys, sig, { genTime: T0 })).kid), hexOf(keys.anchorTsa.kid));
  // the certificate parts: serial 08 (conformance/keys/ca/anchor-tsa.cert.pem), the key of the anchor TSA test key
  const parts = certificateParts(parse(ANCHOR_CERT));
  assert.equal(hexOf(parts.serial), '08');
  assert.equal(hexOf(thumbprint(coseKeyFromSpki(parts.spki))), hexOf(keys.anchorTsa.kid));
});

test('MIP-CONF-916, MIP-CONF-917, MIP-CONF-918, MIP-CONF-919 issuerAndSerialNumber refusals: no certificates set, another serial, an unpinned certificate key, two matching certificates, a certificate that is not DER of a Certificate', () => {
  const t = (o) => code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, sid: 'ias', iasCertificate: ANCHOR_CERT, ...o }), sig, sources));
  assert.equal(t({}), 'E_ANCHOR_FORMAT');
  assert.equal(t({ serialDelta: 1, certificates: [ANCHOR_CERT] }), 'E_ANCHOR_FORMAT');
  assert.equal(t({ iasCertificate: caCertificate('tsa.cert.pem'), certificates: [caCertificate('tsa.cert.pem')] }), 'E_ANCHOR_SOURCE');
  assert.equal(t({ certificates: [ANCHOR_CERT, ANCHOR_CERT] }), 'E_ANCHOR_FORMAT');
  // a SEQUENCE in the set that is not a Certificate: a format error, not an exception
  assert.equal(t({ certificates: [ANCHOR_CERT, Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x01)] }), 'E_ANCHOR_FORMAT');
  // a certificate key the TSA role does not read (RSA) gives no kid: no source
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' });
  assert.equal(coseKeyFromSpki(parse(new Uint8Array(rsa))), null);
});

test('MIP-CONF-920, MIP-CONF-921 P-384 signer: ecdsa-with-SHA512 + SHA-512 with the pinned P-384 key (both sid forms); a signature over SHA-256 under the SHA-512 OID and ecdsa-with-SHA256 with a P-384 key are refused', () => {
  const p384Sources = [M([['kind', 'tsa'], ['name', 'tsa-p384'], ['public_key', P384.coseKey]])];
  assert.equal(verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0 + 5, signerKey: P384 }), sig, p384Sources).time, T0 + 5);
  assert.equal(verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0 + 6, signerKey: P384, sid: 'ias', iasCertificate: P384.certificate, certificates: [P384.certificate] }), sig, p384Sources).time, T0 + 6);
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, signerKey: P384, sigHash: 'sha256' }), sig, p384Sources)), 'E_ANCHOR_SIGNATURE');
  // the P-256 profile does not take a P-384 key: the anchorTsa token checked against the P-384 key's thumbprint (kid swapped)
  const wrongProfile = { ...P384, kid: P384.kid, curve: 'P-256', doc: { jwk: { kty: 'EC' } }, signRaw: keys.anchorTsa.signRaw };
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, signerKey: wrongProfile }), sig, p384Sources)), 'E_ANCHOR_FORMAT');
});

test('MIP-CONF-922 the P-384 key is read only in the TSA role: keyFromCose and keyEntry (issuer, owner, executor, pin keys) refuse it, tsaKeyEntry reads it; a pin issuer_keys entry with it is not a supported COSE_Key', () => {
  assert.equal(keyFromCose(P384.coseKey), null);
  assert.equal(keyEntry(P384.coseKey), null);
  assert.equal(hexOf(tsaKeyEntry(P384.coseKey).kid), hexOf(P384.kid));
  assert.equal(hexOf(tsaKeyEntry(keys.anchorTsa.coseKey).kid), hexOf(keys.anchorTsa.kid), 'the earlier TSA keys stay');
  assert.throws(() => pinnedKeys([{ kid: hexOf(P384.kid), cose_key: hexOf(encode(P384.coseKey)) }], 'issuer_keys'), /issuer_keys\[0\] is not a supported COSE_Key/);
});

// semakor-b-3b (MIP 1.2aw): the ecdsa-with-SHA384 profile of the P-384 TSA key and the combinations outside the four profiles
test('MIP-CONF-924, MIP-CONF-925 ecdsa-with-SHA384 + SHA-384 with the pinned P-384 key (both sid forms); refused: ecdsa-with-SHA384 with a P-256 key, a SHA-384 digest in the P-256 profile, ecdsa-with-SHA512 with a SHA-384 digest, ecdsa-with-SHA384 with a SHA-512 digest, an RSA signature OID', () => {
  const p384Sources = [M([['kind', 'tsa'], ['name', 'tsa-p384'], ['public_key', P384.coseKey]])];
  assert.equal(verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0 + 7, signerKey: P384, hash: 'sha384' }), sig, p384Sources).time, T0 + 7);
  assert.equal(verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0 + 8, signerKey: P384, hash: 'sha384', sid: 'ias', iasCertificate: P384.certificate, certificates: [P384.certificate] }), sig, p384Sources).time, T0 + 8);
  const ecdsaWithSha384 = '1.2.840.10045.4.3.3';
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, sigOid: ecdsaWithSha384, digestHash: 'sha384' }), sig, sources)), 'E_ANCHOR_FORMAT');
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, digestHash: 'sha384' }), sig, sources)), 'E_ANCHOR_FORMAT');
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, signerKey: P384, digestHash: 'sha384' }), sig, p384Sources)), 'E_ANCHOR_FORMAT');
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, signerKey: P384, hash: 'sha384', digestHash: 'sha512' }), sig, p384Sources)), 'E_ANCHOR_FORMAT');
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, sigOid: '1.2.840.113549.1.1.11' }), sig, sources)), 'E_ANCHOR_FORMAT');
  // a signature over SHA-384 under the SHA-512 OID (and the other way round) does not verify: the hash follows the OID
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, signerKey: P384, sigHash: 'sha384' }), sig, p384Sources)), 'E_ANCHOR_SIGNATURE');
  assert.equal(code(() => verifyTsaToken(buildTsaToken(keys, sig, { genTime: T0, signerKey: P384, hash: 'sha384', sigHash: 'sha512' }), sig, p384Sources)), 'E_ANCHOR_SIGNATURE');
});
