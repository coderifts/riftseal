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
