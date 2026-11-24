// Loads the test keys from conformance/keys/ (TEST ONLY). The generator does not create keys per run.
import { readFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey, sign as cryptoSign } from 'node:crypto';
import { thumbprint, coseKeyFromKeyObject } from '../thumbprint.js';
import { signP256, scalarFromJwk } from './ecdsa-p256.js';

const DIR = new URL('../../conformance/keys/', import.meta.url);
export const KEY_FILES = {
  issuer: 'issuer-signing.ed25519.json',
  executor: 'executor-signing.esp256.json',
  owner: 'owner-signing.ed25519.json',
  approver1: 'approver-1.webauthn-p256.json',
  approver2: 'approver-2.webauthn-p256.json',
  ownerWebauthn: 'owner.webauthn-p256.json',
  def18: 'def18-server.ed25519.json',
  anchorLog: 'anchor-log.ed25519.json',
  issuer2: 'issuer-signing-2.esp256.json',
  rogueOwner: 'rogue-owner.ed25519.json',
  rogueWebauthn: 'rogue.webauthn-p256.json',
  anchorTsa: 'anchor-tsa.esp256.json',
  // schema-4 (MIP 1.2at U-200): the owner key rotation
  owner2: 'owner-signing-2.ed25519.json',
  owner3: 'owner-signing-3.ed25519.json',
  recovery: 'owner-recovery.ed25519.json',
};

function load(name) {
  const file = KEY_FILES[name];
  const doc = JSON.parse(readFileSync(new URL(file, DIR), 'utf8'));
  const privateKey = createPrivateKey({ key: doc.jwk, format: 'jwk' });
  const publicKey = createPublicKey(privateKey);
  const kid = thumbprint(coseKeyFromKeyObject(publicKey));
  if (Buffer.from(kid).toString('hex') !== doc.kid_hex) throw new Error(`${file}: kid_hex is not the RFC 9679 thumbprint of the key`);
  const isP256 = doc.jwk.kty === 'EC';
  // deterministic signing: Ed25519 (node:crypto is deterministic too), P-256 with RFC 6979 (r ‖ s)
  const signRaw = isP256
    ? (msg) => signP256(scalarFromJwk(doc.jwk), msg)
    : (msg) => new Uint8Array(cryptoSign(null, msg, privateKey));
  return { name, file, doc, privateKey, publicKey, kid, coseKey: coseKeyFromKeyObject(publicKey), signRaw, webauthn: doc.webauthn ?? null };
}

export function loadKeys() {
  return Object.fromEntries(Object.keys(KEY_FILES).map((n) => [n, load(n)]));
}
