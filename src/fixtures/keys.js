// A tesztkulcsok betöltése a conformance/keys/ alól (TEST ONLY). A generátor nem állít elő kulcsot futásonként.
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
};

function load(name) {
  const file = KEY_FILES[name];
  const doc = JSON.parse(readFileSync(new URL(file, DIR), 'utf8'));
  const privateKey = createPrivateKey({ key: doc.jwk, format: 'jwk' });
  const publicKey = createPublicKey(privateKey);
  const kid = thumbprint(coseKeyFromKeyObject(publicKey));
  if (Buffer.from(kid).toString('hex') !== doc.kid_hex) throw new Error(`${file}: a kid_hex nem a kulcs RFC 9679 thumbprintje`);
  const isP256 = doc.jwk.kty === 'EC';
  // determinisztikus aláírás: Ed25519 (a node:crypto is determinisztikus), P-256 RFC 6979-cel (r ‖ s)
  const signRaw = isP256
    ? (msg) => signP256(scalarFromJwk(doc.jwk), msg)
    : (msg) => new Uint8Array(cryptoSign(null, msg, privateKey));
  return { name, file, doc, privateKey, publicKey, kid, coseKey: coseKeyFromKeyObject(publicKey), signRaw, webauthn: doc.webauthn ?? null };
}

export function loadKeys() {
  return Object.fromEntries(Object.keys(KEY_FILES).map((n) => [n, load(n)]));
}
