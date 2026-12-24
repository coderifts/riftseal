// The test TSA (RFC 3161): with the conformance/keys/ca/tsa.key.pem key (P-256, from a label, deterministic RFC 6979 signing)
// it issues a TimeStampToken for the requested imprint and the given time; its key pin is conformance/keys/ca/tsa.pin.json. The tokens
// follow the structure of the fixture generator tsa-build.js (SignerInfo sid = the RFC 9679 thumbprint of the key). TEST ONLY.
import { readFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { decode } from '../cbor.js';
import { buildTsaToken } from './tsa-build.js';
import { signP256, scalarFromJwk } from './ecdsa-p256.js';
import { thumbprint, coseKeyFromKeyObject } from '../thumbprint.js';

const DIR = new URL('../../conformance/keys/ca/', import.meta.url);

export function loadTestTsa() {
  const privateKey = createPrivateKey(readFileSync(new URL('tsa.key.pem', DIR)));
  const jwk = privateKey.export({ format: 'jwk' });
  const coseKey = coseKeyFromKeyObject(createPublicKey(privateKey));
  const pin = JSON.parse(readFileSync(new URL('tsa.pin.json', DIR), 'utf8'));
  const kid = thumbprint(coseKey);
  if (Buffer.from(kid).toString('hex') !== pin.kid) throw new Error('the kid in tsa.pin.json is not the test TSA key');
  return { kid, coseKey, publicKey: createPublicKey(privateKey), pinnedCoseKey: decode(new Uint8Array(Buffer.from(pin.cose_key, 'hex'))), signRaw: (m) => signP256(scalarFromJwk(jwk), m), doc: { jwk } };
}

/** @returns { coseKey, timestamp(imprint 32 bytes, genTime s, { nonce }?) → token DER } */
export function testTsa() {
  const key = loadTestTsa();
  let serial = 1;
  return {
    coseKey: key.coseKey, publicKey: key.publicKey,
    timestamp: (imprint, genTime, { nonce } = {}) => buildTsaToken({ tsa: key }, null, { signer: 'tsa', imprint, genTime, serial: serial++, nonce }),
  };
}
