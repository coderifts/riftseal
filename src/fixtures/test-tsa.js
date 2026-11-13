// A teszt-TSA (RFC 3161): a conformance/keys/ca/tsa.key.pem kulcsával (P-256, címkéből, determinisztikus RFC 6979 aláírással)
// TimeStampToken-t ad a kért imprintre és a megadott időre; a kulcs-pinje a conformance/keys/ca/tsa.pin.json. A tokenek
// a fixture-generátor tsa-build.js szerkezetét követik (SignerInfo sid = a kulcs RFC 9679 thumbprintje). TEST ONLY.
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
  if (Buffer.from(kid).toString('hex') !== pin.kid) throw new Error('a tsa.pin.json kid-je nem a teszt-TSA kulcsáé');
  return { kid, coseKey, publicKey: createPublicKey(privateKey), pinnedCoseKey: decode(new Uint8Array(Buffer.from(pin.cose_key, 'hex'))), signRaw: (m) => signP256(scalarFromJwk(jwk), m), doc: { jwk } };
}

/** @returns { coseKey, timestamp(imprint 32 bájt, genTime s) → token DER } */
export function testTsa() {
  const key = loadTestTsa();
  let serial = 1;
  return {
    coseKey: key.coseKey, publicKey: key.publicKey,
    timestamp: (imprint, genTime) => buildTsaToken({ tsa: key }, null, { signer: 'tsa', imprint, genTime, serial: serial++ }),
  };
}
