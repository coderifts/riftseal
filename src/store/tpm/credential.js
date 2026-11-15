// TPM2_MakeCredential in software, on the verifier's side (the issuer, MIP-PROTO-19), for an ECC EK (TCG TPM 2.0 Library Part 1
// §24 "Credential Protection", §11.4.9.3 KDFe, §11.4.10.2 KDFa): seed = KDFe(SHA-256, Z, "IDENTITY", ephX, ekX);
// symKey = KDFa(seed, "STORAGE", AK-Name, —, 128); hmacKey = KDFa(seed, "INTEGRITY", —, —, 256);
// encIdentity = AES-128-CFB(symKey, IV = 0, TPM2B(secret)); credentialBlob = TPM2B(HMAC(hmacKey, encIdentity ‖ Name)) ‖ encIdentity;
// secret = TPMS_ECC_POINT(ephX, ephY). The real TPM2_ActivateCredential verifies and returns the secret.
import { createECDH, createHash, createHmac, createCipheriv, randomBytes } from 'node:crypto';
import { Writer } from './marshal.js';

const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const label = (s) => Buffer.concat([Buffer.from(s, 'ascii'), Buffer.from([0])]);

function kdfa(key, lab, contextU, contextV, bits) {
  const out = [];
  for (let i = 1; out.length * 32 * 8 < bits; i++) {
    out.push(createHmac('sha256', key).update(u32(i)).update(label(lab)).update(contextU).update(contextV).update(u32(bits)).digest());
  }
  return Buffer.concat(out).subarray(0, bits / 8);
}

function kdfe(z, lab, partyU, partyV, bits) {
  const out = [];
  for (let i = 1; out.length * 32 * 8 < bits; i++) {
    out.push(createHash('sha256').update(u32(i)).update(z).update(label(lab)).update(partyU).update(partyV).digest());
  }
  return Buffer.concat(out).subarray(0, bits / 8);
}

/** @param ek { x, y } (32 bytes each), name: the AK Name, credential: the secret (≤ 32 bytes) */
export function makeCredential({ ek, name, credential = new Uint8Array(randomBytes(32)) }) {
  const eph = createECDH('prime256v1');
  eph.generateKeys();
  const ephPub = eph.getPublicKey();
  const ephX = ephPub.subarray(1, 33); const ephY = ephPub.subarray(33, 65);
  const z = eph.computeSecret(Buffer.concat([Buffer.from([4]), Buffer.from(ek.x), Buffer.from(ek.y)]));
  const seed = kdfe(z, 'IDENTITY', ephX, Buffer.from(ek.x), 256);
  const symKey = kdfa(seed, 'STORAGE', Buffer.from(name), Buffer.alloc(0), 128);
  const hmacKey = kdfa(seed, 'INTEGRITY', Buffer.alloc(0), Buffer.alloc(0), 256);
  const plain = Buffer.from(new Writer().tpm2b(credential).bytes());
  const c = createCipheriv('aes-128-cfb', symKey, Buffer.alloc(16));
  const encIdentity = Buffer.concat([c.update(plain), c.final()]);
  const hmac = createHmac('sha256', hmacKey).update(encIdentity).update(name).digest();
  return {
    credential,
    credentialBlob: new Writer().tpm2b(hmac).raw(encIdentity).bytes(),
    secret: new Writer().tpm2b(ephX).tpm2b(ephY).bytes(),
  };
}
