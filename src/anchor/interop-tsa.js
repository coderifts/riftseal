// The RFC 3161 interop profile (adopted negative cases of MIP-OBJ-28, MIP-CONF-299…307; EMILIA `timestamp-proof.v1.json`): the
// `verifyTimestampProof(timestamp_proof, expected_digest, pinned_tsa_keys)` form of the vectors, with real (openssl) RSA/SHA-256 tokens,
// an issuerAndSerialNumber sid and an SPKI key pin. The TSA check of the MIP path (src/anchor-tsa.js `verifyTsaToken`: ESP256 or
// Ed25519, the sid is the RFC 9679 thumbprint of the key) is unchanged; this module uses the same DER reader with a wider signer
// profile, and only serves to measure the interop vectors (neither the verifier nor the issuer calls it).
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { DerError, oid, octets } from '../der.js';
import { OID, parseToken, tstInfo, attributes } from '../anchor-tsa.js';
import { sameBytes } from '../verifier/keys.js';

const RSA = Object.freeze(['1.2.840.113549.1.1.1', '1.2.840.113549.1.1.11']); // rsaEncryption, sha256WithRSAEncryption
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

const result = (verified, code, extra = {}) => ({ verified, code, ...extra });

/** `sha256:<64 hex>` or bare 64 hex; otherwise null. */
export function parseExpectedDigest(s) {
  const m = /^(?:sha256:)?([0-9a-f]{64})$/.exec(typeof s === 'string' ? s : '');
  return m ? new Uint8Array(Buffer.from(m[1], 'hex')) : null;
}

function pinnedKeys(pins) {
  if (!pins || typeof pins !== 'object') return { error: 'E_PINNED_KEY' };
  const list = Object.values(pins);
  if (!list.length) return { error: 'E_UNPINNED' };
  const keys = [];
  for (const b of list) {
    if (typeof b !== 'string' || !B64.test(b)) return { error: 'E_PINNED_KEY' };
    try { keys.push(createPublicKey({ key: Buffer.from(b, 'base64'), format: 'der', type: 'spki' })); } catch { return { error: 'E_PINNED_KEY' }; }
  }
  return { keys };
}

/** @returns { verified: bool, code: null | E_… , genTime } */
export function verifyTimestampProof(proof, expectedDigest, pins) {
  if (typeof proof !== 'string' || proof.length === 0) return result(false, 'E_MISSING_TOKEN');
  const expected = parseExpectedDigest(expectedDigest);
  if (!expected) return result(false, 'E_EXPECTED_DIGEST');
  const pk = pinnedKeys(pins);
  if (pk.error) return result(false, pk.error);
  if (!B64.test(proof)) return result(false, 'E_ANCHOR_FORMAT');
  let t; let info; let md;
  try {
    t = parseToken(new Uint8Array(Buffer.from(proof, 'base64')), { sidAny: true });
    info = tstInfo(t.eContent);
    const attrs = attributes(t.signedAttrs);
    const ct = attrs.get(OID.contentType);
    if (!ct || oid(ct) !== OID.tstInfo) return result(false, 'E_ANCHOR_FORMAT');
    md = attrs.get(OID.messageDigest) ? octets(attrs.get(OID.messageDigest)) : null;
  } catch (e) {
    if (e instanceof DerError || e?.name === 'AnchorError') return result(false, e.code ?? 'E_ANCHOR_FORMAT');
    throw e;
  }
  if (info.hashAlg !== OID.sha256 || !sameBytes(info.hashed, expected)) return result(false, 'E_TSA_IMPRINT');
  if (!RSA.includes(t.sigAlg.oid) || t.digestAlg !== OID.sha256) return result(false, 'E_ANCHOR_FORMAT');
  if (!md || !sameBytes(md, new Uint8Array(createHash('sha256').update(t.eContent).digest()))) return result(false, 'E_ANCHOR_FORMAT');
  const tbs = new Uint8Array(t.signedAttrs.bytes); tbs[0] = 0x31; // RFC 5652 §5.4
  const ok = pk.keys.some((k) => k.asymmetricKeyType === 'rsa' && cryptoVerify('sha256', tbs, k, t.signature));
  return ok ? result(true, null, { genTime: info.genTime }) : result(false, 'E_ANCHOR_SIGNATURE');
}
