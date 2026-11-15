// Registration attestation check (MIP-SOLO-1; for the owner object's authenticator regardless of profile, MIP-OBJ-27):
// `direct` or `enterprise` conveyance, only the `packed` format with an x5c chain (no self / basic_surrogate, no ecdaa), the
// signature over authenticatorData ‖ clientDataHash, the chain up to a FIDO MDS3 `attestationRootCertificates` root, the AAGUID
// matches the leaf certificate's id-fido-gen-ce-aaguid extension, the type is `basic_full` or `attca` (`anonca` excluded), and
// in the solo profile a hardware security key.
import { X509Certificate, verify as cryptoVerify } from 'node:crypto';
import { ALLOWED_FORMAT, ALLOWED_TYPES } from './webauthn.js';

const AAGUID_EXT = Buffer.from('060b2b0601040182e51c010104', 'hex'); // DER OID 1.3.6.1.4.1.45724.1.1.4
const AT_FLAG = 0x40;

export class AttestationError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'AttestationError';
    this.code = code;
  }
}

/** The id-fido-gen-ce-aaguid extension value from the leaf certificate DER (OCTET STRING { OCTET STRING (16) }). */
export function aaguidFromCertificate(der) {
  const b = Buffer.from(der);
  const i = b.indexOf(AAGUID_EXT);
  if (i < 0) return null;
  let p = i + AAGUID_EXT.length;
  if (b[p] === 0x01) p += 3; // critical BOOLEAN
  if (b[p] !== 0x04 || b[p + 2] !== 0x04 || b[p + 3] !== 0x10) return null;
  return new Uint8Array(b.subarray(p + 4, p + 20));
}

function checkChain(x5c, roots) {
  const certs = x5c.map((d) => new X509Certificate(Buffer.from(d)));
  for (let i = 0; i + 1 < certs.length; i++) {
    if (!certs[i].checkIssued(certs[i + 1]) || !certs[i].verify(certs[i + 1].publicKey)) throw new AttestationError('E_ATTESTATION_CHAIN', `x5c[${i}] is not issued by x5c[${i + 1}]`);
  }
  const top = certs.at(-1);
  const ok = roots.some((r) => {
    const root = new X509Certificate(Buffer.from(r));
    return top.checkIssued(root) && top.verify(root.publicKey);
  });
  if (!ok) throw new AttestationError('E_ATTESTATION_CHAIN', 'the chain does not reach an MDS3 attestationRootCertificates root');
  return certs[0];
}

/**
 * @param reg { fmt, attStmt: Map, authData: Uint8Array, clientDataHash: Uint8Array, conveyance }
 * @param o { mds: [{ aaguid: hex, attestationTypes: string[], hardware: bool, roots: DER[] }], profile: 'solo' | 'owner' | 'team' }
 * @returns { aaguid, attestationType }
 */
export function checkRegistration(reg, { mds, profile }) {
  if (!['direct', 'enterprise'].includes(reg.conveyance)) throw new AttestationError('E_CONVEYANCE', 'registration requires direct or enterprise conveyance (MIP-SOLO-1)');
  if (reg.fmt !== ALLOWED_FORMAT) throw new AttestationError('E_ATTESTATION_FORMAT', `the ${reg.fmt} format is outside the allow list (packed) (MIP-SOLO-1)`);
  const st = reg.attStmt;
  if (st.has('ecdaaKeyId')) throw new AttestationError('E_ECDAA', 'ecdaa is not supported (MIP-SOLO-1)');
  const x5c = st.get('x5c');
  if (!Array.isArray(x5c) || x5c.length === 0) throw new AttestationError('E_SELF_ATTESTATION', 'packed self-attestation (without x5c, basic_surrogate) rejected (MIP-SOLO-1)');
  if (st.get('alg') !== -7) throw new AttestationError('E_ATTESTATION_ALG', 'the packed attestation alg must be -7 (ES256)');
  const ad = reg.authData;
  if (ad.length < 55 || (ad[32] & AT_FLAG) === 0) throw new AttestationError('E_AUTH_DATA', 'the authenticatorData carries no attested credential data');
  const aaguid = ad.subarray(37, 53);
  const leaf = new X509Certificate(Buffer.from(x5c[0]));
  const sigOk = cryptoVerify('sha256', Buffer.concat([Buffer.from(ad), Buffer.from(reg.clientDataHash)]), leaf.publicKey, st.get('sig'));
  if (!sigOk) throw new AttestationError('E_ATTESTATION_SIGNATURE', 'the packed attestation signature is invalid');
  const certAaguid = aaguidFromCertificate(x5c[0]);
  if (!certAaguid || Buffer.compare(Buffer.from(certAaguid), Buffer.from(aaguid)) !== 0) throw new AttestationError('E_AAGUID', 'the AAGUID does not match the leaf certificate extension');
  const entry = mds.find((e) => e.aaguid === Buffer.from(aaguid).toString('hex'));
  if (!entry) throw new AttestationError('E_UNKNOWN_AUTHENTICATOR', 'the AAGUID is not in MDS3; it does not count without verified attestation');
  checkChain(x5c, entry.roots);
  const type = entry.attestationTypes.find((t) => ALLOWED_TYPES.includes(t));
  if (!type) throw new AttestationError('E_ATTESTATION_TYPE', `the type (${entry.attestationTypes.join(', ')}) is not basic_full or attca (anonca excluded)`);
  if (profile === 'solo' && !entry.hardware) throw new AttestationError('E_NOT_HARDWARE_KEY', 'the solo profile requires a hardware security key (the AAGUID is not a hardware key)');
  return { aaguid: new Uint8Array(aaguid), attestationType: type };
}
