// A regisztráció attesztációjának ellenőrzése (MIP-SOLO-1; a tulajdonosi objektum autentikátorára profiltól függetlenül,
// MIP-OBJ-27): `direct` vagy `enterprise` conveyance, kizárólag `packed` formátum x5c-lánccal (nincs self / basic_surrogate,
// nincs ecdaa), az aláírás az authenticatorData ‖ clientDataHash-en, a lánc a FIDO MDS3 `attestationRootCertificates`
// gyökeréig, az AAGUID a levél-tanúsítvány id-fido-gen-ce-aaguid kiterjesztésével egyezik, a típus `basic_full` vagy
// `attca` (az `anonca` kizárva), és szóló profilban hardveres biztonsági kulcs.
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

/** Az id-fido-gen-ce-aaguid kiterjesztés értéke a levél-tanúsítvány DER-jéből (OCTET STRING { OCTET STRING (16) }). */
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
    if (!certs[i].checkIssued(certs[i + 1]) || !certs[i].verify(certs[i + 1].publicKey)) throw new AttestationError('E_ATTESTATION_CHAIN', `az x5c[${i}] nem az x5c[${i + 1}] kiadása`);
  }
  const top = certs.at(-1);
  const ok = roots.some((r) => {
    const root = new X509Certificate(Buffer.from(r));
    return top.checkIssued(root) && top.verify(root.publicKey);
  });
  if (!ok) throw new AttestationError('E_ATTESTATION_CHAIN', 'a lánc nem az MDS3 attestationRootCertificates gyökeréig ér');
  return certs[0];
}

/**
 * @param reg { fmt, attStmt: Map, authData: Uint8Array, clientDataHash: Uint8Array, conveyance }
 * @param o { mds: [{ aaguid: hex, attestationTypes: string[], hardware: bool, roots: DER[] }], profile: 'solo' | 'owner' | 'team' }
 * @returns { aaguid, attestationType }
 */
export function checkRegistration(reg, { mds, profile }) {
  if (!['direct', 'enterprise'].includes(reg.conveyance)) throw new AttestationError('E_CONVEYANCE', 'a regisztráció direct vagy enterprise conveyance-szel (MIP-SOLO-1)');
  if (reg.fmt !== ALLOWED_FORMAT) throw new AttestationError('E_ATTESTATION_FORMAT', `a(z) ${reg.fmt} formátum az engedőlistán (packed) kívül esik (MIP-SOLO-1)`);
  const st = reg.attStmt;
  if (st.has('ecdaaKeyId')) throw new AttestationError('E_ECDAA', 'az ecdaa nem támogatott (MIP-SOLO-1)');
  const x5c = st.get('x5c');
  if (!Array.isArray(x5c) || x5c.length === 0) throw new AttestationError('E_SELF_ATTESTATION', 'packed self-attestation (x5c nélkül, basic_surrogate) elutasítva (MIP-SOLO-1)');
  if (st.get('alg') !== -7) throw new AttestationError('E_ATTESTATION_ALG', 'a packed attesztáció alg-ja -7 (ES256)');
  const ad = reg.authData;
  if (ad.length < 55 || (ad[32] & AT_FLAG) === 0) throw new AttestationError('E_AUTH_DATA', 'az authenticatorData nem hordoz attested credential datát');
  const aaguid = ad.subarray(37, 53);
  const leaf = new X509Certificate(Buffer.from(x5c[0]));
  const sigOk = cryptoVerify('sha256', Buffer.concat([Buffer.from(ad), Buffer.from(reg.clientDataHash)]), leaf.publicKey, st.get('sig'));
  if (!sigOk) throw new AttestationError('E_ATTESTATION_SIGNATURE', 'a packed attesztáció aláírása érvénytelen');
  const certAaguid = aaguidFromCertificate(x5c[0]);
  if (!certAaguid || Buffer.compare(Buffer.from(certAaguid), Buffer.from(aaguid)) !== 0) throw new AttestationError('E_AAGUID', 'az AAGUID nem egyezik a levél-tanúsítvány kiterjesztésével');
  const entry = mds.find((e) => e.aaguid === Buffer.from(aaguid).toString('hex'));
  if (!entry) throw new AttestationError('E_UNKNOWN_AUTHENTICATOR', 'az AAGUID nincs az MDS3-ban; ellenőrzött attesztáció nélkül nem számít');
  checkChain(x5c, entry.roots);
  const type = entry.attestationTypes.find((t) => ALLOWED_TYPES.includes(t));
  if (!type) throw new AttestationError('E_ATTESTATION_TYPE', `a típus (${entry.attestationTypes.join(', ')}) nem basic_full vagy attca (az anonca kizárva)`);
  if (profile === 'solo' && !entry.hardware) throw new AttestationError('E_NOT_HARDWARE_KEY', 'szóló profilban hardveres biztonsági kulcs kell (az AAGUID nem hardverkulcsé)');
  return { aaguid: new Uint8Array(aaguid), attestationType: type };
}
