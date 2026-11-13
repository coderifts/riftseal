// A teszt-TPM-gyártó (MIP-PROTO-19): determinisztikus gyökér-CA (a kulcs címkéből, RFC 6979), amely a swtpm-példány EK-jára
// EK-tanúsítványt ad; a gyökér DER-je a policy `tpm_vendor_roots`-ába kerül. Az EK a swtpm saját seedjéből jön, ezért az
// EK-tanúsítvány futásidőben készül. TEST ONLY.
import { scalarFromLabel } from './ecdsa-p256.js';
import { keyMaterial, publicKeyMaterial, buildCertificate, name, OIDS } from './x509.js';

const NB = 1767225600; const NA = 2082758400;

export function tpmVendor(label = 'tpm-vendor-root') {
  const root = keyMaterial(scalarFromLabel(label));
  const rootName = name([[OIDS.o, 'RiftSeal test TPM vendor'], [OIDS.cn, `test TPM vendor root (${label})`]]);
  const rootDer = buildCertificate({ serial: 1, issuer: rootName, subject: rootName, notBefore: NB, notAfter: NA, subjectKey: root, issuerKey: root, ca: true });
  let serial = 100;
  return {
    rootDer,
    /** EK-tanúsítvány a TPM EK pontjára (x, y). */
    issueEkCert({ x, y }) {
      const s = serial++;
      return {
        serial: s.toString(16).padStart(2, '0'),
        der: buildCertificate({ serial: s, issuer: rootName, subject: name([[OIDS.o, 'RiftSeal test TPM vendor'], [OIDS.cn, `test EK ${s}`]]), notBefore: NB, notAfter: NA, subjectKey: publicKeyMaterial(x, y), issuerKey: root, ca: false }),
      };
    },
  };
}
