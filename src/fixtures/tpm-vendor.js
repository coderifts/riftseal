// The test TPM vendor (MIP-PROTO-19): a deterministic root CA (key from a label, RFC 6979) that issues an EK certificate for
// the EK of the swtpm instance; the root DER goes into the policy `tpm_vendor_roots`. The EK comes from the swtpm's own seed, so
// the EK certificate is made at runtime. TEST ONLY.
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
    /** EK certificate for the TPM EK point (x, y). */
    issueEkCert({ x, y }) {
      const s = serial++;
      return {
        serial: s.toString(16).padStart(2, '0'),
        der: buildCertificate({ serial: s, issuer: rootName, subject: name([[OIDS.o, 'RiftSeal test TPM vendor'], [OIDS.cn, `test EK ${s}`]]), notBefore: NB, notAfter: NA, subjectKey: publicKeyMaterial(x, y), issuerKey: root, ca: false }),
      };
    },
  };
}
