// Deterministic generation of the test CA and TLS certificates (MIP-PROTO-7, MIP-WIRE-18) under conformance/keys/ca/:
// CA, server certificate (localhost, 127.0.0.1) and three client certificates (in-scope SPIFFE URI SAN,
// out-of-scope SPIFFE URI SAN, no SAN). The keys derive from their labels, the signature is RFC 6979, so two
// runs are byte-identical. The CA is local to the tests only: it does not touch any system trust store. TEST ONLY.
import { mkdirSync, writeFileSync } from 'node:fs';
import { scalarFromLabel } from './ecdsa-p256.js';
import { createPublicKey } from 'node:crypto';
import { keyMaterial, buildCertificate, name, toPem, OIDS } from './x509.js';
import { thumbprint, coseKeyFromKeyObject } from '../thumbprint.js';
import { encode } from '../cbor.js';

const DIR = new URL('../../conformance/keys/ca/', import.meta.url);
const HEADER = '# test material, not a secret: RiftSeal test CA (MIP-PROTO-7); not for production use\n';
const NOT_BEFORE = 1767225600; // 2026-01-01T00:00:00Z
const NOT_AFTER = 2082758400; // 2036-01-01T00:00:00Z
export const SPIFFE_IN_SCOPE = 'spiffe://riftseal.test/workload/wl-test-1';
export const SPIFFE_OUT_OF_SCOPE = 'spiffe://riftseal.test/workload/wl-other';

const ORG = [OIDS.o, 'RiftSeal test material'];

export const CERT_SPEC = [
  { file: 'server', cn: 'localhost', serial: 2, eku: [OIDS.serverAuth], san: [{ dns: 'localhost' }, { ip: '127.0.0.1' }] },
  { file: 'client-in-scope', cn: 'wl-test-1', serial: 3, eku: [OIDS.clientAuth], san: [{ uri: SPIFFE_IN_SCOPE }] },
  { file: 'client-out-of-scope', cn: 'wl-other', serial: 4, eku: [OIDS.clientAuth], san: [{ uri: SPIFFE_OUT_OF_SCOPE }] },
  { file: 'client-no-san', cn: 'wl-no-san', serial: 5, eku: [OIDS.clientAuth], san: [] },
  // P2b: the test TSA (RFC 3161 §2.3: id-kp-timeStamping as a critical extended key usage); the verifier checks with a key pin
  { file: 'tsa', cn: 'RiftSeal test TSA', serial: 6, eku: [OIDS.timeStamping], ekuCritical: true, san: [] },
];

/** The file contents: { 'ca.cert.pem': …, 'ca.key.pem': …, '<name>.cert.pem': …, '<name>.key.pem': … }. */
export function generateCerts() {
  const caKey = keyMaterial(scalarFromLabel('tls-ca'));
  const caName = name([ORG, [OIDS.cn, 'RiftSeal test CA']]);
  const files = {};
  const caDer = buildCertificate({ serial: 1, issuer: caName, subject: caName, notBefore: NOT_BEFORE, notAfter: NOT_AFTER, subjectKey: caKey, issuerKey: caKey, ca: true, pathLen: 0 });
  files['ca.cert.pem'] = HEADER + toPem(caDer);
  files['ca.key.pem'] = HEADER + caKey.pem;
  for (const s of CERT_SPEC) {
    const k = keyMaterial(scalarFromLabel(`tls-${s.file}`));
    const der = buildCertificate({
      serial: s.serial, issuer: caName, subject: name([ORG, [OIDS.cn, s.cn]]), notBefore: NOT_BEFORE, notAfter: NOT_AFTER,
      subjectKey: k, issuerKey: caKey, ca: false, eku: s.eku, ekuCritical: s.ekuCritical, san: s.san,
    });
    files[`${s.file}.cert.pem`] = HEADER + toPem(der);
    files[`${s.file}.key.pem`] = HEADER + k.pem;
  }
  // the test TSA key pin (in the pin.json issuer_keys form: RFC 9679 kid and the COSE_Key in hex)
  const tsa = keyMaterial(scalarFromLabel('tls-tsa'));
  const cose = coseKeyFromKeyObject(createPublicKey(tsa.privateKey));
  files['tsa.pin.json'] = JSON.stringify({ warning: 'test material, not a secret: the test TSA key pin (MIP-OBJ-28, MIP-DEF-23)', kid: Buffer.from(thumbprint(cose)).toString('hex'), cose_key: Buffer.from(encode(cose)).toString('hex') }, null, 2) + '\n';
  return files;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  mkdirSync(DIR, { recursive: true });
  const files = generateCerts();
  for (const [n, c] of Object.entries(files)) writeFileSync(new URL(n, DIR), c);
  console.log(`${Object.keys(files).length} test certificates and keys written under conformance/keys/ca/`);
}
