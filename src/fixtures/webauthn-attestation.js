// Szintetikus WebAuthn-regisztráció a MIP-SOLO-1 attesztációs engedőlistájának tesztjeihez: packed formátum x5c-lánccal
// (teszt-gyökér → attesztációs levél az id-fido-gen-ce-aaguid kiterjesztéssel), az authenticatorData attested credential
// datával. A kulcsok címkéből, az aláírás RFC 6979; futásonként bájtra azonos. TEST ONLY, hálózat nélkül.
import { createHash } from 'node:crypto';
import { encode } from '../cbor.js';
import { octet } from './der-write.js';
import { signP256, p1363ToDer, scalarFromLabel } from './ecdsa-p256.js';
import { keyMaterial, buildCertificate, name, OIDS } from './x509.js';

const sha256 = (...p) => new Uint8Array(createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest());
const NB = 1767225600; const NA = 2082758400;
export const RP_ID = 'approver.riftseal.test';

function chain(aaguid, label) {
  const root = keyMaterial(scalarFromLabel(`attestation-root/${label}`));
  const leaf = keyMaterial(scalarFromLabel(`attestation-leaf/${label}`));
  const rootName = name([[OIDS.o, 'RiftSeal test authenticator vendor'], [OIDS.cn, `test attestation root ${label}`]]);
  const rootDer = buildCertificate({ serial: 1, issuer: rootName, subject: rootName, notBefore: NB, notAfter: NA, subjectKey: root, issuerKey: root, ca: true });
  const leafDer = buildCertificate({
    serial: 2, issuer: rootName, subject: name([[OIDS.c, 'HU'], [OIDS.o, 'RiftSeal test authenticator vendor'], [OIDS.ou, 'Authenticator Attestation'], [OIDS.cn, `test authenticator ${label}`]]),
    notBefore: NB, notAfter: NA, subjectKey: leaf, issuerKey: root, ca: false, extra: [{ oid: OIDS.fidoAaguid, critical: false, value: octet(aaguid) }],
  });
  return { root, leaf, rootDer, leafDer };
}

function authData(aaguid, credKey) {
  const credId = sha256(new TextEncoder().encode('cred'), aaguid).subarray(0, 16);
  const coseKey = encode(new Map([[1, 2], [3, -7], [-1, 1], [-2, credKey.x], [-3, credKey.y]]));
  const flags = 0x01 | 0x04 | 0x40; // UP | UV | AT
  return new Uint8Array(Buffer.concat([sha256(new TextEncoder().encode(RP_ID)), Buffer.from([flags, 0, 0, 0, 1]), Buffer.from(aaguid), Buffer.from([0, credId.length]), Buffer.from(credId), Buffer.from(coseKey)]));
}

/**
 * @param o { label, aaguid (16 bájt), fmt = 'packed', self = false (x5c nélküli self-attestation), ecdaa = false,
 *   conveyance = 'direct', attestationTypes = ['basic_full'], hardware = true }
 * @returns { reg, mds }
 */
export function attestationFixture(o) {
  const aaguid = o.aaguid;
  const c = chain(aaguid, o.label);
  const cred = keyMaterial(scalarFromLabel(`credential/${o.label}`));
  const ad = authData(aaguid, cred);
  const clientDataHash = sha256(new TextEncoder().encode(`clientData/${o.label}`));
  const signer = o.self ? cred : c.leaf;
  const sig = p1363ToDer(signP256(signer.d, new Uint8Array(Buffer.concat([Buffer.from(ad), Buffer.from(clientDataHash)]))));
  const attStmt = new Map([['alg', -7], ['sig', sig]]);
  if (!o.self) attStmt.set('x5c', [c.leafDer]);
  if (o.ecdaa) attStmt.set('ecdaaKeyId', new Uint8Array(32));
  return {
    reg: { fmt: o.fmt ?? 'packed', attStmt, authData: ad, clientDataHash, conveyance: o.conveyance ?? 'direct' },
    mds: [{ aaguid: Buffer.from(aaguid).toString('hex'), attestationTypes: o.attestationTypes ?? ['basic_full'], hardware: o.hardware ?? true, roots: [c.rootDer] }],
  };
}
