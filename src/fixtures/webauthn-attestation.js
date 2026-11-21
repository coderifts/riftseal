// Synthetic WebAuthn registration for the tests of the MIP-SOLO-1 attestation allowlist: packed format with an x5c chain
// (test root → attestation leaf with the id-fido-gen-ce-aaguid extension), authenticatorData with attested credential
// data. Keys from labels, RFC 6979 signatures; byte-identical per run. TEST ONLY, no network.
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

function authData(aaguid, credKey, rpId = RP_ID) {
  const credId = sha256(new TextEncoder().encode('cred'), aaguid).subarray(0, 16);
  const coseKey = encode(new Map([[1, 2], [3, -7], [-1, 1], [-2, credKey.x], [-3, credKey.y]]));
  const flags = 0x01 | 0x04 | 0x40; // UP | UV | AT
  return new Uint8Array(Buffer.concat([sha256(new TextEncoder().encode(rpId)), Buffer.from([flags, 0, 0, 0, 1]), Buffer.from(aaguid), Buffer.from([0, credId.length]), Buffer.from(credId), Buffer.from(coseKey)]));
}

/**
 * @param o { label, aaguid (16 bytes), fmt = 'packed', self = false (self-attestation without x5c), ecdaa = false,
 *   conveyance = 'direct', attestationTypes = ['basic_full'], hardware = true, rpId, clientDataJSON (bytes: the attestation signs
 *   over its hash, and `response` is the PublicKeyCredential.toJSON() form of the registration, approver-2) }
 * @returns { reg, mds, response }
 */
export function attestationFixture(o) {
  const aaguid = o.aaguid;
  const c = chain(aaguid, o.label);
  const cred = keyMaterial(scalarFromLabel(`credential/${o.label}`));
  const ad = authData(aaguid, cred, o.rpId ?? RP_ID);
  const clientDataHash = o.clientDataJSON ? sha256(o.clientDataJSON) : sha256(new TextEncoder().encode(`clientData/${o.label}`));
  const signer = o.self ? cred : c.leaf;
  const sig = p1363ToDer(signP256(signer.d, new Uint8Array(Buffer.concat([Buffer.from(ad), Buffer.from(clientDataHash)]))));
  const attStmt = new Map([['alg', -7], ['sig', sig]]);
  if (!o.self) attStmt.set('x5c', [c.leafDer]);
  if (o.ecdaa) attStmt.set('ecdaaKeyId', new Uint8Array(32));
  const fmt = o.fmt ?? 'packed';
  const credId = ad.subarray(55, 55 + ad[54]);
  const b64u = (b) => Buffer.from(b).toString('base64url');
  const response = o.clientDataJSON ? {
    id: b64u(credId), rawId: b64u(credId), type: 'public-key',
    response: { clientDataJSON: b64u(o.clientDataJSON), attestationObject: b64u(encode(new Map([['fmt', fmt], ['attStmt', attStmt], ['authData', ad]]))), transports: ['usb'] },
  } : null;
  return {
    response,
    reg: { fmt, attStmt, authData: ad, clientDataHash, conveyance: o.conveyance ?? 'direct' },
    mds: [{ aaguid: Buffer.from(aaguid).toString('hex'), attestationTypes: o.attestationTypes ?? ['basic_full'], hardware: o.hardware ?? true, roots: [c.rootDer] }],
  };
}

/**
 * approver-2 (TEST ONLY, the e2e bridge): a packed attestation statement over a given authenticator data and client data hash, from
 * the test chain of `label` (root → leaf with the id-fido-gen-ce-aaguid extension of the authData's AAGUID). The CDP virtual
 * authenticator's own "Chromium Batch Certificate" carries no matching AAGUID extension, so its attestation never passes
 * checkRegistration; the e2e test re-attests the browser's authData with this chain and gives the root as its MDS entry.
 * @returns { attStmt, mds }
 */
export function attestWith({ label, authData, clientDataHash }) {
  const aaguid = authData.subarray(37, 53);
  const c = chain(aaguid, label);
  const sig = p1363ToDer(signP256(c.leaf.d, new Uint8Array(Buffer.concat([Buffer.from(authData), Buffer.from(clientDataHash)]))));
  return {
    attStmt: new Map([['alg', -7], ['sig', sig], ['x5c', [c.leafDer]]]),
    mds: [{ aaguid: Buffer.from(aaguid).toString('hex'), attestationTypes: ['basic_full'], hardware: true, roots: [c.rootDer] }],
  };
}
