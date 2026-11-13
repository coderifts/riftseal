// A kibocsátó rögzített értékei. A wire-verzió a `/v1` (MIP-WIRE-18); a MIP azonosító-karakterlánca a 0. szakaszé.
export const MIP_VERSION = 'riftseal-mip/1.0';
/** Az elfogadott MIP-verziók (MIP-PROTO-34: az aktuális vagy újabb); az ismert régebbiek név szerint elutasítva. */
export const ACCEPTED_MIP_VERSIONS = Object.freeze(['riftseal-mip/1.0']);
export const ISSUER_NAME = 'issuer.riftseal.test';
export const CONTENT_TYPE = 'application/cbor';
export const LEEWAY = 30; // MIP-OBJ-4
export const PERMIT_MAX_TTL = 3600; // MIP-OBJ-4
export const BREAK_GLASS_MAX_SECONDS = 15 * 60; // MIP-PROTO-35
export const MIN_NONCE = 16; // MIP-DEF-20, MIP-PROTO-42: legalább 128 bit
/** MIP-PROTO-35 (MIP 1.2an): a break-glass indok-kódjainak zárt listája. */
export const BREAK_GLASS_REASONS = Object.freeze(['incident', 'outage', 'security_fix']);
/** MIP-GIT-2, MIP-GIT-27 (MIP 1.2an 2.2 kivételei): a git-nonce a két nyers 20 bájtos OID összefűzése. */
export const GIT_OID_LENGTH = 20;

export const TYP = Object.freeze({
  permit: 'application/vnd.riftseal.permit.v1+cwt',
  countersignature: 'application/vnd.riftseal.countersignature.v1+cwt',
  'revocation-snapshot': 'application/vnd.riftseal.revocation-snapshot.v1+cwt',
  'key-register': 'application/vnd.riftseal.key-register.v1+cwt',
  'key-status-snapshot': 'application/vnd.riftseal.key-status-snapshot.v1+cwt',
  'activation-evidence': 'application/vnd.riftseal.activation-evidence.v1+cwt',
  'canary-blocklist': 'application/vnd.riftseal.canary-blocklist.v1+cwt',
  'owner-reattestation': 'application/vnd.riftseal.owner-reattestation.v1+cwt',
  mandate: 'application/vnd.riftseal.mandate.v1+cwt',
  policy: 'application/vnd.riftseal.policy.v1+cwt',
  receipt: 'application/vnd.riftseal.receipt.v1+cwt',
  'sampling-record': 'application/vnd.riftseal.sampling-record.v1+cwt',
  'failure-report': 'application/vnd.riftseal.failure-report.v1+cwt',
  'server-statement': 'application/vnd.riftseal.server-statement.v1+cwt',
});
