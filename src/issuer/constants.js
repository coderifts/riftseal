// Fixed issuer values. The wire version is `/v1` (MIP-WIRE-18); the MIP identifier string is the one in section 0.
export const MIP_VERSION = 'riftseal-mip/1.0';
/** Accepted MIP versions (MIP-PROTO-34: the current one or newer); known older ones are rejected by name. */
export const ACCEPTED_MIP_VERSIONS = Object.freeze(['riftseal-mip/1.0']);
export const ISSUER_NAME = 'issuer.riftseal.test';
export const CONTENT_TYPE = 'application/cbor';
export const LEEWAY = 30; // MIP-OBJ-4
export const PERMIT_MAX_TTL = 3600; // MIP-OBJ-4
/** fix-081 (U-240): what a gate's Permit lives beyond the gate's own window, and the longest window a gate can have with it. */
export const WINDOW_MARGIN_S = 60;
export const GATE_WINDOW_MAX_S = PERMIT_MAX_TTL - WINDOW_MARGIN_S;
export const BREAK_GLASS_MAX_SECONDS = 15 * 60; // MIP-PROTO-35
export const MIN_NONCE = 16; // MIP-DEF-20, MIP-PROTO-42: at least 128 bits
/** MIP-PROTO-35 (MIP 1.2an): the closed list of break-glass reason codes. */
export const BREAK_GLASS_REASONS = Object.freeze(['incident', 'outage', 'security_fix']);
/** MIP-GIT-2, MIP-GIT-27 (MIP 1.2an 2.2 exceptions): the git nonce is the concatenation of two raw 20-byte OIDs. */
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
  // MIP 1.2as U-188: the owner-signed writer baseline of the work repo inventory (MIP-GIT-18)
  'writer-baseline': 'application/vnd.riftseal.writer-baseline.v1+cwt',
  mandate: 'application/vnd.riftseal.mandate.v1+cwt',
  policy: 'application/vnd.riftseal.policy.v1+cwt',
  receipt: 'application/vnd.riftseal.receipt.v1+cwt',
  'sampling-record': 'application/vnd.riftseal.sampling-record.v1+cwt',
  'failure-report': 'application/vnd.riftseal.failure-report.v1+cwt',
  'server-statement': 'application/vnd.riftseal.server-statement.v1+cwt',
  // schema-4 (MIP 1.2at U-200): the owner key change object of MIP-DEF-22
  'key-change': 'application/vnd.riftseal.key-change.v1+cwt',
});
