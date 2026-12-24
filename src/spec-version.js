// schema-1 (D8, MIP 1.2as U-196): the spec version of a 2.1 object, carried in its COSE protected header and marked
// must-understand with `crit` (RFC 9052 §3.1). The value names the MIP release whose closed 2.1 field table the payload follows; a
// verifier reads it first and checks the payload with that version's table. An object without it (every object before 1.2as
// U-196, the golden corpus included) is checked with the 1.2ar table, unchanged. A version a verifier does not know is
// "unsupported spec version" (E_SPEC_VERSION_UNSUPPORTED, the verdict UNKNOWN_PROFILE_VERSION per MIP-VER-21), not a schema error.
// The same field in a bundle's pin.json versions the bundle format, with the same rule.

/** The protected header label (a text label, RFC 9052 §3: label = int / tstr). */
export const SPEC_VERSION_LABEL = 'spec_version';
/** The COSE `crit` header parameter (RFC 9052 §3.1, label 2). */
export const CRIT_LABEL = 2;
/** The table version of an object or a bundle without the field. */
export const LEGACY_SPEC_VERSION = '1.2ar';
/**
 * The table version a producer writes now (schema-3, 1.2as U-198: the four receipt fields of D8 and the optional failure report fields;
 * semakor-a-3b, 1.2av: the Permit `decision` and `auto_pattern` fields and the interactive pattern's three fields).
 */
export const CURRENT_SPEC_VERSION = '1.2av';
/**
 * The table versions this implementation knows (the verifiers hold one closed table per version). schema-4 (1.2at U-200): 1.2at adds
 * the key change row of MIP-DEF-22; its other rows are those of 1.2as. semakor-a-3b (1.2av, MIP-VER-33): 1.2av changes the Permit rows
 * (`decision`, `auto_pattern`) and the policy's `interactive_patterns` element; its other rows are those of 1.2at.
 */
export const SPEC_VERSIONS = Object.freeze(['1.2ar', '1.2as', '1.2at', '1.2av']);
/** schema-4 (1.2at U-200), semakor-a-3b (1.2av): the newest table version (the schemas/ files mirror it). */
export const LATEST_SPEC_VERSION = '1.2av';
/** schema-4 (1.2at U-200): the owner key change object of MIP-DEF-22, a 2.1 object since table version 1.2at. */
export const KEY_CHANGE_TYP = 'application/vnd.riftseal.key-change.v1+cwt';
export const E_SPEC_VERSION_UNSUPPORTED = 'E_SPEC_VERSION_UNSUPPORTED';

/** The `typ` of the 2.1 CWT objects (ten, and since 1.2at the key change): the only objects that carry the field. */
export const TABLE_TYPS = Object.freeze([
  'application/vnd.riftseal.permit.v1+cwt',
  'application/vnd.riftseal.receipt.v1+cwt',
  'application/vnd.riftseal.countersignature.v1+cwt',
  'application/vnd.riftseal.mandate.v1+cwt',
  'application/vnd.riftseal.policy.v1+cwt',
  'application/vnd.riftseal.revocation-snapshot.v1+cwt',
  'application/vnd.riftseal.key-register.v1+cwt',
  'application/vnd.riftseal.key-status-snapshot.v1+cwt',
  'application/vnd.riftseal.server-statement.v1+cwt',
  'application/vnd.riftseal.mandate-history.v1+cwt',
  KEY_CHANGE_TYP,
]);

/**
 * schema-4 (1.2at U-200): an object carries its own table version: the version in which its row last changed. The key change object
 * keeps 1.2at (its row is new there, and 1.2av does not change it); the Permit is written as 1.2av (its decision and auto_pattern rows,
 * semakor-a-3b); every other 2.1 object takes CURRENT_SPEC_VERSION, 1.2av.
 */
const OWN_VERSION = Object.freeze({ [KEY_CHANGE_TYP]: '1.2at', 'application/vnd.riftseal.permit.v1+cwt': '1.2av' });

/** The spec version a producer writes for `typ` by default: the object's own table version on a 2.1 object, none elsewhere. */
export const defaultSpecVersion = (typ) => (TABLE_TYPS.includes(typ) ? OWN_VERSION[typ] ?? CURRENT_SPEC_VERSION : null);

/** The unsupported-version message (the same text in both verifiers). */
export const unsupportedMessage = (where, v) => `unsupported spec version ${JSON.stringify(v)} in ${where}: this verifier knows ${SPEC_VERSIONS.join(', ')} (and objects without the field, read as ${LEGACY_SPEC_VERSION})`;
