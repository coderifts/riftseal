// The 2.1 consume record (MIP 1.2an, MIP-OBJ-26, MIP-OBJ-34, MIP-PROTO-19): its field sets, closed enums and type rules, one source for
// the store writer (src/store/soft/record.js, E_SCHEMA) and the offline verifier (src/verifier/consume-leaf.js, E_CONSUME_LEAF_SCHEMA;
// schema-2, 1.2as U-197). test/consume-record-rule.test.js measures the sets and enums against the MIP 2.1 row and the rule texts; the
// Python verifier generates the same from the MIP (python/tools/gen_schema21.py → riftseal_verifier/verifier/consume_record21.py).

export const MUTATION_TYPES = Object.freeze(['ATTEMPTED', 'COMMITTED', 'REJECTED', 'RECONCILING', 'CANARY_IMPORT']);
export const STATES = Object.freeze(['ATTEMPTED', 'COMMITTED', 'REJECTED', 'RECONCILING']);
export const REASONS = Object.freeze(['wire_mismatch', 'predicate_mismatch', 'diff_mismatch', 'store_conflict', 'cas_conflict', 'other']);
export const OUTCOMES = Object.freeze(['APPROVED_REQUEST', 'REQUEST_DISPATCHED', 'UNCERTAIN', 'TRANSITION_OBSERVED']);
/** The releasing leaf may carry `wire_evidence_hash` (MIP-OBJ-26). */
export const EVIDENCE_REASONS = Object.freeze(['wire_mismatch', 'cas_conflict']);
/** The fields of a record with a jti (the 2.1 row without `list_hash`) and of the CANARY_IMPORT leaf. */
export const JTI_KEYS = Object.freeze(['id', 'jti', 'package_digest', 'binding_index', 'writer_epoch', 'state', 'attempted_at', 'time_error_bound', 'reason', 'wire_evidence_hash', 'outcome']);
export const CANARY_KEYS = Object.freeze(['id', 'state', 'list_hash']);
const MAX_UINT = Number.MAX_SAFE_INTEGER; // 1.2an: 2^53 − 1

const isBytes = (v, n) => v instanceof Uint8Array && (n === undefined || v.length === n);
export const isRecordUint = (v) => Number.isSafeInteger(v) && v >= 0 && v <= MAX_UINT;
const sameKeySet = (rec, keys) => rec.size === keys.length && keys.every((k) => rec.has(k));
/**
 * schema-3: a value named in a text, the same in both verifiers (python consume_record.py `_shown`): a scalar as itself (null, true,
 * false, the integer, the text), a bstr, an array or a map by its CBOR type name, not the host representation.
 */
export function shownValue(v) {
  if (v instanceof Uint8Array) return 'bstr';
  if (Array.isArray(v)) return 'array';
  if (v instanceof Map) return 'map';
  return String(v);
}

function idIssue(id) {
  if (!Array.isArray(id) || id.length !== 3) return 'the mutation id must be a three-element array';
  const [jti, type, seq] = id;
  if (!MUTATION_TYPES.includes(type)) return `unknown mutation_type: ${shownValue(type)}`;
  if (!isBytes(seq, 8)) return 'the sequence number must be an 8-byte bstr';
  if (type === 'CANARY_IMPORT' ? jti !== null : !isBytes(jti, 16)) return 'the jti must be 16 bytes, null for a canary import';
  return null;
}

function canaryIssue(rec) {
  if (!sameKeySet(rec, CANARY_KEYS)) return 'the CANARY_IMPORT leaf fields are: id, state, list_hash (it must not contain a raw entry hash)';
  if (rec.get('state') !== 'COMMITTED') return 'the CANARY_IMPORT leaf state must be COMMITTED';
  if (!isBytes(rec.get('list_hash'), 32)) return 'list_hash must be 32 bytes';
  return null;
}

function jtiRecordIssue(rec) {
  if (!sameKeySet(rec, JTI_KEYS)) return 'the consume record field set must be the 2.1 row';
  const [jti, type] = rec.get('id');
  if (!isBytes(rec.get('jti'), 16) || Buffer.compare(Buffer.from(rec.get('jti')), Buffer.from(jti)) !== 0) return 'the jti must match the jti of the mutation id';
  if (!isBytes(rec.get('package_digest'), 32)) return 'package_digest must be 32 bytes';
  for (const k of ['binding_index', 'writer_epoch', 'attempted_at', 'time_error_bound']) {
    if (!isRecordUint(rec.get(k))) return `${k} must be a uint`;
  }
  const state = rec.get('state');
  if (!STATES.includes(state) || state !== type) return 'state must be from the MIP-OBJ-34 enum and match mutation_type';
  const reason = rec.get('reason');
  if (state === 'REJECTED' ? !REASONS.includes(reason) : reason !== null) return `reason must be from the closed enum with REJECTED, otherwise null (${shownValue(reason)})`;
  const ev = rec.get('wire_evidence_hash');
  if (ev !== null && !(isBytes(ev, 32) && state === 'REJECTED' && EVIDENCE_REASONS.includes(reason))) return 'wire_evidence_hash is only allowed on a wire_mismatch / cas_conflict REJECTED';
  const outcome = rec.get('outcome');
  if (outcome !== null && !OUTCOMES.includes(outcome)) return `unknown outcome: ${shownValue(outcome)}`;
  return null;
}

/** The first schema issue of a 2.1 consume record (a decoded CBOR value), as text; null when the record follows the row. */
export function consumeRecordIssue(rec) {
  if (!(rec instanceof Map)) return 'the record must be a CBOR map';
  const idIs = idIssue(rec.get('id'));
  if (idIs) return idIs;
  return rec.get('id')[1] === 'CANARY_IMPORT' ? canaryIssue(rec) : jtiRecordIssue(rec);
}
