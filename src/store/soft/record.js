// The 2.1 consume record and the store leaf (MIP 1.2an, MIP-OBJ-26, MIP-PROTO-19): deterministic CBOR map with text keys,
// leaf = SHA-256(0x00 ‖ CBOR(record)). The mutation id is [jti / null, mutation_type, 8-byte big-endian sequence number].
import { encode } from '../../cbor.js';
import { leafHash } from '../../verifier/merkle.js';

export const MUTATION_TYPES = Object.freeze(['ATTEMPTED', 'COMMITTED', 'REJECTED', 'RECONCILING', 'CANARY_IMPORT']);
export const STATES = Object.freeze(['ATTEMPTED', 'COMMITTED', 'REJECTED', 'RECONCILING']);
export const REASONS = Object.freeze(['wire_mismatch', 'predicate_mismatch', 'diff_mismatch', 'store_conflict', 'cas_conflict', 'other']);
export const OUTCOMES = Object.freeze(['APPROVED_REQUEST', 'REQUEST_DISPATCHED', 'UNCERTAIN', 'TRANSITION_OBSERVED']);
/** The releasing leaf may carry `wire_evidence_hash` (MIP-OBJ-26). */
export const EVIDENCE_REASONS = Object.freeze(['wire_mismatch', 'cas_conflict']);
const MAX_UINT = Number.MAX_SAFE_INTEGER; // 1.2an: 2^53 − 1

const JTI_KEYS = ['id', 'jti', 'package_digest', 'binding_index', 'writer_epoch', 'state', 'attempted_at', 'time_error_bound', 'reason', 'wire_evidence_hash', 'outcome'];
const CANARY_KEYS = ['id', 'state', 'list_hash'];

export class RecordError extends Error {
  constructor(message) {
    super(`E_SCHEMA: ${message}`);
    this.name = 'RecordError';
    this.code = 'E_SCHEMA';
  }
}

const isBytes = (v, n) => v instanceof Uint8Array && (n === undefined || v.length === n);
const isUint = (v) => Number.isSafeInteger(v) && v >= 0 && v <= MAX_UINT;

export function seqBytes(seq) {
  if (!isUint(seq)) throw new RecordError('the sequence number must be a uint');
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(seq));
  return new Uint8Array(b);
}

export const seqOf = (id) => Number(Buffer.from(id[2]).readBigUInt64BE());

export function mutationId(jti, type, seq) {
  return [jti ?? null, type, seqBytes(seq)];
}

function checkId(id) {
  if (!Array.isArray(id) || id.length !== 3) throw new RecordError('the mutation id must be a three-element array');
  const [jti, type, seq] = id;
  if (!MUTATION_TYPES.includes(type)) throw new RecordError(`unknown mutation_type: ${String(type)}`);
  if (!isBytes(seq, 8)) throw new RecordError('the sequence number must be an 8-byte bstr');
  if (type === 'CANARY_IMPORT' ? jti !== null : !isBytes(jti, 16)) throw new RecordError('the jti must be 16 bytes, null for a canary import');
}

function sameKeySet(rec, keys) {
  return rec.size === keys.length && keys.every((k) => rec.has(k));
}

function checkCanary(rec) {
  if (!sameKeySet(rec, CANARY_KEYS)) throw new RecordError('the CANARY_IMPORT leaf fields are: id, state, list_hash (it must not contain a raw entry hash)');
  if (rec.get('state') !== 'COMMITTED') throw new RecordError('the CANARY_IMPORT leaf state must be COMMITTED');
  if (!isBytes(rec.get('list_hash'), 32)) throw new RecordError('list_hash must be 32 bytes');
}

function checkJtiRecord(rec) {
  if (!sameKeySet(rec, JTI_KEYS)) throw new RecordError('the consume record field set must be the 2.1 row');
  const [jti, type] = rec.get('id');
  if (!isBytes(rec.get('jti'), 16) || Buffer.compare(Buffer.from(rec.get('jti')), Buffer.from(jti)) !== 0) throw new RecordError('the jti must match the jti of the mutation id');
  if (!isBytes(rec.get('package_digest'), 32)) throw new RecordError('package_digest must be 32 bytes');
  for (const k of ['binding_index', 'writer_epoch', 'attempted_at', 'time_error_bound']) {
    if (!isUint(rec.get(k))) throw new RecordError(`${k} must be a uint`);
  }
  const state = rec.get('state');
  if (!STATES.includes(state) || state !== type) throw new RecordError('state must be from the MIP-OBJ-34 enum and match mutation_type');
  const reason = rec.get('reason');
  if (state === 'REJECTED' ? !REASONS.includes(reason) : reason !== null) throw new RecordError(`reason must be from the closed enum with REJECTED, otherwise null (${String(reason)})`);
  const ev = rec.get('wire_evidence_hash');
  if (ev !== null && !(isBytes(ev, 32) && state === 'REJECTED' && EVIDENCE_REASONS.includes(reason))) throw new RecordError('wire_evidence_hash is only allowed on a wire_mismatch / cas_conflict REJECTED');
  const outcome = rec.get('outcome');
  if (outcome !== null && !OUTCOMES.includes(outcome)) throw new RecordError(`unknown outcome: ${String(outcome)}`);
}

/** Schema of the 2.1 consume record; RecordError (schema error) on failure. */
export function validateRecord(rec) {
  if (!(rec instanceof Map)) throw new RecordError('the record must be a CBOR map');
  checkId(rec.get('id'));
  if (rec.get('id')[1] === 'CANARY_IMPORT') checkCanary(rec);
  else checkJtiRecord(rec);
  return rec;
}

/** Record with a jti per the 2.1 row. */
export function jtiRecord({ jti, type, seq, packageDigest, bindingIndex, writerEpoch, attemptedAt, timeErrorBound, reason = null, wireEvidenceHash = null, outcome = null }) {
  return validateRecord(new Map([
    ['id', mutationId(jti, type, seq)], ['jti', jti], ['package_digest', packageDigest], ['binding_index', bindingIndex],
    ['writer_epoch', writerEpoch], ['state', type], ['attempted_at', attemptedAt], ['time_error_bound', timeErrorBound],
    ['reason', reason], ['wire_evidence_hash', wireEvidenceHash], ['outcome', outcome],
  ]));
}

export function canaryRecord(seq, listHash) {
  return validateRecord(new Map([['id', mutationId(null, 'CANARY_IMPORT', seq)], ['state', 'COMMITTED'], ['list_hash', listHash]]));
}

export const recordBytes = (rec) => encode(rec);
export const leafOf = (rec) => leafHash(recordBytes(rec));
