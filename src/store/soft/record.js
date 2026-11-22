// The 2.1 consume record and the store leaf (MIP 1.2an, MIP-OBJ-26, MIP-PROTO-19): deterministic CBOR map with text keys,
// leaf = SHA-256(0x00 ‖ CBOR(record)). The mutation id is [jti / null, mutation_type, 8-byte big-endian sequence number].
import { encode } from '../../cbor.js';
import { leafHash } from '../../verifier/merkle.js';
import { MUTATION_TYPES, STATES, REASONS, OUTCOMES, EVIDENCE_REASONS, consumeRecordIssue, isRecordUint } from '../../consume-record.js';

// schema-2 (1.2as U-197): the field sets, enums and type rules are in src/consume-record.js, shared with the offline verifier
export { MUTATION_TYPES, STATES, REASONS, OUTCOMES, EVIDENCE_REASONS };

export class RecordError extends Error {
  constructor(message) {
    super(`E_SCHEMA: ${message}`);
    this.name = 'RecordError';
    this.code = 'E_SCHEMA';
  }
}

export function seqBytes(seq) {
  if (!isRecordUint(seq)) throw new RecordError('the sequence number must be a uint');
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(seq));
  return new Uint8Array(b);
}

export const seqOf = (id) => Number(Buffer.from(id[2]).readBigUInt64BE());

export function mutationId(jti, type, seq) {
  return [jti ?? null, type, seqBytes(seq)];
}

/** Schema of the 2.1 consume record; RecordError (schema error) on failure. */
export function validateRecord(rec) {
  const issue = consumeRecordIssue(rec);
  if (issue) throw new RecordError(issue);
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
