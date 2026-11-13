// A 2.1 consume-rekord és a tár-levél (MIP 1.2an, MIP-OBJ-26, MIP-PROTO-19): determinisztikus CBOR map szöveg-kulcsokkal,
// levél = SHA-256(0x00 ‖ CBOR(rekord)). A mutáció-azonosító [jti / null, mutation_type, 8 bájtos big-endian sorszám].
import { encode } from '../../cbor.js';
import { leafHash } from '../../verifier/merkle.js';

export const MUTATION_TYPES = Object.freeze(['ATTEMPTED', 'COMMITTED', 'REJECTED', 'RECONCILING', 'CANARY_IMPORT']);
export const STATES = Object.freeze(['ATTEMPTED', 'COMMITTED', 'REJECTED', 'RECONCILING']);
export const REASONS = Object.freeze(['wire_mismatch', 'predicate_mismatch', 'diff_mismatch', 'store_conflict', 'cas_conflict', 'other']);
export const OUTCOMES = Object.freeze(['APPROVED_REQUEST', 'REQUEST_DISPATCHED', 'UNCERTAIN', 'TRANSITION_OBSERVED']);
/** A `wire_evidence_hash`-t a felszabadító levél hordozhatja (MIP-OBJ-26). */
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
  if (!isUint(seq)) throw new RecordError('a sorszám uint');
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(seq));
  return new Uint8Array(b);
}

export const seqOf = (id) => Number(Buffer.from(id[2]).readBigUInt64BE());

export function mutationId(jti, type, seq) {
  return [jti ?? null, type, seqBytes(seq)];
}

function checkId(id) {
  if (!Array.isArray(id) || id.length !== 3) throw new RecordError('a mutáció-azonosító háromelemű tömb');
  const [jti, type, seq] = id;
  if (!MUTATION_TYPES.includes(type)) throw new RecordError(`ismeretlen mutation_type: ${String(type)}`);
  if (!isBytes(seq, 8)) throw new RecordError('a sorszám 8 bájtos bstr');
  if (type === 'CANARY_IMPORT' ? jti !== null : !isBytes(jti, 16)) throw new RecordError('a jti 16 bájt, kanári-importnál null');
}

function sameKeySet(rec, keys) {
  return rec.size === keys.length && keys.every((k) => rec.has(k));
}

function checkCanary(rec) {
  if (!sameKeySet(rec, CANARY_KEYS)) throw new RecordError('a CANARY_IMPORT levél mezői: id, state, list_hash (nyers bejegyzés-hash nem állhat benne)');
  if (rec.get('state') !== 'COMMITTED') throw new RecordError('a CANARY_IMPORT levél state-je COMMITTED');
  if (!isBytes(rec.get('list_hash'), 32)) throw new RecordError('a list_hash 32 bájt');
}

function checkJtiRecord(rec) {
  if (!sameKeySet(rec, JTI_KEYS)) throw new RecordError('a consume-rekord mezőkészlete a 2.1 sora');
  const [jti, type] = rec.get('id');
  if (!isBytes(rec.get('jti'), 16) || Buffer.compare(Buffer.from(rec.get('jti')), Buffer.from(jti)) !== 0) throw new RecordError('a jti a mutáció-azonosítóéval egyezik');
  if (!isBytes(rec.get('package_digest'), 32)) throw new RecordError('a package_digest 32 bájt');
  for (const k of ['binding_index', 'writer_epoch', 'attempted_at', 'time_error_bound']) {
    if (!isUint(rec.get(k))) throw new RecordError(`a(z) ${k} uint`);
  }
  const state = rec.get('state');
  if (!STATES.includes(state) || state !== type) throw new RecordError('a state a MIP-OBJ-34 enumjából, és egyezik a mutation_type-pal');
  const reason = rec.get('reason');
  if (state === 'REJECTED' ? !REASONS.includes(reason) : reason !== null) throw new RecordError(`a reason REJECTED mellett a zárt enumból, különben null (${String(reason)})`);
  const ev = rec.get('wire_evidence_hash');
  if (ev !== null && !(isBytes(ev, 32) && state === 'REJECTED' && EVIDENCE_REASONS.includes(reason))) throw new RecordError('a wire_evidence_hash csak wire_mismatch / cas_conflict REJECTED-en áll');
  const outcome = rec.get('outcome');
  if (outcome !== null && !OUTCOMES.includes(outcome)) throw new RecordError(`ismeretlen outcome: ${String(outcome)}`);
}

/** A 2.1 consume-rekord sémája; hibánál RecordError (séma-hiba). */
export function validateRecord(rec) {
  if (!(rec instanceof Map)) throw new RecordError('a rekord CBOR map');
  checkId(rec.get('id'));
  if (rec.get('id')[1] === 'CANARY_IMPORT') checkCanary(rec);
  else checkJtiRecord(rec);
  return rec;
}

/** Jti-s rekord a 2.1 sora szerint. */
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
