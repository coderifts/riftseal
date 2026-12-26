// t6b-sidecar (backlog T6, MIP 1.2ax MIP-PROTO-51, MIP-GIT-31): the evidence sidecar, the signed form of the evidence beside a hosted
// receipt (evidence.js). An untagged COSE_Sign1 (src/cose.js) signed by the executor key with the receipt's alg (ESP256), protected
// header {1: alg, 4: kid, 16: SIDECAR_TYP}: outside the 2.1 table, so it carries no spec version (src/spec-version.js TABLE_TYPS) and
// has no table version, as bundle.cbor (MIP-VER-31) and the receipt-chain checkpoint (MIP-PROTO-49). The payload is the deterministic
// CBOR map of SIDECAR_FORMAT, the receipt's jti, the receipt-core digest of the receipt (the 2.2 `receipt-core` digest of its payload
// bytes, as the verifier computes it for the countersignature, src/verifier/countersign.js), its receipt_seq, and every field of the
// evidence under its own name with its value (EVIDENCE_FIELDS). The binding is one way: the sidecar names the receipt, the receipt does
// not change. More than one sidecar can be signed for one receipt (an ECDSA signature differs on every signing); the one published on
// the receipt ref (receipts/<jti>/sidecar.cose) is the one a reader takes. Its content is an observation: no verifier reads it before
// T6d, and it never raises `proves`.
import { sign as coseSign, ALG } from '../../cose.js';
import { encode } from '../../cbor.js';
import { digest } from '../../digest.js';

export const SIDECAR_TYP = 'application/vnd.riftseal.sidecar.v1+cbor';
export const SIDECAR_FORMAT = 'riftseal-sidecar/1';
/** The sidecar's file in the receipt directory and its name on the receipt ref. */
export const SIDECAR_FILE = 'sidecar.cose';
/** The evidence fields the payload carries, each under its own name (evidence.js, and the runtime's two of the trusted reading). */
export const EVIDENCE_FIELDS = Object.freeze(['pr_number', 'pr_url', 'pr_source', 'pr_reason', 'check_run_id', 'head_oid', 'pr_head_oid',
  'parent_oid', 'tree_oid', 'other_checks', 'writer_keys', 'observed_at_ms', 'time_error_bound']);

/** The receipt-core digest of a receipt's payload bytes (2.2 `receipt-core`, the countersignature's receipt_core_digest). */
export const receiptCoreDigest = (receiptPayloadBytes) => digest('receipt-core', receiptPayloadBytes);

/**
 * The sidecar payload. @param o { jti (bstr), receiptPayloadBytes (the receipt COSE_Sign1's payload bstr), receiptSeq, evidence (the
 * evidence as written to evidence.json: a field that is absent is null) } @returns Map
 */
export function sidecarPayload({ jti, receiptPayloadBytes, receiptSeq, evidence }) {
  if (!(jti instanceof Uint8Array)) throw new TypeError('the sidecar jti is the receipt\'s jti bstr');
  if (!Number.isSafeInteger(receiptSeq) || receiptSeq < 0) throw new TypeError('the sidecar receipt_seq is the receipt\'s uint');
  const ev = evidence ?? {};
  return new Map([
    ['format', SIDECAR_FORMAT], ['jti', jti], ['receipt_core_digest', receiptCoreDigest(receiptPayloadBytes)], ['receipt_seq', receiptSeq],
    ...EVIDENCE_FIELDS.map((k) => [k, ev[k] ?? null]),
  ]);
}

/** The sidecar bytes: the payload signed by the executor key (ESP256, the receipt's alg). */
export function signSidecar(o, executorKey) {
  return coseSign({ alg: ALG.ESP256, typ: SIDECAR_TYP, payload: encode(sidecarPayload(o)) }, executorKey);
}
