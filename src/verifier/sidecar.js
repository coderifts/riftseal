// t6d-sidecar-verify (MIP 1.2ax MIP-VER-34): the optional evidence sidecar beside the bundle (riftseal-verify --sidecar), the hosted
// runtime's sidecar.cose (MIP-PROTO-51). The verifier reads it only when it is given, after the bundle's objects are opened, and names
// what it found in the non-verdict `sidecar` output field, the failure report's pattern (failure-report.js, MIP-VER-29): the verdict,
// `proves`, the other 5.1 fields and the exit code are those of the bundle without it, and without a sidecar the output is byte for byte
// the one before. The checks: a COSE_Sign1 under the key that signed the receipt (the receipt's kid among the registered keys, not any
// registered key), typ SIDECAR_TYP; a COSE-level failure is the code of the cose.js check, a receipt whose signer is not registered
// is the receipt's own unknown-executor code. The payload: exactly the keys format, jti, receipt_core_digest,
// receipt_seq and EVIDENCE_FIELDS; format SIDECAR_FORMAT; the receipt's jti; the 2.2 `receipt-core` digest of the receipt's payload
// bytes (as countersign.js computes it); the receipt's receipt_seq; every evidence value in the JSON projection (null, bool, a safe
// integer, tstr, array, map with tstr keys). Any of these failing is E_SIDECAR. A valid sidecar gives its evidence fields.
import { decode } from '../cbor.js';
import { verify as coseVerify, CoseError } from '../cose.js';
import { digest } from '../digest.js';
import { sameBytes } from './keys.js';
import { recordInputTyp } from './inputs.js';

export const SIDECAR_TYP = 'application/vnd.riftseal.sidecar.v1+cbor';
export const SIDECAR_FORMAT = 'riftseal-sidecar/1';
/** The evidence fields of the payload, each under its own name (src/executor/github-hook/evidence.js and the trusted reading). */
export const EVIDENCE_FIELDS = Object.freeze(['pr_number', 'pr_url', 'pr_source', 'pr_reason', 'check_run_id', 'head_oid', 'pr_head_oid',
  'parent_oid', 'tree_oid', 'other_checks', 'writer_keys', 'observed_at_ms', 'time_error_bound']);
/** The content code of a sidecar (the one E_ literal of MIP-VER-34). */
export const E_SIDECAR = 'E_SIDECAR';
const KEYS = Object.freeze(['format', 'jti', 'receipt_core_digest', 'receipt_seq', ...EVIDENCE_FIELDS]);

class Unprojectable extends Error {}

/** The JSON projection of an evidence value; a bstr, a non-tstr map key or an integer outside the safe range is not projectable. */
function project(v) {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return v;
  if (typeof v === 'number' && Number.isSafeInteger(v)) return v;
  if (Array.isArray(v)) return v.map(project);
  if (v instanceof Map) {
    const o = {};
    for (const [k, x] of v) {
      if (typeof k !== 'string') throw new Unprojectable();
      o[k] = project(x);
    }
    return o;
  }
  throw new Unprojectable();
}

/**
 * fix-041 (MIP 1.2ay MIP-VER-34): the sidecar's receipt_seq and the receipt's are integers of the same type (a safe-integer number, or a
 * bigint beyond it, as cbor.js decodes them) and equal; a bool on either side is not an integer, so true never equals true here (the
 * Python verifier refuses it as well).
 */
const isInt = (v) => (typeof v === 'number' && Number.isSafeInteger(v)) || typeof v === 'bigint';
const sameSeq = (a, b) => isInt(a) && isInt(b) && typeof a === typeof b && a === b;

/** The evidence of a payload bound to this receipt, or null when a content check fails. */
function contentOf(p, receipt) {
  if (!(p instanceof Map) || p.size !== KEYS.length || !KEYS.every((k) => p.has(k))) return null;
  if (p.get('format') !== SIDECAR_FORMAT) return null;
  if (!sameBytes(p.get('jti'), receipt.payload.get('permit_ref')?.get('jti'))) return null;
  if (!sameBytes(p.get('receipt_core_digest'), digest('receipt-core', receipt.payloadBytes))) return null;
  if (!sameSeq(p.get('receipt_seq'), receipt.payload.get('receipt_seq'))) return null;
  try { return Object.fromEntries(EVIDENCE_FIELDS.map((k) => [k, project(p.get(k))])); } catch (e) {
    if (e instanceof Unprojectable) return null;
    throw e;
  }
}

/**
 * The `sidecar` output field. @param receipt the opened receipt (openSigned: structural, entry, payload, payloadBytes)
 * @returns { digest (base64url, the 2.2 input digest), status: 'valid' | 'invalid', code: tstr | null, evidence: object | null }
 */
export function sidecarField(st, bytes, receipt) {
  recordInputTyp(st, SIDECAR_TYP, bytes);
  const d = st.inputs.at(-1).digest;
  const invalid = (code) => ({ digest: d, status: 'invalid', code, evidence: null });
  if (!receipt || receipt.structural || !(receipt.payloadBytes instanceof Uint8Array)) return invalid(E_SIDECAR);
  if (!receipt.entry) return invalid('E_EXECUTOR_UNKNOWN');
  let v;
  try { v = coseVerify(bytes, receipt.entry.key, { expectedTyp: SIDECAR_TYP }); } catch (e) {
    if (e instanceof CoseError) return invalid(e.code);
    throw e;
  }
  let p;
  try { p = decode(v.payload); } catch { return invalid(E_SIDECAR); }
  const evidence = contentOf(p, receipt);
  return evidence ? { digest: d, status: 'valid', code: null, evidence } : invalid(E_SIDECAR);
}
