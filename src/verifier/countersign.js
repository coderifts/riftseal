// MIP-OBJ-21/22, MIP-VER-10, MIP-VER-29 (1.2ak): the countersignature object. An envelope or content error (wrong
// receipt_core_digest, countersign_time, anchor header) gives SIGNATURE_OR_PERMIT_INVALID in row 6 of `countersigner`; a
// time past the deadline is not a valid countersignature but does not affect the row verdict. Without a valid countersignature
// the status is `pending` until the deadline (receipt iat + policy countersign_deadline) and `lapsed` after it.
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { sameBytes } from './keys.js';
import { accepting, verdictRow } from './status.js';
import { V, PROJECTION_FIELDS } from './constants.js';
import { VDP } from './anchor.js';

const RFC3161_CTT = 270;

function contentIssues(cs, receiptPayloadBytes, anchor, receipt) {
  const out = [];
  const add = (code, message) => out.push({ object: 'countersignature', code, message });
  const p = cs.payload;
  if (!sameBytes(p.get('receipt_core_digest'), digest('receipt-core', receiptPayloadBytes))) add('E_COUNTERSIGN_DIGEST', 'the countersignature covers a different receipt-core digest (MIP-OBJ-21)');
  const mode = p.get('countersign_time');
  const u = cs.unprotected instanceof Map ? cs.unprotected : new Map();
  if (mode === 'anchored') {
    if (!anchor) add('E_COUNTERSIGN_ANCHOR', 'anchored countersignature without a valid anchor (MIP-OBJ-21)');
    else if (anchor.kind === 'tsa' ? !sameBytes(u.get(RFC3161_CTT), anchor.token) : !u.has(VDP) || !sameBytes(encode(u.get(VDP)), encode(anchor.vdp))) {
      add('E_COUNTERSIGN_ANCHOR', 'the anchor header (vdp or 3161-ctt) of the anchored countersignature is not that of the receipt anchor (MIP-OBJ-21)');
    }
  } else if (mode === 'self_asserted') {
    if (anchor) add('E_COUNTERSIGN_TIME', 'the countersignature of an anchored receipt is self_asserted (MIP-OBJ-21)');
    if (u.size) add('E_COUNTERSIGN_ANCHOR', 'a self_asserted countersignature carries an anchor (MIP-OBJ-21)');
  } else {
    add('E_COUNTERSIGN_TIME', `countersign_time ∉ {anchored, self_asserted} (${mode})`);
  }
  // MIP 1.2ao VER-23: issuer_verified field paths may only be non-null projection fields of the receipt projection version
  const allowed = PROJECTION_FIELDS[receipt.get('projection_version')] ?? [];
  for (const path of p.get('issuer_verified')) {
    if (!allowed.includes(path)) add('E_ISSUER_VERIFIED_FIELD', `issuer_verified: ${path} is not a field of projection version ${receipt.get('projection_version')} (MIP-VER-23)`);
    else if (receipt.get(path) === null) add('E_ISSUER_VERIFIED_FIELD', `issuer_verified: ${path} is null in the receipt (MIP-GIT-25)`);
  }
  return out;
}

/**
 * @param cs  the openSigned result, or null (no countersignature object)
 * @param stateOf  the key-status lookup (MIP-VER-19)
 * @returns {{ status: 'valid'|'pending'|'lapsed', verdict: string|null, issues: object[] }}
 */
export function countersignStatus({ cs, stateOf, receipt, receiptPayloadBytes, anchor, policy, checkTime }) {
  const deadline = policy ? receipt.get(6) + policy.get('countersign_deadline') : null;
  const late = (deadline === null || checkTime <= deadline) ? 'pending' : 'lapsed';
  if (!cs) return { status: late, verdict: null, issues: [] };
  const state = cs.unknownSigner || !cs.kid ? null : stateOf(cs.kid);
  if (cs.structural || !cs.payload) {
    const verdict = state === null ? V.UNKNOWN_KEY_STATUS : verdictRow(state, 0, null, false);
    return { status: late, verdict, issues: [{ object: 'countersignature', code: 'E_COUNTERSIGN_INVALID', message: 'malformed countersignature object (MIP-VER-10)' }] };
  }
  const p = cs.payload;
  const issues = contentIssues(cs, receiptPayloadBytes, anchor, receipt);
  const csAnchor = p.get('countersign_time') === 'anchored' && anchor ? anchor.time : null;
  const verdict = verdictRow(state, p.get(6), csAnchor, cs.sigValid && issues.length === 0);
  const add = (code, message) => issues.push({ object: 'countersignature', code, message });
  const at = p.get('countersign_time') === 'anchored' ? anchor?.time : p.get(6);
  if (deadline === null || at === undefined || at > deadline) add('E_COUNTERSIGN_LATE', 'the countersignature time is past the deadline (MIP-VER-10)');
  if (!accepting(verdict)) add('E_COUNTERSIGN_SIGNER', `the countersigner row verdict is ${verdict} (MIP-VER-10)`);
  return { status: issues.length === 0 ? 'valid' : late, verdict, issues };
}
