// The optional failure report of the bundle (MIP-GIT-17, P3b): the verifier recognizes it and names it in the non-verdict
// `failure_report` output field; it does not affect the verdict, `proves` or the other 5.1 fields. The signer is the registered key
// (listed in the key register) of the consumption point; the required fields are the five fields of the MIP 1.2ao 2.1 row (jti, iat, parent_oid, measured_head_oid, reason). The field is the optional 1.2ao 5.1 row (MIP-VER-29).
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { findByKid, sameBytes } from './keys.js';
import { recordInputTyp } from './inputs.js';
import { peek } from './envelope.js';

export const FAILURE_REPORT_TYP = 'application/vnd.riftseal.failure-report.v1+cwt';

const uint = (v) => Number.isSafeInteger(v) && v >= 0;
const bstr = (v, n) => v instanceof Uint8Array && (n === undefined || v.length === n);

/** The shape of the 2.1 fields (jti 16 B, iat uint, parent_oid and measured_head_oid bstr, reason tstr). */
function shapeOk(p) {
  return p instanceof Map && bstr(p.get(7), 16) && uint(p.get(6)) && bstr(p.get('parent_oid')) && bstr(p.get('measured_head_oid')) && typeof p.get('reason') === 'string';
}

/**
 * @returns { digest (base64url, the 2.2 input digest), signature: 'valid' | 'invalid' | 'unknown_signer' | 'malformed',
 *   reason: tstr | null, jti_matches_receipt: bool }
 */
export function failureReportField(st, bytes, regKeys, receiptPayload) {
  recordInputTyp(st, FAILURE_REPORT_TYP, bytes);
  const digest = st.inputs.at(-1).digest;
  const out = (signature, p) => ({
    digest, signature, reason: p && typeof p.get('reason') === 'string' ? p.get('reason') : null,
    jti_matches_receipt: Boolean(p && receiptPayload && sameBytes(p.get(7), receiptPayload.get('permit_ref')?.get('jti'))),
  });
  let head;
  try { head = peek(bytes); } catch { return out('malformed', null); }
  const entry = findByKid(regKeys, head.kid);
  let unverified = null;
  try { unverified = decode(decode(bytes)[2]); } catch { unverified = null; }
  if (!entry) return out(shapeOk(unverified) ? 'unknown_signer' : 'malformed', shapeOk(unverified) ? unverified : null);
  try {
    const p = decode(coseVerify(bytes, entry.key, { expectedTyp: FAILURE_REPORT_TYP }).payload);
    return shapeOk(p) ? out('valid', p) : out('malformed', null);
  } catch {
    return out(shapeOk(unverified) ? 'invalid' : 'malformed', shapeOk(unverified) ? unverified : null);
  }
}
