// The hosted check's failure report (MIP-GIT-17, P3b): after a failed target check, alongside the REJECTED `diff_mismatch` record,
// a COSE_Sign1 with the consumption point's registered key, `typ` `application/vnd.riftseal.failure-report.v1+cwt`. The fields, per the
// MIP 2.1 row: five required fields (jti 7, iat 6, `parent_oid`, `measured_head_oid`, `reason`) and the optional ones (`package_digest`,
// `parents`, `expected_tree_sha256`, `observed_tree_sha256`, `check_run_id`), per MIP 1.2ao 2.1.
import { sign as coseSign, ALG } from '../../cose.js';
import { encode } from '../../cbor.js';

export const FAILURE_REPORT_TYP = 'application/vnd.riftseal.failure-report.v1+cwt';
/** The required fields of MIP 1.2ao 2.1; the verifier and the issuer require these. */
export const FAILURE_REPORT_MIP_FIELDS = Object.freeze([7, 6, 'parent_oid', 'measured_head_oid', 'reason']);

/**
 * @param o { jti (16 B), iat, parentOid (20 B), measuredHeadOid (20 B), reason, packageDigest (32 B), parents [20 B],
 *   expectedTreeSha256 (32 B | null), observedTreeSha256 (32 B | null), checkRunId }
 */
export function failureReportPayload(o) {
  return new Map([
    [7, o.jti], [6, o.iat], ['parent_oid', o.parentOid], ['measured_head_oid', o.measuredHeadOid], ['reason', o.reason],
    ['package_digest', o.packageDigest], ['parents', o.parents], ['expected_tree_sha256', o.expectedTreeSha256],
    ['observed_tree_sha256', o.observedTreeSha256], ['check_run_id', o.checkRunId],
  ]);
}

export function signFailureReport(payload, privateKey) {
  return coseSign({ alg: ALG.ESP256, typ: FAILURE_REPORT_TYP, payload: encode(payload) }, privateKey);
}
