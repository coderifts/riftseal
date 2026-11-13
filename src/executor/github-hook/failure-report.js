// A hosztolt check bukás-jelentése (MIP-GIT-17, P3b): a cél-ellenőrzés bukása után, a REJECTED `diff_mismatch` levél mellett,
// COSE_Sign1 a fogyasztási pont regisztrált kulcsával, `typ` `application/vnd.riftseal.failure-report.v1+cwt`. A mezők: a MIP 2.1
// sora (jti 7, iat 6, `parent_oid`, `measured_head_oid`, `reason`) és a P3b bővítése (`package_digest`, `parents`,
// `expected_tree_sha256`, `observed_tree_sha256`, `check_run_id`); a bővítés az 1.2ao-ba javasolt (a riport U-26).
import { sign as coseSign, ALG } from '../../cose.js';
import { encode } from '../../cbor.js';

export const FAILURE_REPORT_TYP = 'application/vnd.riftseal.failure-report.v1+cwt';
/** A MIP 1.2an 2.1 kötelező mezői; a verifier és a kibocsátó ezeket követeli meg. */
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
