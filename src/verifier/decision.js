// MIP 1.2av (semakor-a-3b, MIP-VER-33): the Permit `decision` of table version 1.2av or later. The verifier reads it and checks it
// against the receipt's decision, the mandate's auto_permit_allowlist and the policy's interactive pattern; the bundle does not carry
// the request, so an automatic Permit proves at most `decision` (the `decision_auto` ceiling, src/verifier/proves.js). Permits of
// earlier table versions are checked as before (src/verifier/approvals.js). python/riftseal_verifier/verifier/decision.py is the pair.
import { SPEC_VERSIONS } from '../spec-version.js';

export const E_PERMIT_DECISION = 'E_PERMIT_DECISION';
export const E_PERMIT_AUTO = 'E_PERMIT_AUTO';
/** The first table version whose Permit carries `decision`. */
export const DECISION_SINCE = '1.2av';
const DECISIONS = ['human', 'auto'];

/** Whether a Permit of this table version carries `decision` (null: an object without the field, the 1.2ar table). */
export const readsDecision = (specVersion) => typeof specVersion === 'string' && SPEC_VERSIONS.indexOf(specVersion) >= SPEC_VERSIONS.indexOf(DECISION_SINCE);

const decisionIssue = (message) => ({ object: 'permit', code: E_PERMIT_DECISION, message: `${message} (MIP-VER-33)` });
const autoIssue = (message) => ({ object: 'permit', code: E_PERMIT_AUTO, message: `${message} (MIP-VER-33)` });

/** The first reason an automatic Permit is not one MIP-UI-1 allows, or null. */
function autoReason(permit, mandate, policy) {
  if (permit.get('approvals').length) return 'an automatic Permit carries no approval assertion';
  if (!permit.has('auto_pattern')) return 'an automatic Permit names its auto_pattern';
  const name = permit.get('auto_pattern');
  const allowlist = mandate.get('scope')?.get('auto_permit_allowlist') ?? [];
  if (!allowlist.includes(name)) return `the auto_pattern ${JSON.stringify(name)} is not in the mandate's auto_permit_allowlist`;
  if (!policy) return 'no policy valid under the owner pin names the auto_pattern';
  const p = (policy.get('interactive_patterns') ?? []).find((x) => x instanceof Map && x.get('name') === name);
  if (!p) return `the policy's interactive_patterns has no pattern ${JSON.stringify(name)}`;
  if (p.get('idempotent') !== true || p.get('reversibility') !== 'exact' || p.get('translator') !== 'F2') {
    return `the policy's pattern ${JSON.stringify(name)} is not idempotent true, reversibility exact and translator F2`;
  }
  return null;
}

/**
 * The decision issues of a 1.2av Permit (empty: the decision stands; for `human` the approval checks follow).
 * @param o { permit, receipt, mandate, policy (null without one valid under the pin) }
 */
export function decisionIssues({ permit, receipt, mandate, policy }) {
  const d = permit.get('decision');
  if (!DECISIONS.includes(d)) return [decisionIssue(permit.has('decision') ? `the Permit decision ${JSON.stringify(d)} is not human or auto` : 'a Permit of table version 1.2av or later carries a decision')];
  if (d === 'human' && permit.has('auto_pattern')) return [decisionIssue('a human Permit carries no auto_pattern')];
  if ((d === 'auto') !== (receipt.get('decision') === 'auto')) return [decisionIssue(`the receipt decision ${JSON.stringify(receipt.get('decision'))} differs from the Permit decision ${JSON.stringify(d)}`)];
  if (d === 'human') return [];
  const why = autoReason(permit, mandate, policy);
  return why ? [autoIssue(why)] : [];
}
