// Minimum composition of the `proves` ceilings (MIP-OBJ-38) and the `proves_ceiling` reason code (5.1): the effective value is
// the minimum of the receipt's own `proves` and every ceiling; the reason code is the first of the ceilings yielding the
// effective value in the order of the closed 5.1 list, or `receipt_claim` if the receipt's own value is below every ceiling.
import { PROVES, PROVES_CEILINGS, minProves } from './constants.js';
import { accepting } from './status.js';

const rank = (p) => PROVES.indexOf(p);

/** The ceilings as { value, code } (the row ceiling comes from `row`, MIP-VER-16). */
function ceilings(x) {
  const caps = [];
  const cap = (value, code) => caps.push({ value, code });
  if (!accepting(x.executor)) cap('none', 'none_invalid_receipt');
  if (!accepting(x.issuer)) cap('none', 'none_invalid_permit');
  cap(x.row.value, x.row.code);
  // semakor-a-3b (1.2av, MIP-VER-33): an automatic decision of a 1.2av Permit: the request is not in the bundle, the ceiling is decision
  if (x.autoDecision) cap('decision', 'decision_auto');
  if (x.countersign !== 'valid') cap('decision', 'decision_countersign');
  if (!x.policyAccepted) cap('decision', 'decision_policy');
  const notAfter = x.permit ? x.permit.get(4) : 0;
  const teb = x.receipt.get('time_error_bound');
  if (x.anchor) {
    if (!x.policy || teb > x.policy.get('max_time_error_bound')) cap('decision', 'decision_time_error_bound');
    const batch = x.policy ? x.policy.get('anchor_batch_max') : Infinity;
    if (x.anchor.time * 1000 - batch * 1000 > notAfter * 1000 + teb) cap('decision', 'decision_anchor_window');
  } else if (x.asOf.source !== 'nts' || !x.policy || x.asOf.value > notAfter + x.policy.get('anchor_grace')) {
    // without an anchor the grace branch applies only with an nts as_of (MIP-VER-27, MIP-VER-19 (b))
    cap('decision', 'decision_grace');
  }
  if (x.keyStatusEvaluation === 'not_evaluated') cap('request', 'request_key_status');
  if (x.mandateStatusEvaluation === 'not_evaluated') cap('request', 'request_mandate');
  return caps;
}

/** @returns {{ proves: string, ceiling: string, caps: {value: string, code: string}[] }} */
export function effectiveProves(x) {
  const caps = ceilings(x);
  const capMin = caps.reduce((m, c) => minProves(m, c.value), 'complete_effect');
  const proves = minProves(x.receipt.get('proves'), capMin);
  const ceiling = rank(x.receipt.get('proves')) < rank(capMin)
    ? 'receipt_claim'
    : PROVES_CEILINGS.find((code) => caps.some((c) => c.code === code && c.value === proves));
  return { proves, ceiling, caps };
}
