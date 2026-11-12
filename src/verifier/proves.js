// A `proves` plafonjainak minimum-összeállítása (MIP-OBJ-38): MIP-VER-26 / OBJ-38 (elutasító aláírói verdikt
// → none), MIP-VER-10 (nincs érvényes ellenjegyzés → decision), MIP-VER-27 (policy, horgony-feltétel,
// time_error_bound, türelmi ág → decision), MIP-VER-19 és MIP-DEF-21 (not_evaluated → request).
import { minProves } from './constants.js';
import { accepting } from './status.js';

/** @returns {{ proves: string, caps: {cap: string, code: string}[] }} */
export function effectiveProves(x) {
  const caps = [];
  const cap = (value, code) => caps.push({ cap: value, code });
  if (!accepting(x.executor) || !accepting(x.issuer)) cap('none', 'CAP_SIGNER_NOT_ACCEPTED');
  if (x.countersign !== 'valid') cap('decision', 'CAP_COUNTERSIGN');
  if (!x.policyAccepted) cap('decision', 'CAP_POLICY_REJECTED');
  const notAfter = x.permit ? x.permit.get(4) : 0;
  const teb = x.receipt.get('time_error_bound');
  if (x.anchor) {
    if (!x.policy || teb > x.policy.get('max_time_error_bound')) cap('decision', 'CAP_TIME_ERROR_BOUND');
    const batch = x.policy ? x.policy.get('anchor_batch_max') : Infinity;
    if (x.anchor.time * 1000 - batch * 1000 > notAfter * 1000 + teb) cap('decision', 'CAP_ANCHOR_LATE');
  } else if (x.asOf.source === 'self_asserted' || x.asOf.source === 'anchored') {
    cap('decision', 'CAP_UNANCHORED_NO_GRACE');
  } else if (!x.policy || x.asOf.value > notAfter + x.policy.get('anchor_grace')) {
    cap('decision', 'CAP_GRACE_EXPIRED');
  }
  if (x.keyStatusEvaluation === 'not_evaluated') cap('request', 'CAP_KEY_STATUS_NOT_EVALUATED');
  if (x.mandateStatusEvaluation === 'not_evaluated') cap('request', 'CAP_MANDATE_NOT_EVALUATED');
  let proves = x.receipt.get('proves');
  for (const c of caps) proves = minProves(proves, c.cap);
  return { proves, caps };
}
