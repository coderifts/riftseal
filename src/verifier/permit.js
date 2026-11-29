// Content check of the Permit against the receipt and the revocation snapshot (MIP-OBJ-3/4/6, MIP-PROTO-20,
// MIP-OBJ-27), and acceptance of the issuer policy (MIP-VER-27). Permit issues make the Permit invalid
// (row 6: SIGNATURE_OR_PERMIT_INVALID); policy issues reject the policy (the receipt is at most decision).
import { digest } from '../digest.js';
import { thumbprint } from '../thumbprint.js';
import { sameBytes } from './keys.js';
import { INVENTORY, ENFORCEMENT, PERMIT_MAX_TTL, LEEWAY, MAX_TIME_ERROR_BOUND } from './constants.js';

const P = 'permit';

export const permitTtl = (permit) => permit.get(4) - permit.get(6);

function cnfIssues(permit, receiptKid) {
  const cnf = permit.get(8);
  const only = cnf.size === 1 ? [...cnf.keys()][0] : null;
  let kid = null;
  if (only === 3 && cnf.get(3) instanceof Uint8Array && cnf.get(3).length === 32) kid = cnf.get(3);
  else if (only === 1 && cnf.get(1) instanceof Map) {
    try { kid = thumbprint(cnf.get(1)); } catch { kid = null; }
  }
  if (!kid) return [{ object: P, code: 'E_CNF_SCHEMA', message: 'cnf must be exactly a COSE_Key (1) or a kid (3) (MIP-OBJ-6)' }];
  if (receiptKid && !sameBytes(kid, receiptKid)) return [{ object: P, code: 'E_CNF', message: 'the receipt was not signed by the executor key bound in cnf' }];
  return [];
}

/**
 * The Permit bindings to the receipt (permit_ref, package, time, cnf) and its own limits (TTL, enums).
 * @param attemptedAt the `attempted_at` of the bundle's verified consume leaf record, or null (mip-window-1, MIP 1.2at U-205): the
 *   Permit window is measured on it, and it may not be later than the receipt iat; without a consume leaf the window is measured on
 *   the iat, which is not earlier than the consumption
 */
export function permitBindingIssues(permit, receipt, receiptKid, attemptedAt = null) {
  const out = [];
  const add = (code, message) => out.push({ object: P, code, message });
  if (permitTtl(permit) > PERMIT_MAX_TTL || permitTtl(permit) < 0) add('E_PERMIT_TTL', `not_after − issued_at = ${permitTtl(permit)} s > ${PERMIT_MAX_TTL} (MIP-OBJ-4)`);
  if (!INVENTORY.includes(permit.get('inventory_state')) || !ENFORCEMENT.includes(permit.get('enforcement'))) add('E_PERMIT_ENUM', 'inventory_state or enforcement outside the closed enum');
  out.push(...cnfIssues(permit, receiptKid));
  if (!receipt) return out;
  const ref = receipt.get('permit_ref');
  const same = ref instanceof Map && ref.size === 5 && sameBytes(ref.get('jti'), permit.get(7)) && ref.get('aud') === permit.get(3)
    && ref.get('issued_at') === permit.get(6) && ref.get('not_before') === permit.get(5) && ref.get('not_after') === permit.get(4);
  if (!same) add('E_PERMIT_REF', 'the receipt permit_ref is not this Permit (jti, aud, times)');
  if (!sameBytes(receipt.get('package_digest'), permit.get('package_digest')) || receipt.get('binding_index') !== permit.get('binding_index')) {
    add('E_PERMIT_PACKAGE', 'the receipt package_digest or binding_index differs from the Permit');
  }
  const iat = receipt.get(6);
  const at = attemptedAt ?? iat;
  if (at < permit.get(5) - LEEWAY) add('E_PERMIT_NOT_YET', 'consumption before not_before, beyond the 30 s leeway (MIP-OBJ-4)');
  if (at > permit.get(4) + LEEWAY) add('E_PERMIT_EXPIRED', 'consumption after not_after, beyond the 30 s leeway (MIP-OBJ-4)');
  if (attemptedAt !== null && attemptedAt > iat) add('E_ATTEMPTED_AFTER_IAT', 'the consume record attempted_at is later than the receipt iat (MIP-OBJ-4)');
  return out;
}

/** MIP-PROTO-20 / MIP-OBJ-27: jti and epoch revocation per the signed snapshot. */
export function revocationIssues(permit, rev) {
  if (!rev) return [{ object: P, code: 'E_REVOCATION_MISSING', message: 'no valid revocation snapshot (fail-closed, MIP-PROTO-20)' }];
  const out = [];
  if (rev.get('revoked_jtis').some((j) => sameBytes(j, permit.get(7)))) out.push({ object: P, code: 'E_REVOKED_JTI', message: 'the Permit jti is revoked (MIP-OBJ-27)' });
  if (permit.get('policy_epoch') < rev.get('policy_epoch') || permit.get('mandate_epoch') < rev.get('mandate_epoch')) {
    out.push({ object: P, code: 'E_REVOKED_EPOCH', message: 'the Permit policy or mandate epoch is below that of the snapshot (MIP-OBJ-5, MIP-PROTO-20)' });
  }
  return out;
}

/** MIP-PROTO-20 / MIP-OBJ-27 (1.2ak): the receipt (store_id, writer_epoch) pair among the revoked writer epochs. */
export function writerEpochIssues(receipt, rev) {
  if (!rev) return [{ object: 'receipt', code: 'E_WRITER_EPOCH_UNVERIFIABLE', message: 'no valid revocation snapshot: the writer epoch cannot be checked (fail-closed, MIP-PROTO-20)' }];
  const hit = rev.get('revoked_writer_epochs').some((w) => w instanceof Map && w.get('store_id') === receipt.get('store_id') && w.get('writer_epoch') === receipt.get('writer_epoch'));
  return hit ? [{ object: 'receipt', code: 'E_REVOKED_WRITER_EPOCH', message: 'the writer epoch of the receipt store is revoked (MIP-PROTO-20): the receipt is not acceptable' }] : [];
}

/** MIP-VER-27: policy acceptance (the owner signature is checked separately), the Permit policy_digest and the TTL limits. */
export function policyIssues(policy, policyBytes, permit) {
  const out = [];
  const add = (code, message) => out.push({ object: 'policy', code, message });
  if (permit && !sameBytes(digest('policy-digest', policyBytes), permit.get('policy_digest'))) add('E_POLICY_DIGEST', 'the Permit policy_digest is not the digest of this policy');
  const ttl = permit ? permitTtl(permit) : 0;
  if (policy.get('anchor_grace') > ttl) add('E_POLICY_ANCHOR_GRACE', `anchor_grace (${policy.get('anchor_grace')}) > the Permit TTL (${ttl}) (MIP-VER-27)`);
  if (policy.get('anchor_batch_max') > ttl) add('E_POLICY_BATCH_MAX', `anchor_batch_max (${policy.get('anchor_batch_max')}) > the Permit TTL (${ttl}) (MIP-VER-27)`);
  if (policy.get('max_time_error_bound') > MAX_TIME_ERROR_BOUND) add('E_POLICY_TIME_ERROR', 'max_time_error_bound > 1000 ms (MIP-PROTO-41)');
  return out;
}
