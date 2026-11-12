// A Permit tartalmi ellenőrzése a receipthez és a visszavonási pillanatképhez (MIP-OBJ-3/4/6, MIP-PROTO-20,
// MIP-OBJ-27), és a kibocsátói policy elfogadása (MIP-VER-27). A Permit-hibák a Permitet érvénytelenné teszik
// (6. sor: SIGNATURE_OR_PERMIT_INVALID); a policy-hibák a policyt utasítják el (a receipt legfeljebb decision).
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
  if (!kid) return [{ object: P, code: 'E_CNF_SCHEMA', message: 'a cnf kizárólag COSE_Key (1) vagy kid (3) (MIP-OBJ-6)' }];
  if (receiptKid && !sameBytes(kid, receiptKid)) return [{ object: P, code: 'E_CNF', message: 'a receiptet nem a cnf-ben kötött végrehajtói kulcs írta alá' }];
  return [];
}

/** A Permit kötései a receipthez (permit_ref, csomag, idő, cnf) és saját határai (TTL, enumok). */
export function permitBindingIssues(permit, receipt, receiptKid) {
  const out = [];
  const add = (code, message) => out.push({ object: P, code, message });
  if (permitTtl(permit) > PERMIT_MAX_TTL || permitTtl(permit) < 0) add('E_PERMIT_TTL', `not_after − issued_at = ${permitTtl(permit)} s > ${PERMIT_MAX_TTL} (MIP-OBJ-4)`);
  if (!INVENTORY.includes(permit.get('inventory_state')) || !ENFORCEMENT.includes(permit.get('enforcement'))) add('E_PERMIT_ENUM', 'inventory_state vagy enforcement a zárt enumon kívül');
  out.push(...cnfIssues(permit, receiptKid));
  if (!receipt) return out;
  const ref = receipt.get('permit_ref');
  const same = ref instanceof Map && ref.size === 5 && sameBytes(ref.get('jti'), permit.get(7)) && ref.get('aud') === permit.get(3)
    && ref.get('issued_at') === permit.get(6) && ref.get('not_before') === permit.get(5) && ref.get('not_after') === permit.get(4);
  if (!same) add('E_PERMIT_REF', 'a receipt permit_ref-je nem ez a Permit (jti, aud, idők)');
  if (!sameBytes(receipt.get('package_digest'), permit.get('package_digest')) || receipt.get('binding_index') !== permit.get('binding_index')) {
    add('E_PERMIT_PACKAGE', 'a receipt package_digest-je vagy binding_index-e eltér a Permitétől');
  }
  const iat = receipt.get(6);
  if (iat < permit.get(5) - LEEWAY) add('E_PERMIT_NOT_YET', 'a fogyasztás a not_before előtt, a 30 s leeway-en túl (MIP-OBJ-4)');
  if (iat > permit.get(4) + LEEWAY) add('E_PERMIT_EXPIRED', 'a fogyasztás a not_after után, a 30 s leeway-en túl (MIP-OBJ-4)');
  return out;
}

/** MIP-PROTO-20 / MIP-OBJ-27: jti- és epoch-visszavonás az aláírt pillanatkép szerint. */
export function revocationIssues(permit, rev) {
  if (!rev) return [{ object: P, code: 'E_REVOCATION_MISSING', message: 'nincs érvényes visszavonási pillanatkép (fail-closed, MIP-PROTO-20)' }];
  const out = [];
  if (rev.get('revoked_jtis').some((j) => sameBytes(j, permit.get(7)))) out.push({ object: P, code: 'E_REVOKED_JTI', message: 'a Permit jti-je visszavonva (MIP-OBJ-27)' });
  if (permit.get('policy_epoch') < rev.get('policy_epoch') || permit.get('mandate_epoch') < rev.get('mandate_epoch')) {
    out.push({ object: P, code: 'E_REVOKED_EPOCH', message: 'a Permit policy- vagy mandátum-epochja a pillanatképé alatt (MIP-OBJ-5, MIP-PROTO-20)' });
  }
  return out;
}

/** MIP-PROTO-20 / MIP-OBJ-27 (1.2ak): a receipt (store_id, writer_epoch) párja a visszavont írói epochok között. */
export function writerEpochIssues(receipt, rev) {
  if (!rev) return [{ object: 'receipt', code: 'E_WRITER_EPOCH_UNVERIFIABLE', message: 'nincs érvényes visszavonási pillanatkép: az írói epoch nem ellenőrizhető (fail-closed, MIP-PROTO-20)' }];
  const hit = rev.get('revoked_writer_epochs').some((w) => w instanceof Map && w.get('store_id') === receipt.get('store_id') && w.get('writer_epoch') === receipt.get('writer_epoch'));
  return hit ? [{ object: 'receipt', code: 'E_REVOKED_WRITER_EPOCH', message: 'a receipt tárának írói epochja visszavonva (MIP-PROTO-20): a receipt nem fogadható' }] : [];
}

/** MIP-VER-27: a policy elfogadása (tulajdonosi aláírás külön), a Permit policy_digest-je és a TTL-korlátok. */
export function policyIssues(policy, policyBytes, permit) {
  const out = [];
  const add = (code, message) => out.push({ object: 'policy', code, message });
  if (permit && !sameBytes(digest('policy-digest', policyBytes), permit.get('policy_digest'))) add('E_POLICY_DIGEST', 'a Permit policy_digest-je nem ennek a policynak a digestje');
  const ttl = permit ? permitTtl(permit) : 0;
  if (policy.get('anchor_grace') > ttl) add('E_POLICY_ANCHOR_GRACE', `anchor_grace (${policy.get('anchor_grace')}) > a Permit TTL-je (${ttl}) (MIP-VER-27)`);
  if (policy.get('anchor_batch_max') > ttl) add('E_POLICY_BATCH_MAX', `anchor_batch_max (${policy.get('anchor_batch_max')}) > a Permit TTL-je (${ttl}) (MIP-VER-27)`);
  if (policy.get('max_time_error_bound') > MAX_TIME_ERROR_BOUND) add('E_POLICY_TIME_ERROR', 'max_time_error_bound > 1000 ms (MIP-PROTO-41)');
  return out;
}
