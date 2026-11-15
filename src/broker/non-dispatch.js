// Proof of non-dispatch after an outgoing byte mismatch (MIP-WIRE-8, MIP-DEF-18, MIP-OBJ-26): REJECTED `wire_mismatch`
// (`outcome: APPROVED_REQUEST`, with the evidence's unchanged COSE bytes, whose 2.2 `input` digest is the `wire_evidence_hash`),
// if (a) no binding of the package is COMMITTED, (b) non-dispatch is attested by a signed statement, saying it knows no request
// for the binding, from the MIP-DEF-18 trusted server of an atomic target or of a provider accepting an idempotency key, (c) on the
// provider branch the statement's own time, measured from the binding's FIRST `attempted_at` (the store record, not the broker's
// receipt time), is within the dedup window named in the policy and at least `delivery_bound` later, and (d) no earlier Permit for
// the binding reached dispatch; otherwise RECONCILING, `outcome: UNCERTAIN`. The issuer rechecks the preimage at anchoring (src/issuer/evidence.js).
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { TYP } from '../issuer/constants.js';
import { keyFromCose } from '../verifier/keys.js';

const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const reconciling = (why) => ({ state: 'RECONCILING', why });

/** The trusted server's signed statement, or null (with the name and key of the policy `trusted_servers` entry). */
export function openStatement(policy, bytes, serverName) {
  const s = (policy.get('trusted_servers') ?? []).find((x) => x.get('name') === serverName);
  if (!s || !(bytes instanceof Uint8Array)) return null;
  try {
    const p = decode(coseVerify(bytes, keyFromCose(s.get('public_key')), { expectedTyp: TYP['server-statement'] }).payload);
    return p.get(1) === s.get('name') ? p : null;
  } catch {
    return null;
  }
}

/**
 * @param o { policy, target: { kind: 'atomic' | 'provider' | 'nonatomic', trustedServer, idempotency }, statement: COSE | null,
 *   packageDigest, bindingIndex, firstAttemptedAt, packageCommitted, priorDispatched }
 */
export function nonDispatchDecision(o) {
  if (o.packageCommitted) return reconciling('(a) a binding of the package is COMMITTED');
  if (o.priorDispatched) return reconciling('an earlier Permit for the binding reached dispatch');
  const branch = o.target.kind === 'atomic' ? 'atomic' : (o.target.kind === 'provider' && o.target.idempotency ? 'provider' : null);
  if (!branch) return reconciling('(b) non-atomic target without an idempotency key: non-dispatch cannot be proven');
  const p = openStatement(o.policy, o.statement, o.target.trustedServer);
  if (!p) return reconciling('(b) no signed statement from a server trusted by the policy');
  if (!same(p.get('package_digest'), o.packageDigest) || p.get('binding_index') !== o.bindingIndex) return reconciling('(b) the statement is for another binding');
  if (p.get('transition_observed') !== false) return reconciling('(b) the statement does not assert that the request is unknown');
  if (branch === 'provider') {
    const first = o.firstAttemptedAt;
    const t = p.get(6);
    if (!Number.isSafeInteger(first)) return reconciling('(c) the first attempted_at of the binding is unknown');
    if (t < first + o.policy.get('delivery_bound')) return reconciling('(c) the statement was made before the first attempted_at + delivery_bound');
    if (t > first + o.policy.get('dedup_window')) return reconciling('(c) the statement was made after the dedup window expired');
  }
  return { state: 'REJECTED', evidence: o.statement };
}
