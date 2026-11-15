// Issuer check of binding-release evidence (MIP-OBJ-26, MIP-WIRE-8, MIP-DEF-18): the preimage of the REJECTED leaf's
// `wire_evidence_hash` is the unchanged COSE bytes of the stored evidence. On the provider branch it is a signed statement by a
// policy `trusted_servers` server that it knows no request for the binding (`transition_observed: false`), within the dedup
// window, at least at the first `attempted_at` + `delivery_bound`. A DB target has no evidence-based release (MIP-DIV-19); state
// assembled by the executor or the consumption point is not evidence.
import { verify as coseVerify } from '../cose.js';
import { decode } from '../cbor.js';
import { digest } from '../digest.js';
import { keyFromCose } from '../verifier/keys.js';
import { TYP } from './constants.js';

const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

/** Only on a provider / atomic target, for wire_mismatch; cas_conflict needs the issuer's own fetch (git), which is not here. */
export function verifyEvidence(iss, { evidence, reason, record, targetKind, firstAttemptedAt }) {
  if (targetKind === 'db') return false;
  if (reason !== 'wire_mismatch') return false;
  if (!same(digest('input', evidence), record.get('wire_evidence_hash'))) return false;
  const policy = iss.policy.payload;
  for (const s of policy.get('trusted_servers')) {
    const key = keyFromCose(s.get('public_key'));
    let p;
    try { p = decode(coseVerify(evidence, key, { expectedTyp: TYP['server-statement'] }).payload); } catch { continue; }
    if (p.get(1) !== s.get('name')) continue;
    if (!same(p.get('package_digest'), record.get('package_digest')) || p.get('binding_index') !== record.get('binding_index')) return false;
    if (p.get('transition_observed') !== false) return false;
    const first = firstAttemptedAt ?? record.get('attempted_at');
    const t = p.get(6);
    return t >= first + policy.get('delivery_bound') && t <= first + policy.get('dedup_window');
  }
  return false;
}
