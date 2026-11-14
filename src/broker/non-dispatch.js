// A nem-kiküldés bizonyítása kimenő-bájt eltérés után (MIP-WIRE-8, MIP-DEF-18, MIP-OBJ-26): REJECTED `wire_mismatch`
// (`outcome: APPROVED_REQUEST`, a bizonyíték változatlan COSE-bájtjával, amelynek 2.2 `input`-digestje a `wire_evidence_hash`),
// ha (a) a csomag egyetlen kötése sem COMMITTED, (b) a nem-kiküldést atomi cél vagy idempotencia-kulcsot fogadó szolgáltató
// MIP-DEF-18 szerinti megbízható szerverének aláírt, a kötésre kérést nem ismerő állítása igazolja, (c) a szolgáltatói ágon az
// állítás saját ideje a kötés ELSŐ `attempted_at`-jától (a tár rekordja, nem a broker átvételi ideje) mért, a policy-ban nevezett
// dedup-ablakon belül és legalább a `delivery_bound` után született, és (d) a kötésre korábbi Permit nem érte el a kiküldést;
// különben RECONCILING, `outcome: UNCERTAIN`. A kibocsátó a preimage-et horgonyzáskor újra ellenőrzi (src/issuer/evidence.js).
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { TYP } from '../issuer/constants.js';
import { keyFromCose } from '../verifier/keys.js';

const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const reconciling = (why) => ({ state: 'RECONCILING', why });

/** A megbízható szerver aláírt állítása, vagy null (a policy `trusted_servers` bejegyzésének nevével és kulcsával). */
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
  if (o.packageCommitted) return reconciling('(a) a csomag egy kötése COMMITTED');
  if (o.priorDispatched) return reconciling('a kötésre korábbi Permit elérte a kiküldést');
  const branch = o.target.kind === 'atomic' ? 'atomic' : (o.target.kind === 'provider' && o.target.idempotency ? 'provider' : null);
  if (!branch) return reconciling('(b) nem atomi, idempotencia-kulcs nélküli cél: a nem-kiküldés nem bizonyítható');
  const p = openStatement(o.policy, o.statement, o.target.trustedServer);
  if (!p) return reconciling('(b) nincs a policy szerint megbízható szerver aláírt állítása');
  if (!same(p.get('package_digest'), o.packageDigest) || p.get('binding_index') !== o.bindingIndex) return reconciling('(b) az állítás más kötésre szól');
  if (p.get('transition_observed') !== false) return reconciling('(b) az állítás nem a kérés ismeretlenségét állítja');
  if (branch === 'provider') {
    const first = o.firstAttemptedAt;
    const t = p.get(6);
    if (!Number.isSafeInteger(first)) return reconciling('(c) a kötés első attempted_at-ja nem ismert');
    if (t < first + o.policy.get('delivery_bound')) return reconciling('(c) az állítás az első attempted_at + delivery_bound előtt készült');
    if (t > first + o.policy.get('dedup_window')) return reconciling('(c) az állítás a dedup-ablak lejárta után készült');
  }
  return { state: 'REJECTED', evidence: o.statement };
}
