// MIP-DEF-21 mandate: the pinned owner signing key, the Permit mandate_digest, validity, and the chained
// mandate history of the pin material (the newest chain element held by the verifier; an older presented chain
// does not override it). At time T the current mandate is the last one in the chain whose valid_from is not later than T.
import { digest } from '../digest.js';
import { sameBytes } from './keys.js';
import { newestOfChain } from './status.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** Content issues of the mandate against the Permit and the policy (checkable without as_of). */
export function checkMandateStatic({ mandate, mandateBytes, permit, policy }) {
  const out = [];
  const add = (code, message) => out.push({ object: 'mandate', code, message });
  if (!sameBytes(digest('mandate-digest', mandateBytes), permit.get('mandate_digest'))) add('E_MANDATE_DIGEST', 'the Permit mandate_digest is not the digest of the presented mandate (MIP-DEF-21)');
  if (!sameBytes(mandate.get('policy_digest'), permit.get('policy_digest'))) add('E_MANDATE_POLICY', 'the mandate policy_digest differs from the Permit');
  const nbf = mandate.get(5); const exp = mandate.get(4);
  if (exp < nbf) add('E_MANDATE_VALIDITY', 'exp < valid_from');
  if (policy && exp - nbf > policy.get('mandate_max_validity')) add('E_MANDATE_VALIDITY', 'the validity is longer than the policy mandate_max_validity (MIP-DEF-21)');
  const issuedAt = permit.get(6);
  if (issuedAt < nbf || issuedAt > exp) add('E_MANDATE_EXPIRED_AT_ISSUE', 'the mandate was not valid when the Permit was issued (MIP-DEF-21)');
  const creds = mandate.get('credentials');
  for (const c of creds) {
    if (!['A', 'B'].includes(c.get('key_class')) || !['approver', 'owner'].includes(c.get('role'))) {
      add('E_MANDATE_CREDENTIAL', `credential ${hex(c.get('credential_id'))}: key_class ∉ {A, B} or role ∉ {approver, owner} (MIP-OBJ-19)`);
    }
  }
  const mofn = mandate.get('m_of_n');
  const approvers = creds.filter((c) => c.get('role') === 'approver').length;
  const m = mofn instanceof Map ? mofn.get('m') : undefined;
  const n = mofn instanceof Map ? mofn.get('n') : undefined;
  if (!(mofn instanceof Map) || mofn.size !== 2 || !Number.isSafeInteger(m) || !Number.isSafeInteger(n) || m < 1 || m > n || n !== approvers) {
    add('E_MANDATE_M_OF_N', `m_of_n {m: ${m}, n: ${n}}: 1 ≤ m ≤ n, n = the number of credentials with the approver role (${approvers})`);
  }
  if (mandate.get('scope').get('workloads').length === 0) add('E_MANDATE_WORKLOADS', 'scope.workloads must hold at least one SPIFFE ID (MIP-PROTO-7, MIP-DEF-21)');
  return out;
}

/** The mandate status at time T (as_of): expiry and currency per the mandate history. */
export function checkMandateAt({ mandate, permit, history, T }) {
  const out = [];
  const add = (code, message) => out.push({ object: 'mandate', code, message });
  if (T > mandate.get(4)) add('E_MANDATE_EXPIRED', 'the mandate had expired at the receipt as_of (MIP-DEF-21)');
  if (T < mandate.get(5)) add('E_MANDATE_NOT_YET', 'the mandate was not yet valid at the receipt as_of (MIP-DEF-21)');
  if (history.length === 0) {
    add('E_MANDATE_HISTORY_MISSING', 'no mandate history in the pin material (MIP-DEF-21)');
    return out;
  }
  const { newest, byId } = newestOfChain(history);
  const chain = [];
  const seen = new Set();
  for (let e = newest; e && !seen.has(e.id); e = e.previous !== null ? byId.get(e.previous) : undefined) { chain.unshift(e); seen.add(e.id); }
  const current = [...chain].reverse().find((e) => e.validFrom <= T);
  if (!current || current.id !== hex(permit.get('mandate_digest'))) {
    add('E_MANDATE_NOT_CURRENT', 'the Permit mandate is not current at the receipt as_of per the mandate history (MIP-DEF-21, MIP-VER-7)');
  }
  const own = chain.find((e) => e.id === hex(permit.get('mandate_digest')));
  if (own && own.validFrom !== mandate.get(5)) add('E_MANDATE_HISTORY', 'the chain element valid_from differs from the mandate nbf (MIP-DEF-21)');
  return out;
}
