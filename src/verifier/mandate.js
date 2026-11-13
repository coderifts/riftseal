// MIP-DEF-21 mandátum: a pinelt tulajdonosi aláírókulcs, a Permit mandate_digest-je, az érvényesség, és a
// pin-anyag láncolt mandátum-története (a verifier birtokában lévő legújabb láncelem; korábbi bemutatott lánc
// nem írja felül). A T időpontban az a mandátum aktuális, amely a láncban a T-nél nem későbbi valid_from-ú utolsó.
import { digest } from '../digest.js';
import { sameBytes } from './keys.js';
import { newestOfChain } from './status.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** A mandátum tartalmi hibái a Permithez és a policyhoz mérve (as_of nélkül is ellenőrizhetők). */
export function checkMandateStatic({ mandate, mandateBytes, permit, policy }) {
  const out = [];
  const add = (code, message) => out.push({ object: 'mandate', code, message });
  if (!sameBytes(digest('mandate-digest', mandateBytes), permit.get('mandate_digest'))) add('E_MANDATE_DIGEST', 'a Permit mandate_digest-je nem a bemutatott mandátum digestje (MIP-DEF-21)');
  if (!sameBytes(mandate.get('policy_digest'), permit.get('policy_digest'))) add('E_MANDATE_POLICY', 'a mandátum policy_digest-je eltér a Permitétől');
  const nbf = mandate.get(5); const exp = mandate.get(4);
  if (exp < nbf) add('E_MANDATE_VALIDITY', 'exp < valid_from');
  if (policy && exp - nbf > policy.get('mandate_max_validity')) add('E_MANDATE_VALIDITY', 'az érvényesség hosszabb a policy mandate_max_validity-jénél (MIP-DEF-21)');
  const issuedAt = permit.get(6);
  if (issuedAt < nbf || issuedAt > exp) add('E_MANDATE_EXPIRED_AT_ISSUE', 'a Permit kiadásakor a mandátum nem volt érvényes (MIP-DEF-21)');
  const creds = mandate.get('credentials');
  for (const c of creds) {
    if (!['A', 'B'].includes(c.get('key_class')) || !['approver', 'owner'].includes(c.get('role'))) {
      add('E_MANDATE_CREDENTIAL', `credential ${hex(c.get('credential_id'))}: key_class ∉ {A, B} vagy role ∉ {approver, owner} (MIP-OBJ-19)`);
    }
  }
  const mofn = mandate.get('m_of_n');
  const approvers = creds.filter((c) => c.get('role') === 'approver').length;
  const m = mofn instanceof Map ? mofn.get('m') : undefined;
  const n = mofn instanceof Map ? mofn.get('n') : undefined;
  if (!(mofn instanceof Map) || mofn.size !== 2 || !Number.isSafeInteger(m) || !Number.isSafeInteger(n) || m < 1 || m > n || n !== approvers) {
    add('E_MANDATE_M_OF_N', `m_of_n {m: ${m}, n: ${n}}: 1 ≤ m ≤ n, n = az approver szerepű credentialok száma (${approvers})`);
  }
  if (mandate.get('scope').get('workloads').length === 0) add('E_MANDATE_WORKLOADS', 'a scope.workloads legalább egy SPIFFE ID (MIP-PROTO-7, MIP-DEF-21)');
  return out;
}

/** A mandátum-állapot a T időpontban (as_of): lejárat és aktuálisság a mandátum-történet szerint. */
export function checkMandateAt({ mandate, permit, history, T }) {
  const out = [];
  const add = (code, message) => out.push({ object: 'mandate', code, message });
  if (T > mandate.get(4)) add('E_MANDATE_EXPIRED', 'a mandátum a receipt as_of-jában lejárt (MIP-DEF-21)');
  if (T < mandate.get(5)) add('E_MANDATE_NOT_YET', 'a mandátum a receipt as_of-jában még nem érvényes (MIP-DEF-21)');
  if (history.length === 0) {
    add('E_MANDATE_HISTORY_MISSING', 'nincs mandátum-történet a pin-anyagban (MIP-DEF-21)');
    return out;
  }
  const { newest, byId } = newestOfChain(history);
  const chain = [];
  const seen = new Set();
  for (let e = newest; e && !seen.has(e.id); e = e.previous !== null ? byId.get(e.previous) : undefined) { chain.unshift(e); seen.add(e.id); }
  const current = [...chain].reverse().find((e) => e.validFrom <= T);
  if (!current || current.id !== hex(permit.get('mandate_digest'))) {
    add('E_MANDATE_NOT_CURRENT', 'a Permit mandátuma a receipt as_of-jában nem aktuális a mandátum-történet szerint (MIP-DEF-21, MIP-VER-7)');
  }
  const own = chain.find((e) => e.id === hex(permit.get('mandate_digest')));
  if (own && own.validFrom !== mandate.get(5)) add('E_MANDATE_HISTORY', 'a láncelem valid_from-ja eltér a mandátum nbf-jétől (MIP-DEF-21)');
  return out;
}
