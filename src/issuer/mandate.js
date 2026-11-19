// The mandate at the issuer (MIP-DEF-21, MIP-PROTO-36, MIP-OBJ-19): checked with the owner's pinned signing key, 2.1 schema,
// M-of-N (1 ≤ m ≤ n, n = the number of credentials with the approver role), a mandatory expiry of at most the policy
// `mandate_max_validity`; a new version only with an increasing `mandate_version`, and widening (relative to the widest signed
// version of the template so far) only with a new owner signature. On acceptance the issuer advances `mandate_epoch`.
import { verify as coseVerify } from '../cose.js';
import { decode } from '../cbor.js';
import { checkPayload } from '../verifier/schema.js';
import { digest } from '../digest.js';
import { TYP } from './constants.js';
import { ALLOWED_FORMAT, ALLOWED_TYPES } from './webauthn.js';

export class MandateError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'MandateError';
    this.code = code;
  }
}

/**
 * Opens the mandate: signature with the pinned owner key, 2.1 schema, M-of-N, validity, and the attestation of the credential
 * entries on the MIP-SOLO-1 allow list (`packed`, `basic_full` / `attca`): for the `owner` role entry regardless of profile (the
 * owner object's authenticator), in the solo profile for every entry (the replacement key too).
 */
export function openMandate(bytes, { ownerKey, policy, profile = null }) {
  let opened;
  try { opened = coseVerify(bytes, ownerKey, { expectedTyp: TYP.mandate }); } catch (e) {
    throw new MandateError('E_MANDATE_SIGNATURE', `the mandate is not signed by the pinned owner key (${e.code ?? e.message})`);
  }
  const payload = decode(opened.payload);
  try { checkPayload('mandate', payload); } catch (e) { throw new MandateError('E_MANDATE_SCHEMA', e.message); }
  const n = payload.get('credentials').filter((c) => c.get('role') === 'approver').length;
  const mofn = payload.get('m_of_n');
  const m = mofn.get('m');
  if (mofn.get('n') !== n || !Number.isSafeInteger(m) || m < 1 || m > n) throw new MandateError('E_M_OF_N', `invalid M-of-N (m = ${m}, n = ${mofn.get('n')}, approver = ${n}; MIP-DEF-21)`);
  // MIP 1.2as U-186: the entry's key_class decides. key_class A (device-bound): verified attestation from the MIP-SOLO-1 allow
  // list (`packed`, `basic_full` / `attca`). key_class B (software key): `none` / `none` and no other value, so a software key never
  // carries an attestation it does not have (a solo deployment with a key_class B approver is not MIP-SOLO-1 conformant; the receipt
  // `solo` descriptor shows it, src/issuer/solo.js). Any other key_class is rejected.
  for (const [i, c] of payload.get('credentials').entries()) {
    if (c.get('role') !== 'owner' && profile !== 'solo') continue;
    const kc = c.get('key_class');
    const fmt = c.get('attestation_format'); const typ = c.get('attestation_type');
    const ok = kc === 'A' ? fmt === ALLOWED_FORMAT && ALLOWED_TYPES.includes(typ) : kc === 'B' && fmt === 'none' && typ === 'none';
    if (!ok) {
      const rule = kc === 'A' ? 'outside the MIP-SOLO-1 allow list' : kc === 'B' ? 'not none / none, the only attestation of a key_class B (software) entry (U-186)' : `of an entry whose key_class is not A or B (${kc})`;
      throw new MandateError('E_CREDENTIAL_ATTESTATION', `the attestation of credentials[${i}] (${c.get('role')}, key_class ${kc}) (${fmt}, ${typ}) is ${rule}`);
    }
  }
  const workloads = payload.get('scope').get('workloads');
  if (!workloads.length) throw new MandateError('E_MANDATE_WORKLOADS', 'scope.workloads must hold at least one SPIFFE ID (MIP-PROTO-7, MIP-DEF-21)');
  const max = policy?.get('mandate_max_validity');
  if (payload.get(4) <= payload.get(5)) throw new MandateError('E_MANDATE_VALIDITY', 'the expiry must be after valid_from');
  if (max !== undefined && payload.get(4) - payload.get(5) > max) throw new MandateError('E_MANDATE_VALIDITY', 'the validity is longer than the policy mandate_max_validity');
  return { payload, bytes, digest: digest('mandate-digest', opened.payload) };
}

const set = (a) => new Set(a ?? []);
const superset = (a, b) => [...b].every((x) => a.has(x));

/** Whether the new scope is wider than the old one on any axis (MIP-PROTO-36). */
export function widens(next, prev) {
  const a = next.get('scope'); const b = prev.get('scope');
  if (a.get('repo') !== b.get('repo') || a.get('branch') !== b.get('branch')) return true;
  for (const k of ['hosts', 'visible_paths', 'auto_permit_allowlist']) {
    if (!superset(set(b.get(k)), set(a.get(k)))) return true;
  }
  for (const k of ['package_size_limit', 'task_ttl']) if (a.get(k) > b.get(k)) return true;
  for (const k of ['budget', 'resource_budget']) {
    for (const [name, v] of a.get(k)) if (!b.get(k).has(name) || v > b.get(k).get(name)) return true;
  }
  return next.get('m_of_n').get('m') < prev.get('m_of_n').get('m');
}

export const isExpired = (mandate, now) => now >= mandate.get(4) || now < mandate.get(5);
