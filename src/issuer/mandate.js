// A mandátum a kibocsátónál (MIP-DEF-21, MIP-PROTO-36, MIP-OBJ-19): a tulajdonos pinelt aláírókulcsával ellenőrizve,
// 2.1 séma, M-of-N (1 ≤ m ≤ n, n = az approver szerepű credentialok száma), kötelező lejárat legfeljebb a policy
// `mandate_max_validity`-je; új verzió csak növekvő `mandate_version`-nel, és a tágítás (a sablon eddigi legszélesebb
// aláírt változatához képest) csak új tulajdonosi aláírással. Elfogadáskor a kibocsátó a `mandate_epoch`-ot lépteti.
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
 * A mandátum megnyitása: aláírás a pinelt tulajdonosi kulccsal, 2.1 séma, M-of-N, érvényesség, és a credential-bejegyzések
 * attesztációja a MIP-SOLO-1 engedőlistáján (`packed`, `basic_full` / `attca`): az `owner` szerepű bejegyzésre profiltól
 * függetlenül (a tulajdonosi objektum autentikátora), szóló profilban minden bejegyzésre (a helyettesítő kulcs is).
 */
export function openMandate(bytes, { ownerKey, policy, profile = null }) {
  let opened;
  try { opened = coseVerify(bytes, ownerKey, { expectedTyp: TYP.mandate }); } catch (e) {
    throw new MandateError('E_MANDATE_SIGNATURE', `a mandátumot nem a pinelt tulajdonosi kulcs írta alá (${e.code ?? e.message})`);
  }
  const payload = decode(opened.payload);
  try { checkPayload('mandate', payload); } catch (e) { throw new MandateError('E_MANDATE_SCHEMA', e.message); }
  const n = payload.get('credentials').filter((c) => c.get('role') === 'approver').length;
  const mofn = payload.get('m_of_n');
  const m = mofn.get('m');
  if (mofn.get('n') !== n || !Number.isSafeInteger(m) || m < 1 || m > n) throw new MandateError('E_M_OF_N', `az M-of-N érvénytelen (m = ${m}, n = ${mofn.get('n')}, approver = ${n}; MIP-DEF-21)`);
  for (const [i, c] of payload.get('credentials').entries()) {
    if (c.get('role') !== 'owner' && profile !== 'solo') continue;
    if (c.get('attestation_format') !== ALLOWED_FORMAT || !ALLOWED_TYPES.includes(c.get('attestation_type'))) {
      throw new MandateError('E_CREDENTIAL_ATTESTATION', `a credentials[${i}] (${c.get('role')}) attesztációja (${c.get('attestation_format')}, ${c.get('attestation_type')}) a MIP-SOLO-1 engedőlistáján kívül`);
    }
  }
  const workloads = payload.get('scope').get('workloads');
  if (!workloads.length) throw new MandateError('E_MANDATE_WORKLOADS', 'a scope.workloads legalább egy SPIFFE ID (MIP-PROTO-7, MIP-DEF-21)');
  const max = policy?.get('mandate_max_validity');
  if (payload.get(4) <= payload.get(5)) throw new MandateError('E_MANDATE_VALIDITY', 'a lejárat a valid_from után');
  if (max !== undefined && payload.get(4) - payload.get(5) > max) throw new MandateError('E_MANDATE_VALIDITY', 'az érvényesség hosszabb a policy mandate_max_validity értékénél');
  return { payload, bytes, digest: digest('mandate-digest', opened.payload) };
}

const set = (a) => new Set(a ?? []);
const superset = (a, b) => [...b].every((x) => a.has(x));

/** Szélesebb-e az új hatókör bármely tengelyen a réginél (MIP-PROTO-36). */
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
