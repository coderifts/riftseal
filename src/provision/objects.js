// The owner-signed objects of the hosted solo deployment (MIP 2.1): the policy, the installation mandate and its history element,
// and the text the owner reads before signing them. The policy pins the hashes of the built-in translators (MIP-XLT-9); it names no
// anchor source and no trusted resource server (the soft store is observe-only, MIP-GIT-17); the numeric parameters are the reference
// values of the conformance fixtures. The mandate's credentials come from the approver side as a JSON list (the WebAuthn credential
// form of the conformance test authenticator, MIP-OBJ-19: credential ID, P-256 public key, AAGUID, `packed` / `basic_full`).
import { createPublicKey } from 'node:crypto';
import { encode } from '../cbor.js';
import { signWith } from '../cose.js';
import { digest } from '../digest.js';
import { TYP } from '../issuer/constants.js';
import { SCHEMA21 } from '../verifier/schema21.js';
import { BUILTINS, translatorDigest } from '../xlt/registry.js';
import { coseKeyFromKeyObject, thumbprint } from '../thumbprint.js';
import { ProvisionError } from './journal.js';

const M = (e) => new Map(e);
const hex = (b) => Buffer.from(b).toString('hex');
export const DAY = 86400;
export const MANDATE_VALIDITY = 30 * DAY;
export const TEMPLATE_ID = 'solo-coder-v1';

/** A COSE_Sign1 of `payload` under the owner signer (src/issuer/github/runtime.js signerOf), with the 2.1 `typ` of the object. */
export const signObject = (signer, slug, payload) => signWith({ alg: signer.alg, kid: signer.kid, typ: TYP[slug] ?? SCHEMA21[slug].typ, payload: encode(payload) }, signer.signRaw);

/**
 * @param o { now, ntsSources (provision-nts-1: the names the signed policy already carries; a first signature has none), anchorSources
 *   (semakor-a-4: the anchor_sources the signed policy already carries, the owner's anchor-sources set-tsa; a first signature has none) }
 */
export function policyPayload({ now, ntsSources = [], anchorSources = [] }) {
  return M([
    [6, now],
    ['anchor_grace', 300], ['anchor_batch_max', 300], ['max_time_error_bound', 250], ['mandate_max_validity', 90 * DAY],
    ['delivery_bound', 30], ['veto_window', 0], ['lease_queue_max', 60], ['margin', 30], ['read_operations', []], ['inference_egress', M([['mode', 'off']])], ['interactive_patterns', []],
    ['anchor_sources', [...anchorSources]], ['countersign_deadline', 3600], ['classification_table', M([])], ['classification_labels', ['public', 'internal']],
    ['dedup_window', DAY], ['tpm_vendor_roots', []], ['tpm_ek_revoked_serials', []], ['retry_limit', 3], ['nts_sources', [...ntsSources]],
    ['anchor_mode', 'timestamp'], ['split_threshold_hunks', 50], ['split_threshold_files', 20],
    ['cedar_policy', 'permit(principal, action, resource);'], ['inference_allowlist', []],
    ['trusted_servers', []],
    ['sampling_rate', '0.01'], ['sampling_interval', 7 * DAY], ['translator_digests', BUILTINS.map(translatorDigest)],
  ]);
}

/**
 * The credential list from the approver side: [{ role ('approver' | 'owner'), credential_id_hex, aaguid_hex, public_key_pem,
 * key_class? ('A' device-bound, verified attestation at registration (the default); 'B' software key, MIP-OBJ-19) }].
 * @returns the MIP-OBJ-19 entries
 */
export function credentialEntries(list, now) {
  if (!Array.isArray(list) || list.length === 0) throw new ProvisionError('E_CREDENTIALS', 'the credentials file is a non-empty JSON array');
  return list.map((c, i) => {
    if (!['approver', 'owner'].includes(c?.role)) throw new ProvisionError('E_CREDENTIALS', `credentials[${i}].role is approver or owner`);
    if (c.key_class !== undefined && !['A', 'B'].includes(c.key_class)) throw new ProvisionError('E_CREDENTIALS', `credentials[${i}].key_class is A (device-bound) or B (software key), MIP-OBJ-19`);
    if (!/^([0-9a-f]{2}){16,}$/.test(c.credential_id_hex ?? '') || !/^[0-9a-f]{32}$/.test(c.aaguid_hex ?? '')) throw new ProvisionError('E_CREDENTIALS', `credentials[${i}]: credential_id_hex (at least 16 bytes) and aaguid_hex (16 bytes) are lowercase hex`);
    let key;
    try { key = createPublicKey(c.public_key_pem); } catch { throw new ProvisionError('E_CREDENTIALS', `credentials[${i}].public_key_pem is not a public key`); }
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new ProvisionError('E_CREDENTIALS', `credentials[${i}] is a P-256 (ES256) WebAuthn key`);
    return M([
      ['credential_id', new Uint8Array(Buffer.from(c.credential_id_hex, 'hex'))], ['public_key', coseKeyFromKeyObject(key)], ['key_class', c.key_class ?? 'A'],
      ['aaguid', new Uint8Array(Buffer.from(c.aaguid_hex, 'hex'))], ...attestationOf(c, i),
      ['role', c.role], ['registered_at', now],
    ]);
  });
}

/**
 * The attestation fields of an entry (MIP 1.2as U-186): a key_class A credential from the approver side carries the verified
 * attestation of its registration (`packed` / `basic_full`, the conformance test authenticator form); a key_class B credential carries
 * `none` / `none`. An explicit pair in the list must be the one its key_class allows.
 */
function attestationOf(c, i) {
  const kc = c.key_class ?? 'A';
  const want = kc === 'B' ? ['none', 'none'] : ['packed', c.attestation_type ?? 'basic_full'];
  if (c.attestation_format !== undefined && c.attestation_format !== want[0]) throw new ProvisionError('E_CREDENTIALS', `credentials[${i}]: attestation_format ${c.attestation_format} is not the one of key_class ${kc} (${want[0]}, U-186)`);
  if (kc === 'B' && c.attestation_type !== undefined && c.attestation_type !== 'none') throw new ProvisionError('E_CREDENTIALS', `credentials[${i}]: a key_class B entry has attestation_type none (U-186)`);
  if (kc === 'A' && !['basic_full', 'attca'].includes(want[1])) throw new ProvisionError('E_CREDENTIALS', `credentials[${i}]: attestation_type is basic_full or attca (MIP-SOLO-1)`);
  return [['attestation_format', want[0]], ['attestation_type', want[1]]];
}

/** The base of the installation mandate; installationMandate (src/issuer/github/integration.js) sets repo, branch and workloads. */
export function mandateBase({ now, policyDigest, credentials, m, mandateId, visiblePaths }) {
  const approvers = credentials.filter((c) => c.get('role') === 'approver').length;
  if (!credentials.some((c) => c.get('role') === 'owner')) throw new ProvisionError('E_CREDENTIALS', 'the credentials list holds the owner credential (role owner, MIP-OBJ-27)');
  const mm = m ?? approvers;
  if (!Number.isSafeInteger(mm) || mm < 1 || mm > approvers) throw new ProvisionError('E_CREDENTIALS', `M-of-N: 1 ≤ m ≤ n, n = ${approvers} approver credentials (MIP-DEF-21)`);
  return M([
    [6, now], [5, now], [4, now + MANDATE_VALIDITY],
    ['mandate_id', mandateId], ['mandate_version', 1], ['template_id', TEMPLATE_ID],
    ['scope', M([
      ['repo', ''], ['branch', ''], ['hosts', ['api.github.com']], ['budget', M([['requests', 10]])],
      ['package_size_limit', 1048576], ['resource_budget', M([['cpu_seconds', 600]])], ['task_ttl', DAY],
      // path-scope-1 (MIP-PROTO-48): the operator's path scope (RIFTSEAL_VISIBLE_PATHS), no default
      ['visible_paths', [...visiblePaths]], ['auto_permit_allowlist', []], ['workloads', []],
    ])],
    ['ci_execution', false],
    ['credentials', credentials], ['m_of_n', M([['m', mm], ['n', approvers]])],
    ['translator_digests', BUILTINS.map(translatorDigest)], ['policy_digest', policyDigest],
  ]);
}

/** The first element of the mandate history (MIP-PROTO-36), as the runtime reads it. */
export const historyPayload = (mandate, mandateDigest) => M([
  [6, mandate.get(5)], ['mandate_version', mandate.get('mandate_version')], ['mandate_digest', mandateDigest], ['valid_from', mandate.get(5)], ['previous_mandate_digest', null],
]);

/** The 2.2 digests of the encoded payloads. */
export const policyDigestOf = (payload) => digest('policy-digest', encode(payload));
export const mandateDigestOf = (payload) => digest('mandate-digest', encode(payload));

const CLAIM = { 6: 'iat', 5: 'valid_from (nbf)', 4: 'expires (exp)' };
const TIME_FIELDS = ['registered_at', 'valid_from'];
const iso = (s) => new Date(s * 1000).toISOString().replace('.000Z', 'Z');
const TRANSLATORS = new Map(BUILTINS.map((t) => [hex(translatorDigest(t)), `${t.kind}/${t.version}`]));

function valueText(key, v) {
  if ((typeof key === 'number' || TIME_FIELDS.includes(key)) && Number.isSafeInteger(v)) return `${iso(v)} (${v})`;
  if (v instanceof Uint8Array) return TRANSLATORS.has(hex(v)) ? `${hex(v)} (translator ${TRANSLATORS.get(hex(v))})` : hex(v);
  if (typeof v === 'string') return JSON.stringify(v);
  return String(v);
}

/** The deterministic text of a payload: one `key: value` line per field, nested maps and arrays indented, COSE keys as fingerprints. */
export function describe(payload, indent = '  ') {
  const lines = [];
  const walk = (k, v, pad) => {
    const label = typeof k === 'number' ? CLAIM[k] ?? String(k) : k;
    if (k === 'public_key' && v instanceof Map) { lines.push(`${pad}${label}: COSE key, fingerprint ${hex(thumbprint(v))}`); return; }
    if (v instanceof Map) {
      lines.push(`${pad}${label}:${v.size ? '' : ' (empty)'}`);
      for (const [ck, cv] of v) walk(ck, cv, `${pad}${indent}`);
    } else if (Array.isArray(v)) {
      lines.push(`${pad}${label}:${v.length ? '' : ' (none)'}`);
      v.forEach((x, i) => walk(`[${i}]`, x, `${pad}${indent}`));
    } else lines.push(`${pad}${label}: ${valueText(k, v)}`);
  };
  for (const [k, v] of payload) walk(k, v, indent);
  return lines;
}

/**
 * provision-nts-1: the text of `is` with a star on every line that differs from `was` (null: every line is new), field by field: a
 * line is compared only with the lines of the same top-level field, so an equal line of another field does not hide a change.
 */
export function describeDiff(was, is) {
  return [...is].flatMap(([k, v]) => {
    const before = new Set(was?.has(k) ? describe(new Map([[k, was.get(k)]])) : []);
    return describe(new Map([[k, v]])).map((l) => `${before.has(l) ? ' ' : '*'}${l}`);
  });
}
