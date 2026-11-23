// Deterministic fixture generator for the verifier inputs (MIP 1.2ao 2.1, 2.2, DEF-20, DEF-21).
// Every value is fixed (times, nonces, salts, ids); randomness was used only for the one-time key generation.
import { createHash } from 'node:crypto';
import { encode } from '../cbor.js';
import { signWith, sigStructure, ALG } from '../cose.js';
import { digest } from '../digest.js';
import { p1363ToDer } from './ecdsa-p256.js';
import { diag, encodeMapUnsorted } from './diag.js';
import { TABLE41_TYP, table41Signed } from './table41-objects.js';

export const T0 = 1794355200; // 2026-11-11T00:00:00Z
export { MIP_FILE, MIP_SHA256 } from './mip-pin.js';
export const RP_ID = 'approver.riftseal.test';
export const ORIGIN = `https://${RP_ID}`;
export const TYP = Object.freeze({
  permit: 'application/vnd.riftseal.permit.v1+cwt',
  receipt: 'application/vnd.riftseal.receipt.v1+cwt',
  countersignature: 'application/vnd.riftseal.countersignature.v1+cwt',
  mandate: 'application/vnd.riftseal.mandate.v1+cwt',
  policy: 'application/vnd.riftseal.policy.v1+cwt',
  'revocation-snapshot': 'application/vnd.riftseal.revocation-snapshot.v1+cwt',
  'key-register': 'application/vnd.riftseal.key-register.v1+cwt',
  'key-status-snapshot': 'application/vnd.riftseal.key-status-snapshot.v1+cwt',
  ...TABLE41_TYP, // schema-2 (1.2as U-197): the six 4.1 objects without a golden file
  // schema-3 (1.2as U-198): the two 4.1 CWT objects whose golden file was missing
  'server-statement': 'application/vnd.riftseal.server-statement.v1+cwt',
  'mandate-history': 'application/vnd.riftseal.mandate-history.v1+cwt',
});

const sha256 = (b) => new Uint8Array(createHash('sha256').update(b).digest());
export const fixed = (label, n) => sha256(new TextEncoder().encode(`riftseal-fixture/${label}`)).subarray(0, n);
const hex = (b) => Buffer.from(b).toString('hex');
export const M = (entries) => new Map(entries);
export const MIP_VERSION = 'riftseal-mip/1.0'; // the section 0 identifier string, not the document revision

function cose(key, alg, slug, payload, unprotected) {
  return signWith({ alg, kid: key.kid, typ: TYP[slug], payload, unprotected, spec: null }, key.signRaw); // the golden vectors: no spec version (U-196)
}

// ---- unsigned objects ----

function brokerTransform() {
  return M([
    ['transform_id', 'bt-github-rest'], ['transform_version', '1'],
    ['secret_query_fields', []], ['secret_header_fields', ['authorization']],
    ['time_query_fields', []], ['time_header_fields', ['date']],
    ['hosts', ['api.github.com']],
  ]);
}

function actionBinding() {
  const body = new TextEncoder().encode('{"sha":"aa"}');
  // MIP-WIRE-2 non-MCP array: [scheme, host, method, path, query, content-type, input digest of the body]
  const request = ['https', 'api.github.com', 'PATCH', '/repos/o/r/git/refs/heads/main', [], 'application/json', digest('input', body)];
  return M([
    ['form', 'request'], ['atomicity_domain', 'github:o/r'], ['effect_class', 'MUTATE'], ['reversibility', 'none'],
    ['precondition', 'atomic_on_write'], ['predicates', M([])],
    ['action_digest', digest('action-digest', encode(request))], ['wire_digest', null],
  ]);
}

function salted(fieldPath, value, label) {
  return digest('salted-commitment', encode([fixed(`salt/${label}`, 16), fieldPath, value]));
}

export function effectPackage({ policyDigest, mandateDigest }) {
  return M([
    ['bindings', [actionBinding()]],
    ['reads', M([['pinned', []], ['observed', []]])],
    ['base_versions', M([['refs/heads/main', 'b'.repeat(40)]])],
    ['base_generations', M([['refs/heads/main', 7]])],
    ['runtime_descriptor_digest', fixed('runtime', 32)], ['ceiling_profile_digest', fixed('ceiling', 32)],
    ['translators', [M([['type', 'F1'], ['version', '1'], ['digest', fixed('translator-f1', 32)]])]],
    ['policy_digest', policyDigest], ['mandate_digest', mandateDigest],
    ['tool_schema_digest', fixed('tool-schema', 32)], ['workload_id', 'wl-test-1'], ['executor_id', 'exec-test-1'],
    ['size', 1], ['blast_radius', M([['files', 1], ['hunks', 1], ['tables', 0], ['hosts', 1]])], ['test_result', null],
    ['expires_at', T0 + 3600],
    ['commitments', [salted(['base_versions', 'refs/heads/main'], 'b'.repeat(40), 'base')]],
  ]);
}

export const RENDER = M([['summary', 'PATCH refs/heads/main on o/r'], ['sections', ['ref: main → aa']], ['warnings', []], ['unrendered', []]]);

// ---- DEF-20 assertion record (synthetic WebAuthn) ----

/**
 * approver-2: an authenticator's sign count increases with every assertion. Unless the call gives one, the next value per credential
 * object: the credential's own nextSignCount() (the software authenticator, persisted in its state file), otherwise a counter kept
 * for the credential object in this process (the conformance keys), starting at 1.
 */
const COUNTERS = new WeakMap();
export function nextSignCount(cred) {
  if (typeof cred.nextSignCount === 'function') return cred.nextSignCount();
  const n = (COUNTERS.get(cred) ?? 0) + 1;
  COUNTERS.set(cred, n);
  return n;
}

/** The fixture generators' records: the fixed sign count 1 of the bundles and vectors (their bytes do not change, approver-2). */
export const fixtureRecord = (cred, content, o = {}) => assertionRecord(cred, content, { signCount: 1, ...o });

export function assertionRecord(cred, content, { nonce, uv = true, up = true, signCount = nextSignCount(cred), iat = T0, rpId = RP_ID, origin = ORIGIN, clientData = {} }) {
  const challenge = sha256(new Uint8Array(Buffer.concat([nonce, encode(content)])));
  const clientDataJSON = new TextEncoder().encode(JSON.stringify({
    type: 'webauthn.get', challenge: Buffer.from(challenge).toString('base64url'), origin, crossOrigin: false, ...clientData,
  }));
  const flags = (up ? 0x01 : 0x00) | (uv ? 0x04 : 0x00); // UP | UV (MIP-OBJ-18)
  const count = Buffer.alloc(4); count.writeUInt32BE(signCount, 0);
  const authenticatorData = new Uint8Array(Buffer.concat([sha256(new TextEncoder().encode(rpId)), Buffer.from([flags]), count]));
  const signature = p1363ToDer(cred.signRaw(new Uint8Array(Buffer.concat([authenticatorData, sha256(clientDataJSON)]))));
  return M([
    ['assertion', M([
      ['authenticatorData', authenticatorData], ['clientDataJSON', clientDataJSON],
      ['signature', signature], ['credential_id', Buffer.from(cred.webauthn.credential_id_hex, 'hex')],
    ])],
    ['nonce', nonce], ['content', content], ['iat', iat],
  ]);
}

// ---- payloads of the signed objects ----

export function policyPayload(keys) {
  return M([
    [6, T0 - 2 * 86400],
    ['anchor_grace', 300], ['anchor_batch_max', 300], ['max_time_error_bound', 250], ['mandate_max_validity', 90 * 86400],
    ['delivery_bound', 30], ['veto_window', 0], ['lease_queue_max', 60], ['margin', 30], ['read_operations', []], ['inference_egress', M([['mode', 'off']])], ['interactive_patterns', []],
    ['anchor_sources', [M([['kind', 'log'], ['name', 'log-test'], ['public_key', keys.anchorLog.coseKey]]), M([['kind', 'tsa'], ['name', 'tsa-test'], ['public_key', keys.anchorTsa.coseKey]])]], ['countersign_deadline', 3600], ['classification_table', M([])], ['classification_labels', ['public', 'internal']],
    ['dedup_window', 86400], ['tpm_vendor_roots', []], ['tpm_ek_revoked_serials', []], ['retry_limit', 3], ['nts_sources', ['nts1.example', 'nts2.example']],
    ['anchor_mode', 'timestamp'], ['split_threshold_hunks', 50], ['split_threshold_files', 20],
    ['cedar_policy', 'permit(principal, action, resource);'], ['inference_allowlist', []],
    ['trusted_servers', [M([['name', 'def18-test'], ['endpoint', 'https://def18.riftseal.test'], ['public_key', keys.def18.coseKey]])]],
    ['sampling_rate', '0.01'], ['sampling_interval', 7 * 86400], ['translator_digests', [fixed('translator-f1', 32)]],
  ]);
}

function credentialEntry(cred, role) {
  return M([
    ['credential_id', Buffer.from(cred.webauthn.credential_id_hex, 'hex')], ['public_key', cred.coseKey], ['key_class', 'A'],
    ['aaguid', Buffer.from(cred.webauthn.aaguid_hex, 'hex')], ['attestation_format', 'packed'], ['attestation_type', 'basic_full'],
    ['role', role], ['registered_at', T0 - 30 * 86400],
  ]);
}

export function mandatePayload(keys, policyDigest, { validFrom = T0 - 86400, exp = T0 + 30 * 86400, version = 1 } = {}) {
  return M([
    [6, T0 - 86400], [5, validFrom], [4, exp],
    ['mandate_id', 'mandate-test-1'], ['mandate_version', version], ['template_id', 'solo-coder-v1'],
    ['scope', M([
      ['repo', 'o/r'], ['branch', 'main'], ['hosts', ['api.github.com']], ['budget', M([['requests', 10]])],
      ['package_size_limit', 1048576], ['resource_budget', M([['cpu_seconds', 600]])], ['task_ttl', 86400],
      ['visible_paths', ['src/']], ['auto_permit_allowlist', []], ['workloads', ['spiffe://riftseal.test/workload/wl-test-1']],
    ])],
    ['ci_execution', false],
    ['credentials', [credentialEntry(keys.approver1, 'approver'), credentialEntry(keys.approver2, 'approver'), credentialEntry(keys.ownerWebauthn, 'owner')]],
    ['m_of_n', M([['m', 2], ['n', 2]])], ['translator_digests', [fixed('translator-f1', 32)]], ['policy_digest', policyDigest],
  ]);
}

export function keyEntry(key) {
  return M([['kid', key.kid], ['public_key', key.coseKey], ['status', 'active'], ['retired_at', null], ['compromised_at', null]]);
}

export function keyRegisterPayload(keys) {
  return M([[1, 'issuer.riftseal.test'], [6, T0 - 3600], ['keys', [keyEntry(keys.issuer), keyEntry(keys.issuer2), keyEntry(keys.executor)]]]);
}

export function keyStatusPayload(keys, id, previous, iat) {
  const st = (k) => M([['kid', k.kid], ['status', 'active'], ['retired_at', null], ['compromised_at', null]]);
  return M([[1, 'issuer.riftseal.test'], [6, iat], ['snapshot_id', id], ['previous_snapshot_id', previous], ['key_states', [st(keys.issuer), st(keys.issuer2), st(keys.executor)]]]);
}

export function revocationPayload() {
  return M([[1, 'issuer.riftseal.test'], [6, T0 - 60], ['policy_epoch', 1], ['mandate_epoch', 1], ['revoked_jtis', []], ['revoked_writer_epochs', []]]);
}

export const JTI = fixed('permit-jti', 16);
export const AUD = 'executor:exec-test-1';

export function permitPayload(keys, d, approvals) {
  return M([
    [1, 'issuer.riftseal.test'], [3, AUD], [7, JTI], [6, T0], [5, T0], [4, T0 + 300], [8, M([[3, keys.executor.kid]])],
    ['package_digest', d.package], ['policy_digest', d.policy], ['mandate_digest', d.mandate], ['policy_epoch', 1], ['mandate_epoch', 1],
    ['secret_ref', M([['secret_id', 'gh-token'], ['secret_version', '3']])],
    ['broker_transform', M([['transform_id', 'bt-github-rest'], ['transform_version', '1']])],
    ['attestation_profile', 'none-test'], ['approvals', approvals], ['approvals_satisfied', true], ['binding_index', 0],
    ['target_scope', M([['provider', 'github'], ['host', 'api.github.com'], ['route_template', '/repos/{owner}/{repo}/git/refs/{ref}']])],
    ['inventory_state', 'clean'], ['enforcement', 'broker'], ['mip_version', MIP_VERSION],
  ]);
}

export function receiptPayload(keys, d) {
  return M([
    [6, T0 + 60],
    ['package_digest', d.package], ['binding_index', 0], ['decision', 'approve'],
    ['permit_ref', M([['jti', JTI], ['aud', AUD], ['issued_at', T0], ['not_before', T0], ['not_after', T0 + 300]])],
    ['key_status_snapshot_id', 'kss-2'], ['outcome', 'REQUEST_DISPATCHED'], ['new_generation', 8], ['assurance_level', 'L1'],
    ['isolation_profile', 'resource-profile'], ['ceiling_profile_digest', fixed('ceiling', 32)],
    ['attestation_result', M([['status', 'pass'], ['evidence_digest', fixed('attestation-evidence', 32)]])], ['attestation_profile', 'none-test'],
    ['translator_digests', [fixed('translator-f1', 32)]], ['display_digest', d.display], ['workload_id', 'wl-test-1'],
    ['egress_rule_version', '1'],
    ['inference_egress_summary', M([['allowed', 0], ['blocked', 0], ['allowlist_digest', digest('input', encode([]))]])],
    ['revert_package_commitment', null], ['proves', 'request'], ['enforcement', 'broker'],
    ['inventory_state_at_issuance', 'clean'], ['inventory_state_at_consumption', 'clean'], ['new_tip_oid', null], ['merge_group_size', null],
    ['mip_version', MIP_VERSION], ['projection_version', '1'], ['clock_source', 'nts'], ['time_error_bound', 120],
    ['claims', ['EFFECT_PERMITTED', 'REQUEST_DISPATCHED', 'DELAY_BOUNDED', 'INVENTORY_CLEAN', 'ENFORCE_ACTIVE']],
    ['wire_digest', fixed('wire', 32)], ['receipt_seq', 0], ['previous_receipt_core_digest', null],
    ['precondition', 'atomic_on_write'], ['propagation_modeled', false], ['egress_closed', false], ['store_id', 'exec-store-1'], ['writer_epoch', 1],
  ]);
}

// ---- assembly ----

/** All valid inputs: payloads, COSE bytes and digests. */
export function buildValid(keys) {
  const policy = policyPayload(keys);
  const policyBytes = encode(policy);
  const d = { policy: digest('policy-digest', policyBytes) };
  const mandate = mandatePayload(keys, d.policy);
  const mandateBytes = encode(mandate);
  d.mandate = digest('mandate-digest', mandateBytes);
  const pkg = effectPackage({ policyDigest: d.policy, mandateDigest: d.mandate });
  d.package = digest('package-hash', encode(pkg));
  d.display = digest('display-digest', encode(RENDER));
  const content = ['approve', d.package, d.display];
  const approvals = [
    fixtureRecord(keys.approver1, content, { nonce: fixed('nonce/approver-1', 16) }),
    fixtureRecord(keys.approver2, content, { nonce: fixed('nonce/approver-2', 16) }),
  ];
  const permit = permitPayload(keys, d, approvals);
  const receipt = receiptPayload(keys, d);
  const receiptBytes = encode(receipt);
  d.receipt_core = digest('receipt-core', receiptBytes);
  d.receipt_chain = digest('receipt-chain', encode([null, d.receipt_core, 0]));
  const countersignature = M([[1, 'issuer.riftseal.test'], [6, T0 + 120], ['countersign_time', 'self_asserted'], ['receipt_core_digest', d.receipt_core], ['key_status_snapshot_id', 'kss-2'], ['issuer_verified', []]]);
  const kss1 = keyStatusPayload(keys, 'kss-1', null, T0 - 3600);
  const kss2 = keyStatusPayload(keys, 'kss-2', 'kss-1', T0 - 60);

  const signed = {
    policy: { signer: 'owner', alg: ALG.Ed25519, payload: policy },
    mandate: { signer: 'owner', alg: ALG.Ed25519, payload: mandate },
    'key-register': { signer: 'issuer', alg: ALG.Ed25519, payload: keyRegisterPayload(keys) },
    'key-status-snapshot': { signer: 'issuer', alg: ALG.Ed25519, payload: kss1, chain: [kss1, kss2] },
    'revocation-snapshot': { signer: 'issuer', alg: ALG.Ed25519, payload: revocationPayload() },
    permit: { signer: 'issuer', alg: ALG.Ed25519, payload: permit },
    receipt: { signer: 'executor', alg: ALG.ESP256, payload: receipt },
    countersignature: { signer: 'issuer', alg: ALG.Ed25519, payload: countersignature },
    ...table41Signed({ T0, fixed, M, jti: JTI, aud: AUD, package: d.package, receiptCore: d.receipt_core, targetScope: permit.get('target_scope') }),
    // schema-3 (1.2as U-198): the MIP-DEF-18 statement of the trusted resource server and the mandate history chain element, as in the bundles
    'server-statement': { signer: 'def18', alg: ALG.Ed25519, payload: M([[1, 'def18-test'], [6, T0 + 90], ['package_digest', d.package], ['binding_index', 0], ['transition_observed', true]]) },
    'mandate-history': { signer: 'owner', alg: ALG.Ed25519, payload: M([[6, mandate.get(5)], ['mandate_version', 1], ['mandate_digest', d.mandate], ['valid_from', mandate.get(5)], ['previous_mandate_digest', null]]) },
  };
  for (const [slug, s] of Object.entries(signed)) {
    s.payloadBytes = encode(s.payload);
    s.bytes = cose(keys[s.signer], s.alg, slug, s.payloadBytes);
    if (s.chain) s.chainBytes = s.chain.map((p) => cose(keys[s.signer], s.alg, slug, encode(p)));
  }
  const unsigned = {
    'effect-package': { payload: pkg },
    'action-binding': { payload: actionBinding() },
    'broker-transform': { payload: brokerTransform() },
    'assertion-record': { payload: approvals[0], content },
  };
  for (const u of Object.values(unsigned)) u.bytes = encode(u.payload);
  return { signed, unsigned, digests: d, render: RENDER, approvals, content };
}

// ---- mutations (invalid cases) ----

function resignProtected(key, protectedMap, payloadBytes, unprotected = new Map()) {
  const protectedBytes = encode(protectedMap);
  const sig = key.signRaw(sigStructure(protectedBytes, payloadBytes));
  return encode([protectedBytes, unprotected, payloadBytes, sig]);
}

function withField(map, k, v) { const m = new Map(map); m.set(k, v); return m; }

// Verifier-layer cases: the object replaces its counterpart in the valid-request.v1 bundle, and the verifier gives the `code`
// reason for the `object` object; the process exit code is `exit` (5.1).
const verifierExpect = (object, code, exit) => ({ layer: 'verifier', object, code, exit });
// Effect of a 2.1 schema error (MIP-CONF-793) per object in the valid-request.v1 bundle: the receipt cannot be judged (2);
// an error in the Permit, mandate, key register or revocation snapshot gives a rejecting verdict (1); a policy,
// snapshot or countersignature error affects only the proves ceiling (0).
const SCHEMA_EXIT = { receipt: 2, permit: 1, mandate: 1, 'key-register': 1, 'revocation-snapshot': 1, policy: 0, 'key-status-snapshot': 0, countersignature: 0 };

/**
 * Invalid cases per object. `expect.layer`:
 *  - `cose`: the P1-1 COSE layer (src/cose.js verify) rejects with `code`;
 *  - `cbor`: CBOR decoding of the payload (src/cbor.js) rejects with `code`;
 *  - `verifier`: placed in the valid-request.v1 bundle, the P1-3 verifier gives the `code` reason and the `exit` code for `object`.
 */
export function buildInvalid(keys, v) {
  const out = {};
  const S = v.signed;
  const add = (slug, c) => { (out[slug] ||= []).push(c); };
  const sigFor = (slug) => keys[S[slug].signer];

  for (const slug of Object.keys(S)) {
    const s = S[slug]; const key = sigFor(slug); const typ = TYP[slug];
    const base = new Map([[1, s.alg], [4, key.kid], [16, typ]]);
    // MIP-CONF-328: forbidden alg (−7 and −8; same key, valid signature, only the alg label is forbidden)
    add(slug, { conf: 'MIP-CONF-328', mutation: 'alg −7 (ES256) in the protected header', bytes: resignProtected(key, withField(base, 1, -7), s.payloadBytes), expect: { layer: 'cose', code: 'E_ALG' } });
    add(slug, { conf: 'MIP-CONF-328', mutation: 'alg −8 (EdDSA) in the protected header', bytes: resignProtected(key, withField(base, 1, -8), s.payloadBytes), expect: { layer: 'cose', code: 'E_ALG' } });
    // MIP-CONF-794: missing typ, typ of another object, foreign unprotected key, wrong kid
    const noTyp = new Map(base); noTyp.delete(16);
    add(slug, { conf: 'MIP-CONF-794', mutation: 'without typ', bytes: resignProtected(key, noTyp, s.payloadBytes), expect: { layer: 'cose', code: 'E_TYP' } });
    const otherTyp = slug === 'receipt' ? TYP.permit : TYP.receipt;
    add(slug, { conf: 'MIP-CONF-794', mutation: `typ of another object type (${otherTyp})`, bytes: resignProtected(key, withField(base, 16, otherTyp), s.payloadBytes), expect: { layer: 'cose', code: 'E_TYP', expectedTyp: typ } });
    add(slug, { conf: 'MIP-CONF-794', mutation: 'foreign unprotected key (4)', bytes: resignProtected(key, base, s.payloadBytes, new Map([[4, key.kid]])), expect: { layer: 'cose', code: 'E_UNPROTECTED' } });
    const other = slug === 'receipt' || s.signer === 'def18' ? keys.issuer : keys.def18; // schema-3: the server statement is signed by def18
    add(slug, { conf: 'MIP-CONF-794', mutation: `the kid is the thumbprint of another key (${other.name})`, bytes: resignProtected(key, withField(base, 4, other.kid), s.payloadBytes), expect: { layer: 'cose', code: 'E_KID' } });
    // MIP-CONF-798: tag 18, detached payload, modified payload (not valid over the Signature1 Sig_structure)
    add(slug, { conf: 'MIP-CONF-798', mutation: 'COSE_Sign1 tag 18 before the envelope', bytes: new Uint8Array([0xd2, ...s.bytes]), expect: { layer: 'cose', code: 'E_CBOR' } });
    add(slug, { conf: 'MIP-CONF-798', mutation: 'CWT tag 61 before the envelope', bytes: new Uint8Array([0xd8, 0x3d, ...s.bytes]), expect: { layer: 'cose', code: 'E_CBOR' } });
    const pb = encode(base);
    const sigOk = key.signRaw(sigStructure(pb, s.payloadBytes));
    add(slug, { conf: 'MIP-CONF-798', mutation: 'detached payload (null)', bytes: encode([pb, new Map(), null, sigOk]), expect: { layer: 'cose', code: 'E_DETACHED' } });
    const tampered = Uint8Array.from(s.payloadBytes); tampered[tampered.length - 1] ^= 0x01;
    add(slug, { conf: 'MIP-CONF-798', mutation: 'last payload byte modified, signature unchanged', bytes: encode([pb, new Map(), tampered, sigOk]), expect: { layer: 'cose', code: 'E_SIGNATURE' } });
    // MIP-CONF-792: non-deterministic payload (reversed key order), with a valid signature
    const unsorted = encodeMapUnsorted([...s.payload.entries()].reverse());
    add(slug, { conf: 'MIP-CONF-792', mutation: 'payload map keys in reversed order (with a valid signature)', bytes: resignProtected(key, base, unsorted), expect: { layer: 'cbor', code: 'E_KEY_ORDER' } });
    // MIP-CONF-793: standard claim with a text key or MIP field with an integer key (schema error)
    const firstInt = [...s.payload.keys()].find((k) => typeof k === 'number');
    const keyType = firstInt !== undefined
      ? new Map([...s.payload.entries()].map(([k, x]) => [k === firstInt ? ({ 1: 'iss', 3: 'aud', 4: 'exp', 5: 'nbf', 6: 'iat', 7: 'cti', 8: 'cnf' })[k] : k, x]))
      : null;
    // the six 4.1 objects (schema-2) are not inputs of the valid-request.v1 bundle, so the verifier-layer case does not apply to them
    if (keyType && Object.hasOwn(SCHEMA_EXIT, slug)) add(slug, { conf: 'MIP-CONF-793', mutation: `claim ${firstInt} with a text key`, bytes: resignProtected(key, base, encode(keyType)), expect: verifierExpect(slug, 'E_SCHEMA', SCHEMA_EXIT[slug]) });
  }

  // Permit and mandate: verifier logic cases (P1-3)
  const P = S.permit; const issuer = keys.issuer;
  const permitWith = (k, x) => cose(issuer, ALG.Ed25519, 'permit', encode(withField(P.payload, k, x)));
  add('permit', { conf: 'MIP-CONF-765', mutation: 'mandate_digest is not the digest of the presented mandate', bytes: permitWith('mandate_digest', new Uint8Array(32)), expect: verifierExpect('mandate', 'E_MANDATE_DIGEST', 1) });
  add('permit', { conf: 'MIP-CONF-117', mutation: '1 approval with a 2-of-2 threshold', bytes: permitWith('approvals', [v.approvals[0]]), expect: verifierExpect('permit', 'E_APPROVALS_THRESHOLD', 1) });
  const shortNonce = fixtureRecord(keys.approver2, v.content, { nonce: fixed('nonce/short', 15) });
  add('permit', { conf: 'MIP-CONF-746', mutation: '15-byte nonce in one approvals element', bytes: permitWith('approvals', [v.approvals[0], shortNonce]), expect: verifierExpect('permit', 'E_APPROVAL_NONCE', 1) });
  const otherPkg = fixtureRecord(keys.approver2, ['approve', new Uint8Array(32), v.digests.display], { nonce: fixed('nonce/other-package', 16) });
  add('permit', { conf: 'MIP-CONF-745', mutation: 'the content package_digest of one approvals element differs', bytes: permitWith('approvals', [v.approvals[0], otherPkg]), expect: verifierExpect('permit', 'E_APPROVAL_PACKAGE', 1) });
  const noUv = fixtureRecord(keys.approver2, v.content, { nonce: fixed('nonce/no-uv', 16), uv: false });
  add('permit', { conf: 'MIP-CONF-132', mutation: 'WebAuthn assertion without the UV bit', bytes: permitWith('approvals', [v.approvals[0], noUv]), expect: verifierExpect('permit', 'E_APPROVAL_UV', 1) });
  add('permit', { conf: 'MIP-CONF-123', mutation: 'wrong aud', bytes: permitWith(3, 'executor:other'), expect: verifierExpect('permit', 'E_PERMIT_REF', 1) });
  add('permit', { conf: 'MIP-CONF-441', mutation: 'cnf as an identifier (workload name) instead of a key', bytes: permitWith(8, 'wl-test-1'), expect: verifierExpect('permit', 'E_SCHEMA', 1) });
  const M2 = S.mandate;
  const staleMandate = cose(keys.owner, ALG.Ed25519, 'mandate', encode(mandatePayload(keys, v.digests.policy, { validFrom: T0 - 90 * 86400, exp: T0 - 86400 })));
  add('mandate', { conf: 'MIP-CONF-780', mutation: 'expired mandate (exp before the receipt as_of)', bytes: staleMandate, expect: verifierExpect('mandate', 'E_MANDATE_EXPIRED', 1) });
  add('mandate', { conf: 'MIP-CONF-764', mutation: 'mandate not signed by the pinned owner key (the issuer key)', bytes: cose(keys.issuer, ALG.Ed25519, 'mandate', M2.payloadBytes), expect: { layer: 'cose', code: 'E_KID', verifyKey: 'owner' } });
  add('policy', { conf: 'MIP-CONF-797', mutation: 'policy not signed by the pinned owner key (the issuer key)', bytes: cose(keys.issuer, ALG.Ed25519, 'policy', S.policy.payloadBytes), expect: { layer: 'cose', code: 'E_KID', verifyKey: 'owner' } });
  add('policy', { conf: 'MIP-CONF-532', mutation: 'anchor_grace (600) greater than the Permit TTL (300)', bytes: cose(keys.owner, ALG.Ed25519, 'policy', encode(withField(S.policy.payload, 'anchor_grace', 600))), expect: verifierExpect('policy', 'E_POLICY_ANCHOR_GRACE', 0) });
  add('countersignature', { conf: 'MIP-CONF-134', mutation: 'the countersignature is for another receipt core digest', bytes: cose(keys.issuer, ALG.Ed25519, 'countersignature', encode(withField(S.countersignature.payload, 'receipt_core_digest', new Uint8Array(32)))), expect: verifierExpect('countersignature', 'E_COUNTERSIGN_DIGEST', 0) });
  return out;
}

export { diag, hex };
