// Deterministic assembly of a verifier bundle: from the build.js payloads, with optional transforms, in
// dependency order (policy → mandate → package → approvals → Permit → receipt → anchor → countersignature →
// snapshots → register → revocation → mandate history → DEF-18 statement), re-signing everything.
import { encode, decode } from '../cbor.js';
import { signWith, sigStructure } from '../cose.js';
import { digest } from '../digest.js';
import { SCHEMA_OF } from '../verifier/schema.js';
import { anchorLeafData, VDS, VDP, CWT_CLAIMS } from '../verifier/anchor.js';
import { mth, inclusionPath, consistencyProof } from './merkle.js';
import { buildTsaToken } from './tsa-build.js';
import { consumeLeafParts, STORE_ROOT_LOG_INDEX } from './consume-leaf-build.js';
import {
  T0, M, fixed, RENDER, effectPackage, assertionRecord, policyPayload, mandatePayload, keyRegisterPayload,
  revocationPayload, permitPayload, receiptPayload,
} from './build.js';

const id = (x) => x;
const hex = (b) => Buffer.from(b).toString('hex');
const RFC3161_CTT = 270;
const algOf = (key) => (key.doc.jwk.kty === 'EC' ? -9 : -19);

export function signObject(key, slug, payload, unprotected = new Map()) {
  return signWith({ alg: algOf(key), kid: key.kid, typ: SCHEMA_OF[slug].typ, payload: encode(payload), unprotected }, key.signRaw);
}

export const kstate = (key, status = 'active', retiredAt = null, compromisedAt = null) => M([
  ['kid', key.kid], ['status', status], ['retired_at', retiredAt], ['compromised_at', compromisedAt],
]);

const allActive = (keys) => [kstate(keys.issuer), kstate(keys.issuer2), kstate(keys.executor)];

export const DEFAULT_KSS = [
  { id: 'kss-1', previous: null, iat: T0 - 3600 },
  { id: 'kss-2', previous: 'kss-1', iat: T0 - 60 },
];

function kssPayload(keys, s) {
  return M([[1, 'issuer.riftseal.test'], [6, s.iat], ['snapshot_id', s.id], ['previous_snapshot_id', s.previous], ['key_states', (s.states ?? allActive)(keys)]]);
}

/** RFC 9942 Receipt_For_Inclusion over the receipt signature field; four-leaf tree, the receipt at index 2 (`storeRootLeaf`: leaf 3 is the store root log leaf, MIP-VER-30). */
export function buildAnchor(keys, receiptBytes, a) {
  const sigField = decode(receiptBytes)[3];
  const leaves = [fixed('log-leaf-0', 32), fixed('log-leaf-1', 32), anchorLeafData(sigField), fixed('log-leaf-3', 32)];
  if (a.storeRootLeaf) leaves[STORE_ROOT_LOG_INDEX] = a.storeRootLeaf;
  const index = 2;
  const root = mth(leaves);
  const path = a.tamperPath ? inclusionPath(index, leaves).map((p, i) => (i === 0 ? fixed('tampered', 32) : p)) : inclusionPath(index, leaves);
  const key = keys[a.signer ?? 'anchorLog'];
  const pb = encode(M([[1, algOf(key)], [4, key.kid], [CWT_CLAIMS, M([[6, a.time]])], [VDS, 1]]));
  const vdp = M([[-1, [encode([leaves.length, a.badIndex ?? index, path])]]]);
  const sig = key.signRaw(sigStructure(pb, a.forgeRoot ? fixed('forged-root', 32) : root));
  return { bytes: new Uint8Array([0xd2, ...encode([pb, M([[VDP, vdp]]), null, sig])]), vdp, time: a.time, leaves };
}

function approvalsFor(keys, o, d) {
  const content = ['approve', d.package, d.display];
  const list = [
    assertionRecord(keys.approver1, content, { nonce: fixed('nonce/approver-1', 16) }),
    assertionRecord(keys.approver2, content, { nonce: fixed('nonce/approver-2', 16) }),
  ];
  return (o.approvals ?? id)(list, { keys, content, d });
}

function historyElements(keys, list, d) {
  return list.map((h) => signObject(keys[h.signer ?? 'owner'], 'mandate-history', M([
    [6, h.iat ?? h.validFrom], ['mandate_version', h.version], ['mandate_digest', h.digest === 'self' ? d.mandate : h.digest],
    ['valid_from', h.validFrom], ['previous_mandate_digest', h.previous === 'self' ? d.mandate : (h.previous ?? null)],
  ])));
}

/** The full bundle: { files: { name: bytes | JSON }, asOf, digests }. */
export function buildBundle(keys, o = {}) {
  const d = {};
  const policy = (o.policy ?? id)(policyPayload(keys));
  const policyBytes = encode(policy);
  d.policy = digest('policy-digest', policyBytes);
  const mandate = (o.mandate ?? id)(mandatePayload(keys, d.policy), { keys, d });
  d.mandateBytes = encode(mandate);
  d.mandate = digest('mandate-digest', d.mandateBytes);
  d.package = digest('package-hash', encode(effectPackage({ policyDigest: d.policy, mandateDigest: d.mandate })));
  d.display = digest('display-digest', encode(RENDER));
  const permit = (o.permit ?? id)(permitPayload(keys, d, approvalsFor(keys, o, d)), { keys, d });
  const receipt = (o.receipt ?? id)(receiptPayload(keys, d), { keys, d, permit });
  let receiptBytes = signObject(keys[o.receiptSigner ?? 'executor'], 'receipt', receipt);
  // RFC 3161 anchor in the receipt's unprotected header 270 (3161-ctt); the signature is unchanged by it (MIP-OBJ-28)
  const tsa = o.tsa ? { genTime: T0 + 200, ...o.tsa } : null;
  const tsaToken = tsa ? buildTsaToken(keys, decode(receiptBytes)[3], tsa) : null;
  if (tsaToken) {
    const [pb, , payload, sig] = decode(receiptBytes);
    receiptBytes = encode([pb, M([[RFC3161_CTT, tsaToken]]), payload, sig]);
  }
  d.receipt_core = digest('receipt-core', encode(receipt));
  const files = {
    'policy.cbor': signObject(keys[o.policySigner ?? 'owner'], 'policy', policy),
    'mandate.cbor': signObject(keys[o.mandateSigner ?? 'owner'], 'mandate', mandate),
    'permit.cbor': signObject(keys[o.permitSigner ?? 'issuer'], 'permit', permit),
    'receipt.cbor': receiptBytes,
  };
  const cl = o.consumeLeaf ? consumeLeafParts(receipt, o.consumeLeaf) : null;
  const anchorOpt = o.anchor === null ? null : { time: T0 + 200, ...(cl?.logLeafData ? { storeRootLeaf: cl.logLeafData } : {}), ...(o.anchor ?? {}) };
  const anchor = anchorOpt ? buildAnchor(keys, receiptBytes, anchorOpt) : null;
  if (anchor) files['anchor.cbor'] = anchor.bytes;
  if (cl) files['consume-leaf.cbor'] = cl.element(anchor ? anchor.leaves : null);
  const csOpt = o.countersig === null ? null : { mode: anchor || tsaToken ? 'anchored' : 'self_asserted', iat: T0 + 250, ...(o.countersig ?? {}) };
  if (csOpt) {
    const cs = M([[1, 'issuer.riftseal.test'], [6, csOpt.iat], ['countersign_time', csOpt.mode], ['receipt_core_digest', csOpt.digest ?? d.receipt_core], ['key_status_snapshot_id', csOpt.snapshotId ?? 'kss-2'], ['issuer_verified', csOpt.issuerVerified ?? []]]);
    const withVdp = csOpt.unprotected ?? (csOpt.mode === 'anchored' ? (anchor ? 'vdp' : 'tsa') : 'none');
    const u = withVdp === 'vdp' && anchor ? M([[VDP, anchor.vdp]]) : withVdp === 'tsa' && tsaToken ? M([[RFC3161_CTT, tsaToken]]) : new Map();
    files['countersignature.cbor'] = signObject(keys[csOpt.signer ?? 'issuer'], 'countersignature', cs, u);
  }
  const kss = o.kss ?? {};
  (kss.presented ?? DEFAULT_KSS).forEach((s, i) => { files[`key-status-snapshot.${i + 1}.cbor`] = signObject(keys[s.signer ?? 'issuer'], 'key-status-snapshot', kssPayload(keys, s)); });
  files['key-register.cbor'] = signObject(keys.issuer, 'key-register', (o.register ?? id)(keyRegisterPayload(keys)));
  files['revocation-snapshot.cbor'] = signObject(keys.issuer, 'revocation-snapshot', (o.revocation ?? id)(revocationPayload(), { keys, d }));
  const hist = o.history ?? {};
  historyElements(keys, hist.presented ?? [], d).forEach((b, i) => { files[`mandate-history.${i + 1}.cbor`] = b; });
  (o.serverStatements ?? []).forEach((s, i) => {
    const p = M([[1, s.name ?? 'def18-test'], [6, T0 + 90], ['package_digest', s.packageDigest ?? d.package], ['binding_index', 0], ['transition_observed', s.observed ?? true]]);
    files[`server-statement.${i + 1}.cbor`] = signObject(keys[s.signer ?? 'def18'], 'server-statement', p);
  });
  const ownHistory = historyElements(keys, hist.own ?? [{ version: 1, validFrom: mandate.get(5), digest: 'self' }], d);
  const ownKss = (kss.own ?? []).map((s) => signObject(keys[s.signer ?? 'issuer'], 'key-status-snapshot', kssPayload(keys, s)));
  const pinKey = (k) => ({ kid: hex(k.kid), cose_key: hex(encode(k.coseKey)) });
  files['pin.json'] = {
    owner_keys: (o.pinOwners ?? ['owner']).map((n) => pinKey(keys[n])),
    issuer_keys: ['issuer', 'issuer2'].map((n) => pinKey(keys[n])),
    mandate_history: ownHistory.map(hex),
    key_status_snapshots: ownKss.map(hex),
  };
  if (o.logConsistency && anchor) {
    // MIP-VER-20: the verifier's previously anchored root (2 leaves) and the consistency proof up to the current root (4 leaves)
    const c = o.logConsistency;
    const prev = anchor.leaves.slice(0, 2);
    files['pin.json'].log_checkpoints = c.unpinned ? [] : [{ log: 'log-test', tree_size: prev.length, root: hex(mth(prev)) }];
    const path = consistencyProof(prev.length, anchor.leaves).map((x, i) => (c.badPath && i === 0 ? fixed('bad-consistency', 32) : x));
    files['log-consistency.cbor'] = encode(M([['log', 'log-test'], ['previous_tree_size', prev.length], ['previous_root', mth(prev)], ['consistency_path', path]]));
  }
  const anchorTime = anchor ? anchor.time : tsa ? tsa.genTime : null;
  const asOf = o.asOf === null ? null : (o.asOf ?? (anchorTime !== null ? { value: anchorTime, source: 'anchored' } : { value: T0 + 200, source: 'nts' }));
  if (asOf) files['as-of.json'] = asOf;
  Object.assign(files, o.extraFiles ?? {});
  if (o.post) o.post(files, { keys, d, policy, mandate, permit, receipt });
  return { files, asOf, digests: d, anchorTime };
}
