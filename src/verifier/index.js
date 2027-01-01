// Offline verifier (MIP 1.2ao section 5). Input: a bundle (bytes); output: the 5.1 fields in JCS (including
// `proves`, `proves_ceiling` and `signers.countersigner`) and the exit code; `detail` gives the ceilings and the reasons.
// Steps in MIP order: pin; envelope and payload; signers and key status; mandate; policy; revocation;
// receipt core; countersignature; proves ceiling; anchor; output.
import { canonicalize } from '../jcs.js';
import { V, EXIT, AS_OF_SOURCES, VERIFIER_VERSION, ANCHOR_TYP, MIP_VERSIONS, LEEWAY } from './constants.js';
import { pinnedKeys, keyEntry, sameBytes, findByKid } from './keys.js';
import { createState, reason, openSigned, recordInputTyp } from './inputs.js';
import { writerBaselineIssues } from './writer-baseline.js';
import { keyChain, bindHistory } from './key-change.js';
import { digest } from '../digest.js';
import { acceptableSnapshots, snapshotChains, newestSnapshot, newestFrom, revocationIn, retirementIn, stateAcross, verdictRow, accepting } from './status.js';
import { checkMandateStatic, checkMandateAt } from './mandate.js';
import { checkApprovals } from './approvals.js';
import { permitBindingIssues, revocationIssues, policyIssues, permitTtl, writerEpochIssues } from './permit.js';
import { receiptIssues, versionIssue, rowCeiling, overclaimIssue } from './receipt.js';
import { consumeLeafIssues, consumeLeafAttemptedAt } from './consume-leaf.js';
import { countersignStatus } from './countersign.js';
import { effectiveProves } from './proves.js';
import { verifyAnchor, AnchorError } from './anchor.js';
import { verifyTsaToken } from '../anchor-tsa.js';
import { logCompleteness } from './log.js';
import { failureReportField } from './failure-report.js';
import { sidecarField } from './sidecar.js';
import { chainHeadRelation } from './chain-head.js';
import { readsDecision, decisionIssues } from './decision.js';
import { E_SPEC_VERSION_UNSUPPORTED, SPEC_VERSION_LABEL, SPEC_VERSIONS, unsupportedMessage } from '../spec-version.js';

const RFC3161_CTT = 270; // RFC 9921 §3.1: the 3161-ctt unprotected header

const hex = (b) => Buffer.from(b).toString('hex');
const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));

function normalizeAsOf(a) {
  if (!a || !Number.isSafeInteger(a.value) || a.value < 0 || !AS_OF_SOURCES.includes(a.source)) return null;
  return { value: a.value, source: a.source };
}

/**
 * schema-1 (U-196): the bundle format version, pin.json's `spec_version`: absent is the 1.2ar bundle format, a known version is
 * read as that version, an unknown one is E_SPEC_VERSION_UNSUPPORTED (the bundle is UNKNOWN_PROFILE_VERSION), the same rule as
 * the objects' protected header.
 */
function pinVersionIssue(st, pin) {
  if (pin === null || typeof pin !== 'object' || !Object.hasOwn(pin, SPEC_VERSION_LABEL)) return false;
  const v = pin[SPEC_VERSION_LABEL];
  if (typeof v === 'string' && SPEC_VERSIONS.includes(v)) return false;
  reason(st, 'pin', E_SPEC_VERSION_UNSUPPORTED, unsupportedMessage('pin.json', v));
  st.unsupportedSpec = true;
  return true;
}

/**
 * schema-4 (1.2at U-200): the recovery key of the owner key change chain, the pin field `recovery_keys` of the bundle format 1.2at
 * (one {kid, cose_key} entry; an earlier format does not read it). schema-4b: in the bundle format 1.2at `owner_keys` is the chain's
 * root with exactly one key, and the recovery key is not that key. @returns the pinned entries (none without the field)
 */
function recoveryKeys(pin, owners) {
  if (pin?.[SPEC_VERSION_LABEL] !== '1.2at') return [];
  if (owners.length !== 1) throw new Error(`pin: owner_keys holds exactly one key, the root of the owner key chain, not ${owners.length} (bundle format 1.2at, MIP-OBJ-46)`);
  if (pin.recovery_keys === undefined) return [];
  const keys = pinnedKeys(pin.recovery_keys, 'recovery_keys');
  if (keys.length !== 1) throw new Error(`pin: recovery_keys holds exactly one key, not ${keys.length} (MIP-OBJ-46)`);
  if (owners.some((o) => sameBytes(o.kid, keys[0].kid))) throw new Error('pin: the recovery key is the owner key of owner_keys (MIP-DEF-22, MIP-OBJ-46)');
  return keys;
}

/**
 * verifier-sweep-1: the shape of the pin's hex lists (mandate_history, key_status_snapshots): absent is none, else a list of hex
 * strings of whole bytes; another shape is E_PIN with the field's path (a non-hex string decoded to fewer bytes before).
 */
function hexList(v, label) {
  if (v === undefined) return [];
  if (!Array.isArray(v)) throw new Error(`pin: ${label} is not a list`);
  return v.map((h, i) => {
    if (typeof h !== 'string' || !/^(?:[0-9a-fA-F]{2})+$/.test(h)) throw new Error(`pin: ${label}[${i}] is not a hex string of whole bytes`);
    return fromHex(h);
  });
}

const CHECKPOINT_KEYS = ['log', 'root', 'tree_size'];
/**
 * verifier-sweep-1 (MIP-VER-20, the 2.1 `log_checkpoints[]` element): absent is none, else a list of {log, tree_size, root} objects,
 * `log` a text, `tree_size` an integer from 0 to 2^53 − 1, `root` 64 hex digits; another shape is E_PIN with the field's path.
 */
function checkpoints(v) {
  if (v === undefined) return [];
  if (!Array.isArray(v)) throw new Error('pin: log_checkpoints is not a list');
  return v.map((k, i) => {
    const at = `log_checkpoints[${i}]`;
    if (k === null || typeof k !== 'object' || Array.isArray(k) || Object.keys(k).sort().join(',') !== CHECKPOINT_KEYS.join(',')) throw new Error(`pin: ${at} is not an object with log, tree_size and root`);
    if (typeof k.log !== 'string') throw new Error(`pin: ${at}.log is not a text`);
    if (!Number.isSafeInteger(k.tree_size) || k.tree_size < 0) throw new Error(`pin: ${at}.tree_size is not an integer from 0 to 2^53 − 1`);
    if (typeof k.root !== 'string' || !/^[0-9a-fA-F]{64}$/.test(k.root)) throw new Error(`pin: ${at}.root is not 64 hex digits`);
    return k;
  });
}

const CHAIN_HEAD_KEYS = ['as_of', 'receipt_digest', 'receipt_seq'];
/**
 * MIP 1.2av (semakor-a-2, MIP-VER-32): the optional pin element `receipt_chain_head` {receipt_seq, receipt_digest, as_of}: absent is
 * no head (null), else an object with exactly these keys, `receipt_seq` and `as_of` integers from 0 to 2^53 − 1, `receipt_digest` 64
 * lowercase hex digits; another shape is E_PIN with the field's path. Not bound to the pin's spec_version.
 */
function chainHead(v) {
  if (v === undefined) return null;
  const at = 'receipt_chain_head';
  if (v === null || typeof v !== 'object' || Array.isArray(v) || Object.keys(v).sort().join(',') !== CHAIN_HEAD_KEYS.join(',')) throw new Error(`pin: ${at} is not an object with as_of, receipt_digest and receipt_seq`);
  if (!Number.isSafeInteger(v.receipt_seq) || v.receipt_seq < 0) throw new Error(`pin: ${at}.receipt_seq is not an integer from 0 to 2^53 − 1`);
  if (typeof v.receipt_digest !== 'string' || !/^[0-9a-f]{64}$/.test(v.receipt_digest)) throw new Error(`pin: ${at}.receipt_digest is not 64 lowercase hex digits`);
  if (!Number.isSafeInteger(v.as_of) || v.as_of < 0) throw new Error(`pin: ${at}.as_of is not an integer from 0 to 2^53 − 1`);
  return { receipt_seq: v.receipt_seq, receipt_digest: v.receipt_digest, as_of: v.as_of };
}

function loadPin(st, pin) {
  if (pinVersionIssue(st, pin)) return null;
  try {
    const owners = pinnedKeys(pin?.owner_keys, 'owner_keys');
    return {
      owners,
      recovery: recoveryKeys(pin, owners),
      issuers: pinnedKeys(pin?.issuer_keys, 'issuer_keys'),
      mandateHistory: hexList(pin?.mandate_history, 'mandate_history'),
      keyStatusSnapshots: hexList(pin?.key_status_snapshots, 'key_status_snapshots'),
      logCheckpoints: checkpoints(pin?.log_checkpoints),
      receiptChainHead: chainHead(pin?.receipt_chain_head),
    };
  } catch (e) {
    reason(st, 'pin', 'E_PIN', e.message);
    return null;
  }
}

function registerKeys(st, reg) {
  if (!reg?.ok) return [];
  const out = [];
  for (const k of reg.payload.get('keys')) {
    const e = keyEntry(k.get('public_key'));
    if (e && sameBytes(e.kid, k.get('kid'))) out.push({ ...e, register: k });
    else reason(st, 'key-register', 'E_REGISTER_KID', 'the entry kid is not the RFC 9679 thumbprint of the key');
  }
  return out;
}

function chainElements(st, list, slug, keys, own, toElement) {
  const out = [];
  for (const bytes of list) {
    const o = openSigned(st, slug, bytes, keys);
    if (o.ok) out.push({ ...toElement(o.payload), own, kid: o.kid, data: o.payloadBytes });
  }
  return out;
}

const NO_STATUS = () => null;
const LOST = 'a snapshot that is left out, since its signer is given as revoked or compromised, gives a key as revoked or as retired earlier, and none in use does: no key status is known (MIP-VER-19)';
const FORK = 'two snapshots have the same snapshot_id and are not the same: neither of their chains leads to the other (MIP-VER-19)';
const CYCLE = 'the chain is a cycle: the previous links of a snapshot lead back to it (MIP-VER-19)';

/**
 * The key-status evaluation mode and the status lookup (MIP-VER-19). fix-084 (U-243): `not_evaluated` is about the freshness and the
 * retirement; a revocation of a snapshot that is used counts whatever the as_of. release-084-prep (U-244): with an anchored as_of a
 * retirement counts too when the named snapshot is missing; without a trusted time there is nothing to measure it against.
 */
function keyStatusMode(st, { snapshots, mode, T, ttl, named, regKeys }) {
  const behind = (message) => reason(st, 'key-status-snapshot', 'E_SNAPSHOT_BEHIND', message);
  const { kept, lost } = acceptableSnapshots(snapshots);
  if (lost) {
    behind(LOST);
    return { evaluation: mode === 'none' ? 'not_evaluated' : 'evaluated', stateOf: NO_STATUS };
  }
  if (mode === 'none') return { evaluation: 'not_evaluated', stateOf: (kid) => revocationIn(kept, kid) ?? 'not_evaluated' };
  const { byId, fork, cycle } = snapshotChains(kept);
  // no order: none of them is taken silently, no key status is known (fail-closed)
  if (fork || cycle) {
    behind(fork ? FORK : CYCLE);
    return { evaluation: 'evaluated', stateOf: NO_STATUS };
  }
  const newest = mode === 'nts' ? newestSnapshot(byId) : newestFrom(byId, named);
  const registered = (kid) => findByKid(regKeys, kid)?.register?.get('retired_at') ?? null;
  // the newest one says which keys are active; the other ones, of its chain and of others, add their revocations and retirements
  const merge = (kid) => {
    const r = findByKid(regKeys, kid)?.register;
    const s = stateAcross(kept, newest, kid, registered(kid));
    if (!s) return null;
    return { status: s.status, retired_at: s.retired_at ?? r?.get('retired_at') ?? null, compromised_at: s.compromised_at ?? r?.get('compromised_at') ?? null };
  };
  if (mode === 'nts' && (!newest || T - newest.iat > ttl || newest.iat - T > LEEWAY)) {
    reason(st, 'key-status-snapshot', 'E_SNAPSHOT_STALE', 'with an nts as_of there is no snapshot fresher than the Permit TTL (MIP-VER-19, MIP-PROTO-21)');
    return { evaluation: 'evaluated', stateOf: NO_STATUS };
  }
  if (!newest) {
    behind('the snapshot used is earlier in the chain than the one named in the countersignature (MIP-VER-19)');
    return { evaluation: 'not_evaluated', stateOf: (kid) => revocationIn(kept, kid) ?? retirementIn(kept, kid, registered(kid)) ?? 'not_evaluated' };
  }
  return { evaluation: 'evaluated', stateOf: merge, used: newest.id };
}

const unjudgeable = (verdict, receiptPayload) => ({ verdict, receiptPayload });

/**
 * release-084-prep (U-244): an object of the issuer (the key register, the revocation snapshot) whose signer a key status snapshot in use
 * gives as revoked or compromised is not used. What is lost with it fails closed by itself: without the register the executor's key is
 * unknown, without the revocation snapshot the Permit and the writer epoch are not accepted.
 */
const unlessRevoked = (o, inUse) => (o?.ok && revocationIn(inUse, o.kid) ? { ...o, ok: false } : o);

/** Opens the signed inputs; receipt errors lead to the "unjudgeable" branch. */
function openAll(st, b, pin) {
  const o = {};
  // schema-4 (1.2at U-200, MIP-OBJ-46): the owner key change chain from the pinned owner key; without a key change its only key set
  // is the pin's, and every owner object opens as before
  o.keyChain = keyChain(st, b.keyChanges ?? [], { owners: pin.owners, recovery: pin.recovery, issuerKeys: pin.issuers });
  o.policy = b.policy ? openSigned(st, 'policy', b.policy, o.keyChain.end, { unknownCode: 'E_POLICY_SIGNER' }) : null;
  o.register = b.keyRegister ? openSigned(st, 'key-register', b.keyRegister, pin.issuers) : null;
  o.regKeys = registerKeys(st, o.register);
  o.snapshots = [
    ...chainElements(st, pin.keyStatusSnapshots, 'key-status-snapshot', pin.issuers, true, kssElement),
    ...chainElements(st, b.keyStatusSnapshots ?? [], 'key-status-snapshot', pin.issuers, false, kssElement),
  ];
  const inUse = acceptableSnapshots(o.snapshots).kept;
  o.register = unlessRevoked(o.register, inUse);
  if (!o.register?.ok) o.regKeys = [];
  o.history = [
    ...chainElements(st, pin.mandateHistory, 'mandate-history', o.keyChain.all, true, historyElement),
    ...chainElements(st, b.mandateHistory ?? [], 'mandate-history', o.keyChain.all, false, historyElement),
  ];
  const bound = bindHistory(o.history, o.keyChain.eras);
  // MIP-OBJ-44: a successor key that is a registered issuer-operator key (the pinned ones are refused in the chain itself)
  const registered = o.keyChain.eras.slice(1).some((x) => x.keys.some((k) => o.regKeys.some((r) => sameBytes(r.kid, k.kid))));
  o.keyChainIssues = [...o.keyChain.issues, ...(registered ? [{ object: 'key-change', code: 'E_KEY_CHANGE_SUCCESSOR', message: 'a successor_public_key is a registered issuer-operator key (MIP-OBJ-44, MIP-OBJ-46)' }] : []), ...bound.issues];
  o.revocation = b.revocationSnapshot ? unlessRevoked(openSigned(st, 'revocation-snapshot', b.revocationSnapshot, pin.issuers), inUse) : null;
  o.receipt = openSigned(st, 'receipt', b.receipt, o.regKeys, { unknownCode: 'E_EXECUTOR_UNKNOWN' });
  o.permit = b.permit ? openSigned(st, 'permit', b.permit, pin.issuers, { unknownCode: 'E_ISSUER_UNKNOWN' }) : null;
  o.mandate = b.mandate ? openSigned(st, 'mandate', b.mandate, o.keyChain.all, { unknownCode: 'E_MANDATE_SIGNER' }) : null;
  // MIP-OBJ-46: the mandate opens with the key of its own history element (without one, the current owner key)
  if (o.mandate?.ok && !findByKid(bound.keysOf(hex(digest('mandate-digest', o.mandate.payloadBytes))), o.mandate.kid)) o.mandate = { ...o.mandate, ok: false, outOfPlace: true };
  o.countersignature = b.countersignature ? openSigned(st, 'countersignature', b.countersignature, pin.issuers) : null;
  return o;
}

/**
 * ci-hang-1: the owner chain of a pin and its current mandate at time T, judged as the verifier judges a bundle's (the preflight's
 * mandate-history line): the key change chain from the pinned owner key, the mandate history opened with its keys and bound by
 * position (MIP-OBJ-46), the mandate opened with the key of its place, and the mandate current at T per the history (MIP-DEF-21).
 * @param o { pin (pin.json form), keyChanges [bytes], mandateHistory [bytes], mandate (bytes), T } @returns the reasons (empty: none)
 */
export function ownerChainReasons({ pin, keyChanges = [], mandateHistory = [], mandate, T }) {
  const st = createState({ value: T, source: 'nts' });
  const p = loadPin(st, pin);
  if (!p) return st.reasons;
  const chain = keyChain(st, keyChanges, { owners: p.owners, recovery: p.recovery, issuerKeys: p.issuers });
  const history = chainElements(st, mandateHistory, 'mandate-history', chain.all, true, historyElement);
  const bound = bindHistory(history, chain.eras);
  const m = openSigned(st, 'mandate', mandate, chain.all, { unknownCode: 'E_MANDATE_SIGNER' });
  const out = [...st.reasons, ...chain.issues, ...bound.issues];
  if (!m.ok) return out;
  const mandateDigest = digest('mandate-digest', m.payloadBytes);
  if (!findByKid(bound.keysOf(hex(mandateDigest)), m.kid)) {
    out.push({ object: 'mandate', code: 'E_MANDATE_SIGNER', message: 'the mandate is signed with an owner key that is not the key of its place in the owner key change chain (MIP-OBJ-46)' });
  }
  out.push(...checkMandateAt({ mandate: m.payload, permit: new Map([['mandate_digest', mandateDigest]]), history, T }));
  return out;
}

const kssElement = (p) => ({ id: p.get('snapshot_id'), previous: p.get('previous_snapshot_id'), iat: p.get(6), payload: p });
const historyElement = (p) => ({
  id: hex(p.get('mandate_digest')), previous: p.get('previous_mandate_digest') === null ? null : hex(p.get('previous_mandate_digest')),
  validFrom: p.get('valid_from'), version: p.get('mandate_version'),
});

/** The valid anchors of the receipt (MIP-OBJ-28): the RFC 9942 bundle anchor and the RFC 3161 token in receipt header 270. */
function anchorsOf(st, b, o) {
  const sources = o.policy?.ok ? o.policy.payload.get('anchor_sources') : [];
  const sig = o.receipt.signatureField;
  const found = [];
  const attempt = (object, fn) => {
    try { found.push(fn()); } catch (e) {
      if (!(e instanceof AnchorError)) throw e;
      reason(st, object, e.code, e.message);
    }
  };
  if (b.anchor) {
    recordInputTyp(st, ANCHOR_TYP, b.anchor);
    if (sig) attempt('anchor', () => verifyAnchor(b.anchor, sig, sources));
  }
  const token = o.receipt.unprotected instanceof Map ? o.receipt.unprotected.get(RFC3161_CTT) : undefined;
  if (token !== undefined && sig) {
    attempt('anchor-tsa', () => {
      if (!(token instanceof Uint8Array)) throw new AnchorError('E_ANCHOR_FORMAT', 'the 3161-ctt (270) value must be a bstr');
      return verifyTsaToken(token, sig, sources);
    });
  }
  return found;
}

/** The anchor of the evaluation: with an anchored as_of the one at the as_of time, otherwise the earliest (the log first on a tie). */
function chooseAnchor(anchors, asOf) {
  if (asOf.source === 'anchored') {
    const hit = anchors.find((a) => a.time === asOf.value);
    if (hit) return hit;
  }
  return [...anchors].sort((x, y) => x.time - y.time || (x.kind === 'log' ? -1 : 1))[0] ?? null;
}

function evaluationMode(st, asOf, anchor) {
  if (asOf.source === 'self_asserted') return { mode: 'none', T: asOf.value };
  if (asOf.source === 'nts') return { mode: 'nts', T: asOf.value };
  if (anchor && anchor.time === asOf.value) return { mode: 'anchored', T: anchor.time };
  reason(st, 'as_of', 'E_ASOF_ANCHOR', 'anchored as_of without a valid anchor of the same time');
  return { mode: 'none', T: asOf.value };
}

function trustedTransition(st, b, o, receipt) {
  if (!o.policy?.ok) return false;
  const servers = o.policy.payload.get('trusted_servers').map((s) => (s instanceof Map ? { name: s.get('name'), ...keyEntry(s.get('public_key')) } : null)).filter((s) => s?.key);
  let ok = false;
  for (const bytes of b.serverStatements ?? []) {
    const s = openSigned(st, 'server-statement', bytes, servers, { unknownCode: 'E_SERVER_UNTRUSTED' });
    if (!s.ok) continue;
    const p = s.payload;
    const bound = p.get(1) === s.entry.name && sameBytes(p.get('package_digest'), receipt.get('package_digest')) && p.get('binding_index') === receipt.get('binding_index');
    if (bound && p.get('transition_observed') === true) ok = true;
    else reason(st, 'server-statement', 'E_SERVER_STATEMENT', 'the DEF-18 statement is not for this binding, or does not assert a transition');
  }
  return ok;
}

/** The content issues of the Permit (mandate, approvals, revocation, bindings). */
function permitContentIssues(o, ctx) {
  const permit = o.permit?.payload && !o.permit.structural ? o.permit.payload : null;
  if (!permit) return [{ object: 'permit', code: o.permit ? 'E_PERMIT_STRUCTURE' : 'E_PERMIT_MISSING', message: 'no judgeable Permit' }];
  // schema-4 (1.2at U-200): the owner key change chain and the mandate history bound to it (MIP-OBJ-46)
  const out = [...o.keyChainIssues, ...permitBindingIssues(permit, ctx.receipt, o.receipt.kid, ctx.attemptedAt)];
  out.push(...revocationIssues(permit, o.revocation?.ok ? o.revocation.payload : null));
  if (!o.mandate?.ok) {
    const message = o.mandate?.outOfPlace ? 'the mandate is signed with an owner key that is not the key of its place in the owner key change chain (MIP-OBJ-46)' : 'no mandate validly signed with the pinned owner key (MIP-DEF-21)';
    out.push({ object: 'mandate', code: o.mandate ? 'E_MANDATE_SIGNER' : 'E_MANDATE_MISSING', message });
    return out;
  }
  const mandate = o.mandate.payload;
  // MIP 1.2ao OBJ-44: the mandate may not be signed by an issuer-operator key (pinned issuer or registered key), not even in the pin
  if ([...ctx.issuerKeys, ...o.regKeys].some((k) => sameBytes(k.kid, o.mandate.kid))) {
    out.push({ object: 'mandate', code: 'E_MANDATE_ISSUER_SIGNED', message: 'the mandate was signed by an issuer-operator key (MIP-OBJ-44)' });
    return out;
  }
  // P5a K-9 (MIP-OBJ-44): a mandate history chain element (pinned or presented) may not be signed by an issuer-operator key either
  if (o.history.some((h) => [...ctx.issuerKeys, ...o.regKeys].some((k) => sameBytes(k.kid, h.kid)))) {
    out.push({ object: 'mandate-history', code: 'E_MANDATE_ISSUER_SIGNED', message: 'a mandate history chain element was signed by an issuer-operator key (MIP-OBJ-44)' });
    return out;
  }
  // MIP 1.2ap U-51 (MIP-OBJ-44): an issuer key entry in the owner pin without a signed object is not acceptable
  const signedByOwnerKey = (k) => sameBytes(k.kid, o.mandate.kid) || o.history.some((h) => sameBytes(k.kid, h.kid));
  if ((ctx.ownerKeys ?? []).some((k) => [...ctx.issuerKeys, ...o.regKeys].some((i) => sameBytes(i.kid, k.kid)) && !signedByOwnerKey(k))) {
    out.push({ object: 'pin', code: 'E_PIN_UNSIGNED_KEY', message: 'issuer key entry without a signed object in the owner pin (MIP-OBJ-44)' });
    return out;
  }
  out.push(...checkMandateStatic({ mandate, mandateBytes: o.mandate.payloadBytes, permit, policy: ctx.policy }));
  if (ctx.mode !== 'none') out.push(...checkMandateAt({ mandate, permit, history: o.history, T: ctx.T }));
  // semakor-a-3b (1.2av, MIP-VER-33): a Permit of table version 1.2av or later carries its decision; earlier ones as before
  if (readsDecision(o.permit.specVersion)) {
    const dIssues = decisionIssues({ permit, receipt: ctx.receipt, mandate, policy: ctx.policy });
    out.push(...dIssues);
    if (dIssues.length || permit.get('decision') !== 'human') return out;
  }
  out.push(...checkApprovals({ mandate, permit, receipt: ctx.receipt, decision: ctx.receipt.get('decision') }));
  return out;
}

function evaluate(st, b, pin) {
  const o = openAll(st, b, pin);
  // P3b: the optional failure report, independent of the verdict (a non-verdict output field)
  if (b.failureReport) st.failureReport = failureReportField(st, b.failureReport, o.regKeys, o.receipt.structural ? null : o.receipt.payload);
  // t6d-sidecar-verify (MIP-VER-34): the optional evidence sidecar given beside the bundle, independent of the verdict as well
  if (b.sidecar) st.sidecar = sidecarField(st, b.sidecar, o.receipt);
  // schema-1 (U-196, MIP-VER-21): an input with a spec version this verifier does not know: not assessable as a version, not MALFORMED
  if (st.unsupportedSpec) return unjudgeable(V.UNKNOWN_PROFILE_VERSION, o.receipt.structural ? null : o.receipt.payload);
  if (o.receipt.structural) return unjudgeable(V.MALFORMED, null);
  const receipt = o.receipt.payload;
  const vReceipt = versionIssue(receipt, 'receipt', st.mipVersions);
  const vPermit = o.permit?.payload && !o.permit.structural ? versionIssue(o.permit.payload, 'permit', st.mipVersions) : null;
  if (vReceipt || vPermit) { st.reasons.push(vReceipt || vPermit); return unjudgeable(V.UNKNOWN_PROFILE_VERSION, receipt); }
  const permit = o.permit?.payload && !o.permit.structural ? o.permit.payload : null;
  const policy = o.policy?.ok ? o.policy.payload : null;
  const anchors = anchorsOf(st, b, o);
  const anchor = chooseAnchor(anchors, st.asOf);
  const log = logCompleteness(anchors.find((a) => a.kind === 'log') ?? null, b.logConsistency, pin.logCheckpoints);
  if (log.issue) st.reasons.push(log.issue);
  const { mode, T } = evaluationMode(st, st.asOf, anchor);
  const trusted = trustedTransition(st, b, o, receipt);
  // schema-1 (U-196): the server statements are opened here, after openAll; a 2.1 object with an unknown spec version among them is
  // UNKNOWN_PROFILE_VERSION as well (any 2.1 object of the bundle, the server statement included, MIP-CONF-867)
  if (st.unsupportedSpec) return unjudgeable(V.UNKNOWN_PROFILE_VERSION, receipt);
  // the claims basis needs the policy content (DELAY_BOUNDED); the trust fields (anchor_sources, trusted_servers)
  // come only from a policy valid under the pinned owner signature
  const policyContent = o.policy?.payload && !o.policy.structural ? o.policy.payload : null;
  const rctx = { anchored: Boolean(anchor), countersignaturePresent: Boolean(o.countersignature), policy: policyContent, trustedTransition: trusted };
  const rIssues = [...receiptIssues(receipt, permit, rctx), ...(b.consumeLeaf ? consumeLeafIssues(st, b.consumeLeaf, receipt, anchors.find((x) => x.kind === 'log') ?? null) : []),
    ...(b.writerBaseline ? writerBaselineIssues(st, b.writerBaseline, receipt, o.keyChain.end) : [])];
  if (rIssues.length) { st.reasons.push(...rIssues); return unjudgeable(V.MALFORMED, receipt); }

  // mip-window-1 (U-205): the Permit window on the consume leaf record's attempted_at (the leaf passed its checks above)
  const attemptedAt = b.consumeLeaf ? consumeLeafAttemptedAt(b.consumeLeaf) : null;
  const pIssues = permitContentIssues(o, { receipt, policy, mode, T, issuerKeys: pin.issuers, ownerKeys: pin.owners, attemptedAt });
  st.reasons.push(...pIssues);
  const permitValid = pIssues.length === 0;
  const polIssues = policy ? policyIssues(policy, o.policy.payloadBytes, permit) : [{ object: 'policy', code: 'E_POLICY_MISSING', message: 'no policy valid under the owner pin' }];
  st.reasons.push(...polIssues);

  const csPayload = o.countersignature?.payload && !o.countersignature.structural ? o.countersignature.payload : null;
  const named = csPayload ? csPayload.get('key_status_snapshot_id') : receipt.get('key_status_snapshot_id');
  const ks = keyStatusMode(st, { snapshots: o.snapshots, mode, T, ttl: permit ? permitTtl(permit) : 0, named, regKeys: o.regKeys });
  const stateOf = (signed) => (signed.unknownSigner || !signed.kid ? null : ks.stateOf(signed.kid));
  const anchorTime = anchor ? anchor.time : null;
  // MIP-PROTO-20: the receipt (store_id, writer_epoch) pair is among the revoked writer epochs → the receipt is not acceptable
  const wIssues = writerEpochIssues(receipt, o.revocation?.ok ? o.revocation.payload : null);
  st.reasons.push(...wIssues);
  // MIP 1.2av (MIP-VER-32): the receipt against the pinned receipt chain head; a contradiction makes the receipt not acceptable
  const head = pin.receiptChainHead ? chainHeadRelation(pin.receiptChainHead, receipt, o.receipt.payloadBytes) : { field: null, issue: null };
  if (head.issue) st.reasons.push(head.issue);
  const executor = verdictRow(stateOf(o.receipt), receipt.get(6), anchorTime, o.receipt.sigValid && permitValid && wIssues.length === 0 && !head.issue);
  const issuer = permit ? verdictRow(stateOf(o.permit), permit.get(6), anchorTime, o.permit.sigValid && permitValid) : V.SIGNATURE_OR_PERMIT_INVALID;
  // MIP 1.2ao VER-29 precedence: an own proves above the row ceiling is MALFORMED only with an accepting executor verdict
  const overclaim = accepting(executor) ? overclaimIssue(receipt, rctx) : null;
  if (overclaim) { st.reasons.push(overclaim); return unjudgeable(V.MALFORMED, receipt); }
  const cs = countersignStatus({ cs: o.countersignature, stateOf: ks.stateOf, receipt, receiptPayloadBytes: o.receipt.payloadBytes, anchor, policy, checkTime: st.asOf.value });
  st.reasons.push(...cs.issues);
  const mandateStatusEvaluation = mode === 'none' ? 'not_evaluated' : 'evaluated';
  const pv = effectiveProves({
    executor, issuer, countersign: cs.status, policyAccepted: Boolean(policy) && polIssues.length === 0, policy, permit, receipt,
    anchor, asOf: st.asOf, keyStatusEvaluation: ks.evaluation, mandateStatusEvaluation, row: rowCeiling(receipt, rctx),
    // semakor-a-3b (MIP-VER-33): a 1.2av Permit with decision auto proves at most decision (the request is not in the bundle)
    autoDecision: Boolean(permit && readsDecision(o.permit.specVersion) && permit.get('decision') === 'auto'),
  });
  return {
    receiptPayload: receipt, executor, issuer, countersigner: cs.verdict, countersign: cs.status,
    // gate-provision-1: the time basis of a valid countersignature; of one that is not valid nothing is said
    countersignTime: cs.status === 'valid' ? csPayload.get('countersign_time') : null,
    keyStatusEvaluation: ks.evaluation, mandateStatusEvaluation, proves: pv.proves, ceiling: pv.ceiling, caps: pv.caps, anchor,
    logCompleteness: log.value, receiptChainHead: head.field,
  };
}


/** The 5.1 output (JSON value) and the exit code. */
/** MIP 1.2aq U-164 (MIP-SOLO-8, 5.1): the JSON projection of the receipt `solo` field (bstr as base64url, unpadded). */
function soloField(s) {
  const id = s.get('credential_id');
  return { profile: s.get('profile'), substitutes: [...s.get('substitutes')], credential_id: id === null ? null : Buffer.from(id).toString('base64url') };
}

/**
 * gate-provision-1 (MIP 1.2bj U-245, 5.1): the anchor the evaluation used, which the verifier checked against the policy's
 * anchor_sources, or null; `source` is the name of its entry there (null when that entry carries no text name).
 */
function anchorField(a) {
  return a ? { kind: a.kind, time: a.time, source: typeof a.source === 'string' ? a.source : null } : null;
}

function output(st, r) {
  const inputs = [...st.inputs]
    .sort((x, y) => Buffer.compare(Buffer.from(x.typ, 'utf8'), Buffer.from(y.typ, 'utf8')) || Buffer.compare(Buffer.from(x.raw), Buffer.from(y.raw)))
    .map(({ typ, digest }) => ({ typ, digest }));
  const malformed = r.verdict !== undefined;
  const executor = malformed ? r.verdict : r.executor;
  const issuer = malformed ? r.verdict : r.issuer;
  const out = {
    mip_version: r.receiptPayload ? r.receiptPayload.get('mip_version') : null,
    verifier_version: VERIFIER_VERSION,
    as_of: { value: st.asOf.value, source: st.asOf.source },
    inputs,
    signers: { countersigner: malformed ? null : r.countersigner, executor, issuer },
    receipt_verdict: executor,
    key_status_evaluation: malformed ? 'not_evaluated' : r.keyStatusEvaluation,
    mandate_status_evaluation: malformed ? 'not_evaluated' : r.mandateStatusEvaluation,
    log_completeness: malformed ? 'unproven' : r.logCompleteness,
    countersign: malformed ? 'pending' : r.countersign,
    countersign_time: malformed ? null : r.countersignTime,
    anchor: malformed ? null : anchorField(r.anchor),
    proves: malformed ? 'none' : r.proves,
    proves_ceiling: malformed ? 'none_unjudgeable' : r.ceiling,
    ...(st.failureReport ? { failure_report: st.failureReport } : {}),
    ...(st.sidecar ? { sidecar: st.sidecar } : {}),
    ...(!malformed && r.receiptPayload?.get('solo') ? { solo: soloField(r.receiptPayload.get('solo')) } : {}),
    // MIP 1.2av (MIP-VER-32, 5.1): only when the pin carries receipt_chain_head and the receipt is placed against it
    ...(!malformed && r.receiptChainHead ? { receipt_chain_head: r.receiptChainHead } : {}),
  };
  let exitCode;
  if (malformed) exitCode = EXIT.UNJUDGEABLE;
  else exitCode = accepting(executor) && accepting(issuer) ? EXIT.VALID : EXIT.INVALID;
  return { out, exitCode };
}

/**
 * Verifies a bundle. The bundle: { receipt, permit, mandate, policy, keyRegister, keyStatusSnapshots[],
 * revocationSnapshot, countersignature?, anchor?, serverStatements[], mandateHistory[] } (Uint8Arrays),
 * pin (the pin.json content) and asOf {value, source}.
 * @returns {{ exitCode: number, output: object|null, json: string|null, detail: object }}
 */
export function verifyBundle(bundle, { mipVersions = MIP_VERSIONS } = {}) {
  const asOf = normalizeAsOf(bundle.asOf);
  if (!asOf) return { exitCode: EXIT.NO_AS_OF, output: null, json: null, detail: { reasons: [{ object: 'as_of', code: 'E_NO_AS_OF', message: 'as_of is missing' }] } };
  const st = createState(asOf);
  st.mipVersions = mipVersions; // MIP-VER-22: the list of registered versions (MIP_VERSIONS by default)
  const pin = loadPin(st, bundle.pin);
  let r;
  if (st.unsupportedSpec) {
    r = { verdict: V.UNKNOWN_PROFILE_VERSION, receiptPayload: null };
  } else if (!pin || !bundle.receipt) {
    if (!bundle.receipt) reason(st, 'receipt', 'E_RECEIPT_MISSING', 'no receipt');
    r = { verdict: V.MALFORMED, receiptPayload: null };
  } else {
    r = evaluate(st, bundle, pin);
  }
  const { out, exitCode } = output(st, r);
  const detail = {
    caps: r.caps ?? [], reasons: st.reasons, anchor_time: r.anchor ? r.anchor.time : null, anchor_kind: r.anchor ? r.anchor.kind : null,
  };
  return { exitCode, output: out, json: canonicalize(out), detail };
}

