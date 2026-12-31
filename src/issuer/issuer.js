// The issuer (P2a): state and operations of the Permit round, activation, countersignature, snapshots, owner objects and the
// head submission at anchoring. Time is `now()` (integer seconds); the network layer is server.js.
import { createHash, randomBytes } from 'node:crypto';
import { encode, decode } from '../cbor.js';
import { digest } from '../digest.js';
import { signWith, verify as coseVerify } from '../cose.js';
import { checkPayload } from '../verifier/schema.js';
import { keyEntry, sameBytes } from '../verifier/keys.js';
import { ENFORCEMENT } from '../verifier/constants.js';
import { TYP, ISSUER_NAME, LEEWAY, MIP_VERSION, PERMIT_MAX_TTL, WINDOW_MARGIN_S } from './constants.js';
import { loadPolicySet, checkTiming, PolicyLoadError } from './policy-loader.js';
import { seal18Issues } from './policy-tables.js';
import { openMandate, widens, MandateError } from './mandate.js';
import { NonceBook } from './webauthn.js';
import { SignCountBook } from './sign-counts.js';
import { CanaryList } from './canary.js';
import { AppendLog, AnchorSink } from './registries.js';
import { KeyRegister } from './key-register.js';
import { LeaseQueue } from './lease-queue.js';
import { TimeLock } from './solo.js';
import { bindingKey, bindingState } from './bindings.js';
import { requestPermit } from './permit.js';
import { activate } from './activation.js';
import { ownerObject } from './owner.js';
import { verifyAnchorSubmission } from './anchor-check.js';
import { verifyEvidence } from './evidence.js';
import { countersign } from './countersign.js';
import { mth as merkleRoot } from '../store/soft/merkle.js';
import { tpmChallenge, registerTpmStore } from './tpm-registration.js';

const hex = (b) => Buffer.from(b).toString('hex');

export class IssuerError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'IssuerError';
    this.code = code;
  }
}

export const DEFAULT_CONFIG = Object.freeze({
  permitTtl: 300, vetoWindow: 0, leaseQueueMax: 60, margin: 30, packageDeadline: 3600,
  // issuer-sweep-1 (3): no `enforcement` and no `inventory` here: the caller names both (checkRequiredConfig), there is no default
  aud: 'executor:exec-test-1', attestationProfile: 'none-test', profile: 'team', soloTimelock: 3600,
  consumptionPoints: {
    'cp-broker-1': { kind: 'broker', storeId: 'exec-store-1' }, 'cp-db-1': { kind: 'db', storeId: 'exec-store-1' },
    'cp-git-1': { kind: 'git_hook', storeId: 'exec-store-1' }, 'cp-hosted-1': { kind: 'hosted_check', storeId: 'exec-store-1' },
  },
  rpId: 'approver.riftseal.test',
  // P3: issuer blocking of the target (target_scope) (tainted inventory, MIP-GIT-28; commit without receipt, MIP-GIT-29); null: none
  targetBlocker: () => null,
});

/**
 * fix-081 (U-240): the Permit TTL of the hook and the tool gate, whose window after the issuance is `windowS`; not below what MIP-PROTO-2
 * asks for with the timing in force. fix-082: that timing is the loaded policy's (Issuer.loadPolicy, config.gateWindowS).
 */
export const gatePermitTtl = (windowS, { leaseQueueMax, margin } = DEFAULT_CONFIG) => Math.min(PERMIT_MAX_TTL, Math.max(leaseQueueMax + margin + 1, Math.ceil(windowS) + WINDOW_MARGIN_S));

/**
 * MIP 1.2aq-c (MIP-SOLO-9): the deployment origin of the approver app (`approvalOrigin`, the reference point for
 * `clientDataJSON.origin`). Mandatory in the solo profile: without it the issuer does not start (fail-closed, it does not silently
 * skip the check); in the team profile it is checked when given and skipped otherwise (MIP-SOLO-9 SHOULD). A given value must be
 * an `https://` origin (no path, no query).
 */
export function checkApprovalOrigin(config) {
  const o = config.approvalOrigin;
  if (o === undefined || o === null) {
    if (config.profile === 'solo') throw new IssuerError('E_APPROVAL_ORIGIN', 'in the solo profile approval_origin is mandatory deployment data (MIP-SOLO-9)');
    return true;
  }
  let u = null;
  try { u = typeof o === 'string' ? new URL(o) : null; } catch { u = null; }
  if (!u || u.protocol !== 'https:' || u.origin !== o) throw new IssuerError('E_APPROVAL_ORIGIN', `approval_origin is not an https:// origin: ${String(o)} (MIP-SOLO-9)`);
  return true;
}

/** issuer-sweep-1 (3): a configuration the issuer does not start with (a field without a default is missing or out of its set). */
export class IssuerConfigError extends Error {
  constructor(message) { super(message); this.name = 'IssuerConfigError'; }
}

/**
 * issuer-sweep-1 (3): the two fields every Permit carries the caller's word for: `enforcement` (one of the receipt's values) and
 * `inventory` (a function of the target scope); an omitted one was `observe` and a clean inventory, now the issuer does not start.
 */
export function checkRequiredConfig(config) {
  if (!ENFORCEMENT.includes(config.enforcement)) throw new IssuerConfigError(`the issuer config names no enforcement (one of ${ENFORCEMENT.join(', ')}); there is no default`);
  if (typeof config.inventory !== 'function') throw new IssuerConfigError('the issuer config names no inventory (a function of the target scope: clean, unknown or tainted); there is no default');
  return true;
}

export class Issuer {
  /**
   * @param o { signer: { alg, kid, signRaw, publicKey, coseKey }, ownerKey (KeyObject: the pin of the owner signing key),
   *   executorKeys: [coseKey], now, config, canaryCheck?: (pkg) => bool, def17Log?: { latest(storeId) } }
   */
  constructor({ signer, ownerKey, executorKeys, now, config = {}, canaryCheck, def17Log = null, sink = new AnchorSink(), tsa = null }) {
    Object.assign(this, { signer, ownerKey, now, def17Log, sink, tsa });
    this.config = { ...DEFAULT_CONFIG, ...config };
    // fix-082 (U-240): a gate that names its window (gateWindowS) gets its Permit TTL from it, here and again with the policy's timing
    this.config = { ...this.config, ...this.#gateTtl(this.config) };
    checkTiming(this.config);
    if (this.config.deployPermitTtl !== undefined) checkTiming({ ...this.config, permitTtl: this.config.deployPermitTtl });
    checkApprovalOrigin(this.config);
    checkRequiredConfig(this.config);
    this.executors = executorKeys.map((k) => keyEntry(k));
    this.rpIdHash = new Uint8Array(createHash('sha256').update(this.config.rpId).digest());
    this.policy = null; this.mandate = null; this.widestMandate = null;
    // issuer-sweep-1 (9): both epochs count what was loaded (MIP-OBJ-5): the first policy and the first mandate make them 1
    this.policyEpoch = 0; this.mandateEpoch = 0;
    // mip-window-1 (U-208): a runtime that persists the epochs (src/issuer/epochs.js) starts from its recorded epochs and digests;
    // the same policy or mandate loaded again keeps the epoch, another digest steps it
    const start = this.config.epochs ?? null;
    if (start) { this.policyEpoch = start.policy.epoch; this.mandateEpoch = start.mandate.epoch; }
    this.epochDigests = { policy: start?.policy.digest ?? null, mandate: start?.mandate.digest ?? null };
    this.nonces = new NonceBook();
    // approver-2: the last sign count per credential (in memory, or the runtime's persisted table via config.signCounts)
    this.signCounts = this.config.signCounts ?? new SignCountBook();
    this.canary = new CanaryList();
    this.canaryCheck = canaryCheck ?? ((pkg) => this.canary.has(pkg));
    this.registries = { activation: new AppendLog('activation'), committed: new AppendLog('committed'), anchors: new AppendLog('anchors'), ownerObjects: new AppendLog('owner-objects'), keyRegister: new AppendLog('key-register') };
    this.keyRegister = new KeyRegister();
    this.keyRegister.add(signer.kid, signer.coseKey);
    for (const e of this.executors) this.keyRegister.add(e.kid, e.coseKey);
    // audit-6 (M2, U-216): a lease past its Permit's window leaves the queue; the issuer's audit names it; audit-6 follow-up 2: a lease
    // that waited past lease_queue_max (MIP-PROTO-1, MIP-PROTO-33) too, by that reason
    this.leases = new LeaseQueue({
      now,
      onExpire: (domain, id, why) => this.addAudit({ kind: 'lease_expired', domain, package_digest: id, at: now(), ...(why === 'lease_queue_max' ? { reason: 'lease_queue_max' } : {}) }),
    });
    this.timelock = new TimeLock({ now, timelock: this.config.soloTimelock });
    Object.assign(this, {
      packages: new Map(), bindings: new Map(), permits: new Map(), attempts: new Map(), stores: new Map(),
      revokedJtis: new Set(), revokedWriterEpochs: [], alerts: [], alertReceipts: [], audit: [], ownerStore: [],
      readDecisions: new Map(), seenNonces: new Set(), anchorNonces: new Map(), kssChain: [], kssRun: hex(randomBytes(16)), tpmPending: new Map(),
    });
  }

  // ---- policy, mandate, keys ----

  #gateTtl(timing) { return this.config.gateWindowS === undefined ? {} : { permitTtl: gatePermitTtl(this.config.gateWindowS, timing) }; }

  loadPolicy(bytes) {
    const opened = coseVerify(bytes, this.ownerKey, { expectedTyp: TYP.policy });
    const payload = decode(opened.payload);
    checkPayload('policy', payload);
    // MIP-SEAL-18: the three classification tables are disjoint, a model provider host only in inference_allowlist
    const tables = seal18Issues(payload);
    if (tables.length) throw new PolicyLoadError('E_POLICY_TABLES', `${tables.map((x) => x.detail).join('; ')} (MIP-SEAL-18)`);
    // MIP-PROTO-1–3 (MIP 1.2an): the three timing parameters are fields of the owner-signed policy; the loader rejects
    const timing = { vetoWindow: payload.get('veto_window'), leaseQueueMax: payload.get('lease_queue_max'), margin: payload.get('margin') };
    const gateTtl = this.#gateTtl(timing);
    checkTiming({ ...this.config, ...timing, ...gateTtl });
    const set = loadPolicySet(payload.get('cedar_policy'));
    this.config = { ...this.config, ...timing, ...gateTtl };
    const policyDigest = digest('policy-digest', opened.payload);
    // issuer-sweep-1 (9): the policy_epoch is the revocation epoch of the policy (MIP-OBJ-5): a policy with another digest
    // revokes the Permits issued under the one before (their policy_epoch is no longer the current one at activation); the
    // same policy loaded again keeps the epoch
    if (this.epochDigests.policy !== hex(policyDigest)) this.policyEpoch += 1;
    this.epochDigests = { ...this.epochDigests, policy: hex(policyDigest) };
    this.policy = { payload, bytes, digest: policyDigest, cedarText: set.text };
    return this.policy;
  }

  /** New mandate (MIP-PROTO-36): increasing version, widening only with a new owner signature; mandate_epoch++ on a new digest. */
  installMandate(bytes) {
    const m = openMandate(bytes, { ownerKey: this.ownerKey, policy: this.policy?.payload, profile: this.config.profile });
    if (this.mandate) {
      // widening (and every change) only with a new mandate signed with the pinned owner key, with a higher version
      if (m.payload.get('mandate_version') <= this.mandate.payload.get('mandate_version')) throw new MandateError('E_MANDATE_VERSION', 'mandate_version can only increase (MIP-PROTO-36, MIP-DEF-21)');
    }
    this.mandate = m;
    if (!this.widestMandate || widens(m.payload, this.widestMandate.payload)) this.widestMandate = m;
    // (mandate_version only increases, so in one process every accepted mandate has a new digest and steps the epoch)
    if (this.epochDigests.mandate !== hex(m.digest)) this.mandateEpoch += 1;
    this.epochDigests = { ...this.epochDigests, mandate: hex(m.digest) };
    return m;
  }

  executorByKid(kid) { return kid instanceof Uint8Array ? this.executors.find((e) => sameBytes(e.kid, kid)) ?? null : null; }
  executorKeyFor(_store) { return this.executors[0]; }

  // ---- stores ----

  /** Registers the store with the owner's signed reattestation (MIP-PROTO-43, MIP-PROTO-9); a software store is non-attesting. */
  registerStore({ storeId, reattestation, backend = 'soft', epoch, predecessor = null }) {
    const r = this.openReattestation(reattestation);
    if (!r) throw new IssuerError('E_REATTESTATION', 'a store is registered by the owner signed reattestation (MIP-PROTO-43)');
    const st = {
      storeId, counterId: r.get('counter_id'), chainId: r.get('chain_id'), backend, attesting: backend !== 'soft',
      validEpochs: new Set([epoch]), compromised: false, reconciling: false, predecessor,
      leaves: [], leafRecords: [], lastAnchor: null,
    };
    this.stores.set(storeId, st);
    return st;
  }

  /** The initial anchor of the store (post-provisioning head): the zeroth state in the issuer register. */
  setInitialAnchor(storeId, { size, root, counter, chain, leaves = [], records = [] }) {
    const st = this.stores.get(storeId);
    st.lastAnchor = { size, root, counter, chain, time: this.now() };
    st.leaves = leaves; st.leafRecords = records;
  }

  openReattestation(bytes) {
    if (!(bytes instanceof Uint8Array)) return null;
    try {
      const p = decode(coseVerify(bytes, this.ownerKey, { expectedTyp: TYP['owner-reattestation'] }).payload);
      return p instanceof Map && p.get('counter_id') instanceof Uint8Array && p.get('chain_id') instanceof Uint8Array ? p : null;
    } catch {
      return null;
    }
  }

  /** New epoch for the store: after revocation only with the owner's signed reattestation (MIP-PROTO-9). */
  allowEpoch(storeId, epoch, { reattestation } = {}) {
    const st = this.stores.get(storeId);
    const afterRevocation = this.revokedWriterEpochs.some((e) => e.store_id === storeId);
    if (afterRevocation && !this.openReattestation(reattestation)) throw new IssuerError('E_REATTESTATION', 'after revocation a new epoch requires owner reattestation (MIP-PROTO-9)');
    st.validEpochs.add(epoch);
  }

  revokeWriterEpoch(storeId, writerEpoch) {
    if (this.isRevokedEpoch(storeId, writerEpoch)) return;
    const entry = { store_id: storeId, writer_epoch: writerEpoch };
    // audit-1 (H4): a runtime that persists its epochs (src/issuer/epochs.js) writes the revoked writer epochs at once. audit-2 F2
    // (U-208): the file first, the memory after it: a write that throws is passed on and the epoch is not revoked in memory either
    this.config.revokedWriterEpochsSink?.([...this.revokedWriterEpochs, entry].map((e) => ({ ...e })));
    this.revokedWriterEpochs.push(entry);
  }

  isRevokedEpoch(storeId, epoch) { return this.revokedWriterEpochs.some((e) => e.store_id === storeId && e.writer_epoch === epoch); }

  /** Compromise (MIP-PROTO-44): the writer_epoch is revoked, an alert for every affected Permit, no new Permit. */
  compromise(st, reason) {
    st.compromised = true;
    for (const e of st.validEpochs) this.revokeWriterEpoch(st.storeId, e);
    for (const p of this.permits.values()) if (p.storeId === st.storeId) this.alert('store_compromised', { jti: p.jtiHex, reason });
    for (const r of st.leafRecords) if (r.get('jti')) Object.assign(bindingState(this, bindingKey(r.get('package_digest'), r.get('binding_index'))), { reconciling: true, reconcileReason: 'compromised store' });
    return { accepted: false, compromised: true, reason };
  }

  checkDef17(storeId) {
    if (!this.def17Log) return null;
    const log = this.def17Log.latest(storeId);
    const own = this.registries.anchors.entries.filter((e) => e.get('store_id') === storeId).at(-1);
    if (!log || !own || log.size !== own.get('size') || !sameBytes(log.root, own.get('root'))) return 'the latest anchor of the anchor register differs from the latest anchor of the MIP-DEF-17 log (MIP-PROTO-44)';
    return null;
  }

  /**
   * Checks the predecessor import (MIP-PROTO-43): the successor's first leaves yield the predecessor's last anchored root
   * (consistent), every activated jti of the predecessor is in the successor (no record may be dropped), and the jtis after the
   * predecessor's anchor are RECONCILING.
   */
  verifySuccessor({ predecessorId, successorRecords, predecessorRecords = null }) {
    const pred = this.stores.get(predecessorId);
    const a = pred.lastAnchor;
    const data = successorRecords.map((r) => encode(r));
    if (predecessorRecords) {
      // the full predecessor content is available: all its records unchanged, in order, at the start of the successor (none dropped)
      const pre = predecessorRecords.map((r) => encode(r));
      if (data.length < pre.length || pre.some((x, i) => !sameBytes(x, data[i]))) return { ok: false, reason: 'the import did not take over the predecessor records unchanged and in full (record dropped or modified)' };
    }
    if (data.length < a.size || !sameBytes(merkleRoot(data.slice(0, a.size)), a.root)) return { ok: false, reason: 'the first successor root is not consistent with the last anchored predecessor root' };
    const present = new Set(successorRecords.filter((r) => r.get('jti')).map((r) => hex(r.get('jti'))));
    const activated = this.registries.activation.entries.filter((e) => e.get('store_id') === predecessorId).map((e) => e.get('jti'));
    const missing = activated.filter((j) => !present.has(j));
    if (missing.length) return { ok: false, reason: `the import dropped a record (jti: ${missing.join(', ')})` };
    const anchoredJtis = new Set(pred.leafRecords.filter((r) => r.get('jti')).map((r) => hex(r.get('jti'))));
    for (const j of activated.filter((x) => !anchoredJtis.has(x))) {
      const last = successorRecords.filter((r) => r.get('jti') && hex(r.get('jti')) === j).at(-1);
      if (last.get('state') !== 'RECONCILING') return { ok: false, reason: `the jti (${j}) after the predecessor anchor is not RECONCILING (automatic resolution)` };
    }
    return { ok: true };
  }

  /** Open items of a predecessor with lost content: activated, unanchored jtis and bindings with a live Permit (MIP-PROTO-43). */
  openItemsOf(storeId) {
    const out = [];
    for (const p of this.permits.values()) {
      const open = (p.activated && !p.anchored && p.storeId === storeId) || (!p.activated && !this.revokedJtis.has(p.jtiHex) && this.now() <= p.notAfter + this.policy.payload.get('anchor_grace'));
      if (open) out.push({ jti: new Uint8Array(Buffer.from(p.jtiHex, 'hex')), packageDigest: p.packageDigest, bindingIndex: p.bindingIndex });
    }
    return out;
  }

  // ---- Permits, revocation, alerts ----

  recordPermit({ jti, payload, bytes, packageDigest, bindingIndex, auto, solo = null, interactive = null, restored = false }) {
    const jtiHex = hex(jti);
    const key = bindingKey(packageDigest, bindingIndex);
    this.permits.set(jtiHex, { jtiHex, payload, bytes, packageDigest, bindingIndex, issuedAt: payload.get(6), notAfter: payload.get(4), activated: false, anchored: false, closed: false, auto, storeId: null, solo });
    // mip-window-1 (U-208): a runtime that persists the issued Permits (src/issuer/permit-book.js) writes this one before it is answered
    if (!restored) this.config.permitBook?.record({ jtiHex, bytes, payload, auto, solo, interactive });
    bindingState(this, key).permits.push(jtiHex);
    Object.assign(bindingState(this, key), { released: false });
  }

  /** MIP 1.2aq U-164 (MIP-SOLO-8): the `solo` descriptor of a Permit issued in the solo profile, for the receipt (null in other profiles). */
  soloDescriptor(jti) { return this.permits.get(hex(jti))?.solo ?? null; }

  markActivated(jtiHex, { storeId, writerEpoch }) {
    this.registries.activation.append(new Map([['jti', jtiHex], ['store_id', storeId], ['writer_epoch', writerEpoch], ['at', this.now()]]));
    const p = this.permits.get(jtiHex);
    if (!p) return;
    Object.assign(p, { activated: true, storeId });
    // mip-window-1b (review item 1): the activated bit into the issued-Permit book before the activation answers (a store put back to an
    // earlier pair without the record does not reopen the Permit after a restart)
    this.config.permitBook?.markActivated(jtiHex);
    const st = this.packages.get(hex(p.packageDigest));
    if (st) this.leases.release(st.domain, hex(p.packageDigest), { terminal: true });
  }

  /**
   * Revokes the jti (MIP-OBJ-27): the snapshot entry carries no reason. audit-1 (H4): the issued-Permit book records it with its
   * reason code at once (a runtime that persists the book), so the revocation survives a restart. audit-2 F2 (U-208): the book
   * first, the set after it: a revocation that was not written is not a revocation (the write failure is passed on to the caller).
   */
  revoke(jtiHex, reason = 'revoked') {
    this.config.permitBook?.markRevoked(jtiHex, reason);
    this.revokedJtis.add(jtiHex);
  }

  /**
   * hotfix-011: an alert into the memory list (the tests read it) and, when the runtime gave the issuer a journal
   * (src/issuer/event-journal.js), one line of alerts.jsonl next to the store.
   */
  alert(kind, detail) {
    const entry = { kind, detail, at: this.now() };
    this.alerts.push(entry);
    this.config.journal?.record('alerts', entry);
  }

  /** The alert receipt (MIP-PROTO-44): the memory list and, with a journal, an alerts.jsonl line of kind `alert_receipt`. */
  alertReceipt(detail) {
    const at = this.now();
    this.alertReceipts.push({ ...detail, at });
    this.config.journal?.record('alerts', { kind: 'alert_receipt', detail, at });
  }

  /**
   * hotfix-011: one audit record, the single place every issuer-side audit entry goes through: the memory list keeps the record as
   * given; the journal line is { at (the record's own, else now), kind, detail (the record without at and kind) }.
   */
  addAudit(record) {
    this.audit.push(record);
    const { at = this.now(), kind = 'audit', ...detail } = record;
    this.config.journal?.record('audit', { at, kind, detail });
  }
  storeOwnerObject(rec) { this.ownerStore.push(rec); }

  verifyEvidence(o) { return verifyEvidence(this, o); }

  /** Whether the source leaf of the COMMITTED entry is in an anchored head (per the anchor register). */
  leafAnchored(entry) {
    return Number.isSafeInteger(entry.anchorIndex) && entry.anchorIndex < this.registries.anchors.size;
  }

  /** Whether the binding uniqueness record is taken in the successor (uncompromised) stores (MIP-OBJ-27, MIP-PROTO-13 (4)). */
  successorHolder(packageDigest, bindingIndex) {
    for (const st of this.stores.values()) {
      if (st.compromised) continue;
      const recs = st.leafRecords.filter((r) => r.get('jti') && sameBytes(r.get('package_digest'), packageDigest) && r.get('binding_index') === bindingIndex);
      const last = recs.at(-1);
      if (last && ['ATTEMPTED', 'COMMITTED', 'RECONCILING'].includes(last.get('state'))) return hex(last.get('jti'));
    }
    return null;
  }

  /** Updates the canary list: a used (activated or COMMITTED) package cannot be a canary (MIP-CONF-158). */
  updateCanary(packageDigests) {
    for (const d of packageDigests) {
      for (const p of this.permits.values()) {
        if (sameBytes(p.packageDigest, d) && (p.activated || bindingState(this, bindingKey(d, p.bindingIndex)).committed)) {
          throw new IssuerError('E_CANARY_CONSUMED', 'canary blocklist with an already consumed jti (MIP-CONF-158)');
        }
      }
    }
    return this.canary.update(packageDigests, this.signer, this.now());
  }

  // ---- endpoints ----

  requestPermit(body, ctx) { return requestPermit(this, body, ctx); }
  activate(body) { return activate(this, body); }
  ownerObject(body) { return ownerObject(this, body); }
  countersign(body, o) { return countersign(this, body, o); }

  anchorNonce(storeId) {
    const n = this.nonces.issue(`anchor:${storeId}`);
    this.anchorNonces.set(storeId, n);
    return n;
  }

  submitAnchor(sub) { return verifyAnchorSubmission(this, sub); }
  tpmChallenge(o) { return tpmChallenge(this, o); }
  registerTpmStore(o) { return registerTpmStore(this, o); }

  // ---- signed snapshots ----

  #sign(slug, payload) {
    return signWith({ alg: this.signer.alg, kid: this.signer.kid, typ: TYP[slug], payload: encode(payload) }, this.signer.signRaw);
  }

  revocationSnapshot() {
    return this.#sign('revocation-snapshot', new Map([
      [1, ISSUER_NAME], [6, this.now()], ['policy_epoch', this.policyEpoch], ['mandate_epoch', this.mandateEpoch],
      ['revoked_jtis', [...this.revokedJtis].map((h) => new Uint8Array(Buffer.from(h, 'hex')))],
      ['revoked_writer_epochs', this.revokedWriterEpochs.map((e) => new Map([['store_id', e.store_id], ['writer_epoch', e.writer_epoch]]))],
    ]));
  }

  keyRegisterObject() {
    return this.#sign('key-register', new Map([[1, ISSUER_NAME], [6, this.now()], ['keys', this.keyRegister.entries()]]));
  }

  /**
   * The chained sequence of key status snapshots (MIP-VER-19): each points to the previous one's ID. fix-083 (U-242): the ID carries a
   * random part of this start of the issuer, so that the chain of another start has no ID in common with it.
   */
  keyStatusSnapshot() {
    const iat = this.now();
    const id = `kss-${this.kssRun}-${this.kssChain.length + 1}`;
    const prev = this.kssChain.at(-1)?.id ?? null;
    const bytes = this.#sign('key-status-snapshot', new Map([[1, ISSUER_NAME], [6, iat], ['snapshot_id', id], ['previous_snapshot_id', prev], ['key_states', this.keyRegister.states()]]));
    this.kssChain = [...this.kssChain, { id, iat, bytes }];
    return bytes;
  }

  /**
   * The chain's newest snapshot for a receipt, a countersignature or GET /v1/snapshots/key-status. fix-082 (U-241, MIP-PROTO-21): one
   * older than half of the Permit's TTL is followed by a new one at the chain's end, so what is written with it stays within the TTL
   * the verifier allows; the earlier ones stay in the chain. @param permitTtl the TTL of the receipt's own Permit, when it is known
   */
  latestKeyStatus(permitTtl = Infinity) {
    const last = this.kssChain.at(-1);
    const ttl = Math.min(this.config.permitTtl, this.config.deployPermitTtl ?? Infinity, permitTtl);
    return last && this.now() - last.iat <= ttl / 2 ? last.bytes : this.keyStatusSnapshot();
  }

  /** The chain from the snapshot `bytes` on: what a bundle carries, so that one the countersignature named after it is in it too. */
  keyStatusSince(bytes) { return this.kssChain.slice(this.kssChain.findIndex((k) => k.bytes === bytes)).map((k) => k.bytes); }

  /** fix-083 (U-242): the chain from the first of `ids` that is in it: what an API client gets with its countersignature. */
  keyStatusFrom(...ids) {
    const at = ids.map((id) => this.kssChain.findIndex((k) => k.id === id)).find((i) => i >= 0);
    return at === undefined ? [] : this.kssChain.slice(at).map((k) => k.bytes);
  }

  /**
   * The TTL of the Permit of a receipt's `permit_ref`: the held Permit's; fix-084 (U-243): of one this issuer does not hold (a start
   * without a Permit book, or one past its end) that of the receipt itself. Without a usable one the issuer's own TTL is the bound.
   */
  permitTtlOf(ref) {
    const jti = ref?.get?.('jti');
    const p = jti instanceof Uint8Array ? this.permits.get(hex(jti)) : undefined;
    const [from, to] = p ? [p.issuedAt, p.notAfter] : [ref?.get?.('issued_at'), ref?.get?.('not_after')];
    return Number.isSafeInteger(from) && Number.isSafeInteger(to) && to > from ? to - from : Infinity;
  }

  /** The shortest TTL of the Permits that are valid now (with the verifier's leeway): the endpoint's caller names no Permit. */
  #shortestLiveTtl() {
    const now = this.now();
    let ttl = Infinity;
    for (const p of this.permits.values()) if (now <= p.notAfter + LEEWAY) ttl = Math.min(ttl, p.notAfter - p.issuedAt);
    return ttl;
  }

  snapshot(kind) {
    if (kind === 'key-status') return this.latestKeyStatus(this.#shortestLiveTtl());
    if (kind === 'revocation') return this.revocationSnapshot();
    if (kind === 'register') return this.keyRegisterObject();
    return null;
  }

  mipVersion() { return MIP_VERSION; }
}
