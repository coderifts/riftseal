// Software Riftlock store (`store_backend: soft`, named observe mode, last sentence of MIP-PROTO-19): consume records per
// the 2.1 row, `store_root` in mutation sequence order, writer_epoch fencing and CAS (MIP-PROTO-9), binding uniqueness
// (MIP-OBJ-26), the mutation order (1)–(5) on the software simulation of the counter and the head chain, crash resolution
// (a)–(d), and the anchoring submission (MIP-PROTO-44). The store does not attest: the executor software key signs the head.
import { digest } from '../../digest.js';
import { jtiRecord, canaryRecord, recordBytes, validateRecord, seqOf, REASONS, RecordError } from './record.js';
import { mth, consistencyProof, isConsistent, EMPTY_ROOT } from './merkle.js';
import { chainInput, E0 } from './soft-tpm.js';
import { makeHead } from './head.js';
import { checkResolution } from './recovery.js';

/** A write with an epoch older than the store's (MIP-PROTO-9); issuer-sweep-1 (1): the persisted store reuses it (src/store/soft/file-store.js). */
export const E_STALE_EPOCH = 'E_STALE_EPOCH';

export class StoreError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'StoreError';
    this.code = code;
  }
}

/** Crash point for the fault injection tests (after the steps of the mutation order). */
export class CrashError extends Error {
  constructor(point) {
    super(`crash: ${point}`);
    this.name = 'CrashError';
    this.point = point;
  }
}

export const CRASH_POINTS = Object.freeze(['after-record', 'after-extend', 'after-increment', 'after-head']);
export const bindingKey = (pkg, idx) => `${Buffer.from(pkg).toString('hex')}:${idx}`;
const jtiHex = (jti) => Buffer.from(jti).toString('hex');
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

function freshDisk() {
  return {
    records: [], heads: [], inFlight: null, epoch: 0, revokedEpochs: [], reattestationRequired: false,
    bindings: {}, idemFirst: {}, status: 'OK', statusReason: null, lastAnchor: null, lastSeenCounter: 0,
    pendingTriples: [], registered: null, nextSeq: 1,
  };
}

export class SoftStore {
  /**
   * @param o { storeId, tpm: SoftTpm, signingKey (executor software key), now: () => s, role: 'primary' | 'replica',
   *   anchorInterval (s; the anchoring obligation, at least the Permit TTL), verifyReattestation, evidenceVerifier, faults }
   */
  constructor({ storeId, tpm, signingKey, now, role = 'primary', anchorInterval = 300, verifyReattestation = () => false, evidenceVerifier = () => false, faults = {} }) {
    Object.assign(this, { storeId, tpm, signingKey, now, role, anchorInterval, verifyReattestation, evidenceVerifier, faults });
    this.disk = freshDisk();
  }

  // ---- state, backup ----

  get status() { return this.disk.status; }
  get records() { return this.disk.records; }
  get root() { return mth(this.disk.records.map(recordBytes)); }
  get lastHead() { return this.disk.heads.at(-1) ?? null; }
  backup() { return structuredClone(this.disk); }
  restore(snapshot) { this.disk = structuredClone(snapshot); }

  #reconciling(reason) {
    this.disk.status = 'RECONCILING';
    this.disk.statusReason = reason;
    throw new StoreError('E_RECONCILING', reason);
  }

  /** Provisioning (MIP-PROTO-19): increment and provisioning extend, the ids after WRITTEN, the zeroth head. */
  provision() {
    this.tpm.provision();
    const t = this.tpm.read();
    this.disk.registered = { counterId: t.counterId, chainId: t.chainId };
    this.#pushHead({ counter: t.counter, chain: t.chain, prevChain: E0, inFlight: null });
    this.disk.lastAnchor = { size: 0, root: EMPTY_ROOT, counter: t.counter, chain: t.chain, time: this.now() };
    this.disk.lastSeenCounter = t.counter;
    return this.disk.registered;
  }

  /** The current epoch (fencing token) from the controller; after a revoked epoch only with re-attestation (MIP-PROTO-9). */
  setEpoch(epoch, { reattestation } = {}) {
    if (epoch <= this.disk.epoch) throw new StoreError('E_EPOCH_ORDER', 'the epoch can only increase monotonically');
    if (this.disk.reattestationRequired && !(reattestation && this.verifyReattestation(reattestation, this.storeId))) {
      throw new StoreError('E_REATTESTATION_REQUIRED', 'after a revocation a new epoch requires signed re-attestation by the owner');
    }
    this.disk.reattestationRequired = false;
    this.disk.epoch = epoch;
  }

  revokeEpoch(epoch) {
    this.disk.revokedEpochs.push(epoch);
    if (epoch === this.disk.epoch) this.disk.reattestationRequired = true;
  }

  // ---- write gate: lease, fencing, replica ----

  #gate(lease) {
    if (this.role !== 'primary') throw new StoreError('E_REPLICA', 'no writes on a replica (MIP-PROTO-9)');
    if (!lease) throw new StoreError('E_NO_LEASE', 'write without a lease (MIP-PROTO-9)');
    if (lease.storeId !== this.storeId) throw new StoreError('E_LEASE_STORE', 'the lease is for another store');
    if (this.disk.revokedEpochs.includes(lease.epoch) || this.disk.reattestationRequired) throw new StoreError('E_EPOCH_REVOKED', 'a store with a revoked epoch cannot be written (MIP-PROTO-9)');
    if (lease.epoch !== this.disk.epoch) throw new StoreError(E_STALE_EPOCH, `the write epoch is ${lease.epoch}, the store's current epoch is ${this.disk.epoch} (MIP-PROTO-9)`);
    if (this.now() >= lease.expiresAt - (lease.marginSeconds ?? 0)) throw new StoreError('E_LEASE_EXPIRED', 'lease expired (with the time_error_bound margin)');
  }

  /** Before every consumption: re-read the counter and the head chain and compare with the last head (MIP-PROTO-19). */
  check(lease) {
    if (this.disk.status === 'RECONCILING') throw new StoreError('E_RECONCILING', this.disk.statusReason);
    if (this.faults.skipCheck) return { resolved: null }; // fault injection: the re-read before consumption is skipped
    if (this.disk.inFlight) return this.recover(lease);
    const t = this.tpm.read();
    const h = this.lastHead;
    const reg = this.disk.registered;
    if (!same(t.counterId, reg.counterId) || !same(t.chainId, reg.chainId)) {
      // a registered id computed from the Name before WRITTEN is a provisioning error, not RECONCILING (MIP-PROTO-19, MIP-CONF-527)
      const pre = this.tpm.idsBeforeWritten?.();
      if (pre && same(pre.counterId, reg.counterId) && same(pre.chainId, reg.chainId)) throw new StoreError('E_PROVISIONING', 'the registered counter_id / chain_id was computed from the NV Name before the first write; the consumption point does not consume');
      return this.#reconciling('different counter_id or chain_id');
    }
    if (t.counter < this.disk.lastSeenCounter) return this.#reconciling('the counter is lower than the last one seen');
    if (t.counter !== h.counter || !same(t.chain, h.chain)) return this.#reconciling('the counter or the head chain is not that of the last head, without in_flight');
    if (!same(this.root, h.storeRoot) || this.disk.records.length !== h.size) return this.#reconciling('the root recomputed from the store differs from the head store_root');
    return { resolved: null };
  }

  // ---- the mutation order ----

  #pushHead({ counter, chain, prevChain, inFlight, nonce = null }) {
    const head = makeHead({
      ids: this.disk.registered, counter, chain, prevChain, storeRoot: this.root, size: this.disk.records.length,
      writerEpoch: this.disk.epoch, inFlight, nonce, signingKey: this.signingKey,
      attester: this.tpm.attest ? (qd) => this.tpm.attest(qd) : null, qualify: this.faults.qualify,
    });
    if (!nonce) this.disk.heads.push(head);
    return head;
  }

  #crash(point, crashAt) { if (crashAt === point) throw new CrashError(point); }

  /** Steps (2)–(5) from step `from` (resolution calls this too). */
  finish(from, crashAt) {
    const id = this.disk.inFlight;
    const prev = this.disk.heads.filter((h) => !h.inFlight || !sameId(h.inFlight, id)).at(-1);
    const d = chainInput(this.root, this.disk.epoch);
    if (from <= 2) { this.tpm.extend(d); this.#crash('after-extend', crashAt); }
    if (from <= 3) { this.tpm.increment(); this.#crash('after-increment', crashAt); }
    if (from <= 4) {
      const t = this.tpm.read();
      const head = this.#pushHead({ counter: t.counter, chain: t.chain, prevChain: prev.chain, inFlight: id });
      this.disk.pendingTriples.push({ counter: head.counter, storeRoot: head.storeRoot, writerEpoch: head.writerEpoch, chain: head.chain, size: head.size, head });
      this.#crash('after-head', crashAt);
    }
    this.disk.inFlight = null;
    this.disk.lastSeenCounter = this.tpm.read().counter;
  }

  #mutate(record, lease, crashAt) {
    this.#gate(lease);
    this.check(lease);
    validateRecord(record);
    if (seqOf(record.get('id')) !== this.disk.nextSeq) throw new StoreError('E_SEQ', 'the sequence number must be the next append position');
    this.disk.records.push(record);
    this.disk.nextSeq += 1;
    this.disk.inFlight = record.get('id');
    this.#crash('after-record', crashAt);
    this.finish(2, crashAt);
    return record;
  }

  /** Resolution after a crash: (a)–(d), with the MIP-PROTO-44 conditions; otherwise RECONCILING. */
  recover(lease) {
    if (this.disk.status === 'RECONCILING') throw new StoreError('E_RECONCILING', this.disk.statusReason);
    const r = checkResolution(this, { lease });
    if (!r.ok) return this.#reconciling(r.reason);
    this.finish(r.from);
    return { resolved: r.case };
  }

  // ---- consumption operations ----

  #recordsOf(jti) { return this.disk.records.filter((r) => r.get('jti') && same(r.get('jti'), jti)); }
  lastStateOf(jti) { return this.#recordsOf(jti).at(-1)?.get('state') ?? null; }
  recordOf(jti) { return this.#recordsOf(jti).at(-1) ?? null; }
  /** First use of the binding's idempotency key (the binding's FIRST `attempted_at`, MIP-WIRE-8 (c), MIP-OBJ-26); null if none. */
  firstAttemptedAt(packageDigest, bindingIndex) { return this.disk.idemFirst[bindingKey(packageDigest, bindingIndex)] ?? null; }
  /** Whether any binding of the package is COMMITTED in this store (MIP-WIRE-8 (a)). */
  packageCommitted(packageDigest) { return this.disk.records.some((r) => r.get('state') === 'COMMITTED' && same(r.get('package_digest'), packageDigest)); }

  #base(o, type, extra = {}) {
    return jtiRecord({
      jti: o.jti, type, seq: this.disk.nextSeq, packageDigest: o.packageDigest, bindingIndex: o.bindingIndex,
      writerEpoch: this.disk.epoch, attemptedAt: o.attemptedAt, timeErrorBound: o.timeErrorBound, ...extra,
    });
  }

  /** Whether the binding is free (MIP-OBJ-26): no holding record, verified evidence, anchored expired REJECTED, owner release. */
  bindingFree(b) {
    if (!b) return true;
    if (b.released) return true;
    const state = this.lastStateOf(Buffer.from(b.holder, 'hex'));
    if (state === null) return true;
    if (state !== 'REJECTED') return false;
    if (b.evidenceVerified) return true;
    const rec = this.recordOf(Buffer.from(b.holder, 'hex'));
    const anchored = this.disk.records.indexOf(rec) < (this.disk.lastAnchor?.size ?? 0);
    return anchored && this.now() > b.heldUntil;
  }

  /**
   * ATTEMPTED (MIP-PROTO-11 (2)): the binding uniqueness hold in the same mutation; for a held binding the jti gets a
   * REJECTED `store_conflict` leaf, without writing to the target (MIP-OBJ-26).
   * @param o { jti, packageDigest, bindingIndex, attemptedAt, timeErrorBound, heldUntil, targetKind }
   */
  attempt(o, lease, { crashAt } = {}) {
    this.#gate(lease);
    if (this.#recordsOf(o.jti).length) throw new StoreError('E_REPLAY', 'the jti already has a record; no second consumption');
    const k = bindingKey(o.packageDigest, o.bindingIndex);
    const b = this.disk.bindings[k];
    if (b && b.holder !== jtiHex(o.jti) && !this.bindingFree(b)) {
      this.#mutate(this.#base(o, 'REJECTED', { reason: 'store_conflict', outcome: 'APPROVED_REQUEST' }), lease, crashAt);
      return { state: 'REJECTED', reason: 'store_conflict' };
    }
    this.disk.bindings[k] = { holder: jtiHex(o.jti), heldUntil: o.heldUntil, targetKind: o.targetKind ?? 'atomic', evidenceVerified: false, released: false };
    this.disk.idemFirst[k] ??= o.attemptedAt;
    this.#mutate(this.#base(o, 'ATTEMPTED'), lease, crashAt);
    return { state: 'ATTEMPTED' };
  }

  /**
   * P7 (MIP-GIT-2): a target-specific failure of the git hook (tree, digest, parent OID: `diff_mismatch`; ref value ≠ parent_oid:
   * `cas_conflict`) after a successful activation is a single directly written REJECTED leaf with `attempted_at`, without
   * ATTEMPTED; the binding uniqueness hold is in the same mutation (until the Permit expires, per the REJECTED leaf rule, MIP-OBJ-26).
   * @param o { jti, packageDigest, bindingIndex, attemptedAt, timeErrorBound, heldUntil, targetKind }
   */
  rejectDirect(o, { reason, outcome = 'APPROVED_REQUEST' }, lease, { crashAt } = {}) {
    this.#gate(lease);
    if (this.#recordsOf(o.jti).length) throw new StoreError('E_REPLAY', 'the jti already has a record; no second consumption');
    if (!REASONS.includes(reason)) throw new RecordError(`unknown reason: ${reason} (MIP-OBJ-26)`);
    const k = bindingKey(o.packageDigest, o.bindingIndex);
    const b = this.disk.bindings[k];
    if (b && b.holder !== jtiHex(o.jti) && !this.bindingFree(b)) {
      this.#mutate(this.#base(o, 'REJECTED', { reason: 'store_conflict', outcome: 'APPROVED_REQUEST' }), lease, crashAt);
      return { state: 'REJECTED', reason: 'store_conflict' };
    }
    this.disk.bindings[k] = { holder: jtiHex(o.jti), heldUntil: o.heldUntil, targetKind: o.targetKind ?? 'atomic', evidenceVerified: false, released: false };
    this.disk.idemFirst[k] ??= o.attemptedAt;
    this.#mutate(this.#base(o, 'REJECTED', { reason, outcome }), lease, crashAt);
    return { state: 'REJECTED', reason };
  }

  #requireState(jti, allowed) {
    const s = this.lastStateOf(jti);
    if (!allowed.includes(s) && !this.faults.anyTransition) throw new StoreError('E_STATE', `the jti state is ${s}, the mutation cannot be written from it`);
    return this.recordOf(jti);
  }

  #from(rec, o) {
    return { jti: rec.get('jti'), packageDigest: rec.get('package_digest'), bindingIndex: rec.get('binding_index'), attemptedAt: rec.get('attempted_at'), timeErrorBound: rec.get('time_error_bound'), ...o };
  }

  commit(jti, { outcome = 'REQUEST_DISPATCHED' } = {}, lease, { crashAt } = {}) {
    const rec = this.#requireState(jti, ['ATTEMPTED']);
    return this.#mutate(this.#base(this.#from(rec, {}), 'COMMITTED', { outcome }), lease, crashAt);
  }

  /**
   * REJECTED for a rejection by the consumption point after activation. `evidence` is the unchanged COSE bytes of the stored
   * evidence; the leaf carries its 2.2 `input` digest, and the binding is released only after the issuer verifies it (never on a DB target).
   */
  reject(jti, { reason, outcome = 'APPROVED_REQUEST', evidence = null, cause = null }, lease, { crashAt } = {}) {
    if (reason === 'other' && REASONS.includes(cause) && cause !== 'other') throw new RecordError(`other written for an enumerated reason (${cause}) (MIP-OBJ-26)`);
    const rec = this.#requireState(jti, ['ATTEMPTED', 'RECONCILING']);
    const hash = evidence ? digest('input', evidence) : null;
    const out = this.#mutate(this.#base(this.#from(rec, {}), 'REJECTED', { reason, outcome, wireEvidenceHash: hash }), lease, crashAt);
    const b = this.disk.bindings[bindingKey(rec.get('package_digest'), rec.get('binding_index'))];
    if (b && b.holder === jtiHex(jti) && evidence && b.targetKind !== 'db') {
      b.evidenceVerified = this.evidenceVerifier({ evidence, reason, record: out, targetKind: b.targetKind, firstAttemptedAt: this.disk.idemFirst[bindingKey(rec.get('package_digest'), rec.get('binding_index'))] }) === true;
    }
    return out;
  }

  /** RECONCILING leaf (crash between ATTEMPTED and the outcome, MIP-PROTO-12; jti without outcome, MIP-GIT-4). */
  reconcile(jti, lease, { crashAt } = {}) {
    const rec = this.#requireState(jti, ['ATTEMPTED']);
    return this.#mutate(this.#base(this.#from(rec, {}), 'RECONCILING', { outcome: 'UNCERTAIN' }), lease, crashAt);
  }

  /** Human resolution of RECONCILING with a separate mutation by the store writer (MIP-GIT-3): COMMITTED or REJECTED cas_conflict. */
  resolveReconciling(jti, { humanResolution, committed, outcome = 'TRANSITION_OBSERVED' }, lease) {
    if (!humanResolution) throw new StoreError('E_HUMAN_REQUIRED', 'RECONCILING can only be closed by human resolution (MIP-PROTO-13)');
    const rec = this.#requireState(jti, ['RECONCILING']);
    if (committed) return this.#mutate(this.#base(this.#from(rec, {}), 'COMMITTED', { outcome }), lease);
    return this.#mutate(this.#base(this.#from(rec, {}), 'REJECTED', { reason: 'cas_conflict', outcome: 'APPROVED_REQUEST' }), lease);
  }

  /**
   * Predecessor import (MIP-PROTO-43): the predecessor's records as unchanged leaves, in a single mutation, into the empty new
   * store (so the first root is the predecessor's root and is consistent with the predecessor's last anchored root).
   * audit-2 (H9): with them the predecessor's binding reservations (`bindings`, MIP-PROTO-13) and the first-use times of the
   * bindings (`idemFirst`, MIP-OBJ-26, MIP-WIRE-8 (c)), unchanged: an anchored ATTEMPTED binding keeps its holder, so a new jti for
   * it is store_conflict, and the first use stays the predecessor's.
   */
  importLeaves(records, lease, { bindings = {}, idemFirst = {} } = {}) {
    this.#gate(lease);
    this.check(lease);
    if (this.disk.records.length) throw new StoreError('E_IMPORT_NOT_EMPTY', 'predecessor import only into an empty store');
    if (!records.length) return;
    records.forEach((r, i) => {
      validateRecord(r);
      if (seqOf(r.get('id')) !== i + 1) throw new StoreError('E_SEQ', 'the predecessor leaves must be in sequence-number append order');
    });
    this.disk.records.push(...records);
    this.disk.bindings = { ...structuredClone(bindings), ...this.disk.bindings };
    this.disk.idemFirst = { ...structuredClone(idemFirst), ...this.disk.idemFirst };
    this.disk.nextSeq = records.length + 1;
    this.disk.inFlight = records.at(-1).get('id');
    this.finish(2);
  }

  /** RECONCILING leaf after any history (predecessor import, open jti of a predecessor with lost content, MIP-PROTO-43). */
  markReconciling({ jti, packageDigest, bindingIndex, timeErrorBound = 0 }, lease) {
    const rec = jtiRecord({ jti, type: 'RECONCILING', seq: this.disk.nextSeq, packageDigest, bindingIndex, writerEpoch: this.disk.epoch, attemptedAt: this.now(), timeErrorBound, outcome: 'UNCERTAIN' });
    this.disk.bindings[bindingKey(packageDigest, bindingIndex)] ??= { holder: jtiHex(jti), heldUntil: Infinity, targetKind: 'atomic', evidenceVerified: false, released: false };
    return this.#mutate(rec, lease);
  }

  /** Canary import: a single CANARY_IMPORT leaf with the list hash (MIP-PROTO-15). */
  importCanary(listHash, lease) {
    return this.#mutate(canaryRecord(this.disk.nextSeq, listHash), lease);
  }

  /** Owner release (MIP-OBJ-27 `release_binding`, after the issuer's check). */
  releaseBinding(packageDigest, bindingIndex, holderJti) {
    const b = this.disk.bindings[bindingKey(packageDigest, bindingIndex)];
    if (!b || b.holder !== jtiHex(holderJti)) throw new StoreError('E_RELEASE_MISMATCH', 'the binding is not held by this jti');
    b.released = true;
  }

  // ---- anchoring (MIP-PROTO-44) ----

  /** The submission: the triple of every mutation since the last anchor in order, the head with the fresh nonce, the consistency proof. */
  anchorSubmission(nonce) {
    this.check();
    const last = this.disk.lastAnchor;
    const data = this.disk.records.map(recordBytes);
    const t = this.tpm.read();
    const head = this.#pushHead({ counter: t.counter, chain: t.chain, prevChain: this.lastHead.prevChain, inFlight: null, nonce });
    return {
      storeId: this.storeId, counterId: this.disk.registered.counterId, chainId: this.disk.registered.chainId,
      previous: { ...last }, triples: this.disk.pendingTriples.map(({ head: h, ...x }) => ({ ...x, head: h })),
      head, size: data.length, root: mth(data), consistency: consistencyProof(last.size, data),
      records: this.disk.records.slice(last.size),
    };
  }

  markAnchored(time) {
    const h = this.lastHead;
    this.disk.lastAnchor = { size: this.disk.records.length, root: this.root, counter: h.counter, chain: h.chain, time };
    this.disk.pendingTriples = [];
  }

  /** Whether the root recomputed from the store is consistent with the last anchored root (on every head change, MIP-PROTO-19). */
  consistentWithAnchor() {
    const a = this.disk.lastAnchor;
    const data = this.disk.records.map(recordBytes);
    if (data.length < a.size) return false;
    return isConsistent(a.size, a.root, data.length, mth(data), consistencyProof(a.size, data));
  }
}

export function sameId(a, b) {
  return Array.isArray(a) && Array.isArray(b) && a[1] === b[1] && same(a[2], b[2]) && ((a[0] === null && b[0] === null) || (a[0] && b[0] && same(a[0], b[0])));
}

