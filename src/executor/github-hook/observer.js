// MIP 1.2as U-190: the observation of the merge queue transition on the hosted path. The consuming check activates the Permit,
// writes ATTEMPTED, posts its one `success` check run and reads the protected ref back once (the first poll). GitHub merges the group
// asynchronously, after every required check is satisfied (measured live 2026-11-19), so a single readback is not a CAS verdict:
// when the ref is not yet at the group head, the activation stays ATTEMPTED and this observer decides from three signals:
//   (i)   a `push` event on the protected ref whose `after` is the group head (or has it among its ancestors) → COMMITTED;
//   (ii)  a `merge_group` `destroyed` event: reason `merged` → the ref is read, at the group head → COMMITTED (otherwise the
//         observation goes on); any other reason (`dequeued`, `invalidated`, …) → REJECTED: the effect did not happen and the
//         activated Permit is single-use; the consume record's reason is `other` (its enum is closed, 2.1), GitHub's reason is in the
//         log and in the result;
//   (iii) a bounded poll of the ref (ETag / If-None-Match, a 304 costs nothing) every RIFTSEAL_GITHUB_OBSERVE_POLL_S seconds within
//         RIFTSEAL_GITHUB_OBSERVE_WINDOW_S from the ATTEMPTED record's attempted_at: at the group head (or past it) → COMMITTED; moved
//         elsewhere without the group head among its ancestors → REJECTED cas_conflict; the window over → RECONCILING (UNCERTAIN),
//         never REJECTED.
// COMMITTED only on an observed transition (U-182). The check run's conclusion is not patched after the activation (1.2at U-201 narrows
// U-190 to the conclusion: the summary is a display, patched after the decision).
// live-5: the receipt is a separate step after COMMITTED. A failed receipt write leaves the entry `receipt_pending` in the pending
// observations file; it is retried on every poll and after a restart from the same ingredients, every attempt in the log (steps
// transition.receipt_pending and transition.receipt_written); the window does not stop the attempts. After a restart the store's
// ATTEMPTED records are the truth: the file (observer-state.js) only carries the receipt ingredients; an ATTEMPTED record without a
// file entry is observed through the ref (its head is the merge commit whose PR head carries its jti), and its COMMITTED stays
// receipt_pending with the ingredients named as missing.
// receipt-ref-2 (D10, MIP 1.2at U-201, MIP-GIT-30): with a publisher (the runtime's `publishReceipt`), a written receipt's bundle.cbor
// is published on the receipt ref of the Permit repository; until that succeeds the entry stays `ref_pending` (the bundle bytes kept in
// the observations file), retried on every poll and after a restart with the same bytes, never a second receipt. The check run summary
// gets the receipt bundle's URL, or a fixed sentence while it is not published; the summary is patched again until it is final (the
// conclusion stays the decision, never patched).
// t6b-sidecar (MIP 1.2ax MIP-PROTO-51, MIP-GIT-31): with a sidecar publisher (the runtime's `publishSidecar`), a receipt written with
// an evidence sidecar (sidecar.cose) keeps its bytes in the entry beside the bundle; after the bundle is on the receipt ref the sidecar
// is published beside it (receipts/<jti>/sidecar.cose), and the summary names its URL, or a fixed sentence while it is not published.
// A sidecar that does not publish is one sidecar_unpublished alert for its jti; the receipt and the bundle's path do not stop for it:
// the bundle's URL is kept in the entry (ref_url), the sidecar is retried on the next polls with its own bounded attempts
// (sidecar_attempts), and when it stops the entry is closed with the bundle published.
import { createHash } from 'node:crypto';
import { decode } from '../../cbor.js';
import { OBSERVE_DEFAULTS } from '../../issuer/github/config.js';
import { OBSERVE_FILE, findHeadOf, lastRecords, readObservations, receiptAlerts, writeObservations } from './observer-state.js';
import { RECEIPT_REF } from './receipt-ref.js';
import { httpOf } from '../../issuer/github/rest.js';
import { isOid, oidBytes, OID_REASON } from '../../git-oid.js';
import { newTipError } from './receipt.js';
import { collectEvidence } from './evidence.js';

/** receipt-ref-2: the summary line while the receipt bundle is not on the receipt ref (fixed). */
export const RECEIPT_REF_MISSING = `Receipt bundle: not published on ${RECEIPT_REF} yet; the runtime retries the publication and its log names every attempt.`;
/** The summary line of a published receipt bundle. */
export const receiptRefLine = (url) => `Receipt bundle on ${RECEIPT_REF}: ${url}`;
/** t6b-sidecar: the summary line while the evidence sidecar is not on the receipt ref (fixed). */
export const SIDECAR_REF_MISSING = `Evidence sidecar: not published on ${RECEIPT_REF}; the runtime's log names every attempt, and the sidecar stays in the receipt directory.`;
/** t6b-sidecar: the summary line of a published evidence sidecar. */
export const sidecarRefLine = (url) => `Evidence sidecar on ${RECEIPT_REF}: ${url}`;

/**
 * schema-3 (1.2as U-198): the receipt `observed_via` of an observation source: the hosted check's readback is the first poll (U-190);
 * `merge_group.destroyed` decides only with reason `merged` and a moved ref (#destroyed, #decide), otherwise it is no observation.
 */
export const OBSERVED_VIA = Object.freeze({ readback: 'poll', poll: 'poll', push: 'push', 'merge_group.destroyed': 'merge_group_destroyed' });

export { OBSERVE_DEFAULTS, OBSERVE_FILE };
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');
const OBSERVING = 'observing';
const RECEIPT_PENDING = 'receipt_pending';
const REF_PENDING = 'ref_pending';
/** hosted-sweep-1: a written receipt whose own verifier verdict is not exit 0: not published, not retried, kept for inspection. */
const RECEIPT_INVALID = 'receipt_invalid';
/**
 * hygiene-2 (1): a receipt (or its bundle's publication) that is not retried any more: a determinate failure (a named refusal, an
 * `E_` code, or a `final` publication refusal: a 4xx that does not change on its own) at once, a transient one after
 * RECEIPT_MAX_ATTEMPTS. The entry stays in the file; a restart of the runtime tries it once more.
 */
const RECEIPT_STOPPED = 'receipt_stopped';
const REF_STOPPED = 'ref_stopped';
export const RECEIPT_MAX_ATTEMPTS = 8;
export const RECEIPT_RETRY_BASE_S = 30;
export const RECEIPT_RETRY_CAP_S = 3600;
/** The wait after the failed attempt `n`: none after the first (the next poll), then RECEIPT_RETRY_BASE_S doubling, capped. */
export const receiptRetryWait = (n) => (n <= 1 ? 0 : Math.min(RECEIPT_RETRY_BASE_S * 2 ** (n - 2), RECEIPT_RETRY_CAP_S));
/** A failure that does not change on its own: a named refusal (an E_ code) or a publication refusal marked final. */
export const determinateFailure = (err) => err?.final === true || (typeof err?.code === 'string' && /^E_[A-Z0-9_]+$/.test(err.code));

const NO_INGREDIENTS = 'the receipt was not written: its ingredients are missing (no entry in the observations file)';

/**
 * audit-2 (H6), audit-3 F1 (H6b): why a push payload is not of the work repository (null: it is): its full name and its id must be
 * the scope's. A scope without an id matches no push (no check by the name alone; the hosted service reads the id at its start).
 */
export function notWorkRepo(scope, payload) {
  const repo = payload?.repository;
  const work = `${scope.owner}/${scope.repo}`;
  const name = typeof repo?.full_name === 'string' ? repo.full_name : 'an unnamed repository';
  if (!Number.isSafeInteger(scope.repositoryId)) return `a push of ${name} ${payload?.ref}: the scope names no repository id for ${work}, so no push is the work repository's`;
  const sameName = typeof repo?.full_name === 'string' && repo.full_name.toLowerCase() === work.toLowerCase();
  if (sameName && repo?.id === scope.repositoryId) return null;
  return `a push of ${name} ${payload?.ref} is not the work repository ${work} (${scope.repositoryId})`;
}

export class TransitionObserver {
  /**
   * @param o { app (the check App client), scope { owner, repo, ref }, cp (ConsumptionPoint), writeReceipt (async o), now () => s,
   *   pollS, windowS, file (the persisted pending observations, or null), enforceFor (entry) => bool, log (free text), step (id),
   *   publishReceipt (receipt-ref-2: async { jti, bytes } → { url, commit }, the receipt ref publication; null: none),
   *   receiptJtis (hosted-sweep-1: () → { jtis: the Set of the jtis (hex) the receipt directory holds a receipt of, unreadable: the
   *   receipt directories whose jti cannot be read }; null: no receipt directory is known to this observer),
   *   evidence (t6a-collect: { report ({ degraded, answered }) } to collect the evidence beside each receipt, evidence.js; null:
   *   none is collected and writeReceipt gets none; t6b-sidecar: sidecarUnpublished ({ jti, cause, message }), the alert),
   *   publishSidecar (t6b-sidecar: async { jti, bytes } → { url, commit, differs }, the sidecar beside the bundle; null: none),
   *   alert (kind, detail) (fix-082: one merge_receipt_failed alert per record whose receipt is not written),
   *   faults { at (point) }: only for fault injection in tests (a crash between the steps of a transition) }
   */
  constructor({ app, scope, cp, writeReceipt, now, pollS = OBSERVE_DEFAULTS.pollS, windowS = OBSERVE_DEFAULTS.windowS, file = null, enforceFor = () => false, log = () => {}, step = () => {}, publishReceipt = null, publishSidecar = null, receiptJtis = null, evidence = null, faults = null, alert = null }) {
    Object.assign(this, { app, scope, cp, writeReceipt, now, pollS, windowS, file, enforceFor, log, step, publishReceipt, publishSidecar, receiptJtis, evidence, faults, alert });
    this.pending = new Map(); // jti hex → entry
    this.results = new Map(); // jti hex → the result (COMMITTED is replaced once its receipt is written)
    this.headResults = new Map(); // group head → the result
    this.waiters = new Map(); // jti hex → [resolve]
    this.etag = null; this.lastSha = null; this.timer = null; this.busy = Promise.resolve();
    // events that arrive while the activation is still in its webhook handler (before add): kept for catchUp
    this.lastPushAfter = null; this.early = new Map(); // group head → GitHub's destroy reason
    this.unsaved = false; // fix-083: the observations file is not what the memory holds (its last write failed)
    this.alerts = receiptAlerts(file, (t) => this.log(t)); // fix-083: the marks of the merge_receipt_failed alerts, in a file of their own
    this.headCache = new Map(); // commit sha → { jti, parent } (the head search of entries without a file entry)
  }

  #refPath() { return `/repos/${this.scope.owner}/${this.scope.repo}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`; }
  /**
   * fix-083 (review-083): a write of the observations that fails stops no transition and no receipt: the store's record is the truth,
   * the file only carries the ingredients (load goes on from every phase it may be left in), and the next poll writes it again.
   */
  #save() {
    try { writeObservations(this.file, [...this.pending.values()]); this.unsaved = false; } catch (err) {
      this.unsaved = true;
      this.log(`transition observation: ${this.file} was not written (${err.message}); written again at the next poll`);
    }
  }

  #put(e) { this.pending.set(e.jti, e); this.#save(); return e; }
  /** hosted-sweep-1 (2): the entry as it is now (a caller's copy may be stale), and the store's own state of its jti. */
  #current(jti) { return this.pending.get(jti) ?? null; }
  #storeState(jti) { return this.cp.store.lastStateOf(raw(jti)); }

  /**
   * After a restart: the store's records are the truth (hosted-sweep-1 (1)). An ATTEMPTED record is observed again (window from
   * attempted_at), with the receipt ingredients from the file when it has the entry, whatever its phase (an entry already
   * receipt_pending over an ATTEMPTED record is a crash between the phase write and the store commit: the transition is observed
   * again). A COMMITTED record goes on at its receipt: with its entry in any phase (observing is a crash after the store's commit,
   * before the phase write, on the hosted check's readback path), and without an entry when the receipt directory holds no receipt
   * of its jti (receiptJtis); its ingredients are then missing and named. hosted-sweep-1 (14): when a receipt directory cannot be read
   * (its jti unknown, it may be this jti's receipt), a COMMITTED record without an entry and outside the readable jtis is not resumed
   * (no second receipt beside one that may exist) and is named with the unreadable directories; without a receipt directory known to
   * the observer the records are counted and named in one line. issuer-sweep-1 (8): one outcome is silent on purpose: a COMMITTED
   * record without an entry whose jti the receipt directory holds a receipt of has its receipt, so it is left alone (not resumed,
   * no log line, no receipt written). Every other branch says what it did. A receipt_invalid entry stays as it is.
   * @returns { resumed, receipts, missing (ATTEMPTED without ingredients), file: 'ok' | 'missing' | 'unreadable' }
   */
  load() {
    const f = readObservations(this.file);
    if (f.state === 'unreadable') this.log(`transition observation: ${this.file} is unreadable (${f.error}); the pending observations come from the store's ATTEMPTED records, without the receipt ingredients`);
    for (const jti of f.dropped ?? []) this.log(`transition observation: ${newTipError('').code}: the entry of ${jti} in ${this.file} is not taken: its head is not a 20-byte OID (${OID_REASON}); the record is observed through the ref, without the file's receipt ingredients`);
    const records = lastRecords(this.cp.store);
    const byJti = new Map(f.list.map((e) => [e.jti, e]));
    const withReceipt = this.receiptJtis ? this.receiptJtis() : null;
    let receipts = 0; let missing = 0; const unknown = [];
    for (const [jti, rec] of records) {
      const e = byJti.get(jti);
      if (rec.get('state') === 'ATTEMPTED') {
        this.pending.set(jti, e ? { ...e, phase: OBSERVING, started_at: rec.get('attempted_at') } : headless(jti, rec));
        if (!e) missing += 1;
      } else if (rec.get('state') === 'COMMITTED' && e) {
        if (e.phase === OBSERVING) {
          // a crash after the store's commit, before the phase write (an entry of the readback path names its source, `readback`; one
          // without it is observed through the ref by the next poll before its receipt, so that the receipt names a real observation)
          this.log(`transition: ${jti} is COMMITTED in the store while its entry was still observing (a crash before the phase write): its receipt follows${e.observed_by ? '' : ' once the next poll has read the ref'}`);
          this.pending.set(jti, { ...e, phase: RECEIPT_PENDING, receipt_attempts: e.receipt_attempts ?? 0 });
        } else this.pending.set(jti, e);
        if (e.phase !== RECEIPT_INVALID) receipts += 1;
      } else if (rec.get('state') === 'COMMITTED' && !withReceipt) {
        unknown.push(jti);
      } else if (rec.get('state') === 'COMMITTED' && !withReceipt.jtis.has(jti)) {
        if (withReceipt.unreadable.length) {
          this.log(`transition: ${jti} is COMMITTED in the store with no entry in ${this.file ?? 'the observations file'} and no readable receipt; not resumed, because the receipt directory ${withReceipt.unreadable.length === 1 ? 'entry' : 'entries'} ${withReceipt.unreadable.join(', ')} cannot be read and may hold its receipt (no second receipt): repair or move ${withReceipt.unreadable.length === 1 ? 'it' : 'them'}, a decision of the operator`);
        } else {
          this.log(`transition: ${jti} is COMMITTED in the store with no receipt in the receipt directory and no entry in ${this.file ?? 'the observations file'}: resumed receipt_pending; its receipt ingredients are missing, the receipt is not written`);
          this.pending.set(jti, { ...headless(jti, rec), phase: RECEIPT_PENDING });
          receipts += 1;
        }
      }
    }
    if (unknown.length) this.log(`transition: ${unknown.length} COMMITTED record(s) without an entry in ${this.file ?? 'the observations file'} (${unknown.join(', ')}): no receipt directory is known to this observer, so they are not resumed`);
    // fix-082: no attempt is made for a record without its ingredients, so its one alert goes out here
    this.#save();
    for (const e of [...this.pending.values()]) if (e.phase === RECEIPT_PENDING && !e.permit) this.#receiptAlert(e, NO_INGREDIENTS);
    const resumed = [...this.pending.values()].filter((e) => e.phase === OBSERVING).length;
    if (resumed) this.log(`transition observation: ${resumed} pending activation(s) resumed with the rest of the ${this.windowS} s window`);
    if (missing) this.log(`transition observation: ${missing} ATTEMPTED record(s) without an entry in ${this.file ?? 'the observations file'} (${f.state}): observed through the ref; a COMMITTED stays receipt_pending, the receipt ingredients are missing`);
    for (const e of this.pending.values()) if (e.phase === RECEIPT_PENDING) this.log(`transition: the receipt of ${e.jti} (${e.head}) is still missing after ${e.receipt_attempts ?? 0} attempt(s); ${e.permit ? 'retried' : 'its ingredients are missing'}`);
    for (const e of this.pending.values()) if (e.phase === REF_PENDING) this.log(e.ref_url ? `transition: the evidence sidecar of ${e.jti} is not on ${RECEIPT_REF} yet after ${e.sidecar_attempts ?? 0} attempt(s), its bundle is (${e.ref_url}); retried with the same bytes` : `transition: the receipt bundle of ${e.jti} is not on ${RECEIPT_REF} yet after ${e.ref_attempts ?? 0} attempt(s); retried with the same bytes`);
    for (const e of this.pending.values()) if (e.phase === RECEIPT_INVALID) this.log(`transition: the receipt of ${e.jti} stays receipt_invalid (verifier exit ${e.verifier_exit}): not published; it is in the receipt directory for inspection`);
    // hygiene-2 (1): a stopped entry is tried once more after a restart (the operator may have repaired what stopped it)
    for (const e of [...this.pending.values()]) {
      if (e.phase === RECEIPT_STOPPED) {
        this.log(`transition: the receipt of ${e.jti} (${e.head}) stopped as receipt_stopped after ${e.receipt_attempts ?? 0} attempt(s) (${e.receipt_error}); the restart tries it once more`);
        this.#put({ ...e, phase: RECEIPT_PENDING, retry_at: undefined, resumed_once: true });
      } else if (e.phase === REF_STOPPED) {
        this.log(`transition: the receipt bundle of ${e.jti} stopped as ref_stopped after ${e.ref_attempts ?? 0} attempt(s) (${e.ref_error}); the restart tries it once more`);
        this.#put({ ...e, phase: REF_PENDING, retry_at: undefined, resumed_once: true });
      } else if (e.retry_at !== undefined) this.#put({ ...e, retry_at: undefined }); // a restart retries without the wait
    }
    return { resumed, receipts, missing, file: f.state };
  }

  /** A deferred activation: the group head and what the receipt needs. */
  add({ jti, head, base, permitBytes, prCount, inventory, writers = null, writerKeys = [], sizeUnknown = null, checkRunId, startedAt, observedBy = undefined, evidence = undefined }) {
    // audit-7-f1 (U-217): the group head is the receipt's new tip, a 20-byte OID; another form writes no observation (the receipt's code)
    if (!isOid(head)) throw newTipError(`the merge group head of ${jti}: ${OID_REASON}`);
    // agent-auth-2a: `writers`, the writer count outside the executor at consumption (the receipt's INVENTORY_CLEAN needs 0), and
    // their keys for the check run summary. hosted-sweep-1 (1): the hosted check's readback path adds the entry before the
    // consumption point's COMMITTED (`observedBy` 'readback'), so that a crash after that commit finds it on the next load
    // t6a-collect: `evidence`, the consumption's part of the evidence (evidence.js evidenceSeed); the receipt's write completes it
    const e = { jti, head, base, permit: hex(permitBytes), pr_count: prCount, inventory, writers, writer_keys: writerKeys, ...(sizeUnknown ? { size_unknown: sizeUnknown } : {}), check_run_id: checkRunId, started_at: startedAt, ...(observedBy ? { observed_by: observedBy } : {}), ...(evidence ? { evidence } : {}), phase: OBSERVING };
    // fix-083: the one write that must succeed: without its ingredients on the disk no receipt could follow a stop
    this.pending.set(jti, e);
    writeObservations(this.file, [...this.pending.values()]);
    return e;
  }

  /**
   * t6a-collect: the evidence at this receipt write (every attempt collects again), kept in the entry before the write; the
   * degraded causes go to the runtime's report (one evidence_degraded alert per cause) and to the log. Never throws.
   */
  async #evidence(e) {
    let c;
    try { c = await collectEvidence({ app: this.app, scope: this.scope, entry: e }); } catch (err) {
      this.log(`evidence: not collected for ${e.jti} (${err.message}); the receipt is written without it`);
      return { entry: e, evidence: undefined };
    }
    try { this.evidence.report?.(c); } catch (err) { this.log(`evidence: the report of ${e.jti} failed (${err.message})`); }
    if (c.degraded.length) this.log(`evidence: ${e.jti}: ${c.degraded.map((d) => d.message).join('; ')}`);
    return { entry: this.#put({ ...e, evidence: c.evidence }), evidence: c.evidence };
  }

  /** The hosted check's readback saw the group head and the consumption point wrote COMMITTED: only the receipt follows. */
  committed(o) {
    return this.#serial(() => {
      let e;
      try { e = this.add(o); } catch (err) {
        // fix-083: the store is COMMITTED already, so the receipt follows from the memory; the next poll writes the file again
        e = this.pending.get(o.jti);
        if (!e) throw err;
        this.unsaved = true;
        this.log(`transition observation: ${this.file} was not written (${err.message}); written again at the next poll`);
      }
      return this.#commit(e, 'readback', { storeDone: true });
    });
  }

  /** The result of an activation (resolves at its first decision). */
  settled(jti) {
    if (this.results.has(jti)) return Promise.resolve(this.results.get(jti));
    return new Promise((resolve) => this.waiters.set(jti, [...(this.waiters.get(jti) ?? []), resolve]));
  }

  /** The result of the activation for the group head `head`, or null while pending (or unknown). */
  resultOfHead(head) { return this.headResults.get(head) ?? null; }

  /** The pending entry whose group head is `head`. */
  byHead(head) { return [...this.pending.values()].find((e) => e.head === head) ?? null; }

  #record(e, result, { done }) {
    if (done) { this.pending.delete(e.jti); this.#save(); }
    this.results.set(e.jti, result);
    if (e.head) this.headResults.set(e.head, result);
    for (const w of this.waiters.get(e.jti) ?? []) w(result);
    this.waiters.delete(e.jti);
    return result;
  }

  /**
   * Serializes the decisions (an event and a poll may race for the same entry): one transition at a time (hosted-sweep-1 (2): one
   * writer), and each transition reads the entry's current state and the store's, not the caller's copy.
   */
  #serial(fn) {
    const p = this.busy.then(fn, fn);
    this.busy = p.catch(() => {});
    return p;
  }

  async #commit(given, source, { storeDone = false } = {}) {
    const e = this.#current(given.jti);
    if (!e || e.phase !== OBSERVING) return this.results.get(given.jti) ?? null;
    if (!storeDone && this.#storeState(e.jti) !== 'ATTEMPTED') return this.results.get(e.jti) ?? null;
    const observedAt = this.now();
    // hosted-sweep-1 (1): the phase first, then the store: a crash between the two leaves the entry receipt_pending over an ATTEMPTED
    // record, which the next load observes again with its ingredients; a crash after the store's commit leaves it receipt_pending
    // over COMMITTED, which the next load goes on at the receipt. A store commit that fails puts the entry back as it was
    const c = this.#put({ ...e, phase: RECEIPT_PENDING, observed_by: source, observed_at: observedAt, committed_at: this.now(), receipt_attempts: 0 });
    this.faults?.at?.('observer:after-phase');
    if (!storeDone) {
      try { this.cp.store.commit(raw(e.jti), { outcome: 'TRANSITION_OBSERVED' }, this.cp.lease()); } catch (err) { this.#put(e); throw err; }
    }
    this.faults?.at?.('observer:after-commit');
    this.step('transition.committed');
    this.log(`transition observed (${source}): ${c.head} on ${this.scope.ref}, COMMITTED`);
    this.#record(c, this.#committedResult(c, { receiptPending: true }), { done: false });
    const r = await this.#receipt(c);
    await this.#display(this.pending.get(c.jti) ?? c, r);
    return r;
  }

  /**
   * live-6: once per activation, after the decision, the summary of the hosted check's own merge group check run shows the record
   * state, the receipt sha256 when there is one, and the offline verification; the conclusion is not touched. The summary is a
   * display only: any App with checks: write can PATCH it, the receipt is the evidence.
   * receipt-ref-2b: the summary is patched at the decision and again on every later step of a still pending entry (the receipt, its
   * bundle on the receipt ref) whose text differs from the last one patched (`summary_text` of the entry); an entry that reaches its end
   * is closed (deleted) with that last PATCH, so nothing patches it afterwards. (receipt-ref-2's `summary_patched` flag is removed: it
   * was never set, since the entry was already closed when the final PATCH ran.) An entry written before receipt-ref-2b has no
   * `summary_text`: the next poll patches it once (the text differs from none) and writes the field (sweep-1).
   */
  async #display(e, r) {
    if (!e.check_run_id) return;
    const state = r?.state ?? 'unknown';
    const lines = [`Record: ${state}${r?.outcome ? ` (${r.outcome})` : ''}${r?.observedBy ? `, transition observed by ${r.observedBy}` : ''}${r?.reason ? `, reason ${r.reason}` : ''}.`];
    if (r?.detail) lines.push(String(r.detail));
    // agent-auth-2a (MIP-GIT-23): the writers outside the executor at consumption stay in the summary after the patch
    if (e.writers > 0) lines.push(`${e.writers} writer(s) outside the executor at consumption (${(e.writer_keys ?? []).join(', ')}): the receipt carries no INVENTORY_CLEAN (MIP-GIT-23).`);
    // mip-window-1 (U-206): the truncated compare behind a null merge_group_size stays in the summary after the patch
    if (typeof e.size_unknown === 'string') lines.push(`${e.size_unknown[0].toUpperCase()}${e.size_unknown.slice(1)}.`);
    if (state === 'COMMITTED' && r.receiptInvalid) {
      lines.push(`Receipt sha256 ${r.receiptDigest}: its own verifier gives exit ${r.receipt?.verifier?.exitCode}; it is not published and stays in the runtime's receipt directory for inspection.`);
    } else if (state === 'COMMITTED') {
      lines.push(r.receiptDigest
        ? `Receipt sha256 ${r.receiptDigest}. Verify it offline: riftseal-verify --pin <your pin.json> --bundle <the bundle of this receipt and the issuer snapshots> (riftseal-selftest assembles it from the runtime's receipt directory).`
        : r.receiptStopped ? `Receipt: not written (receipt_stopped): ${r.receiptError}; the runtime does not retry it, a restart of the runtime tries it once more.`
          : 'Receipt: not written yet (receipt_pending); the runtime retries it and its log names every attempt.');
      if (this.publishReceipt) lines.push(r.receiptRef?.url ? receiptRefLine(r.receiptRef.url) : RECEIPT_REF_MISSING);
      // t6b-sidecar: only for a receipt written with a sidecar, and a sidecar publisher
      if (this.publishReceipt && r.sidecarRef !== undefined) lines.push(r.sidecarRef?.url ? sidecarRefLine(r.sidecarRef.url) : SIDECAR_REF_MISSING);
    } else lines.push('No receipt.');
    lines.push('The receipt is the evidence; this summary is a display only, since any App with checks: write can change it.');
    const summary = lines.join('\n');
    const title = displayTitle(r, Boolean(this.publishReceipt));
    const open = this.pending.get(e.jti);
    if (open && open.summary_text === summary && (open.summary_title ?? title) === title) return; // unchanged: no PATCH
    const p = await this.app.call('PATCH', `/repos/${this.scope.owner}/${this.scope.repo}/check-runs/${e.check_run_id}`, { body: { output: { title, summary } } });
    if (p.status !== 200) this.log(`transition: the check run ${e.check_run_id} summary was not updated (${httpOf(p)}); the receipt and the store are unaffected`);
    else if (this.pending.has(e.jti)) this.#put({ ...this.pending.get(e.jti), summary_text: summary, summary_title: title });
  }

  #committedResult(e, extra) {
    return {
      ok: true, state: 'COMMITTED', outcome: 'TRANSITION_OBSERVED', prCount: e.pr_count, inventory: e.inventory, checkRunId: e.check_run_id,
      observedBy: e.observed_by, observation: { observed_by: e.observed_by, observed_at: e.observed_at, committed_at: e.committed_at }, ...extra,
    };
  }

  /**
   * fix-082, fix-083 (MIP-GIT-3): the one alert of a COMMITTED record whose receipt is not written. Its mark is in a file of its own, so
   * it does not depend on the observations file; the alert goes out after the durable write of the mark (now, or at a later poll). An
   * entry that 0.8.3 marked (receipt_alerted) has had its alert.
   */
  #receiptAlert(e, message) {
    if (e.receipt_alerted || this.alerts.get(e.jti) || this.#storeState(e.jti) !== 'COMMITTED') return;
    this.alerts.put({ jti: e.jti, head: e.head, message, alerted_at: this.now() });
    this.alerts.whenWritten(e.jti, () => this.alert?.('merge_receipt_failed', { jti: e.jti, head: e.head, message }));
  }

  /** One receipt attempt of a COMMITTED entry; a failure keeps it receipt_pending (retried on the next poll and after a restart). */
  async #receipt(e) {
    // hosted-sweep-1 (1): a receipt only for a COMMITTED store record (an entry receipt_pending over ATTEMPTED is a crash between the
    // phase write and the store commit: observed again)
    const state = this.#storeState(e.jti);
    if (state !== 'COMMITTED') {
      if (state === 'ATTEMPTED') this.#put({ ...e, phase: OBSERVING });
      this.log(`transition: no receipt for ${e.jti}: the store record is ${state ?? 'missing'}, not COMMITTED`);
      return this.results.get(e.jti) ?? null;
    }
    if (!e.permit) {
      this.step('transition.receipt_pending');
      this.log(`transition: ${e.jti} (${e.head}) COMMITTED; the receipt ingredients are missing (no entry in the observations file), the receipt is not written`);
      this.#receiptAlert(e, NO_INGREDIENTS);
      return this.results.get(e.jti);
    }
    const attempt = (e.receipt_attempts ?? 0) + 1;
    const enforce = this.enforceFor(e);
    // t6a-collect: the evidence beside the receipt (not in it); the entry from here on carries it
    let evidence; let written = false;
    if (this.evidence) ({ entry: e, evidence } = await this.#evidence(e));
    try {
      const permit = { bytes: raw(e.permit), payload: decode(decode(raw(e.permit))[2]) };
      const tip = oidBytes(e.head);
      if (!tip) throw newTipError(`the observed head of ${e.jti}: ${OID_REASON}`);
      const receipt = await this.writeReceipt({ permit, outcome: 'TRANSITION_OBSERVED', newTipOid: tip, observedVia: OBSERVED_VIA[e.observed_by] ?? null, enforcement: enforce ? 'required_check_post' : 'observe', prCount: e.pr_count, inventory: e.inventory, writers: e.writers ?? null, observation: { jti: e.jti, observed_by: e.observed_by, observed_at: e.observed_at, committed_at: e.committed_at }, ...(evidence ? { evidence } : {}) });
      written = true;
      // t6a-collect: the evidence as written beside the receipt (with the trusted reading's observed_at_ms and time_error_bound)
      if (receipt.evidence) e = { ...e, evidence: receipt.evidence };
      const receiptDigest = createHash('sha256').update(receipt.bytes).digest('hex');
      // hosted-sweep-1 (5): a receipt its own verifier does not accept (exit 0) is not published and not retried; it stays where the
      // writer put it, for inspection, and the entry stops as receipt_invalid
      const exitCode = receipt.verifier?.exitCode;
      if (exitCode !== 0) {
        const v = receipt.verifier ?? {};
        const why = [`verifier exit ${exitCode ?? 'unknown'}`, v.output?.receipt_verdict, v.reason ? `${v.reason.code}: ${v.reason.message}` : null].filter(Boolean).join(', ');
        this.#put({ ...e, phase: RECEIPT_INVALID, receipt_attempts: attempt, receipt_digest: receiptDigest, verifier_exit: exitCode ?? null, verifier_reason: v.reason ? `${v.reason.code}: ${v.reason.message}` : null });
        this.step('transition.receipt_invalid');
        this.log(`transition: the receipt of ${e.jti} (${e.head}) written (attempt ${attempt}), sha256 ${receiptDigest}, is not published: ${why}; it stays in the receipt directory for inspection`);
        return this.#record(e, this.#committedResult(e, { receipt, enforce, receiptDigest, receiptPending: false, receiptInvalid: true }), { done: false });
      }
      this.step('transition.receipt_written');
      this.log(`transition: the receipt of ${e.jti} (${e.head}) written (attempt ${attempt}), sha256 ${receiptDigest}`);
      const side = this.publishSidecar && receipt.sidecar instanceof Uint8Array ? receipt.sidecar : null;
      const result = this.#committedResult(e, { receipt, enforce, receiptDigest, receiptPending: false, ...(side && this.publishReceipt ? { sidecarRef: null } : {}) });
      if (!this.publishReceipt || !receipt.bundleBytes) return this.#record(e, result, { done: true });
      // receipt-ref-2: the bundle is kept with the entry, so that a retry publishes these bytes and writes no second receipt
      // hygiene-2 (1): the one attempt after a restart was the receipt's; the publication starts with its own bounded attempts
      const p = this.#put({ ...e, phase: REF_PENDING, receipt_attempts: attempt, receipt_digest: receiptDigest, bundle: hex(receipt.bundleBytes), ...(side ? { sidecar: hex(side), sidecar_attempts: 0 } : {}), ref_attempts: 0, retry_at: undefined, resumed_once: undefined });
      this.#record(p, result, { done: false });
      return this.#publishRef(p);
    } catch (err) {
      // hygiene-2 (1): a determinate failure stops at once; a transient one waits longer each time and stops after the maximum (and an
      // entry resumed once after a restart stops at its next failure)
      const named = determinateFailure(err);
      const failed = `${written ? 'the receipt is written, what follows it is not' : 'the receipt was not written'}: ${err.message}`;
      if (named || attempt >= RECEIPT_MAX_ATTEMPTS || e.resumed_once) {
        const why = named ? 'a named refusal does not change on its own' : e.resumed_once ? 'the one attempt after the restart' : `${RECEIPT_MAX_ATTEMPTS} attempts`;
        this.#receiptAlert(this.#put({ ...e, phase: RECEIPT_STOPPED, receipt_attempts: attempt, receipt_error: err.message, retry_at: undefined, resumed_once: undefined }), failed);
        this.step('transition.receipt_stopped');
        this.log(`transition: the receipt of ${e.jti} (${e.head}) not written (attempt ${attempt}): ${err.message}; stopped as receipt_stopped (${why}); COMMITTED stands, a restart of the runtime tries it once more`);
        return this.#record(e, this.#committedResult(e, { receipt: null, enforce, receiptPending: true, receiptStopped: true, receiptError: err.message }), { done: false });
      }
      const wait = receiptRetryWait(attempt);
      this.#receiptAlert(this.#put({ ...e, receipt_attempts: attempt, receipt_error: err.message, retry_at: wait ? this.now() + wait : undefined }), failed);
      this.step('transition.receipt_pending');
      this.log(`transition: the receipt of ${e.jti} (${e.head}) not written (attempt ${attempt}): ${err.message}; COMMITTED stands, retried ${wait ? `in ${wait} s (attempt ${attempt + 1} of ${RECEIPT_MAX_ATTEMPTS})` : 'on the next poll'}`);
      return this.#record(e, this.#committedResult(e, { receipt: null, enforce, receiptPending: true, receiptError: err.message }), { done: false });
    }
  }

  /** receipt-ref-2: one publication attempt of a written receipt's bundle on the receipt ref (the same bytes on every attempt). */
  async #publishRef(e) {
    const attempt = (e.ref_attempts ?? 0) + 1;
    const withSidecar = Boolean(e.sidecar && this.publishSidecar);
    const before = this.results.get(e.jti) ?? this.#committedResult(e, { receiptDigest: e.receipt_digest, receiptPending: false, ...(withSidecar ? { sidecarRef: null } : {}) });
    // t6b-sidecar: a bundle already published (its sidecar still pending) is not published again
    if (e.ref_url) return this.#publishSidecarOf(e, { ...before, receiptRef: { url: e.ref_url, commit: e.ref_commit } });
    try {
      const ref = await this.publishReceipt({ jti: e.jti, bytes: raw(e.bundle) });
      this.step('transition.receipt_published');
      this.log(`transition: the receipt bundle of ${e.jti} on ${RECEIPT_REF} (attempt ${attempt}): ${ref.url}`);
      const published = { ...before, receiptRef: { url: ref.url, commit: ref.commit } };
      if (withSidecar) return this.#publishSidecarOf(this.#put({ ...e, ref_attempts: attempt, ref_url: ref.url, ref_commit: ref.commit, retry_at: undefined }), published);
      return this.#record(e, published, { done: true });
    } catch (err) {
      // hygiene-2 (1): as for the receipt: a final refusal stops at once, a transient failure waits longer each time, bounded
      const named = determinateFailure(err);
      if (named || attempt >= RECEIPT_MAX_ATTEMPTS || e.resumed_once) {
        const why = named ? 'a refusal that does not change on its own' : e.resumed_once ? 'the one attempt after the restart' : `${RECEIPT_MAX_ATTEMPTS} attempts`;
        this.#put({ ...e, phase: REF_STOPPED, ref_attempts: attempt, ref_error: err.message, retry_at: undefined, resumed_once: undefined });
        this.step('transition.receipt_ref_stopped');
        this.log(`transition: the receipt bundle of ${e.jti} not published on ${RECEIPT_REF} (attempt ${attempt}): ${err.message}; stopped as ref_stopped (${why}); the receipt stands, a restart of the runtime tries it once more`);
        return this.#record(e, { ...before, receiptRef: null, receiptRefError: err.message, receiptRefStopped: true }, { done: false });
      }
      const wait = receiptRetryWait(attempt);
      this.#put({ ...e, ref_attempts: attempt, ref_error: err.message, retry_at: wait ? this.now() + wait : undefined });
      this.step('transition.receipt_ref_pending');
      this.log(`transition: the receipt bundle of ${e.jti} not published on ${RECEIPT_REF} (attempt ${attempt}): ${err.message}; the receipt stands, retried with the same bytes ${wait ? `in ${wait} s (attempt ${attempt + 1} of ${RECEIPT_MAX_ATTEMPTS})` : 'on the next poll'}`);
      return this.#record(e, { ...before, receiptRef: null, receiptRefError: err.message }, { done: false });
    }
  }

  /**
   * t6b-sidecar (MIP-PROTO-51): one publication attempt of the evidence sidecar, after its bundle is on the receipt ref. Published (or
   * one already there for the jti: the published one stands) → the entry is closed. A failure is one sidecar_unpublished alert for the
   * jti (the first one), the bundle stays published; a transient failure is retried with the same bytes on a later poll, a refusal that
   * does not change on its own, the maximum of attempts or the one attempt after a restart closes the entry without it.
   */
  async #publishSidecarOf(e, published) {
    const attempt = (e.sidecar_attempts ?? 0) + 1;
    try {
      const s = await this.publishSidecar({ jti: e.jti, bytes: raw(e.sidecar) });
      this.log(s.differs
        ? `transition: the evidence sidecar of ${e.jti}: ${RECEIPT_REF} already carries another sidecar for this jti, which stands (no commit): ${s.url}`
        : `transition: the evidence sidecar of ${e.jti} on ${RECEIPT_REF} (attempt ${attempt}): ${s.url}`);
      return this.#record(e, { ...published, sidecarRef: { url: s.url, commit: s.commit } }, { done: true });
    } catch (err) {
      if (!e.sidecar_alerted) {
        try { this.evidence?.sidecarUnpublished?.({ jti: e.jti, cause: Number.isInteger(err.httpStatus ?? err.status) ? `HTTP ${err.httpStatus ?? err.status}` : 'no answer', message: err.message }); } catch (x) { this.log(`evidence: the sidecar alert of ${e.jti} failed (${x.message})`); }
      }
      const stop = determinateFailure(err) || attempt >= RECEIPT_MAX_ATTEMPTS || e.resumed_once;
      if (stop) {
        this.log(`transition: the evidence sidecar of ${e.jti} not published on ${RECEIPT_REF} (attempt ${attempt}): ${err.message}; not retried, the bundle stands published and the sidecar stays in the receipt directory`);
        return this.#record(e, { ...published, sidecarRef: null, sidecarRefError: err.message }, { done: true });
      }
      const wait = receiptRetryWait(attempt);
      this.#put({ ...e, sidecar_attempts: attempt, sidecar_error: err.message, sidecar_alerted: true, retry_at: wait ? this.now() + wait : undefined });
      this.log(`transition: the evidence sidecar of ${e.jti} not published on ${RECEIPT_REF} (attempt ${attempt}): ${err.message}; the bundle stands published, retried with the same bytes ${wait ? `in ${wait} s` : 'on the next poll'}`);
      return this.#record(e, { ...published, sidecarRef: null, sidecarRefError: err.message }, { done: false });
    }
  }

  async #reject(given, reason, detail) {
    const e = this.#current(given.jti);
    if (!e || e.phase !== OBSERVING || this.#storeState(e.jti) !== 'ATTEMPTED') return this.results.get(given.jti) ?? null;
    this.cp.store.reject(raw(e.jti), { reason, outcome: 'APPROVED_REQUEST' }, this.cp.lease());
    this.step(`transition.rejected.${reason}`);
    this.log(`transition: ${e.head ?? e.jti} REJECTED ${reason}: ${detail}`);
    const r = this.#record(e, { ok: false, state: 'REJECTED', reason, detail, prCount: e.pr_count, inventory: e.inventory }, { done: true });
    await this.#display(e, r);
    return r;
  }

  async #reconcile(given) {
    const e = this.#current(given.jti);
    if (!e || e.phase !== OBSERVING || this.#storeState(e.jti) !== 'ATTEMPTED') return this.results.get(given.jti) ?? null;
    this.cp.store.reconcile(raw(e.jti), this.cp.lease());
    const detail = `no transition to ${e.head ?? `the merge commit of ${e.jti}`} observed within the ${this.windowS} s observation window (from attempted_at ${e.started_at})`;
    this.step('transition.reconciling');
    this.log(`transition: RECONCILING (UNCERTAIN): ${detail}`);
    const r = this.#record(e, { ok: false, state: 'RECONCILING', outcome: 'UNCERTAIN', detail, prCount: e.pr_count, inventory: e.inventory }, { done: true });
    await this.#display(e, r);
    return r;
  }

  /** The ref is at `sha`: the group head (or past it) → COMMITTED; diverged from it → REJECTED cas_conflict; behind it → pending. */
  async #decide(given, sha, source) {
    const e = this.#current(given.jti);
    if (!e || e.phase !== OBSERVING) return null;
    if (!e.head) {
      // after a restart without the file entry: the head is the merge commit whose PR head carries the jti
      const head = await findHeadOf(this.app, this.scope, sha, e.jti, this.headCache);
      return head ? this.#commit(this.#put({ ...e, head }), source) : null;
    }
    if (sha === e.head) return this.#commit(e, source);
    if (sha === e.base) return null; // the ref is still at the group base
    const c = await this.app.call('GET', `/repos/${this.scope.owner}/${this.scope.repo}/compare/${e.head}...${sha}`, { query: { per_page: 1 } });
    if (c.status !== 200) return null; // undecided: the next signal or poll decides
    if (['ahead', 'identical'].includes(c.body.status)) return this.#commit(e, source); // the group head is an ancestor of the ref
    if (c.body.status === 'diverged') return this.#reject(e, 'cas_conflict', `the ref moved to ${sha}, which does not have the group head ${e.head} among its ancestors (${source})`);
    return null; // behind: the ref has not reached the group head yet
  }

  /**
   * Right after `add`: the hosted check's first readback (the first poll), then the events that arrived while the activation was
   * still in its webhook handler (a destroy reason for this head, the last push on the protected ref); null while undecided.
   */
  catchUp(e, firstSha) {
    return this.#serial(async () => {
      let r = firstSha ? await this.#decide(e, firstSha, 'readback') : null;
      const destroyed = this.early.get(e.head);
      this.early.delete(e.head);
      if (!r && destroyed !== undefined) r = await this.#destroyed(e, destroyed);
      if (!r && this.pending.get(e.jti)?.phase === OBSERVING && this.lastPushAfter && this.lastPushAfter !== firstSha) r = await this.#decide(e, this.lastPushAfter, 'push');
      return r ?? null;
    });
  }

  /**
   * (i) push on the protected ref of the work repository. audit-2 (H6): the check App is installed on the Permit chain repo too, so a
   * push of another repository can arrive with the same ref name; it is a transition only when its repository is the work repo
   * (notWorkRepo: the full name and the id), else it is logged and ignored.
   */
  onPush(payload) {
    if (payload?.ref !== this.scope.ref || typeof payload.after !== 'string') return Promise.resolve([]);
    const other = notWorkRepo(this.scope, payload);
    if (other) {
      this.log(`transition: ${other}; ignored`);
      return Promise.resolve([]);
    }
    this.lastPushAfter = payload.after;
    return this.#serial(async () => {
      const out = [];
      for (const e of this.#observing()) out.push(await this.#decide(e, payload.after, 'push'));
      return out;
    });
  }

  /** (ii) merge_group destroyed: merged → the ref is read; any other reason → REJECTED (other), GitHub's reason in the detail. */
  onMergeGroupDestroyed(payload) {
    const head = payload?.merge_group?.head_sha;
    const reason = String(payload?.reason ?? 'unknown');
    return this.#serial(async () => {
      const e = this.byHead(head);
      if (!e || e.phase !== OBSERVING) {
        // the activation may still be in its webhook handler: kept (bounded) for its catchUp
        if (!e && typeof head === 'string' && !this.headResults.has(head)) this.early = new Map([...this.early, [head, reason]].slice(-64));
        return null;
      }
      return this.#destroyed(e, reason);
    });
  }

  async #destroyed(e, reason) {
    if (reason === 'merged') {
      const ref = await this.app.call('GET', this.#refPath());
      return ref.status === 200 ? this.#decide(e, ref.body.object.sha, 'merge_group.destroyed') : null;
    }
    return this.#reject(e, 'other', `the merge group was destroyed without a merge (GitHub reason: ${reason})`);
  }

  #observing() { return [...this.pending.values()].filter((e) => e.phase === OBSERVING); }

  /**
   * hosted-sweep-1 (1): a COMMITTED entry resumed without its observation source (a crash before the phase write in a file written
   * before this round) is observed once more through the ref: at the group head or past it, it is a poll observation now (its time
   * the poll's); otherwise its receipt waits. @returns whether the entry now names its observation
   */
  async #observedAgain(e) {
    const ref = await this.app.call('GET', this.#refPath());
    const sha = ref.status === 200 ? ref.body?.object?.sha : null;
    let reached = Boolean(sha) && sha === e.head;
    if (sha && !reached && e.head) {
      const c = await this.app.call('GET', `/repos/${this.scope.owner}/${this.scope.repo}/compare/${e.head}...${sha}`, { query: { per_page: 1 } });
      reached = c.status === 200 && ['ahead', 'identical'].includes(c.body?.status);
    }
    if (!reached) {
      this.log(`transition: the receipt of ${e.jti} waits: the ref (${sha ?? httpOf(ref)}) does not show the group head ${e.head} yet`);
      return false;
    }
    const at = this.now();
    this.#put({ ...e, observed_by: 'poll', observed_at: at, committed_at: e.committed_at ?? at });
    return true;
  }

  /** The receipt attempts of every receipt_pending entry that has its ingredients (on every poll and after a restart). */
  retryReceipts() {
    return this.#serial(async () => {
      for (const e of [...this.pending.values()]) {
        // hygiene-2 (1): an entry within its wait is not retried on this poll (the one-time summary patch below still runs)
        const due = e.retry_at === undefined || this.now() >= e.retry_at;
        // hosted-sweep-1 (1): a resumed COMMITTED entry that names no observation source reads the ref first
        if (due && e.phase === RECEIPT_PENDING && e.permit && !e.observed_by && !(await this.#observedAgain(e))) continue;
        // receipt-ref-2: a retry that gets further patches the summary again (until it is final)
        if (due && e.phase === RECEIPT_PENDING && e.permit) await this.#display(this.pending.get(e.jti) ?? e, await this.#receipt(this.pending.get(e.jti) ?? e));
        else if (due && e.phase === REF_PENDING && this.publishReceipt) await this.#display(e, await this.#publishRef(e));
        // sweep-1 (5): an entry written before receipt-ref-2b has no summary_text; when no retry above patches it, it is patched once
        // with its state and the field is written, after which the usual rule holds (a PATCH only when the text changes)
        else if (e.phase !== OBSERVING && e.check_run_id && !('summary_text' in e)) await this.#display(e, this.results.get(e.jti) ?? this.#committedResult(e, { receiptDigest: e.receipt_digest, receiptPending: e.phase === RECEIPT_PENDING }));
      }
    });
  }

  /** (iii) one poll: the pending receipts, then the ref, then the window of every activation still observed. */
  async poll() {
    this.alerts.write(); // fix-083: first the writes that are owed
    if (this.unsaved) this.#save();
    await this.retryReceipts();
    return this.#serial(async () => {
      if (!this.#observing().length) return;
      const r = await this.app.call('GET', this.#refPath(), { headers: this.etag ? { 'if-none-match': this.etag } : {} });
      if (r.status === 200 && typeof r.body?.object?.sha === 'string') {
        this.etag = r.headers?.etag ?? null;
        this.lastSha = r.body.object.sha;
      }
      if (this.lastSha && (r.status === 200 || r.status === 304)) {
        for (const e of this.#observing()) await this.#decide(e, this.lastSha, 'poll');
      }
      const now = this.now();
      for (const e of this.#observing()) if (now - e.started_at >= this.windowS) await this.#reconcile(e);
    });
  }

  start() {
    if (this.timer) return;
    const tick = () => {
      this.timer = setTimeout(() => { this.poll().catch((err) => this.log(`transition poll failed: ${err.message}`)).finally(() => { if (this.timer) tick(); }); }, this.pollS * 1000);
      this.timer.unref?.();
    };
    tick();
  }

  stop() { clearTimeout(this.timer); this.timer = null; return this.busy; }
}

/**
 * hosted-sweep-1 (11): the title of the summary PATCH says the record's state (the PR list shows the title, not the summary); the
 * conclusion is not written (1.2at U-201). An entry written before this round has no `summary_title`: its title is taken as the
 * current one, so it is not patched for the title alone.
 */
export function displayTitle(r, publishes) {
  const base = 'RiftSeal: consuming check';
  const state = r?.state ?? 'unknown';
  if (state === 'REJECTED') return `${base}, REJECTED ${r.reason ?? ''}`.trimEnd();
  if (state !== 'COMMITTED') return `${base}, ${state}`;
  if (r.receiptInvalid) return `${base}, COMMITTED, receipt not published (verifier exit ${r.receipt?.verifier?.exitCode})`;
  if (!r.receiptDigest) return `${base}, COMMITTED, receipt pending`;
  if (!publishes) return `${base}, COMMITTED, receipt written`;
  return r.receiptRef?.url ? `${base}, COMMITTED, receipt published` : `${base}, COMMITTED, receipt not yet published`;
}

/** An ATTEMPTED record without a file entry: observed through the ref, no receipt ingredients. */
function headless(jti, rec) {
  return { jti, head: null, base: null, permit: null, pr_count: null, inventory: null, check_run_id: null, started_at: rec.get('attempted_at'), phase: OBSERVING };
}
