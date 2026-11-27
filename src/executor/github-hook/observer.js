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
import { createHash } from 'node:crypto';
import { decode } from '../../cbor.js';
import { OBSERVE_DEFAULTS } from '../../issuer/github/config.js';
import { OBSERVE_FILE, findHeadOf, lastRecords, readObservations, writeObservations } from './observer-state.js';
import { RECEIPT_REF } from './receipt-ref.js';
import { httpOf } from '../../issuer/github/rest.js';

/** receipt-ref-2: the summary line while the receipt bundle is not on the receipt ref (fixed). */
export const RECEIPT_REF_MISSING = `Receipt bundle: not published on ${RECEIPT_REF} yet; the runtime retries the publication and its log names every attempt.`;
/** The summary line of a published receipt bundle. */
export const receiptRefLine = (url) => `Receipt bundle on ${RECEIPT_REF}: ${url}`;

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

export class TransitionObserver {
  /**
   * @param o { app (the check App client), scope { owner, repo, ref }, cp (ConsumptionPoint), writeReceipt (async o), now () => s,
   *   pollS, windowS, file (the persisted pending observations, or null), enforceFor (entry) => bool, log (free text), step (id),
   *   publishReceipt (receipt-ref-2: async { jti, bytes } → { url, commit }, the receipt ref publication; null: none) }
   */
  constructor({ app, scope, cp, writeReceipt, now, pollS = OBSERVE_DEFAULTS.pollS, windowS = OBSERVE_DEFAULTS.windowS, file = null, enforceFor = () => false, log = () => {}, step = () => {}, publishReceipt = null }) {
    Object.assign(this, { app, scope, cp, writeReceipt, now, pollS, windowS, file, enforceFor, log, step, publishReceipt });
    this.pending = new Map(); // jti hex → entry
    this.results = new Map(); // jti hex → the result (COMMITTED is replaced once its receipt is written)
    this.headResults = new Map(); // group head → the result
    this.waiters = new Map(); // jti hex → [resolve]
    this.etag = null; this.lastSha = null; this.timer = null; this.busy = Promise.resolve();
    // events that arrive while the activation is still in its webhook handler (before add): kept for catchUp
    this.lastPushAfter = null; this.early = new Map(); // group head → GitHub's destroy reason
    this.headCache = new Map(); // commit sha → { jti, parent } (the head search of entries without a file entry)
  }

  #refPath() { return `/repos/${this.scope.owner}/${this.scope.repo}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`; }
  #save() { writeObservations(this.file, [...this.pending.values()]); }
  #put(e) { this.pending.set(e.jti, e); this.#save(); return e; }

  /**
   * After a restart: the store's ATTEMPTED records are observed again (window from attempted_at), with the receipt ingredients from
   * the file when it has the entry; a COMMITTED record whose file entry is receipt_pending gets its receipt retried.
   * @returns { resumed, receipts, missing (ATTEMPTED without ingredients), file: 'ok' | 'missing' | 'unreadable' }
   */
  load() {
    const f = readObservations(this.file);
    if (f.state === 'unreadable') this.log(`transition observation: ${this.file} is unreadable (${f.error}); the pending observations come from the store's ATTEMPTED records, without the receipt ingredients`);
    const records = lastRecords(this.cp.store);
    const byJti = new Map(f.list.map((e) => [e.jti, e]));
    let receipts = 0; let missing = 0;
    for (const [jti, rec] of records) {
      const e = byJti.get(jti);
      if (rec.get('state') === 'ATTEMPTED') {
        this.pending.set(jti, e && e.phase !== RECEIPT_PENDING ? { ...e, phase: OBSERVING, started_at: rec.get('attempted_at') } : headless(jti, rec));
        if (!e) missing += 1;
      } else if (rec.get('state') === 'COMMITTED' && (e?.phase === RECEIPT_PENDING || e?.phase === REF_PENDING)) {
        this.pending.set(jti, e);
        receipts += 1;
      }
    }
    this.#save();
    const resumed = [...this.pending.values()].filter((e) => e.phase === OBSERVING).length;
    if (resumed) this.log(`transition observation: ${resumed} pending activation(s) resumed with the rest of the ${this.windowS} s window`);
    if (missing) this.log(`transition observation: ${missing} ATTEMPTED record(s) without an entry in ${this.file ?? 'the observations file'} (${f.state}): observed through the ref; a COMMITTED stays receipt_pending, the receipt ingredients are missing`);
    for (const e of this.pending.values()) if (e.phase === RECEIPT_PENDING) this.log(`transition: the receipt of ${e.jti} (${e.head}) is still missing after ${e.receipt_attempts ?? 0} attempt(s); ${e.permit ? 'retried' : 'its ingredients are missing'}`);
    for (const e of this.pending.values()) if (e.phase === REF_PENDING) this.log(`transition: the receipt bundle of ${e.jti} is not on ${RECEIPT_REF} yet after ${e.ref_attempts ?? 0} attempt(s); retried with the same bytes`);
    return { resumed, receipts, missing, file: f.state };
  }

  /** A deferred activation: the group head and what the receipt needs. */
  add({ jti, head, base, permitBytes, prCount, inventory, writers = null, writerKeys = [], checkRunId, startedAt }) {
    // agent-auth-2a: `writers`, the writer count outside the executor at consumption (the receipt's INVENTORY_CLEAN needs 0), and
    // their keys for the check run summary
    return this.#put({ jti, head, base, permit: hex(permitBytes), pr_count: prCount, inventory, writers, writer_keys: writerKeys, check_run_id: checkRunId, started_at: startedAt, phase: OBSERVING });
  }

  /** The hosted check's readback saw the group head and the consumption point wrote COMMITTED: only the receipt follows. */
  committed(o) {
    return this.#serial(() => this.#commit(this.add(o), 'readback', { storeDone: true }));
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

  /** Serializes the decisions (an event and a poll may race for the same entry). */
  #serial(fn) {
    const p = this.busy.then(fn, fn);
    this.busy = p.catch(() => {});
    return p;
  }

  async #commit(e, source, { storeDone = false } = {}) {
    if (!this.pending.has(e.jti) || e.phase !== OBSERVING) return this.results.get(e.jti) ?? null;
    const observedAt = this.now();
    if (!storeDone) this.cp.store.commit(raw(e.jti), { outcome: 'TRANSITION_OBSERVED' }, this.cp.lease());
    const c = this.#put({ ...e, phase: RECEIPT_PENDING, observed_by: source, observed_at: observedAt, committed_at: this.now(), receipt_attempts: 0 });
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
    if (state === 'COMMITTED') {
      lines.push(r.receiptDigest
        ? `Receipt sha256 ${r.receiptDigest}. Verify it offline: riftseal-verify --pin <your pin.json> --bundle <the bundle of this receipt and the issuer snapshots> (riftseal-selftest assembles it from the runtime's receipt directory).`
        : 'Receipt: not written yet (receipt_pending); the runtime retries it and its log names every attempt.');
      if (this.publishReceipt) lines.push(r.receiptRef?.url ? receiptRefLine(r.receiptRef.url) : RECEIPT_REF_MISSING);
    } else lines.push('No receipt.');
    lines.push('The receipt is the evidence; this summary is a display only, since any App with checks: write can change it.');
    const summary = lines.join('\n');
    const open = this.pending.get(e.jti);
    if (open && open.summary_text === summary) return; // a pending entry whose summary has not changed: no PATCH
    const p = await this.app.call('PATCH', `/repos/${this.scope.owner}/${this.scope.repo}/check-runs/${e.check_run_id}`, { body: { output: { title: 'RiftSeal: consuming check', summary } } });
    if (p.status !== 200) this.log(`transition: the check run ${e.check_run_id} summary was not updated (${httpOf(p)}); the receipt and the store are unaffected`);
    else if (this.pending.has(e.jti)) this.#put({ ...this.pending.get(e.jti), summary_text: summary });
  }

  #committedResult(e, extra) {
    return {
      ok: true, state: 'COMMITTED', outcome: 'TRANSITION_OBSERVED', prCount: e.pr_count, inventory: e.inventory, checkRunId: e.check_run_id,
      observedBy: e.observed_by, observation: { observed_by: e.observed_by, observed_at: e.observed_at, committed_at: e.committed_at }, ...extra,
    };
  }

  /** One receipt attempt of a COMMITTED entry; a failure keeps it receipt_pending (retried on the next poll and after a restart). */
  async #receipt(e) {
    if (!e.permit) {
      this.step('transition.receipt_pending');
      this.log(`transition: ${e.jti} (${e.head}) COMMITTED; the receipt ingredients are missing (no entry in the observations file), the receipt is not written`);
      return this.results.get(e.jti);
    }
    const attempt = (e.receipt_attempts ?? 0) + 1;
    const enforce = this.enforceFor(e);
    try {
      const permit = { bytes: raw(e.permit), payload: decode(decode(raw(e.permit))[2]) };
      const receipt = await this.writeReceipt({ permit, outcome: 'TRANSITION_OBSERVED', newTipOid: raw(e.head), observedVia: OBSERVED_VIA[e.observed_by] ?? null, enforcement: enforce ? 'required_check_post' : 'observe', prCount: e.pr_count, inventory: e.inventory, writers: e.writers ?? null, observation: { jti: e.jti, observed_by: e.observed_by, observed_at: e.observed_at, committed_at: e.committed_at } });
      const receiptDigest = createHash('sha256').update(receipt.bytes).digest('hex');
      this.step('transition.receipt_written');
      this.log(`transition: the receipt of ${e.jti} (${e.head}) written (attempt ${attempt}), sha256 ${receiptDigest}`);
      const result = this.#committedResult(e, { receipt, enforce, receiptDigest, receiptPending: false });
      if (!this.publishReceipt || !receipt.bundleBytes) return this.#record(e, result, { done: true });
      // receipt-ref-2: the bundle is kept with the entry, so that a retry publishes these bytes and writes no second receipt
      const p = this.#put({ ...e, phase: REF_PENDING, receipt_attempts: attempt, receipt_digest: receiptDigest, bundle: hex(receipt.bundleBytes), ref_attempts: 0 });
      this.#record(p, result, { done: false });
      return this.#publishRef(p);
    } catch (err) {
      this.#put({ ...e, receipt_attempts: attempt, receipt_error: err.message });
      this.step('transition.receipt_pending');
      this.log(`transition: the receipt of ${e.jti} (${e.head}) not written (attempt ${attempt}): ${err.message}; COMMITTED stands, retried on the next poll`);
      return this.#record(e, this.#committedResult(e, { receipt: null, enforce, receiptPending: true, receiptError: err.message }), { done: false });
    }
  }

  /** receipt-ref-2: one publication attempt of a written receipt's bundle on the receipt ref (the same bytes on every attempt). */
  async #publishRef(e) {
    const attempt = (e.ref_attempts ?? 0) + 1;
    const before = this.results.get(e.jti) ?? this.#committedResult(e, { receiptDigest: e.receipt_digest, receiptPending: false });
    try {
      const ref = await this.publishReceipt({ jti: e.jti, bytes: raw(e.bundle) });
      this.step('transition.receipt_published');
      this.log(`transition: the receipt bundle of ${e.jti} on ${RECEIPT_REF} (attempt ${attempt}): ${ref.url}`);
      return this.#record(e, { ...before, receiptRef: { url: ref.url, commit: ref.commit } }, { done: true });
    } catch (err) {
      this.#put({ ...e, ref_attempts: attempt, ref_error: err.message });
      this.step('transition.receipt_ref_pending');
      this.log(`transition: the receipt bundle of ${e.jti} not published on ${RECEIPT_REF} (attempt ${attempt}): ${err.message}; the receipt stands, retried with the same bytes on the next poll`);
      return this.#record(e, { ...before, receiptRef: null, receiptRefError: err.message }, { done: false });
    }
  }

  async #reject(e, reason, detail) {
    if (!this.pending.has(e.jti) || e.phase !== OBSERVING) return this.results.get(e.jti) ?? null;
    this.cp.store.reject(raw(e.jti), { reason, outcome: 'APPROVED_REQUEST' }, this.cp.lease());
    this.step(`transition.rejected.${reason}`);
    this.log(`transition: ${e.head ?? e.jti} REJECTED ${reason}: ${detail}`);
    const r = this.#record(e, { ok: false, state: 'REJECTED', reason, detail, prCount: e.pr_count, inventory: e.inventory }, { done: true });
    await this.#display(e, r);
    return r;
  }

  async #reconcile(e) {
    if (!this.pending.has(e.jti) || e.phase !== OBSERVING) return this.results.get(e.jti) ?? null;
    this.cp.store.reconcile(raw(e.jti), this.cp.lease());
    const detail = `no transition to ${e.head ?? `the merge commit of ${e.jti}`} observed within the ${this.windowS} s observation window (from attempted_at ${e.started_at})`;
    this.step('transition.reconciling');
    this.log(`transition: RECONCILING (UNCERTAIN): ${detail}`);
    const r = this.#record(e, { ok: false, state: 'RECONCILING', outcome: 'UNCERTAIN', detail, prCount: e.pr_count, inventory: e.inventory }, { done: true });
    await this.#display(e, r);
    return r;
  }

  /** The ref is at `sha`: the group head (or past it) → COMMITTED; diverged from it → REJECTED cas_conflict; behind it → pending. */
  async #decide(e, sha, source) {
    if (e.phase !== OBSERVING) return null;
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

  /** (i) push on the protected ref. */
  onPush(payload) {
    if (payload?.ref !== this.scope.ref || typeof payload.after !== 'string') return Promise.resolve([]);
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

  /** The receipt attempts of every receipt_pending entry that has its ingredients (on every poll and after a restart). */
  retryReceipts() {
    return this.#serial(async () => {
      for (const e of [...this.pending.values()]) {
        // receipt-ref-2: a retry that gets further patches the summary again (until it is final)
        if (e.phase === RECEIPT_PENDING && e.permit) await this.#display(e, await this.#receipt(e));
        else if (e.phase === REF_PENDING && this.publishReceipt) await this.#display(e, await this.#publishRef(e));
        // sweep-1 (5): an entry written before receipt-ref-2b has no summary_text; when no retry above patches it, it is patched once
        // with its state and the field is written, after which the usual rule holds (a PATCH only when the text changes)
        else if (e.phase !== OBSERVING && e.check_run_id && !('summary_text' in e)) await this.#display(e, this.results.get(e.jti) ?? this.#committedResult(e, { receiptDigest: e.receipt_digest, receiptPending: e.phase === RECEIPT_PENDING }));
      }
    });
  }

  /** (iii) one poll: the pending receipts, then the ref, then the window of every activation still observed. */
  async poll() {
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

/** An ATTEMPTED record without a file entry: observed through the ref, no receipt ingredients. */
function headless(jti, rec) {
  return { jti, head: null, base: null, permit: null, pr_count: null, inventory: null, check_run_id: null, started_at: rec.get('attempted_at'), phase: OBSERVING };
}
