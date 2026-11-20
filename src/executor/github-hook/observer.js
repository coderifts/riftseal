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
// COMMITTED only on an observed transition (U-182). The check run is not patched after the activation. The pending observations are
// kept next to the store (`observations.json` in the store directory, the runtime's own file, not a consume record): after a restart
// the observation goes on with the rest of the window, which is computed from the ATTEMPTED record's attempted_at.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { decode } from '../../cbor.js';
import { OBSERVE_DEFAULTS } from '../../issuer/github/config.js';

export const OBSERVE_FILE = 'observations.json';
export { OBSERVE_DEFAULTS };
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

export class TransitionObserver {
  /**
   * @param o { app (the check App client), scope { owner, repo, ref }, cp (ConsumptionPoint), writeReceipt (async o), now () => s,
   *   pollS, windowS, file (the persisted pending observations, or null), enforceFor (entry) => bool, log (free text), step (id) }
   */
  constructor({ app, scope, cp, writeReceipt, now, pollS = OBSERVE_DEFAULTS.pollS, windowS = OBSERVE_DEFAULTS.windowS, file = null, enforceFor = () => false, log = () => {}, step = () => {} }) {
    Object.assign(this, { app, scope, cp, writeReceipt, now, pollS, windowS, file, enforceFor, log, step });
    this.pending = new Map(); // jti hex → entry
    this.results = new Map(); // jti hex → the final result
    this.headResults = new Map(); // group head → the final result
    this.waiters = new Map(); // jti hex → [resolve]
    this.etag = null; this.lastSha = null; this.timer = null; this.busy = Promise.resolve();
    // events that arrive while the activation is still in its webhook handler (before add): kept for catchUp
    this.lastPushAfter = null; this.early = new Map(); // group head → GitHub's destroy reason
  }

  #refPath() { return `/repos/${this.scope.owner}/${this.scope.repo}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`; }

  #save() {
    if (!this.file) return;
    const tmp = `${this.file}.tmp-${process.pid}`;
    writeFileSync(tmp, `${JSON.stringify([...this.pending.values()], null, 2)}\n`, { mode: 0o600 });
    renameSync(tmp, this.file);
  }

  /** After a restart: the pending observations whose record is still ATTEMPTED; the window start is the record's attempted_at. */
  load() {
    if (!this.file || !existsSync(this.file)) return 0;
    let list = [];
    try { list = JSON.parse(readFileSync(this.file, 'utf8')); } catch (err) { this.log(`transition observation: ${this.file} is unreadable (${err.message}); no pending activation resumed`); list = []; }
    for (const e of Array.isArray(list) ? list : []) {
      const rec = this.cp.store.recordOf(raw(e.jti));
      if (rec?.get('state') === 'ATTEMPTED') this.pending.set(e.jti, { ...e, started_at: rec.get('attempted_at') });
    }
    this.#save();
    if (this.pending.size) this.log(`transition observation: ${this.pending.size} pending activation(s) resumed with the rest of the ${this.windowS} s window`);
    return this.pending.size;
  }

  /** A deferred activation: the group head and what the receipt needs. */
  add({ jti, head, base, permitBytes, prCount, inventory, checkRunId, startedAt }) {
    const e = { jti, head, base, permit: hex(permitBytes), pr_count: prCount, inventory, check_run_id: checkRunId, started_at: startedAt };
    this.pending.set(jti, e);
    this.#save();
    return e;
  }

  /** The final result of an activation (resolves when the observation decides). */
  settled(jti) {
    if (this.results.has(jti)) return Promise.resolve(this.results.get(jti));
    return new Promise((resolve) => this.waiters.set(jti, [...(this.waiters.get(jti) ?? []), resolve]));
  }

  /** The final result of the activation for the group head `head`, or null while pending (or unknown). */
  resultOfHead(head) { return this.headResults.get(head) ?? null; }

  /** The pending entry whose group head is `head`. */
  byHead(head) { return [...this.pending.values()].find((e) => e.head === head) ?? null; }

  #finish(e, result) {
    this.pending.delete(e.jti);
    this.#save();
    this.results.set(e.jti, result);
    this.headResults.set(e.head, result);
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

  async #commit(e, source) {
    if (!this.pending.has(e.jti)) return this.results.get(e.jti);
    this.cp.store.commit(raw(e.jti), { outcome: 'TRANSITION_OBSERVED' }, this.cp.lease());
    this.step('transition.committed');
    this.log(`transition observed (${source}): ${e.head} on ${this.scope.ref}, COMMITTED`);
    const base = { ok: true, state: 'COMMITTED', outcome: 'TRANSITION_OBSERVED', prCount: e.pr_count, inventory: e.inventory, checkRunId: e.check_run_id, observedBy: source };
    const enforce = this.enforceFor(e);
    try {
      const permit = { bytes: raw(e.permit), payload: decode(decode(raw(e.permit))[2]) };
      const receipt = await this.writeReceipt({ permit, outcome: 'TRANSITION_OBSERVED', newTipOid: raw(e.head), enforcement: enforce ? 'required_check_post' : 'observe', prCount: e.pr_count, inventory: e.inventory });
      const receiptDigest = createHash('sha256').update(receipt.bytes).digest('hex');
      return this.#finish(e, { ...base, receipt, enforce, receiptDigest });
    } catch (err) {
      // the record is COMMITTED (the transition happened); the receipt is missing and the log says why
      this.log(`transition: ${e.head} COMMITTED, but the receipt was not written: ${err.message}`);
      return this.#finish(e, { ...base, receipt: null, enforce, receiptError: err.message });
    }
  }

  #reject(e, reason, detail) {
    if (!this.pending.has(e.jti)) return this.results.get(e.jti);
    this.cp.store.reject(raw(e.jti), { reason, outcome: 'APPROVED_REQUEST' }, this.cp.lease());
    this.step(`transition.rejected.${reason}`);
    this.log(`transition: ${e.head} REJECTED ${reason}: ${detail}`);
    return this.#finish(e, { ok: false, state: 'REJECTED', reason, detail, prCount: e.pr_count, inventory: e.inventory });
  }

  #reconcile(e) {
    if (!this.pending.has(e.jti)) return this.results.get(e.jti);
    this.cp.store.reconcile(raw(e.jti), this.cp.lease());
    const detail = `no transition to ${e.head} observed within the ${this.windowS} s observation window (from attempted_at ${e.started_at})`;
    this.step('transition.reconciling');
    this.log(`transition: RECONCILING (UNCERTAIN): ${detail}`);
    return this.#finish(e, { ok: false, state: 'RECONCILING', outcome: 'UNCERTAIN', detail, prCount: e.pr_count, inventory: e.inventory });
  }

  /** The ref is at `sha`: the group head (or past it) → COMMITTED; diverged from it → REJECTED cas_conflict; behind it → pending. */
  async #decide(e, sha, source) {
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
      if (!r && this.pending.has(e.jti) && this.lastPushAfter && this.lastPushAfter !== firstSha) r = await this.#decide(e, this.lastPushAfter, 'push');
      return r ?? null;
    });
  }

  /** (i) push on the protected ref. */
  onPush(payload) {
    if (payload?.ref !== this.scope.ref || typeof payload.after !== 'string') return Promise.resolve([]);
    this.lastPushAfter = payload.after;
    return this.#serial(async () => {
      const out = [];
      for (const e of [...this.pending.values()]) out.push(await this.#decide(e, payload.after, 'push'));
      return out;
    });
  }

  /** (ii) merge_group destroyed: merged → the ref is read; any other reason → REJECTED (other), GitHub's reason in the detail. */
  onMergeGroupDestroyed(payload) {
    const head = payload?.merge_group?.head_sha;
    const reason = String(payload?.reason ?? 'unknown');
    return this.#serial(async () => {
      const e = this.byHead(head);
      if (!e) {
        // the activation may still be in its webhook handler: kept (bounded) for its catchUp
        if (typeof head === 'string' && !this.headResults.has(head)) this.early = new Map([...this.early, [head, reason]].slice(-64));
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

  /** (iii) one poll of the ref, then the window of every pending activation. */
  poll() {
    return this.#serial(async () => {
      if (!this.pending.size) return;
      const r = await this.app.call('GET', this.#refPath(), { headers: this.etag ? { 'if-none-match': this.etag } : {} });
      if (r.status === 200 && typeof r.body?.object?.sha === 'string') {
        this.etag = r.headers?.etag ?? null;
        this.lastSha = r.body.object.sha;
      }
      if (this.lastSha && (r.status === 200 || r.status === 304)) {
        for (const e of [...this.pending.values()]) await this.#decide(e, this.lastSha, 'poll');
      }
      const now = this.now();
      for (const e of [...this.pending.values()]) if (now - e.started_at >= this.windowS) this.#reconcile(e);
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
