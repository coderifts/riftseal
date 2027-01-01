// gitea-gate-1 (MIP 1.2bd, MIP-FORGE-1…MIP-FORGE-8, U-230, U-231, U-232): the Gitea gate, a required status check of a branch
// protection as a decision-side consumption point (cp-gitea-1). The path of one pull request head:
//   a pull_request event (opened, reopened, edited) or a push to the PR's head branch → the PR read with GET pulls/{index} (its head
//   sha from the GET, not from the payload, U-231) → its base is the protected branch, else ignored → a durable record (the domain
//   gitea:<host>/<owner>/<repo>#pr-<number>-<head_sha>; the base branch's head as parent_oid, the canonical tree of the head commit as
//   tree_sha256, the changed paths against the parent's tree) → status pending, context "riftseal" → the package over the git binding,
//   rendered by git/3 at the approver service → the approvals → the Permit (a human decision) → the consumption at cp-gitea-1
//   (ATTEMPTED) whose effect is the status success: its 201 is COMMITTED with REQUEST_DISPATCHED → the status read back (GET
//   commits/{sha}/status): a "riftseal" status whose creator is not the bot user is one gitea_context_foreign alert, and the receipt
//   names the creator (U-230) → the merge observed (a push to the base ref whose `after` is the PR's merge_commit_sha, or the PR read
//   merged at the tick: TRANSITION_OBSERVED, observed_via push or poll) → the receipt, its bundle, the sidecar and the unsigned
//   gitea.json under receipts/. A PR closed without a merge, or a new head, ends a dispatched record with a REQUEST_DISPATCHED receipt.
//   No Permit, or the window's end: status failure ("RiftSeal: no Permit", "RiftSeal: no decision within N s"); nothing is consumed.
//   A new head sha is a new binding: the old record is superseded and its status stays on the old sha.
// fix-081 (review-081, MIP 1.2bg, U-240): the gate goes by its records' intent (src/owed-records.js): a write that fails is owed to the
//   tick, which writes first and then goes on, and no status, decision or observation is lost or sent twice for it; only the
//   consumption waits for its record on the disk, and an alert for the write that marks it. The receipt has a window: the merge is
//   observed for RIFTSEAL_GITEA_OBSERVE_WINDOW_S from the Permit's issuance; past it the record is receipt_window_passed with one
//   gitea_receipt_window alert, the observation goes on and no receipt is written (the verifier would read it as expired).
// The gate's receipt is enforcement observe, proves at most decision (MIP-FORGE-6): the status context is not bound to an identity
// (any token that writes statuses writes it) and the branch protection's bypasses are the inventory's writers.
import { encode } from '../../cbor.js';
import { oidBytes } from '../../git-oid.js';
import { changedPaths, treeSha256, TreeError } from '../../executor/github-hook/tree.js';
import { pinnedRegistry } from '../../xlt/pinned.js';
import { consumeForge, decide, gitTranslatorDigest, PendingRecords, permitOf, receiptWritten, sealForge, storeStateOf, writeForgeReceipt } from '../core.js';
import { GATE_WINDOW_MAX_S } from '../../issuer/constants.js';
import { giteaEvidence, giteaRecord, GITEA_FILE } from './receipt.js';
import { readInventory } from './inventory.js';
import { httpOf } from './client.js';

export const GITEA_POINT_ID = 'cp-gitea-1';
export const GITEA_PENDING_FILE = 'gitea-pending.json';
export const GITEA_CONTEXT = 'riftseal';
/** MIP-FORGE-5: the gate's window, RIFTSEAL_GITEA_WAIT_S, default 3600, 1 to 86400 (the deployment gate's), the tick 15 s. */
export const GITEA_WAIT_VAR = 'RIFTSEAL_GITEA_WAIT_S';
export const GITEA_WAIT_DEFAULT_S = 3600;
export const GITEA_WAIT_MAX_S = 86400;
/** fix-081 (MIP-FORGE-4, U-240): how long after the Permit's issuance the end of a PR is observed for a receipt; the Permit's TTL is 60 s longer. */
export const GITEA_OBSERVE_VAR = 'RIFTSEAL_GITEA_OBSERVE_WINDOW_S';
export const GITEA_OBSERVE_DEFAULT_S = GATE_WINDOW_MAX_S;
export const GITEA_OBSERVE_MAX_S = GATE_WINDOW_MAX_S;
export const GITEA_TICK_S = 15;
export const AWAITING = 'RiftSeal: awaiting an operator decision';
export const DECLINED = 'RiftSeal: no Permit';
export const windowText = (s) => `RiftSeal: no decision within ${s} s`;
export const TRIGGER_ACTIONS = Object.freeze(['opened', 'reopened', 'edited']);
const hex = (b) => Buffer.from(b).toString('hex');

function windowOf(value, name, byDefault, max) {
  if (value === undefined || value === '') return byDefault;
  const n = /^[1-9][0-9]*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isSafeInteger(n) || n > max) throw new RangeError(`${name} must be a whole number of seconds from 1 to ${max}`);
  return n;
}
/** The two windows from their environment values (seconds); absent: the default. @throws RangeError */
export const giteaWaitOf = (value) => windowOf(value, GITEA_WAIT_VAR, GITEA_WAIT_DEFAULT_S, GITEA_WAIT_MAX_S);
export const giteaObserveOf = (value) => windowOf(value, GITEA_OBSERVE_VAR, GITEA_OBSERVE_DEFAULT_S, GITEA_OBSERVE_MAX_S);

/** MIP-FORGE-2: the atomicity domain of a PR head. */
export const giteaDomain = ({ host, owner, repo }, number, headSha) => `gitea:${host}/${owner}/${repo}#pr-${number}-${headSha}`;

export class GiteaGate {
  /**
   * @param o { client (GiteaClient), host, owner, repo, branch, repositoryId (Repository.id), botLogin, targetScope (the self-hosted
   *   scope, MIP-FORGE-1), iss, cp, executorKey, executorKid, workloadId, approver, file, receiptDir, waitS, observeWindowS, now, sleep, pollS, owner_
   *   { coseKey, kid } as ownerPin, issuerKey, policyBytes, mandateBytes, mandateHistory, htmlBase, receiptUrl, log }
   */
  constructor(o) {
    Object.assign(this, o);
    this.waitS ??= GITEA_WAIT_DEFAULT_S;
    this.observeWindowS ??= GITEA_OBSERVE_DEFAULT_S;
    this.pollS ??= 1;
    this.sleep ??= (ms) => new Promise((r) => setTimeout(r, ms));
    this.ref = `refs/heads/${o.branch}`;
    this.store = new PendingRecords(o.file, (t) => this.log?.(`gitea: ${t}`));
    this.alerts = [];
    this.running = new Set();
    this.posting = new Map(); // domain → the last status POST of the record
    this.readings = new Map(); // PR number → how many heads its evaluations have taken
    this.working = new Map(); // PR number → the count of the head taken last that had no record yet
    this.evaluating = new Set(); // { number, head_ref } of the evaluations under way
    this.inventory = { state: 'unknown', writers: null };
    this.iss.config = { ...this.iss.config, xlt: this.materialSource(), inventory: () => this.inventory.state };
  }

  get records() { return this.store.records; }

  record(domain) { return this.store.get(domain); }

  /** One alert of a record (detail.domain), once the write that marks it is durable. */
  #alert(kind, detail) {
    this.store.whenWritten(detail.domain, () => {
      this.alerts = [...this.alerts, { kind, detail, at: this.now() }];
      this.alert?.(kind, detail);
    });
  }

  /** MIP-XLT-10: the binding's material from the record whose sealed package this is (the gate's own read of the PR). */
  materialSource() {
    const registry = pinnedRegistry({ policy: this.iss.policy.payload, mandate: this.iss.mandate.payload });
    const find = (pd) => this.store.all().find((r) => r.package_digest === hex(pd) && ['pending', 'permitted'].includes(r.state)) ?? null;
    return {
      registry, schemas: {},
      material: (pd, bi) => (bi === 0 ? find(pd)?.material ?? null : null),
      pathChanges: (pd, bi) => (bi === 0 && find(pd) ? { list: find(pd).material.body.changes } : null),
      missing: (pd) => (find(pd) ? null : 'no pending pull request head of this gate is the package (the material is the gate\'s read of the PR through the Gitea API)'),
    };
  }

  /**
   * One POST of a commit status; the record notes it. tool-gate-1 (review-070 pending-status-nem-ismétlődik): the POSTs of one record go
   * one after the other, and a repeated pending is sent only while the record is still pending, so it never lands after the success or
   * the failure. @returns the HTTP status or null
   */
  #status(domain, state, description) {
    const before = this.posting.get(domain) ?? Promise.resolve();
    const run = before.then(() => this.#post(domain, state, description));
    const tail = run.catch(() => {});
    this.posting.set(domain, tail);
    tail.then(() => { if (this.posting.get(domain) === tail) this.posting.delete(domain); });
    return run;
  }

  async #post(domain, state, description) {
    const rec = this.record(domain);
    if (state === 'pending' && (rec.state !== 'pending' || rec.status_pending)) return null; // decided, or taken, while this POST waited its turn
    const body = { context: GITEA_CONTEXT, state, description, ...(this.receiptUrl ? { target_url: this.receiptUrl } : {}) };
    const r = await this.client.createStatus(rec.head_sha, body);
    if (r.status === 201) { this.store.patch(domain, { [`status_${state}`]: this.now() }); return 201; }
    this.log?.(`gitea: the status ${state} of ${rec.head_sha} (PR ${rec.pr_number}) was not taken: ${httpOf(r)}; sent again at the next tick`);
    if (!rec.status_alerted) { this.store.patch(domain, { status_alerted: true }); this.#alert('gitea_status_failed', { domain, state, message: httpOf(r) }); }
    return r.status;
  }

  /** A delivery whose signature or headers are refused (the listener's 401). */
  refusedDelivery(why) { this.log?.(`gitea: a webhook delivery was refused: ${why}`); }

  /** The webhook (src/forge/gitea/webhook.js): { event, payload } → { state }. */
  async webhook({ event, payload }) {
    const full = payload?.repository?.full_name;
    const url = payload?.repository?.html_url ?? payload?.repository?.clone_url ?? null;
    let host = null;
    try { host = url ? new URL(url).host : null; } catch { host = null; }
    if (full !== `${this.owner}/${this.repo}` || host !== this.host) {
      this.log?.(`gitea: a ${event} event of ${full ?? 'no repository'} on ${host ?? 'no host'}, not ${this.owner}/${this.repo} on ${this.host}: ignored`);
      return { state: 'IGNORED' };
    }
    if (event === 'pull_request') {
      const action = payload.action;
      if (action === 'closed') { await this.tick(); return { state: 'OBSERVED' }; }
      if (!TRIGGER_ACTIONS.includes(action) || !Number.isSafeInteger(payload.number)) { this.log?.(`gitea: pull_request ${action}: not a trigger; ignored`); return { state: 'IGNORED' }; }
      return this.evaluate(payload.number);
    }
    if (event === 'push') {
      if (payload.ref === this.ref) return this.#observePush(payload.after);
      const head = typeof payload.ref === 'string' && payload.ref.startsWith('refs/heads/') ? payload.ref.slice('refs/heads/'.length) : null;
      const live = this.store.all().filter((r) => r.state !== 'superseded').map((r) => ({ number: r.pr_number, head_ref: r.head_ref }));
      const prs = [...new Set([...live, ...this.evaluating].filter((r) => r.head_ref === head).map((r) => r.number))];
      for (const n of prs) await this.evaluate(n);
      return { state: prs.length ? 'EVALUATED' : 'IGNORED' };
    }
    this.log?.(`gitea: the event ${event} is not one the gate takes; ignored`);
    return { state: 'IGNORED' };
  }

  /** A PR read with GET pulls/{index}: { pr } when the gate takes it (open, on the protected branch, a 40-hex head), else { pr: null }; the log names why. */
  async #pull(number) {
    let pr;
    try { pr = await this.client.pull(number); } catch (e) { return { pr: null, error: e.message }; }
    if (pr?.state !== 'open') return { pr: null };
    if (pr?.base?.ref !== this.branch) { this.log?.(`gitea: PR ${number}'s base is ${pr?.base?.ref}, not the protected branch ${this.branch}; ignored`); return { pr: null }; }
    if (!oidBytes(pr?.head?.sha)) { this.log?.(`gitea: PR ${number}'s head sha is not a 40-hex OID; ignored`); return { pr: null }; }
    return { pr };
  }

  /** A head taken from an answer: counted, so that an evaluation with an older answer sees that it was overtaken. */
  #taken(number) { const n = (this.readings.get(number) ?? 0) + 1; this.readings.set(number, n); return n; }

  /**
   * release-084-prep (U-244): the PR as it is now (null: no longer one the gate takes). An answer overtaken by another evaluation's may be
   * the older one: the PR is read again. When it cannot be read, the evaluation that began its head's work last goes on with that head.
   */
  async #pullNow(pr, number, taken) {
    for (;;) {
      const before = this.readings.get(number);
      const now = await this.#pull(number);
      if (now.error) {
        const last = this.working.get(number) === taken;
        this.log?.(`gitea: PR ${number} cannot be read again (${now.error}); ${last ? `its head stays ${pr.head.sha}` : 'another evaluation of it goes on'}`);
        return last ? pr : null;
      }
      if (this.readings.get(number) === before) return now.pr;
    }
  }

  /** The state of a head's record, or null; one dropped before it was pending (`unread`) has no package and no Permit: it can be evaluated. */
  #made(domain) {
    const rec = this.record(domain);
    return rec && !rec.unread ? { state: rec.state.toUpperCase(), idempotent: true } : null;
  }

  /** MIP-FORGE-2, MIP-FORGE-3: a PR head read with GET pulls/{index}; a new head is a new record. A head replaced meanwhile gives way to the new one. */
  async evaluate(number) {
    const first = await this.#pull(number);
    if (first.error) this.log?.(`gitea: PR ${number} cannot be read (${first.error}); ignored until its next event`);
    if (!first.pr) return { state: 'IGNORED' };
    const reading = { number, head_ref: first.pr.head?.ref ?? null };
    this.evaluating.add(reading); // a push to its branch is this PR's event before it has a record
    try {
      let step = { next: first.pr };
      while (step.next) step = await this.#evaluateHead(number, step.next, this.#taken(number));
      return step.done;
    } finally { this.evaluating.delete(reading); }
  }

  /** One head: { done } the evaluation's answer, or { next } the PR with the head that replaced this one. */
  async #evaluateHead(number, pr, taken) {
    const head = pr.head.sha;
    const domain = giteaDomain(this, number, head);
    if (this.#made(domain)) return { done: this.#made(domain) };
    this.working.set(number, taken);
    const others = this.store.all().filter((r) => r.pr_number === number && r.domain !== domain && !r.ended && !['refused', 'superseded', 'receipted'].includes(r.state));
    if (others.length) { // a late answer does not supersede the record of the PR's own head
      const now = await this.#pullNow(pr, number, taken);
      if (now?.head.sha !== head) return now ? { next: now } : { done: { state: 'IGNORED' } };
      for (const old of others) await this.#supersede(this.record(old.domain));
    }
    const base = { domain, pr_number: number, head_sha: head, head_ref: pr.head?.ref ?? null, ref: this.ref, repository_id: this.repositoryId, created_at: this.now(), deadline: this.now() + this.waitS, translator_digest: gitTranslatorDigest() };
    let material = null; let failed = null;
    try { material = await this.#material(head); } catch (e) { failed = e; }
    const now = await this.#pullNow(pr, number, taken);
    // fix-083 (review-083): another evaluation of this head may have made its record while this one read: that record stays as it is
    if (this.#made(domain)) return { done: this.#made(domain) };
    if (!now) return { done: { state: 'IGNORED' } };
    if (now.head.sha !== head) { this.#lateHead(base); return { next: now }; }
    if (failed) {
      this.store.put({ ...base, state: 'refusing', reason: 'tree', message: failed.message });
      return { done: await this.#refuse(domain, 'tree', `RiftSeal: the tree of ${head} cannot be read`, failed.message) };
    }
    this.store.put({ ...base, state: 'pending', parent_oid: material.body.parent_oid, tree_oid: material.tree_oid, tree_sha256: material.body.tree_sha256, material: { kind: 'git', body: material.body } });
    this.log?.(`gitea: PR ${number} head ${head} waits on ${this.ref}; pending until ${new Date((this.now() + this.waitS) * 1000).toISOString()}`);
    await this.#status(domain, 'pending', AWAITING);
    this.#run(domain, () => this.#decide(domain));
    return { done: { state: 'PENDING', domain } };
  }

  /** release-084-prep (U-244): the record of a head that is no longer the PR's when its tree was read: superseded, no status, no Permit. */
  #lateHead(base) {
    this.store.put({ ...base, state: 'superseded', superseded_at: this.now(), unread: true });
    this.log?.(`gitea: PR ${base.pr_number}: the head ${base.head_sha} is superseded by a new head while it was read`);
  }

  /** The git material of a head: the base branch's head as parent, the head commit's canonical tree, the changed paths. */
  async #material(head) {
    const parent = await this.client.branchHead(this.branch);
    const commit = await this.client.commit(head);
    const entries = await this.client.tree(commit.tree);
    const parentTree = (await this.client.commit(parent)).tree;
    const listing = (await this.client.treeListing(parentTree)).map((e) => ({ path: e.path, mode: e.mode, oid: e.sha }));
    const changes = changedPaths(listing, entries.map((e) => ({ path: e.path, mode: e.mode, oid: e.object })));
    return { tree_oid: commit.tree, body: { repository_id: this.repositoryId, ref: this.ref, parent_oid: parent, tree_sha256: hex(treeSha256(entries)), changes } };
  }

  /** A background step of a record (the decision), tracked so that a test or a close can wait for it. */
  #run(domain, fn) {
    const p = this.store.hold(domain, fn).catch((e) => this.log?.(`gitea: ${domain}: ${e.message}`)).finally(() => this.running.delete(p));
    this.running.add(p);
  }

  /** Every background step done. */
  async settled() { while (this.running.size) await Promise.all([...this.running]); }

  async #supersede(old) {
    if (['refused', 'superseded', 'receipted'].includes(old.state) || old.ended) return;
    if (['dispatched', 'receipt_window_passed'].includes(old.state)) { await this.store.hold(old.domain, () => this.#end(old.domain, 'superseded')); return; } // one the tick holds is ended by it
    // a consumption under way goes on by the store (the tick); once dispatched, its observation ends it superseded
    if (['consuming', 'attempted'].includes(old.state)) return;
    this.store.patch(old.domain, { state: 'superseded', superseded_at: this.now() });
    this.log?.(`gitea: PR ${old.pr_number}: the head ${old.head_sha} is superseded by a new head; its status stays on the old sha`);
  }

  /** The decision of a pending record: inventory, package, approvals, Permit, consumption. */
  async #decide(domain) {
    const inv = await readInventory(this.client, { branch: this.branch, botLogin: this.botLogin });
    this.inventory = { state: inv.state, writers: inv.writers ?? null };
    if (inv.error) this.log?.(`gitea: the inventory cannot be read (${inv.error}): unknown`);
    const rec = this.record(domain);
    if (rec.state !== 'pending') return;
    const sealed = sealForge({ iss: this.iss, workloadId: this.workloadId, pointId: GITEA_POINT_ID, rec });
    this.store.patch(domain, { package_hex: hex(encode(sealed.pkg)), package_digest: hex(sealed.digest) });
    const d = await decide({ approver: this.approver, iss: this.iss, rec: this.record(domain), sealed, targetScope: this.targetScope, executorKid: this.executorKid, workloadId: this.workloadId, now: this.now, sleep: this.sleep, pollS: this.pollS, waitS: this.waitS, log: this.log });
    if (this.record(domain).state !== 'pending') return; // superseded while the approvers decided
    if (d.refused) return this.#decline(domain, d.cause, d.refused);
    if (this.now() >= this.record(domain).deadline) return this.#decline(domain, 'window', `a Permit came after the window of ${this.waitS} s: it is not consumed`);
    this.store.patch(domain, { state: 'permitted', permit: hex(d.bytes), jti: hex(d.payload.get(7)), display_digest: d.display ? hex(d.display) : null, inventory_state: inv.state, writers: inv.writers ?? null });
    return this.#consume(domain);
  }

  /** No Permit: status failure, the record refused, one gitea_rejected alert; nothing is consumed. */
  async #decline(domain, cause, message) {
    this.store.patch(domain, { state: 'refusing', reason: cause, message });
    return this.#refuse(domain, cause, cause === 'window' ? windowText(this.waitS) : DECLINED, message);
  }

  async #refuse(domain, cause, description, message) {
    const rec = this.record(domain);
    if (!rec.rejected_alerted) { this.store.patch(domain, { rejected_alerted: true }); this.#alert('gitea_rejected', { domain, pr_number: rec.pr_number, head_sha: rec.head_sha, cause, message }); }
    this.store.patch(domain, { failure_text: description });
    const s = rec.status_failure ? 201 : await this.#status(domain, 'failure', description); // taken before a stop: not sent again
    if (s === 201) this.store.patch(domain, { state: 'refused' });
    this.log?.(`gitea: PR ${rec.pr_number} head ${rec.head_sha} refused (${cause}): ${message}`);
    return { state: 'REFUSED' };
  }

  /** MIP-FORGE-4: the consumption; its effect is the status success, whose 201 is COMMITTED with REQUEST_DISPATCHED. */
  async #consume(domain) {
    const permit = permitOf(this.record(domain));
    this.store.patch(domain, { state: 'consuming' });
    if (this.store.owes(domain)) {
      // a consumption without its record on the disk would be a restart's "nothing consumed": the Permit waits for the tick's write
      this.store.patch(domain, { state: 'permitted' });
      this.log?.(`gitea: ${domain}: the Permit is not consumed before its record is written; tried again at the tick`);
      return { state: 'PERMITTED' };
    }
    const r = await consumeForge({ cp: this.cp, permit, executorKey: this.executorKey, pointId: GITEA_POINT_ID, ownTargetScope: this.targetScope, now: this.now, effect: () => this.#success(domain) });
    if (!r.activated) {
      // a transient refusal (the inventory unknown): the record waits with its Permit, the tick tries again within the window
      if (r.retry === 'allowed') { this.store.patch(domain, { state: 'permitted' }); this.log?.(`gitea: ${domain}: the consumption was refused for now (${r.reason}); tried again at the tick`); return { state: 'PERMITTED' }; }
      return this.#decline(domain, 'activation', `the consumption was refused (${r.reason ?? 'activation_denied'})`);
    }
    if (r.state === 'COMMITTED') return this.#dispatched(domain);
    if (r.state === 'ATTEMPTED') { this.store.patch(domain, { state: 'attempted', attempted_at: this.now() }); return { state: 'ATTEMPTED' }; }
    return this.#decline(domain, 'activation', `the consumption ended ${r.state} (${r.reason ?? ''})`);
  }

  /** The status success; its 201 is on the record before the store's COMMITTED, and is not sent again for a write that failed. */
  async #success(domain) {
    let s;
    try { s = await this.#status(domain, 'success', `RiftSeal: approved under Permit ${this.record(domain).jti}`); } catch (e) { s = null; this.log?.(`gitea: ${e.message}`); }
    return s === 201 ? { outcome: 'REQUEST_DISPATCHED' } : { deferred: true };
  }

  /** COMMITTED: the status read back (U-230), the record dispatched until the merge is observed. */
  async #dispatched(domain) {
    this.store.patch(domain, { state: 'dispatched', committed_at: this.now() });
    await this.#readBack(domain);
    const rec = this.record(domain);
    this.log?.(`gitea: PR ${rec.pr_number} head ${rec.head_sha}: Permit ${rec.jti} consumed, status success (COMMITTED); the merge is observed next`);
    return { state: 'COMMITTED', jti: rec.jti };
  }

  /** U-230: the combined status of the head, once per record: a stop before it was written, or a read that failed, does it at the next observation. */
  async #readBack(domain) {
    const rec = this.record(domain);
    if (rec.status_read_at) return;
    try {
      const c = await this.client.combinedStatus(rec.head_sha);
      const ours = (c?.statuses ?? []).filter((x) => x?.context === GITEA_CONTEXT).sort((a, b) => (b.id ?? 0) - (a.id ?? 0));
      const creator = ours[0]?.creator?.login ?? null;
      const foreign = [...new Set(ours.map((x) => x?.creator?.login ?? null).filter((l) => l !== this.botLogin))];
      // U-230: the receipt names a foreign creator when there is one (the bot's own status beside it is not the context's only writer)
      // tool-gate-1 (review-070 combined-status-egylap): a read-back that is not whole is named, with what it read; fix-082: in the one
      // write that says the status was read, so that a stop leaves both, or neither and the status is read again with its alert
      this.store.patch(domain, { status_creator: foreign.length ? foreign.join(', ') : creator, status_read_at: this.now(), ...(c?.truncated ? { status_truncated: c.truncated } : {}) });
      if (c?.truncated) this.log?.(`gitea: the combined status of ${rec.head_sha} was not read whole (${c.truncated}): a "${GITEA_CONTEXT}" status beyond it is not seen`);
      if (foreign.length) this.#alert('gitea_context_foreign', { domain, pr_number: rec.pr_number, head_sha: rec.head_sha, creators: foreign, message: `the "${GITEA_CONTEXT}" status of ${rec.head_sha} has a creator that is not the bot user ${this.botLogin}: ${foreign.join(', ')} (U-230)` });
    } catch (e) { this.log?.(`gitea: the status of ${rec.head_sha} cannot be read back (${e.message}); read again before the merge is observed`); }
  }

  /** MIP-FORGE-4: a push to the base ref whose `after` is a dispatched PR's merge commit. */
  async #observePush(after) {
    let n = 0;
    for (const rec of this.store.all().filter((r) => r.state === 'dispatched' || (r.state === 'receipt_window_passed' && !r.ended))) {
      try {
        const r = await this.store.hold(rec.domain, () => this.#observe(rec.domain, { after }));
        if (r && r.state !== 'RECEIPT_WINDOW_PASSED') n += 1;
      } catch (e) { this.log?.(`gitea: ${rec.domain}: ${e.message}`); }
    }
    return { state: n ? 'OBSERVED' : 'IGNORED' };
  }

  /**
   * A dispatched record by its PR: merged (push when the pushed `after` is the merge commit, else poll), closed, or a new head. fix-082:
   * the receipt window ends with a reading that finds the PR open, the last one; an end this reading finds still gets its receipt.
   * fix-083: a reading says what was so when it was sent: one sent inside the window does not end it, however late its answer comes.
   */
  async #observe(domain, { after = null } = {}) {
    await this.#readBack(domain);
    const rec = this.record(domain);
    const sent = this.now();
    let pr;
    try { pr = await this.client.pull(rec.pr_number); } catch (e) { this.log?.(`gitea: PR ${rec.pr_number} cannot be read (${e.message}); observed later`); return this.#windowEnds(domain, { unread: true }); }
    if (pr?.merged === true && oidBytes(pr.merge_commit_sha)) {
      const via = after && after === pr.merge_commit_sha ? 'push' : 'poll';
      this.store.patch(domain, { merged: true, merge_commit_sha: pr.merge_commit_sha, observed_via: via, observed_at: this.now() });
      return this.#end(domain, 'merged');
    }
    if (pr?.state === 'closed') return this.#end(domain, 'closed');
    if (pr?.head?.sha && pr.head.sha !== rec.head_sha) { const r = await this.#end(domain, 'superseded'); await this.evaluate(rec.pr_number); return r; }
    return this.#windowEnds(domain, { at: sent });
  }

  /** After a reading without an end: whether the window ended now; a PR that cannot be read is read again until the Permit's end. */
  #windowEnds(domain, { unread = false, at = this.now() } = {}) {
    if (this.record(domain).state !== 'dispatched') return null;
    return this.#windowPassed(domain, { unread, at }) ? { state: 'RECEIPT_WINDOW_PASSED' } : null;
  }

  /** A dispatched record ends: merged (TRANSITION_OBSERVED), or closed or superseded (REQUEST_DISPATCHED); then its receipt. */
  async #end(domain, how) {
    await this.#readBack(domain);
    this.store.patch(domain, { ended: how, ...(how === 'merged' ? {} : { merged: false, observed_via: null }) });
    if (this.#windowPassed(domain)) {
      const rec = this.record(domain);
      this.log?.(`gitea: PR ${rec.pr_number} head ${rec.head_sha}: ${how} after the receipt window: no receipt`);
      return { state: 'RECEIPT_WINDOW_PASSED' };
    }
    this.store.patch(domain, { state: 'receipt_pending' });
    return this.#receipt(domain);
  }

  /**
   * U-240: whether the receipt window of a record is over; its first time is the state receipt_window_passed and one alert. fix-082: the
   * window is that of the observation; a record whose end was observed (or that cannot be read) has until the Permit's end.
   */
  #windowPassed(domain, { unread = false, at = this.now() } = {}) {
    const rec = this.record(domain);
    if (rec.state === 'receipt_window_passed') return true;
    const permit = permitOf(rec);
    const end = rec.ended || unread ? permit.payload.get(4) : Math.min(permit.payload.get(6) + this.observeWindowS, permit.payload.get(4));
    if (at <= end || receiptWritten(this.receiptDir, permit.bytes)) return false;
    this.store.patch(domain, { state: 'receipt_window_passed', window_passed_at: this.now() });
    const message = `the receipt window of PR ${rec.pr_number} head ${rec.head_sha} ended ${end - permit.payload.get(6)} s after the Permit ${rec.jti} was issued: the status success stays, and ${rec.ended ? `the pull request, ${rec.ended}, has no receipt` : 'a merge observed from here on has no valid receipt'}`;
    this.#alert('gitea_receipt_window', { domain, pr_number: rec.pr_number, head_sha: rec.head_sha, jti: rec.jti, message });
    this.log?.(`gitea: ${message}`);
    return true;
  }

  async #receipt(domain) {
    if (this.#windowPassed(domain)) return { state: 'RECEIPT_WINDOW_PASSED' };
    const rec = this.record(domain);
    const permit = permitOf(rec);
    const merged = rec.ended === 'merged';
    let receipt;
    try {
      receipt = writeForgeReceipt({
        iss: this.iss, cp: this.cp, executorKey: this.executorKey, workloadId: this.workloadId, owner: this.ownerPin, issuerKey: this.issuerKey,
        policyBytes: this.policyBytes, mandateBytes: this.mandateBytes, mandateHistory: this.mandateHistory, receiptDir: this.receiptDir, now: this.now,
        rec, permit, outcome: merged ? 'TRANSITION_OBSERVED' : 'REQUEST_DISPATCHED', observedTipOid: merged ? rec.merge_commit_sha : null,
        observedVia: merged ? rec.observed_via : null, inventoryAtConsumption: rec.inventory_state, writers: Array.isArray(rec.writers) ? rec.writers.length : null,
        evidence: giteaEvidence(rec, { htmlBase: this.htmlBase, writers: rec.writers }),
        extra: { name: GITEA_FILE, json: giteaRecord(rec, { host: this.host, owner: this.owner, repo: this.repo, context: GITEA_CONTEXT }) },
      });
    } catch (e) { return this.#receiptFailed(domain, `the receipt was not written: ${e.message}`); }
    if (receipt.verifier.exitCode !== 0) return this.#receiptFailed(domain, `the verifier reads the receipt ${receipt.path} with exit ${receipt.verifier.exitCode}`, receipt.path);
    this.lastReceipt = receipt;
    this.store.patch(domain, { state: 'receipted', receipt_path: receipt.path, receipt_error: null });
    this.log?.(`gitea: PR ${rec.pr_number} head ${rec.head_sha}: the receipt ${receipt.path} (${merged ? `TRANSITION_OBSERVED, ${rec.observed_via}` : `REQUEST_DISPATCHED, ${rec.ended}`})`);
    return { state: 'RECEIPTED', path: receipt.path };
  }

  #receiptFailed(domain, message, path = null) {
    const rec = this.store.patch(domain, { state: 'receipt_pending', receipt_error: message, receipt_path: path });
    this.log?.(`gitea: ${message}; retried at the next tick`);
    if (!rec.receipt_alerted) { this.store.patch(domain, { receipt_alerted: true }); this.#alert('gitea_receipt_failed', { domain, jti: rec.jti, message }); }
    return { state: 'RECEIPT_PENDING' };
  }

  /**
   * The tick: first the writes that are owed; then the window's end of a pending record, a failure status not taken, a Permit that waits for its consumption, a stop between
   * the gate's writes and the store's (by the store's record of the jti), the merge observed by poll, a receipt not written.
   */
  async tick() {
    const out = [];
    this.store.write();
    for (const key of Object.keys(this.records)) {
      try {
        await this.#pendingAgain(key);
        const r = await this.store.hold(key, () => this.#tickOne(key));
        if (r) out.push({ domain: key, state: r.state });
      } catch (e) { this.log?.(`gitea: ${key}: ${e.message}`); }
    }
    return out;
  }

  /**
   * tool-gate-1 (MIP 1.2be, MIP-FORGE-4, review-070 pending-status-nem-ismétlődik): a pending status Gitea has not taken (no 201 on the
   * record) is sent again at every tick until its 201 or the end of the window, also while the approvers decide (the record is held).
   */
  async #pendingAgain(domain) {
    const rec = this.record(domain);
    if (rec?.state !== 'pending' || rec.status_pending || this.now() >= rec.deadline) return;
    await this.#status(domain, 'pending', AWAITING);
  }

  async #tickOne(domain) {
    const rec = this.record(domain);
    if (!rec) return null;
    if (rec.state === 'pending' && this.now() >= rec.deadline) return this.#decline(domain, 'window', `no decision within ${this.waitS} s`);
    if (rec.state === 'pending' && !rec.package_digest) { await this.#decide(domain); return { state: this.record(domain).state.toUpperCase() }; }
    if (rec.state === 'refusing') return this.#refuse(domain, rec.reason, rec.failure_text ?? DECLINED, rec.message ?? rec.reason);
    if (rec.state === 'permitted') {
      if (this.now() >= rec.deadline) return this.#decline(domain, 'window', `no consumption within ${this.waitS} s`);
      const inv = await readInventory(this.client, { branch: this.branch, botLogin: this.botLogin });
      this.inventory = { state: inv.state, writers: inv.writers ?? null };
      if (this.record(domain).state !== 'permitted') return null; // superseded while the inventory was read
      this.store.patch(domain, { inventory_state: inv.state, writers: inv.writers ?? null });
      return this.#consume(domain);
    }
    if (rec.state === 'consuming' || rec.state === 'attempted') return this.#resume(domain);
    if (rec.state === 'dispatched' || (rec.state === 'receipt_window_passed' && !rec.ended)) return this.#observe(domain);
    if (rec.state === 'receipt_pending') return this.#receipt(domain);
    return null;
  }

  /** MIP-FORGE-4 (the pattern of fix-060): a consuming or attempted record goes on by the store's record of its jti. */
  async #resume(domain) {
    const rec = this.record(domain);
    const state = storeStateOf(this.cp, rec.jti);
    if (!state) return this.#decline(domain, 'restart', `the consumption of jti ${rec.jti} has no store record (it stopped before it): the Permit was not consumed`);
    if (state !== 'ATTEMPTED' && state !== 'COMMITTED') return this.#decline(domain, 'restart', `the consumption of jti ${rec.jti} is ${state} in the store`);
    // a store write that failed left its record in the store's memory: written again first, and until then nothing goes out for it
    this.cp.store.check(this.cp.lease());
    if (state === 'COMMITTED') return this.#dispatched(domain);
    // ATTEMPTED: the status success, unless its 201 is on the record already (a stop between the 201 and the store's COMMITTED)
    if (!rec.status_success) {
      const s = await this.#success(domain);
      if (!s.outcome) { this.store.patch(domain, { state: 'attempted' }); return { state: 'ATTEMPTED' }; }
    }
    this.cp.store.commit(new Uint8Array(Buffer.from(rec.jti, 'hex')), { outcome: 'REQUEST_DISPATCHED' }, this.cp.lease());
    return this.#dispatched(domain);
  }

  start(intervalS = GITEA_TICK_S) { this.timer = setInterval(() => { this.tick().catch((e) => this.log?.(`gitea: ${e.message}`)); }, intervalS * 1000); this.timer.unref?.(); }

  /** The ticks end; what is owed is tried once more. */
  stop() { if (this.timer) clearInterval(this.timer); this.timer = null; this.store.write(); }
}

export { TreeError };
