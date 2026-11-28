// The hosted consumption point (`app`, MIP-GIT-15, MIP-GIT-17, MIP-GIT-27): the GitHub-side required check. By webhook event:
// `pull_request` → reading check (activation with `check: read`, does not consume, its decision does not replace the consumer);
// `merge_group` → consuming check: inventory reread (MIP-GIT-28), the trailers of the PR head commit (Permit-Proof,
// CodeRifts-Permit, CodeRifts-Package), the full activation at the issuer (nonce `parent_oid ‖ tree_oid`), ATTEMPTED in the
// store, the target check (parent lists, tree, `tree_sha256`), check-run `success` → the merge queue merges once every required
// check is satisfied, asynchronously; the ref is read back once (the first poll): at the group head → COMMITTED TRANSITION_OBSERVED
// with the receipt, otherwise the activation stays ATTEMPTED and the transition observer (observer.js, MIP 1.2as U-190) decides
// from the `push` event, the `merge_group` `destroyed` event and a bounded poll. The check run's conclusion is written once and not
// patched; its summary is a display, patched by the observer after the decision (1.2at U-201).
// `push` → the observer, then reconciliation with the issuer (secondary source).
// P3b: the check takes the Permit and the package from the separate Permit chain repo (permit-chain.js, by the trailer's
// CodeRifts-Permit-Digest); the check's own rejections before activation (missing or malformed trailer, foreign aud, Permit not
// found on the chain, shape of the evidence and the parent list) are recorded with `check_rejected` in the MIP-OBJ-42 record (the
// 1.2ao enum extension), the issuer's rejection with `activation_denied`; after a failed target check, a signed failure report
// accompanies the REJECTED diff_mismatch record.
import { createHash } from 'node:crypto';
import { decode } from '../../cbor.js';
import { permitTrailers } from './trailers.js';
import { fetchTree, treeSha256, TreeError } from './tree.js';
import { gitActionDigest } from '../package.js';
import { findPermit, ChainError } from './permit-chain.js';
import { failureReportPayload, signFailureReport } from './failure-report.js';
import { TransitionObserver } from './observer.js';

export const CHECK_NAME = 'riftseal';
/** agent-auth-2a (MIP-GIT-23): a consumption in observe with writers outside the executor, refused by name. */
export const E_INVENTORY_WRITERS = 'E_INVENTORY_WRITERS';
/** hosted-sweep-1 (4): the compare's page size of the PR count (the REST maximum). */
const COMPARE_PAGE = 100;
/**
 * hosted-sweep-1 (16): the most compare pages the PR count reads (1000 commits). The count runs in the webhook handler of the merge
 * group, so it is bounded whatever GitHub answers: a merge queue group is a handful of PRs, GitHub's own unpaginated compare ends at
 * 250 commits, and a group beyond this ceiling is a truncated compare (an unknown count), not a longer wait.
 */
export const MAX_COMPARE_PAGES = 10;
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

/** Reads the evidence (COSE_Sign1) payload without verification: the nonce and the target_scope_hash (the issuer verifies). */
function evidenceFields(proof) {
  try {
    const p = decode(decode(proof)[2]);
    return p instanceof Map && p.get('nonce')?.length === 40 ? { nonce: p.get('nonce'), tsh: p.get('target_scope_hash') } : null;
  } catch { return null; }
}

export class HostedCheck {
  /**
   * @param o { app (the check App client), scope { owner, repo, ref, repositoryId }, chain { owner, repo } (the Permit chain repo),
   *   cp (ConsumptionPoint), executorKey (the consumption point's registered key: signer of the failure report), reportFailure(async bytes),
   *   refreshInventory(), enforceAllowed(), attesting (whether the store has a TPM), writeReceipt(async o), onPush(payload),
   *   observe { pollS, windowS, file, log, step } (the transition observer, U-190), writersAtConsumption () => { count, keys } and
   *   observeAllowed () => bool (agent-auth-2a, MIP-GIT-23: the inventory's writer count outside the executor and its observe rule),
   *   faults { permitSource(digestHex), packageSource(digestHex) }: only for fault injection in tests }
   */
  constructor(o) {
    Object.assign(this, o);
    this.aud = `${o.app.appId}:${o.app.installationId}`;
    this.audit = [];
    this.runs = [];
    this.inflight = new Map(); // live-7: `${kind}:${head}` → the run in flight (kind: pr, mg)
    this.observer = new TransitionObserver({
      app: o.app, scope: o.scope, cp: o.cp, writeReceipt: (r) => this.writeReceipt(r), now: () => o.cp.now(), ...(o.observe ?? {}),
      enforceFor: (e) => this.attesting === true && e.pr_count === 1 && this.enforceAllowed(),
    });
  }

  /**
   * live-7: one run per head at a time: a second request for a head in flight (a webhook redelivery, the poll fallback) gets the
   * result of the run in flight instead of a second run. @param kind 'pr' (the reading check) or 'mg' (the consuming check)
   */
  once(kind, head, fn) {
    const key = `${kind}:${head}`;
    if (this.inflight.has(key)) return this.inflight.get(key);
    const run = Promise.resolve().then(fn).finally(() => this.inflight.delete(key));
    this.inflight.set(key, run);
    return run;
  }

  inFlight(kind, head) { return this.inflight.has(`${kind}:${head}`); }

  async handle(event, payload) {
    if (event === 'pull_request' && ['opened', 'synchronize', 'reopened'].includes(payload.action)) return this.once('pr', payload.pull_request?.head?.sha, () => this.pullRequest(payload));
    if (event === 'merge_group' && payload.action === 'checks_requested') return this.once('mg', payload.merge_group?.head_sha, () => this.mergeGroup(payload));
    // the step of a destroyed event is `merge_group.destroyed`; the observer's decision is its own step (transition.*)
    if (event === 'merge_group' && payload.action === 'destroyed') return { ok: null, state: 'DESTROYED', observed: (await this.observer.onMergeGroupDestroyed(payload))?.state ?? null };
    if (event === 'push') {
      await this.observer.onPush(payload);
      return this.onPush ? this.onPush(payload) : null;
    }
    return { ignored: event };
  }

  #base() { return `/repos/${this.scope.owner}/${this.scope.repo}`; }

  async #commit(sha) {
    const r = await this.app.call('GET', `${this.#base()}/git/commits/${sha}`);
    return r.status === 200 ? r.body : null;
  }

  /**
   * POST a check run. hosted-sweep-1 (3): `created` only for HTTP 201 with an id (GitHub's answer to a created check run); the HTTP
   * status is kept, so that a caller decides on a refused creation instead of reading an id that is not there.
   */
  async #checkRun(headSha, { status = 'completed', conclusion, title, summary }) {
    const r = await this.app.call('POST', `${this.#base()}/check-runs`, { body: { name: CHECK_NAME, head_sha: headSha, status, ...(conclusion ? { conclusion } : {}), output: { title, summary } } });
    this.runs.push(r.body);
    const created = r.status === 201 && Number.isSafeInteger(r.body?.id);
    if (!created) this.log?.(`check run not created: POST check-runs for ${headSha} answered HTTP ${r.status} (${title})`);
    return { ...(r.body ?? {}), created, httpStatus: r.status };
  }

  /** MIP-OBJ-42 record: `check_rejected` for the check's own rejection, `activation_denied` for the issuer's. */
  #deny(headSha, reason, { jti = null, packageDigest = null, kind = 'check_rejected' } = {}) {
    this.audit.push({ jti, package_digest: packageDigest, at: this.cp.now(), reason: kind, retry: 'none', detail: reason });
    return this.#checkRun(headSha, { conclusion: 'failure', title: 'RiftSeal: rejected', summary: reason }).then(() => ({ ok: false, reason }));
  }

  /**
   * live-6: the activation rejection as the check run and the runtime log say it: the code (a local E_ code, else the MIP-OBJ-42
   * reason), the consumption point's own detail when it has one, and the retry; no jti and no task_id. The issuer's own reason is
   * never here (it can name a canary hit, MIP-PROTO-17): the runtime logs it on the issuer side ("activation rejected (issuer)").
   */
  #denied(r) {
    const code = /^E_[A-Z0-9_]+$/.test(r.detail ?? '') ? r.detail : r.reason;
    const local = r.detail && code !== r.detail ? `: ${String(r.detail).replace(/\b[0-9a-f]{32}\b/g, '<jti>')}` : '';
    const where = r.reason === 'activation_denied' && !r.detail ? '; the issuer\'s reason is in the issuer\'s own log, not shown to the consumer (MIP-PROTO-17)' : '';
    const line = `activation rejected: ${code}${local} (retry: ${r.retry})${where}`;
    this.log?.(line);
    return line;
  }

  /** The trailers, the Permit and the evidence from the PR head commit; on error { error }. */
  async #proofOf(prHead) {
    const c = await this.#commit(prHead);
    if (!c) return { error: 'the PR head commit cannot be read' };
    const t = permitTrailers(c.message);
    if (!t.ok) return { error: t.reason };
    let found;
    try { found = await this.#fromChain(t.permitDigest, t.jti); } catch (e) { if (e instanceof ChainError) return { error: `the Permit chain is invalid: ${e.message}`, t }; throw e; }
    if (!found) return { error: 'the Permit is not found on the chain (CodeRifts-Permit-Digest, MIP-GIT-7)', t };
    const permit = { bytes: found.permitBytes, payload: found.permitPayload };
    if (hex(permit.payload.get(7)) !== t.jti) return { error: 'the jti of the Permit found on the chain is not the jti of the CodeRifts-Permit trailer', t };
    if (hex(permit.payload.get('package_digest')) !== t.packageDigest) return { error: 'CodeRifts-Package is not the Permit package_digest (MIP-GIT-12)', t };
    if (permit.payload.get(3) !== this.aud) return { error: `the Permit aud is not this consumer's identifier (${this.aud}, MIP-PROTO-24)`, t };
    const ev = evidenceFields(t.proof);
    if (!ev) return { error: 'Permit-Proof is not activation-evidence (nonce: parent_oid ‖ tree_oid, 40 bytes)', t };
    return { commit: c, t, permit, pkg: found.packagePayload, chainOid: found.oid, ev, parent: hex(ev.nonce.slice(0, 20)), tree: hex(ev.nonce.slice(20)) };
  }

  /** The Permit and the package from the chain; the tests' internal world can override it for fault injection (faults). */
  async #fromChain(digestHex, jtiHex = null) {
    if (this.faults?.permitSource) {
      const p = this.faults.permitSource(digestHex);
      return p ? { permitBytes: p.bytes, permitPayload: p.payload, packagePayload: this.faults.packageSource(hex(p.payload.get('package_digest'))), oid: null } : null;
    }
    return findPermit(this.app, this.chain, digestHex, { jti: jtiHex }); // receipt-ref-1: the CodeRifts-Permit trailer's jti, the index
  }

  /** Reading check (MIP-GIT-17): does not consume, does not write to the store. */
  async pullRequest(payload) {
    const head = payload.pull_request.head.sha;
    const x = await this.#proofOf(head);
    if (x.error) return this.#deny(head, x.error, { jti: x.t?.jti ?? null });
    if (x.commit.parents.length !== 1 || x.commit.parents[0].sha !== x.parent || x.commit.tree.sha !== x.tree) return this.#deny(head, 'the parent list of the PR head commit is not [parent_oid], or its tree is not the tree_oid (MIP-GIT-11)', { jti: x.t.jti });
    const r = await this.cp.consume({ permitBytes: x.permit.bytes, permit: x.permit.payload, evidence: x.t.proof, targetScopeHash: x.ev.tsh, check: 'read', runId: `pr-${payload.pull_request.number}-${head}`, git: new Map([['parent_oid', raw(x.parent)], ['tree_oid', raw(x.tree)]]), effect: async () => ({ outcome: 'REQUEST_DISPATCHED' }) });
    // an already consumed jti (the store has its record): the Permit is single-use, a second PR with it is refused by name
    if (r.idempotent) return this.#deny(head, `the Permit is already consumed (jti ${x.t.jti}, state ${r.record.get('state')}): a Permit is used once (MIP-PROTO-9)`, { jti: x.t.jti, kind: 'activation_denied' });
    if (!r.activated) return this.#deny(head, `reading ${this.#denied(r)}`, { jti: x.t.jti, kind: 'activation_denied' });
    await this.#checkRun(head, { conclusion: 'success', title: 'RiftSeal: reading check', summary: 'the Permit is valid; the reading check does not consume, consumption happens on the merge_group check (MIP-GIT-17)' });
    return { ok: true, read: true };
  }

  /**
   * The PR count of the merge group: the number of two-parent (merge) commits on the base…head first-parent chain. hosted-sweep-1 (4):
   * the compare is read page by page up to its total_commits (without the field, until a page is not full); a compare that lists
   * fewer commits than total_commits (GitHub's paginated ceiling), or whose first-parent walk does not reach the base, is truncated:
   * the count is not known. hosted-sweep-1 (15, 16): an answer that is not 200 with a commit list is truncated too (fail closed, its
   * HTTP status the reason); at most ceil(total_commits / 100) pages, and never more than MAX_COMPARE_PAGES (a missing or unsafe
   * total_commits: MAX_COMPARE_PAGES), a ceiling reached before the end is truncated; the first-parent walk keeps the commits it saw,
   * and a commit seen again (a cycle) is truncated. @returns { count (a number, or null when not known), truncated, why, listed, total }
   */
  async #prCount(baseSha, headSha) {
    const commits = [];
    let total = null; let pages = MAX_COMPARE_PAGES; let ended = false;
    const cut = (why) => ({ count: null, truncated: true, why, listed: commits.length, total });
    for (let page = 1; page <= pages; page += 1) {
      const r = await this.app.call('GET', `${this.#base()}/compare/${baseSha}...${headSha}`, { query: { per_page: COMPARE_PAGE, page } });
      if (r.status !== 200 || !Array.isArray(r.body?.commits)) return cut(`answered HTTP ${r.status}${r.status === 200 ? ' without a commit list' : ''} on page ${page}`);
      if (page === 1) {
        total = Number.isSafeInteger(r.body.total_commits) && r.body.total_commits >= 0 ? r.body.total_commits : null;
        if (total !== null) pages = Math.min(Math.ceil(total / COMPARE_PAGE), MAX_COMPARE_PAGES);
      }
      commits.push(...r.body.commits);
      ended = total !== null ? commits.length >= total : r.body.commits.length < COMPARE_PAGE;
      if (ended || r.body.commits.length === 0) { ended = true; break; }
    }
    if (total !== null && commits.length < total) return cut(`lists ${commits.length} of its ${total} commits`);
    if (!ended) return cut(`lists ${commits.length} commits on ${MAX_COMPARE_PAGES} pages (MAX_COMPARE_PAGES) without an end and without total_commits`);
    const by = new Map(commits.map((c) => [c.sha, c]));
    const seen = new Set();
    let n = 0; let s = headSha;
    for (; s && s !== baseSha && by.has(s); s = by.get(s).parents?.[0]?.sha) {
      if (seen.has(s)) return cut(`gives a first-parent chain that returns to ${s} (a cycle)`);
      seen.add(s);
      if (by.get(s).parents.length > 1) n += 1;
    }
    if (s !== baseSha) return cut(`gives a first-parent walk from the head that does not reach the base ${baseSha}`);
    return { count: n, truncated: false, why: null, listed: commits.length, total };
  }

  /** The tree's tree_sha256 from the REST API; null for an unreadable tree. */
  async #treeSha(treeOid) {
    try { return treeSha256(await fetchTree(this.app, this.scope, treeOid)); } catch (e) { if (e instanceof TreeError) return null; throw e; }
  }

  /**
   * The target check after activation (MIP-GIT-11, MIP-GIT-17): failure → REJECTED diff_mismatch and a failure report.
   * The expected tree_sha256 is that of the Permit-Proof tree_oid tree, if the binding's action_digest matches it (otherwise null).
   * @returns { reason | null, expected, observed }
   */
  async #targetCheck(head, x) {
    const binding = x.pkg?.get('bindings')?.[x.permit.payload.get('binding_index')];
    const bound = (tsha) => tsha && binding && same(binding.get('action_digest'), gitActionDigest({ repositoryId: this.scope.repositoryId, ref: this.scope.ref, parentOid: raw(x.parent), treeSha256: tsha }));
    const proofTree = await this.#treeSha(x.tree);
    const expected = bound(proofTree) ? proofTree : null;
    const observed = await this.#treeSha(head.tree.sha);
    const out = (reason) => ({ reason, expected, observed });
    if (head.parents.length !== 2 || head.parents[0].sha !== x.parent) return out('the parent list of the merge result commit is not [parent_oid, PR head] (the group base is not the parent_oid)');
    if (head.tree.sha !== x.tree) return out('the merge result tree is not the Permit-Proof tree_oid');
    if (x.commit.parents.length !== 1 || x.commit.parents[0].sha !== x.parent) return out('the parent list of the PR head commit is not [parent_oid]');
    if (!observed) return out('the merge result tree cannot be read completely');
    if (!bound(observed)) return out('the tree_sha256 of the merge result tree is not the one bound in the Permit (MIP-GIT-9, MIP-GIT-10)');
    return out(null);
  }

  /** The failure report (MIP-GIT-17): a check-run, the report with the check-run id to the issuer, then the check-run failure with the digest. */
  async #failureReport(mg, head, x, tc) {
    const run = await this.#checkRun(mg.head_sha, { status: 'in_progress', title: 'RiftSeal: target check failed', summary: tc.reason });
    const payload = failureReportPayload({
      jti: x.permit.payload.get(7), iat: this.cp.now(), parentOid: raw(x.parent), measuredHeadOid: raw(mg.head_sha), reason: tc.reason,
      packageDigest: x.permit.payload.get('package_digest'), parents: head.parents.map((p) => raw(p.sha)),
      expectedTreeSha256: tc.expected, observedTreeSha256: tc.observed, checkRunId: run.id,
    });
    const bytes = signFailureReport(payload, this.executorKey);
    const sha = createHash('sha256').update(bytes).digest('hex');
    const issuer = this.reportFailure ? await this.reportFailure(bytes) : null;
    await this.app.call('PATCH', `${this.#base()}/check-runs/${run.id}`, { body: { status: 'completed', conclusion: 'failure', output: { title: 'RiftSeal: target check failed', summary: JSON.stringify({ reason: tc.reason, failure_report_sha256: sha }) } } });
    return { bytes, payload, sha256: sha, checkRunId: run.id, issuer };
  }

  /** Consuming check (MIP-GIT-17): the full activation is rerun; the merge follows the check `success`. */
  async mergeGroup(payload) {
    const mg = payload.merge_group;
    const inventory = await this.refreshInventory();
    const head = await this.#commit(mg.head_sha);
    const prHead = head?.parents[1]?.sha;
    if (!prHead) return this.#deny(mg.head_sha, 'the merge_group commit has no PR head (second parent)');
    const x = await this.#proofOf(prHead);
    if (x.error) return this.#deny(mg.head_sha, x.error, { jti: x.t?.jti ?? null });
    // agent-auth-2a (D5, MIP-GIT-23): the writers outside the executor at the moment of consumption. In observe (no attesting store)
    // the consumption needs none: observeAllowed() is the inventory's rule; a tainted or unknown inventory alone is recorded in the
    // receipt as before (MIP-CONF-624), a writer is refused by name. In enforce the consumption goes on, the receipt carries no
    // INVENTORY_CLEAN, and the count is the receipt's writers_outside_executor_at_consumption (1.2as U-198), in the runtime log and in
    // the check run summary.
    const w = this.writersAtConsumption?.() ?? { count: null, keys: [] };
    if (!this.attesting && w.count > 0 && !(this.observeAllowed?.() ?? false)) {
      const reason = `${E_INVENTORY_WRITERS}: ${w.count} writer(s) outside the executor at consumption (${w.keys.join(', ')}); observe consumes only with none (MIP-GIT-23)`;
      this.log?.(`consumption refused: ${reason}`);
      return this.#deny(mg.head_sha, reason, { jti: x.t.jti, packageDigest: x.permit.payload.get('package_digest') });
    }
    const writersNote = w.count > 0 ? `; ${w.count} writer(s) outside the executor at consumption (${w.keys.join(', ')}): the receipt carries no INVENTORY_CLEAN (MIP-GIT-23)` : '';
    if (writersNote) this.log?.(`consumption with writers: ${w.count} writer(s) outside the executor (${w.keys.join(', ')}); no INVENTORY_CLEAN in the receipt`);
    // hosted-sweep-1 (4): a PR count the compare cannot give in full is never a guess: with an attesting store the consumption goes on
    // with an unknown count (null: no enforcement, the receipt's merge_group_size null); without one it is refused before the
    // activation (E_MERGE_GROUP_SIZE, the receipt rule of MIP-DIV-8 / MIP-GIT-17 on the size of the group)
    const pc = await this.#prCount(mg.base_sha, mg.head_sha);
    if (pc.truncated && !this.attesting) {
      const why = `E_MERGE_GROUP_SIZE: the merge group's compare ${pc.why}, so its PR count is not known; without an attesting store this consumption needs it (MIP-GIT-17)`;
      this.log?.(`consumption refused: ${why}`);
      return this.#deny(mg.head_sha, why, { jti: x.t.jti, packageDigest: x.permit.payload.get('package_digest') });
    }
    if (pc.truncated) this.log?.(`consumption with an unknown PR count: the merge group's compare ${pc.why}; the receipt's merge_group_size is null`);
    const prCount = pc.count;
    let reason = null; let merged = null; let failureReport = null; let firstSha = null;
    const effect = async () => {
      const tc = await this.#targetCheck(head, x);
      reason = tc.reason;
      if (reason) {
        failureReport = await this.#failureReport(mg, head, x, tc);
        return { rejected: true, reason: 'diff_mismatch' };
      }
      merged = await this.#checkRun(mg.head_sha, { conclusion: 'success', title: 'RiftSeal: consuming check', summary: `activated; the receipt is written when the merge queue transition is observed (MIP-GIT-3)${writersNote}` });
      // hosted-sweep-1 (3): the activation is the Permit's single use and comes first (MIP-PROTO-11: ATTEMPTED before the effect, the
      // check run is the effect), so a check run that was not created cannot give the Permit back. It is not left half active: a refusal
      // (4xx: GitHub did not create it, so nothing can merge on it) is REJECTED `other`; any other answer (5xx, no answer: it may exist)
      // is RECONCILING (UNCERTAIN); the observer is not started either way
      if (!merged.created) {
        reason = `the consuming check run was not created (HTTP ${merged.httpStatus}); the activation stands, the Permit is used`;
        this.log?.(`consumption: ${reason}`);
        return merged.httpStatus >= 400 && merged.httpStatus < 500 ? { rejected: true, reason: 'other' } : { reconciling: true, reason: 'check_run_unknown' };
      }
      // the first poll: one readback is not a CAS verdict (U-190); the queue merges after every required check, asynchronously
      const ref = await this.app.call('GET', `${this.#base()}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
      firstSha = ref.status === 200 ? ref.body.object.sha : null;
      if (firstSha === mg.head_sha) {
        // hosted-sweep-1 (1): the entry before the consumption point's COMMITTED, so that a crash after it is resumed at the receipt
        this.observer.add({ jti: x.t.jti, head: mg.head_sha, base: mg.base_sha, permitBytes: x.permit.bytes, prCount, inventory, writers: w.count, writerKeys: w.keys, checkRunId: merged.id, startedAt: this.cp.store.recordOf(raw(x.t.jti))?.get('attempted_at') ?? this.cp.now(), observedBy: 'readback' });
        return { outcome: 'TRANSITION_OBSERVED' };
      }
      return { deferred: true };
    };
    const r = await this.cp.consume({ permitBytes: x.permit.bytes, permit: x.permit.payload, evidence: x.t.proof, targetScopeHash: x.ev.tsh, check: 'consume', git: new Map([['parent_oid', raw(x.parent)], ['tree_oid', raw(x.tree)]]), targetKind: 'git', effect });
    // MIP 1.2ap U-74 (MIP-CONF-437): a rerun for an already consumed jti is an idempotent read of the stored record, without a new activation
    if (r.idempotent) return { ok: r.record.get('state') === 'COMMITTED', idempotent: true, state: r.record.get('state'), reason: r.record.get('reason') ?? null };
    if (!r.activated) return this.#deny(mg.head_sha, this.#denied(r), { jti: x.t.jti, packageDigest: x.permit.payload.get('package_digest'), kind: 'activation_denied' });
    if (r.deferred) {
      // ATTEMPTED: the observer decides (push, merge_group destroyed, poll); the readback above is its first poll
      const jti = x.t.jti;
      const e = this.observer.add({ jti, head: mg.head_sha, base: mg.base_sha, permitBytes: x.permit.bytes, prCount, inventory, writers: w.count, writerKeys: w.keys, checkRunId: merged.id, startedAt: this.cp.store.recordOf(raw(jti))?.get('attempted_at') ?? this.cp.now() });
      const first = await this.observer.catchUp(e, firstSha);
      return first ?? { ok: null, state: 'ATTEMPTED', pending: true, jti, prCount, inventory, checkRunId: merged.id };
    }
    if (r.state !== 'COMMITTED') return { ok: false, state: r.state, reason: r.reason, detail: reason, prCount, inventory, failureReport };
    // the readback saw the group head: COMMITTED is written; the receipt goes through the observer (a failure stays receipt_pending)
    this.faults?.at?.('readback:after-commit'); // tests only: a crash between the store's COMMITTED and the observer's take-over
    return this.observer.committed({ jti: x.t.jti, head: mg.head_sha, base: mg.base_sha, permitBytes: x.permit.bytes, prCount, inventory, writers: w.count, writerKeys: w.keys, checkRunId: merged.id, startedAt: this.cp.store.recordOf(raw(x.t.jti))?.get('attempted_at') ?? this.cp.now() });
  }

  /** The final result of a merge group activation: immediately, or when the observer decides (a pending result). */
  settled(result) { return result?.pending ? this.observer.settled(result.jti) : Promise.resolve(result); }
}

