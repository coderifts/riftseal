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
import { COMPARE_PAGE, readComparePages } from './compare-pages.js';
import { LEEWAY } from '../../issuer/constants.js';
import { isOid, oidBytes, OID_REASON } from '../../git-oid.js';
import { evidenceSeed } from './evidence.js';

export const CHECK_NAME = 'riftseal';
/** agent-auth-2a (MIP-GIT-23): a consumption in observe with writers outside the executor, refused by name. */
export const E_INVENTORY_WRITERS = 'E_INVENTORY_WRITERS';
// hosted-sweep-1 (4, 16), issuer-sweep-1 (11): the compare's page size and page ceiling, shared with the reconciliation; the count
// runs in the webhook handler of the merge group, so it is bounded whatever GitHub answers
export { COMPARE_PAGE, MAX_COMPARE_PAGES } from './compare-pages.js';
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
// audit-7 (U-217, MIP-GIT-27, the 2.2 exceptions): a git OID GitHub names is the 40 lowercase hex characters of a 20-byte SHA-1 OID;
// another form (the 64 of a SHA-256 repository among them) is refused before any OID is turned into bytes (audit-7-f1: the one gate,
// src/git-oid.js; `raw` below is for the jti, an OID goes through oidBytes after the gate)
const oidsOk = isOid;
/** t6a-collect: the PR heads whose pull_request payload this process kept for the evidence (the oldest goes first). */
export const PR_SEEN_MAX = 256;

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
   *   evidence (t6a-collect: { report } for the observer's evidence beside each receipt, evidence.js; absent: none collected),
   *   faults { permitSource(digestHex), packageSource(digestHex) }: only for fault injection in tests }
   */
  constructor(o) {
    Object.assign(this, o);
    this.aud = `${o.app.appId}:${o.app.installationId}`;
    this.audit = [];
    this.runs = [];
    this.inflight = new Map(); // live-7: `${kind}:${head}` → the run in flight (kind: pr, mg)
    this.prSeen = new Map(); // t6a-collect: PR head → { number, html_url } of its reading check's pull_request payload
    this.observer = new TransitionObserver({
      app: o.app, scope: o.scope, cp: o.cp, writeReceipt: (r) => this.writeReceipt(r), now: () => o.cp.now(), ...(o.observe ?? {}), evidence: o.evidence ?? null,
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
    if (!oidsOk(head)) return this.#deny(String(head), OID_REASON);
    this.#notePr(head, payload.pull_request);
    const x = await this.#proofOf(head);
    if (x.error) return this.#deny(head, x.error, { jti: x.t?.jti ?? null });
    if (!oidsOk(x.commit.tree?.sha, ...x.commit.parents.map((p) => p.sha))) return this.#deny(head, OID_REASON, { jti: x.t.jti });
    if (x.commit.parents.length !== 1 || x.commit.parents[0].sha !== x.parent || x.commit.tree.sha !== x.tree) return this.#deny(head, 'the parent list of the PR head commit is not [parent_oid], or its tree is not the tree_oid (MIP-GIT-11)', { jti: x.t.jti });
    const r = await this.cp.consume({ permitBytes: x.permit.bytes, permit: x.permit.payload, evidence: x.t.proof, targetScopeHash: x.ev.tsh, check: 'read', runId: `pr-${payload.pull_request.number}-${head}`, git: new Map([['parent_oid', oidBytes(x.parent)], ['tree_oid', oidBytes(x.tree)]]), effect: async () => ({ outcome: 'REQUEST_DISPATCHED' }) });
    // an already consumed jti (the store has its record): the Permit is single-use, a second PR with it is refused by name
    if (r.idempotent) return this.#deny(head, `the Permit is already consumed (jti ${x.t.jti}, state ${r.record.get('state')}): a Permit is used once (MIP-PROTO-9)`, { jti: x.t.jti, kind: 'activation_denied' });
    if (!r.activated) return this.#deny(head, `reading ${this.#denied(r)}`, { jti: x.t.jti, kind: 'activation_denied' });
    await this.#checkRun(head, { conclusion: 'success', title: 'RiftSeal: reading check', summary: 'the Permit is valid; the reading check does not consume, consumption happens on the merge_group check (MIP-GIT-17)' });
    return { ok: true, read: true };
  }

  /** t6a-collect: the PR number and URL of a reading check's payload, for the evidence of its merge group (bounded, PR_SEEN_MAX). */
  #notePr(head, pr) {
    if (!Number.isSafeInteger(pr?.number)) return;
    this.prSeen.delete(head);
    this.prSeen.set(head, { number: pr.number, html_url: typeof pr.html_url === 'string' ? pr.html_url : null });
    while (this.prSeen.size > PR_SEEN_MAX) this.prSeen.delete(this.prSeen.keys().next().value);
  }

  /** t6a-collect: the consumption's part of the evidence (evidence.js): the PR head, the Permit-Proof nonce, a kept PR payload. */
  #seed(ctx) {
    if (!this.evidence) return undefined;
    const prHead = ctx.head.parents[1].sha;
    return evidenceSeed({ prHead, parent: ctx.x.parent, tree: ctx.x.tree, pr: this.prSeen.get(prHead) ?? null });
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
    const read = await readComparePages((page) => this.app.call('GET', `${this.#base()}/compare/${baseSha}...${headSha}`, { query: { per_page: COMPARE_PAGE, page } }));
    const { commits, total } = read;
    const cut = (why) => ({ count: null, truncated: true, why, listed: commits.length, total });
    if (read.failed) return cut(`answered HTTP ${read.failed.status}${read.failed.noList ? ' without a commit list' : ''} on page ${read.failed.page}`);
    if (read.truncated) return cut(read.truncated);
    const by = new Map(commits.map((c) => [c.sha, c]));
    const seen = new Set();
    let n = 0; let s = headSha;
    for (; s && s !== baseSha && by.has(s); s = by.get(s).parents[0]?.sha) {
      if (seen.has(s)) return cut(`gives a first-parent chain that returns to ${s} (a cycle)`);
      seen.add(s);
      // issuer-sweep-1 (5): a commit without a parents list is a lying compare too (truncated, not a TypeError)
      if (!Array.isArray(by.get(s).parents)) return cut(`gives the commit ${s} without a parents list`);
      if (by.get(s).parents.length > 1) n += 1;
    }
    if (s !== baseSha) return cut(`gives a first-parent walk from the head that does not reach the base ${baseSha}`);
    return { count: n, truncated: false, why: null, listed: commits.length, total };
  }

  /** The tree's tree_sha256 from the REST API: { sha } or, for an unreadable tree, { sha: null, transient, error } (audit-2 H7). */
  async #treeSha(treeOid) {
    try { return { sha: treeSha256(await fetchTree(this.app, this.scope, treeOid)) }; } catch (e) {
      if (e instanceof TreeError) return { sha: null, transient: e.transient === true, error: e.message };
      throw e;
    }
  }

  /**
   * The target check after activation (MIP-GIT-11, MIP-GIT-17): failure → REJECTED diff_mismatch and a failure report.
   * The expected tree_sha256 is that of the Permit-Proof tree_oid tree, if the binding's action_digest matches it (otherwise null).
   * @returns { reason | null, expected, observed }
   */
  async #targetCheck(head, x) {
    const binding = x.pkg?.get('bindings')?.[x.permit.payload.get('binding_index')];
    const bound = (tsha) => tsha && binding && same(binding.get('action_digest'), gitActionDigest({ repositoryId: this.scope.repositoryId, ref: this.scope.ref, parentOid: oidBytes(x.parent), treeSha256: tsha }));
    const proofRead = await this.#treeSha(x.tree);
    const proofTree = proofRead.sha;
    const expected = bound(proofTree) ? proofTree : null;
    const observedRead = await this.#treeSha(head.tree.sha);
    const observed = observedRead.sha;
    const out = (reason) => ({ reason, expected, observed });
    if (head.parents.length !== 2 || head.parents[0].sha !== x.parent) return out('the parent list of the merge result commit is not [parent_oid, PR head] (the group base is not the parent_oid)');
    if (head.tree.sha !== x.tree) return out('the merge result tree is not the Permit-Proof tree_oid');
    if (x.commit.parents.length !== 1 || x.commit.parents[0].sha !== x.parent) return out('the parent list of the PR head commit is not [parent_oid]');
    // audit-2 (H7): a merge result tree that could not be read because of a transient answer is not a differing tree: no decision
    // yet (the Permit-Proof tree's read only gives the failure report its expected value, as before)
    if (observedRead.transient) return { reason: null, transient: observedRead.error, expected, observed };
    if (!observed) return out('the merge result tree cannot be read completely');
    if (!bound(observed)) return out('the tree_sha256 of the merge result tree is not the one bound in the Permit (MIP-GIT-9, MIP-GIT-10)');
    return out(null);
  }

  /** The failure report (MIP-GIT-17): a check-run, the report with the check-run id to the issuer, then the check-run failure with the digest. */
  async #failureReport(mg, head, x, tc) {
    const run = await this.#checkRun(mg.head_sha, { status: 'in_progress', title: 'RiftSeal: target check failed', summary: tc.reason });
    const payload = failureReportPayload({
      jti: x.permit.payload.get(7), iat: this.cp.now(), parentOid: oidBytes(x.parent), measuredHeadOid: oidBytes(mg.head_sha), reason: tc.reason,
      packageDigest: x.permit.payload.get('package_digest'), parents: head.parents.map((p) => oidBytes(p.sha)),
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
    if (!oidsOk(mg.head_sha, mg.base_sha)) return this.#deny(String(mg.head_sha), OID_REASON);
    const inventory = await this.refreshInventory();
    const head = await this.#commit(mg.head_sha);
    if (head && !oidsOk(head.tree?.sha, ...head.parents.map((p) => p.sha))) return this.#deny(mg.head_sha, OID_REASON);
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
    // mip-window-1 (MIP 1.2at U-206): the truncation reason is in the check run summary too (and stays there after the patch); the
    // receipt carries only the null, which is not a measurement (MIP-DIV-8)
    const sizeUnknown = pc.truncated ? `the merge group's compare ${pc.why}: the PR count is unknown, the receipt's merge_group_size null (MIP-DIV-8)` : null;
    const sizeNote = sizeUnknown ? `; ${sizeUnknown}` : '';
    const prCount = pc.count;
    const ctx = { mg, head, x, prCount, inventory, w, writersNote, sizeNote, sizeUnknown };
    const st = { reason: null, merged: null, failureReport: null, firstSha: null, targetPending: null };
    // audit-2 (H7), audit-3 F1 (H7b): a consumption whose trees could not be read yet goes on here, with the same activation (no
    // second one). The state is not this process's memory: it follows from the store (the jti's record ATTEMPTED), the observer
    // (no entry: the check run success was not reached) and GitHub (no riftseal check run on the group head), so a restarted
    // executor reads the tree again too, and the window's expiry runs there as well
    if (this.cp.store.lastStateOf(raw(x.t.jti)) === 'ATTEMPTED' && !this.observer.byHead(mg.head_sha)) {
      const run = await this.#hasCheckRun(mg.head_sha);
      if (run.error) {
        this.log?.(`consumption: the record stays ATTEMPTED; whether the group head carries a check run cannot be read (${run.error}), the next run asks again`);
        return { ok: null, state: 'ATTEMPTED', targetRetry: true, jti: x.t.jti, detail: run.error, prCount, inventory };
      }
      // audit-5 (H7c, MIP 1.2at U-214): a check run on the head with the record ATTEMPTED and no observer entry is a stop after the
      // check run was created and before the observer took the entry; that run is no decision either. The target check runs again
      // and its measurement decides: a tree that reads and matches posts its own success run and goes to the observer, one that reads
      // and differs is the failure report (its failure run is the head's latest), an unread one stays ATTEMPTED until the window's
      // expiry (REJECTED other, no report, no revocation)
      if (run.has) this.log?.(`consumption: the group head carries a ${CHECK_NAME} check run, but the record is ATTEMPTED without an observer entry; the target check runs again and decides, not that check run`);
      return this.#resumeTarget(ctx, st);
    }
    const r = await this.cp.consume({ permitBytes: x.permit.bytes, permit: x.permit.payload, evidence: x.t.proof, targetScopeHash: x.ev.tsh, check: 'consume', git: new Map([['parent_oid', oidBytes(x.parent)], ['tree_oid', oidBytes(x.tree)]]), targetKind: 'git', effect: () => this.#effect(ctx, st) });
    // MIP 1.2ap U-74 (MIP-CONF-437): a rerun for an already consumed jti is an idempotent read of the stored record, without a new activation
    if (r.idempotent) return { ok: r.record.get('state') === 'COMMITTED', idempotent: true, state: r.record.get('state'), reason: r.record.get('reason') ?? null };
    if (!r.activated) return this.#deny(mg.head_sha, this.#denied(r), { jti: x.t.jti, packageDigest: x.permit.payload.get('package_digest'), kind: 'activation_denied' });
    return this.#afterEffect(ctx, st, r);
  }

  /**
   * The effect of the consuming check (MIP-GIT-17): the target check, then the consuming check run and the first readback. audit-2
   * (H7): a tree that could not be read (a transient GitHub answer) within the Permit's window is no decision: no check run, no
   * failure report, the record stays ATTEMPTED (`deferred`) and the next run for the head reads again; after the window it is the
   * expiry (REJECTED `other`, no failure report: the tree was never seen to differ).
   */
  async #effect(ctx, st) {
    const { mg, head, x, prCount, inventory, w, writersNote, sizeNote, sizeUnknown } = ctx;
    const jti = x.t.jti;
    const tc = await this.#targetCheck(head, x);
    if (tc.transient) {
      if (this.cp.now() > x.permit.payload.get(4) + LEEWAY) {
        st.reason = `the merge result tree could not be read within the Permit's window (${tc.transient}); the Permit expired, no failure report`;
        this.log?.(`consumption: ${st.reason}`);
        return { rejected: true, reason: 'other' };
      }
      st.targetPending = tc.transient;
      this.log?.(`consumption: the merge result tree cannot be read yet (${tc.transient}); the record stays ATTEMPTED, the next run for the head reads it again within the Permit's window`);
      return { deferred: true };
    }
    st.reason = tc.reason;
    if (st.reason) {
      st.failureReport = await this.#failureReport(mg, head, x, tc);
      return { rejected: true, reason: 'diff_mismatch' };
    }
    st.merged = await this.#checkRun(mg.head_sha, { conclusion: 'success', title: 'RiftSeal: consuming check', summary: `activated; the receipt is written when the merge queue transition is observed (MIP-GIT-3)${writersNote}${sizeNote}` });
    // hosted-sweep-1 (3): the activation is the Permit's single use and comes first (MIP-PROTO-11: ATTEMPTED before the effect, the
    // check run is the effect), so a check run that was not created cannot give the Permit back. It is not left half active: a refusal
    // (4xx: GitHub did not create it, so nothing can merge on it) is REJECTED `other`; any other answer (5xx, no answer: it may exist)
    // is RECONCILING (UNCERTAIN); the observer is not started either way
    if (!st.merged.created) {
      st.reason = `the consuming check run was not created (HTTP ${st.merged.httpStatus}); the activation stands, the Permit is used`;
      this.log?.(`consumption: ${st.reason}`);
      return st.merged.httpStatus >= 400 && st.merged.httpStatus < 500 ? { rejected: true, reason: 'other' } : { reconciling: true, reason: 'check_run_unknown' };
    }
    // the first poll: one readback is not a CAS verdict (U-190); the queue merges after every required check, asynchronously
    const ref = await this.app.call('GET', `${this.#base()}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
    st.firstSha = ref.status === 200 ? ref.body.object.sha : null;
    if (st.firstSha === mg.head_sha) {
      // hosted-sweep-1 (1): the entry before the consumption point's COMMITTED, so that a crash after it is resumed at the receipt
      this.observer.add({ jti, head: mg.head_sha, base: mg.base_sha, permitBytes: x.permit.bytes, prCount, inventory, writers: w.count, writerKeys: w.keys, sizeUnknown, checkRunId: st.merged.id, startedAt: this.cp.store.recordOf(raw(jti))?.get('attempted_at') ?? this.cp.now(), evidence: this.#seed(ctx), observedBy: 'readback' });
      return { outcome: 'TRANSITION_OBSERVED' };
    }
    return { deferred: true };
  }

  /**
   * audit-2 (H7): the consumption of a jti whose trees could not be read goes on with the same activation: the effect again, its
   * outcome written into the store as the consumption point writes it (ATTEMPTED → REJECTED or COMMITTED; a deferred effect keeps it).
   */
  async #resumeTarget(ctx, st) {
    const jti = raw(ctx.x.t.jti);
    const outcome = await this.#effect(ctx, st);
    const lease = this.cp.lease();
    let r;
    if (outcome.deferred) r = { activated: true, state: 'ATTEMPTED', deferred: true };
    else if (outcome.rejected) { this.cp.store.reject(jti, { reason: outcome.reason, outcome: 'APPROVED_REQUEST' }, lease); r = { activated: true, state: 'REJECTED', reason: outcome.reason }; }
    else if (outcome.reconciling) { this.cp.store.reconcile(jti, lease); r = { activated: true, state: 'RECONCILING', reason: outcome.reason ?? null }; }
    else { this.cp.store.commit(jti, { outcome: outcome.outcome }, lease); r = { activated: true, state: 'COMMITTED', outcome: outcome.outcome }; }
    return this.#afterEffect(ctx, st, r);
  }

  /**
   * audit-5 (H7c, MIP 1.2at U-214): whether a group head that carries a riftseal check run still has its consumption undecided: the
   * observer has no entry for the head and the record of the jti its PR head names is ATTEMPTED (a stop after the check run, before
   * the observer). The poll runs such a head again; another head with a check run is left alone. Reads the head and the PR head commit
   * and the Permit chain only when the observer has no entry; a head that cannot be read is not undecided (the next tick asks again).
   */
  async unsettledGroupHead(head) {
    if (this.observer.byHead(head)) return false;
    const prHead = (await this.#commit(head))?.parents?.[1]?.sha;
    if (!prHead) return false;
    const x = await this.#proofOf(prHead);
    return !x.error && this.cp.store.lastStateOf(raw(x.t.jti)) === 'ATTEMPTED';
  }

  /** audit-3 F1 (H7b): whether `head` carries a riftseal check run of the check App, in any status; { error } when it cannot be read. */
  async #hasCheckRun(head) {
    const r = await this.app.call('GET', `${this.#base()}/commits/${head}/check-runs`, { query: { check_name: CHECK_NAME, app_id: this.app.appId, filter: 'all', per_page: 1 } });
    if (r.status !== 200 || typeof r.body?.total_count !== 'number') return { error: `GET check-runs of ${head}: HTTP ${r.status}` };
    return { has: r.body.total_count > 0 };
  }

  /** The result of a consuming check after its effect: the observer for a deferred one, the readback's COMMITTED, or the refusal. */
  async #afterEffect(ctx, st, r) {
    const { mg, x, prCount, inventory, w, sizeUnknown } = ctx;
    const jti = x.t.jti;
    if (r.deferred && st.targetPending) {
      // audit-2 (H7): no check run yet; the poll (no riftseal check run on the head) or a redelivery runs the head again
      return { ok: null, state: 'ATTEMPTED', targetRetry: true, jti, detail: `the merge result tree cannot be read yet (${st.targetPending})`, prCount, inventory };
    }
    if (r.deferred) {
      // ATTEMPTED: the observer decides (push, merge_group destroyed, poll); the readback above is its first poll
      const e = this.observer.add({ jti, head: mg.head_sha, base: mg.base_sha, permitBytes: x.permit.bytes, prCount, inventory, writers: w.count, writerKeys: w.keys, sizeUnknown, checkRunId: st.merged.id, startedAt: this.cp.store.recordOf(raw(jti))?.get('attempted_at') ?? this.cp.now(), evidence: this.#seed(ctx) });
      const first = await this.observer.catchUp(e, st.firstSha);
      return first ?? { ok: null, state: 'ATTEMPTED', pending: true, jti, prCount, inventory, checkRunId: st.merged.id };
    }
    if (r.state !== 'COMMITTED') return { ok: false, state: r.state, reason: r.reason, detail: st.reason, prCount, inventory, failureReport: st.failureReport };
    // the readback saw the group head: COMMITTED is written; the receipt goes through the observer (a failure stays receipt_pending)
    this.faults?.at?.('readback:after-commit'); // tests only: a crash between the store's COMMITTED and the observer's take-over
    return this.observer.committed({ jti, head: mg.head_sha, base: mg.base_sha, permitBytes: x.permit.bytes, prCount, inventory, writers: w.count, writerKeys: w.keys, sizeUnknown, checkRunId: st.merged.id, startedAt: this.cp.store.recordOf(raw(jti))?.get('attempted_at') ?? this.cp.now(), evidence: this.#seed(ctx) });
  }

  /** The final result of a merge group activation: immediately, or when the observer decides (a pending result). */
  settled(result) { return result?.pending ? this.observer.settled(result.jti) : Promise.resolve(result); }
}

