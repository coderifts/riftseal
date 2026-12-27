// The issuer GitHub integration (P3): the inventory (MIP-GIT-18/19/28), post-merge reconciliation and suspension on a receiptless
// commit (MIP-GIT-29), receipt matching, the `issuer_verified` own fetch at countersigning (MIP-GIT-25, MIP-VER-23), and the
// issuer's own fetch for a `cas_conflict` binding (MIP-OBJ-26, MIP-PROTO-14; the end of the MIP-DEF-25 deferral).
// The issuer's `config.inventory` and `config.targetBlocker` read from this.
import { createHash } from 'node:crypto';
import { decode } from '../../cbor.js';
import { verify as coseVerify } from '../../cose.js';
import { TYP } from '../constants.js';
import { bindingKey, bindingState, noteFailureReport } from '../bindings.js';
import { Inventory, listAll } from './inventory.js';
import { notWorkRepo } from '../../executor/github-hook/observer.js';
import { reconcile, completenessError } from './reconcile.js';
import { COMPARE_PAGE, readComparePages } from '../../executor/github-hook/compare-pages.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** The projection fields known to the issuer that it may mark `issuer_verified` via its own fetch (MIP-GIT-25, MIP-VER-23). */
export const ISSUER_PROJECTION = Object.freeze({ 1: Object.freeze(['new_tip_oid']) });
/** The mandatory MIP 1.2ao 2.1 fields of a failure report (MIP-GIT-17); the other fields of the row are optional. */
const FAILURE_REPORT_FIELDS = Object.freeze([7, 6, 'parent_oid', 'measured_head_oid', 'reason']);

export class GithubError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'GithubError'; this.code = code; }
}

export class GithubIntegration {
  /**
   * @param o { iss, issuerApp, inventoryApp, checkApp: { appId, installationId }, scope { org, owner, repo, ref, repositoryId },
   *   limit (the GIT-29 policy limit), ghec, faults }
   */
  constructor({ iss, issuerApp, inventoryApp, checkApp, scope, limit = 1000, ghec = false, faults = {}, ownerLogin = null, executorAppIds = [], writerBaseline = null }) {
    Object.assign(this, { iss, issuerApp, checkApp, scope, limit, ghec, faults, ownerLogin });
    // MIP 1.2ap U-72 (MIP-GIT-22): writers acknowledged by the owner's signed reattestation; any other writer: writes_suspended
    this.acknowledgedWriters = new Set();
    this.inventory = new Inventory({
      inventoryApp, issuerApp, scope, checkAppId: checkApp.appId, faults: faults.inventory ?? {}, ownerLogin, executorAppIds, writerBaseline,
      onAlert: (kind, detail) => iss.alert(kind, detail), verifyReattestation: (b) => Boolean(iss.openReattestation(b)),
    });
    this.receipted = new Map(); // commit OID → jti
    this.failureReports = new Map(); // jti → { bytes, sha256, reason, … } (P3b: next to the receipt register)
    this.suspended = new Map(); // receiptless commit OID → reason
    this.lastHead = null; this.lastAt = null; this.target = 'unknown';
    iss.github = this;
    iss.config = { ...iss.config, inventory: () => this.inventory.current(), targetBlocker: (ts) => this.blocker(ts) };
  }

  /** Whether the target (the Permit target_scope) is the repo and branch of this integration (MIP-OBJ-40 hosted form). */
  covers(ts) {
    if (!(ts instanceof Map) || ts.get('repository_id') !== this.scope.repositoryId || ts.get('installation_id') !== this.checkApp.installationId) return false;
    // deploy-gate-1 (MIP 1.2az, MIP-OBJ-40 deploy target): a deployment of the work repository is covered as its branch is (T23)
    return ts.get('ref') === this.scope.ref || (ts.has('environment') && !ts.has('ref'));
  }

  /** Why no new Permit can be issued for the target (null: it can): tainted inventory, suspended target, unverified interval. */
  blocker(ts) {
    if (!this.covers(ts)) return null;
    if (this.inventory.current() === 'tainted') return `the inventory is tainted (${this.inventory.tainted.reason}); it does not recover without reattestation (MIP-GIT-28)`;
    const suspended = this.writesSuspended();
    if (suspended.length) return `writes_suspended: unacknowledged writer in the inventory (${suspended.join(', ')}); cleared by the owner signed reattestation (MIP-GIT-22)`;
    if (this.suspended.size) return `receiptless commit on the protected branch (${[...this.suspended.keys()].join(', ')}): until a later human-approved receipt or a revert (MIP-GIT-29)`;
    if (this.target === 'unknown' && this.lastAt !== null) return 'the reconciliation result is unknown: unverified interval (MIP-GIT-29)';
    if (this.target === 'unverified') return 'per the ruleset history the prohibition was interrupted: unverified interval (MIP-GIT-29)';
    return null;
  }

  /** MIP 1.2ap U-72 (MIP-GIT-22): the unacknowledged writers of the inventory (empty: the target is not suspended). */
  writesSuspended() { return (this.inventory.writerList ?? []).filter((k) => !this.acknowledgedWriters.has(k)); }

  /** Clears `writes_suspended` only with the owner's signed reattestation: the current writers are acknowledged (MIP-GIT-22). */
  clearWritesSuspended(reattestation) {
    if (!this.iss.openReattestation(reattestation)) throw new GithubError('E_REATTESTATION', 'writes_suspended can only be cleared with the owner signed reattestation (MIP-GIT-22)');
    this.acknowledgedWriters = new Set(this.inventory.writerList ?? []);
    return this.writesSuspended();
  }

  /** MIP-GIT-23: observe mode can only be enabled with `writers_outside_executor` = 0 (the owner identity is excluded). */
  /**
   * agent-auth-2a (MIP-GIT-23): the writers outside the executor as the last inventory read measured them, for the consumption
   * point: { count, keys }; a read that failed gives { count: null, keys: [] } (not the count of an earlier read).
   */
  writersAtConsumption() {
    return this.inventory.writersMeasured ? { count: this.inventory.writers, keys: this.inventory.writerList ?? [] } : { count: null, keys: [] };
  }

  observeAllowed() { return this.inventory.current() === 'clean' && this.inventory.writers === 0; }

  /** Enforce on the hosted path (MIP-GIT-17, MIP-GIT-28): with a clean inventory, an enforce-capable branch and a verified interval. */
  enforceAllowed() {
    return this.inventory.current() === 'clean' && this.inventory.mode === 'enforce' && this.target === 'verified' && this.suspended.size === 0;
  }

  /** The initial state (the head at installation). */
  async baseline() {
    const r = await this.issuerApp.call('GET', `/repos/${this.scope.owner}/${this.scope.repo}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
    if (r.status !== 200) throw new GithubError('E_GITHUB', `the ref cannot be read (HTTP ${r.status})`);
    this.lastHead = r.body.object.sha; this.lastAt = this.iss.now(); this.target = 'verified';
    return this.lastHead;
  }

  /** One reconciliation (MIP-GIT-29): a receiptless commit suspends, an incomplete read is an error (MIP-CONF-572). */
  async reconcile() {
    const r = await reconcile(this.issuerApp, { scope: this.scope, lastHead: this.lastHead, since: this.lastAt, receipted: new Set(this.receipted.keys()), limit: this.limit, ghec: this.ghec, auditApp: this.inventory.inventoryApp, faults: this.faults.reconcile ?? {} });
    for (const a of r.alerts) this.iss.alert(a.kind, a);
    if (r.state === 'unknown') { this.target = 'unknown'; this.iss.alert('reconcile_unknown', { reason: r.reason }); return r; }
    const incomplete = completenessError(r);
    if (incomplete) {
      this.target = 'unknown';
      this.iss.alert('reconcile_incomplete', { reason: incomplete });
      return { ...r, state: 'error', reason: incomplete };
    }
    if (r.state === 'unverified') { this.target = 'unverified'; this.iss.alert('reconcile_unverified', { reason: r.reason }); }
    for (const s of r.receiptless) {
      this.suspended.set(s, 'receiptless commit');
      this.iss.alert('receiptless_commit', { sha: s });
    }
    if (r.state === 'verified' || r.state === 'receiptless') this.target = 'verified';
    this.lastHead = r.head; this.lastAt = this.iss.now();
    return r;
  }

  /**
   * Lifts the suspension (MIP-GIT-29: there is no other way): a later human-approved receipt for the commit (matched by the issuer,
   * and its Permit has `approvals_satisfied`), or the commit is reverted (not reachable from the protected branch tip).
   */
  async resolve(sha) {
    if (!this.suspended.has(sha)) throw new GithubError('E_NOT_SUSPENDED', 'the commit is not suspended');
    const jti = this.receipted.get(sha);
    if (jti && this.iss.permits.get(jti)?.payload.get('approvals_satisfied') === true) { this.suspended.delete(sha); return { resolved: 'receipt' }; }
    const base = `/repos/${this.scope.owner}/${this.scope.repo}`;
    const ref = await this.issuerApp.call('GET', `${base}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
    if (ref.status === 200) {
      const c = await this.issuerApp.call('GET', `${base}/compare/${sha}...${ref.body.object.sha}`, { query: { per_page: 1 } });
      if (c.status === 200 && c.body.status === 'diverged') { this.suspended.delete(sha); return { resolved: 'reverted' }; }
    }
    throw new GithubError('E_UNRESOLVED', 'the suspension can only be lifted by a later human-approved receipt or by reverting the commit (MIP-GIT-29)');
  }

  /**
   * Webhook (secondary source): a ruleset event goes to the inventory, a push starts a reconciliation. audit-3 F1 (H6b): only a
   * push of the work repository (its name and its id, the observer's check), not one of another repository with the same ref name.
   */
  async onEvent(event, payload) {
    this.inventory.onEvent(event, payload);
    if (event === 'push' && payload.ref === this.scope.ref && !notWorkRepo(this.scope, payload)) return this.reconcile();
    return null;
  }

  // ---- failure report (MIP-GIT-17, P3b) ----

  /**
   * The hosted check failure report: COSE_Sign1 with the consumption point's registered key (with another key or unsigned: no
   * effect, MIP-CONF-699). On acceptance the report is stored next to the receipt register, the jti is revoked (final rejection,
   * MIP-CONF-690), and an alert is raised; the report is terminal: a second report for the same jti has no effect. @returns { accepted, reason? }
   */
  recordFailureReport(bytes) {
    let p = null;
    for (const e of this.iss.executors) {
      try { p = decode(coseVerify(bytes, e.key, { expectedTyp: TYP['failure-report'] }).payload); break; } catch { /* next key */ }
    }
    if (!(p instanceof Map)) return { accepted: false, reason: 'failure report unsigned, or not signed with the registered consumption point key (MIP-CONF-699)' };
    const missing = FAILURE_REPORT_FIELDS.filter((k) => !p.has(k));
    if (missing.length) return { accepted: false, reason: `the failure report is missing: ${missing.join(', ')} (2.1)` };
    const jti = hex(p.get(7));
    if (!this.iss.permits.has(jti)) return { accepted: false, reason: 'not a Permit of this issuer' };
    if (this.failureReports.has(jti)) return { accepted: false, reason: 'the failure report is terminal: one already exists for the same jti (MIP-GIT-17)' };
    const entry = { jti, bytes, sha256: createHash('sha256').update(bytes).digest('hex'), reason: p.get('reason'), checkRunId: p.get('check_run_id') ?? null, at: this.iss.now() };
    this.failureReports.set(jti, entry);
    this.iss.revoke(jti, 'failure_report');
    noteFailureReport(this.iss, jti);
    this.iss.alert('failure_report', { jti, reason: entry.reason });
    return { accepted: true, entry };
  }

  // ---- countersignature with own fetch ----

  #openReceipt(bytes) {
    for (const e of this.iss.executors) {
      try { return decode(coseVerify(bytes, e.key, { expectedTyp: TYP.receipt }).payload); } catch { /* next key */ }
    }
    throw new GithubError('E_RECEIPT', 'the receipt is not signed with a registered executor key');
  }

  /**
   * Countersignature with the issuer's own fetch (MIP-GIT-25): the receipt `new_tip_oid` is `issuer_verified` if the issuer reaches it
   * from the ref and the commit builds on the parent (parent_oid) and tree (tree_oid) measured at Permit activation. The mark is given
   * only for a field known in the issuer's projection (MIP-VER-23: an old issuer never for a new projection field; never for a field
   * outside the projection). GitHub is not a MIP-DEF-18 trusted server: the mark is a server claim, the ceiling is at most `proves: request`.
   * @returns { countersignature, issuerVerified: { new_tip_oid: bool }, paired }
   */
  async countersignVerified(receiptBytes, { fields = ['new_tip_oid'] } = {}) {
    const r = this.#openReceipt(receiptBytes);
    const known = ISSUER_PROJECTION[r.get('projection_version')];
    if (!known) throw new GithubError('E_PROJECTION_VERSION', `the receipt projection_version (${r.get('projection_version')}) is newer than the issuer's: an old issuer cannot give issuer_verified for a new projection field (MIP-VER-23)`);
    const outside = fields.filter((f) => !known.includes(f));
    if (outside.length) throw new GithubError('E_NOT_PROJECTION', `a field outside the projection cannot be marked issuer_verified: ${outside.join(', ')}`);
    const jti = hex(r.get('permit_ref').get('jti'));
    const p = this.iss.permits.get(jti);
    const merged = p ? (await this.#pairMerge(p)).sha : null; // audit-6 (H8): an unread compare pairs nothing (no issuer_verified)
    const tip = r.get('new_tip_oid');
    const verified = Boolean(merged && (tip === null || hex(tip) === merged));
    if (merged) this.receipted.set(merged, jti);
    const marked = tip !== null && verified && fields.includes('new_tip_oid');
    const countersignature = this.iss.countersign(new Map([['mip_version', r.get('mip_version')], ['receipt', receiptBytes]]), { issuerVerified: marked ? ['new_tip_oid'] : [] });
    return { countersignature, issuerVerified: { new_tip_oid: marked }, paired: merged };
  }

  /**
   * The protected branch commit whose first parent is the parent_oid measured at Permit activation and whose tree is tree_oid (own
   * fetch). audit-6 (H8, U-216): the compare is read on every page (src/executor/github-hook/compare-pages.js, as the hosted check
   * and the reconciliation read it); a compare that cannot be read whole is `unread` (its reason), never "not reachable".
   * @returns { sha: the commit or null, unread: null | the reason }
   */
  async #pairMerge(p) {
    const git = p.git;
    if (!(git instanceof Map) || !git.get('parent_oid')) return { sha: null, unread: null };
    const base = `/repos/${this.scope.owner}/${this.scope.repo}`;
    const ref = await this.issuerApp.call('GET', `${base}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
    if (ref.status !== 200) return { sha: null, unread: `the ref cannot be read (HTTP ${ref.status})` };
    const parent = hex(git.get('parent_oid'));
    const c = await readComparePages((page) => this.issuerApp.call('GET', `${base}/compare/${parent}...${ref.body.object.sha}`, { query: { per_page: COMPARE_PAGE, page } }));
    if (c.failed) return { sha: null, unread: `the compare ${parent}...${ref.body.object.sha} cannot be read (HTTP ${c.failed.status}${c.failed.noList ? ' without a commit list' : ''}, page ${c.failed.page})` };
    if (c.truncated) return { sha: null, unread: `the compare ${parent}...${ref.body.object.sha} ${c.truncated}` };
    const tree = git.get('tree_oid') ? hex(git.get('tree_oid')) : null;
    const newTip = git.get('new_tip_oid') ? hex(git.get('new_tip_oid')) : null;
    // only on the ref's first-parent chain (the PR head commit builds on the same parent and tree, but is not a member of the protected branch)
    const by = new Map(c.commits.map((x) => [x.sha, x]));
    for (let s = ref.body.object.sha; s && s !== parent && by.has(s); s = by.get(s).parents[0]?.sha) {
      const x = by.get(s);
      if (newTip ? x.sha === newTip : x.parents[0]?.sha === parent && x.commit.tree.sha === tree) return { sha: x.sha, unread: null };
    }
    return { sha: null, unread: null };
  }

  // ---- own fetch for the cas_conflict binding (MIP-DEF-25 ends) ----

  /**
   * Releases the binding of a REJECTED `cas_conflict` leaf (on git also `wire_mismatch`) with the issuer's own fetch: the Permit
   * target value (on the hosted path the commit with tree tree_oid built on parent_oid, on the hook path new_tip_oid) is not
   * reachable from the ref, the original precondition (ref = parent_oid) can no longer hold, and per the ruleset history the
   * `non_fast_forward` and `deletion` prohibitions stood uninterrupted between `attempted_at` and the check. @returns { released, reason }
   */
  async releaseCasConflict(jtiHex, { attemptedAt }) {
    const p = this.iss.permits.get(jtiHex);
    if (!p || !this.covers(p.payload.get('target_scope'))) return { released: false, reason: 'not a hosted git target of this repo' };
    const b = bindingState(this.iss, bindingKey(p.packageDigest, p.bindingIndex));
    if (!b.hold || b.hold.jti !== jtiHex) return { released: false, reason: 'the binding is not held by this REJECTED leaf' };
    const rec = [...this.iss.stores.values()].flatMap((st) => st.leafRecords).filter((x) => x.get('jti') && hex(x.get('jti')) === jtiHex).at(-1);
    if (!rec || rec.get('state') !== 'REJECTED' || !['cas_conflict', 'wire_mismatch'].includes(rec.get('reason'))) return { released: false, reason: 'no anchored cas_conflict / wire_mismatch REJECTED leaf' };
    const git = p.git;
    const base = `/repos/${this.scope.owner}/${this.scope.repo}`;
    const ref = await this.issuerApp.call('GET', `${base}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
    if (ref.status !== 200) return { released: false, reason: `the ref cannot be read (HTTP ${ref.status})` };
    const head = ref.body.object.sha; const parent = hex(git.get('parent_oid'));
    if (head === parent) return { released: false, reason: 'the original precondition (ref = parent_oid) can still hold' };
    const paired = await this.#pairMerge(p);
    if (paired.unread) return { released: false, reason: `${paired.unread}: the binding is held` }; // audit-6 (H8): not known unreachable
    if (paired.sha) return { released: false, reason: 'the Permit target value is reachable from the ref' };
    const prot = await this.#protectionSince(attemptedAt);
    if (prot) return { released: false, reason: prot };
    b.hold = null; b.released = true;
    this.iss.addAudit({ kind: 'cas_conflict_released', jti: jtiHex, head });
    return { released: true, reason: null };
  }

  async #protectionSince(t) {
    const base = `/repos/${this.scope.owner}/${this.scope.repo}`;
    const list = await listAll(this.issuerApp, `${base}/rulesets`, { includes_parents: 'true' });
    if (list.status !== 200) return `the rulesets cannot be read (HTTP ${list.status})`;
    for (const s of list.body) {
      const path = s.source_type === 'Organization' ? `/orgs/${this.scope.org}/rulesets/${s.id}/history` : `${base}/rulesets/${s.id}/history`;
      const h = await listAll(this.issuerApp, path);
      if (h.status !== 200) return `the ruleset history cannot be read (HTTP ${h.status})`;
      for (const v of h.body.filter((x) => Date.parse(x.updated_at) / 1000 >= t)) {
        const st = (await this.issuerApp.call('GET', `${path}/${v.version_id}`)).body?.state;
        const types = st?.rules?.map((x) => x.type) ?? [];
        if (!st || st.enforcement !== 'active' || !types.includes('non_fast_forward') || !types.includes('deletion')) return 'per the ruleset history the prohibition was interrupted: the binding is held until expiry';
      }
    }
    return null;
  }
}

/**
 * Installation mandate (P3): the owner is an administrator of the repo (GET …/collaborators/{user}/permission), the scope is the
 * repo and the branch, `scope.workloads` holds the SPIFFE IDs of the executor and the hosted check (MIP 1.2ao, MIP-GIT-27). The owner
 * signs the payload.
 * @param base the fixture mandate payload
 */
export async function installationMandate(issuerApp, { scope, adminLogin, workloads, base }) {
  if (!Array.isArray(workloads) || workloads.length === 0) throw new GithubError('E_WORKLOADS', 'scope.workloads must hold at least one SPIFFE ID (MIP-DEF-21)');
  const p = await issuerApp.call('GET', `/repos/${scope.owner}/${scope.repo}/collaborators/${adminLogin}/permission`);
  if (p.status !== 200 || p.body.permission !== 'admin') throw new GithubError('E_NOT_ADMIN', `the mandate owner must be a repo administrator (${adminLogin}: ${p.body?.permission ?? p.status})`);
  const repo = await issuerApp.call('GET', `/repos/${scope.owner}/${scope.repo}`);
  if (repo.status !== 200 || repo.body.id !== scope.repositoryId) throw new GithubError('E_REPO', 'the repository_id is not that of the fetched repo');
  const s = new Map(base.get('scope'));
  s.set('repo', `${scope.owner}/${scope.repo}`); s.set('branch', scope.ref.replace(/^refs\/heads\//, '')); s.set('workloads', [...workloads]); // MIP 1.2ap U-115: scope.branch is the short name (ref = refs/heads/<branch>)
  return new Map([...base, ['scope', s]]);
}
