// Post-merge reconciliation (MIP-GIT-29): every new commit of the protected branch has a receipt. The matching key is the commit
// OID (the receipt's `new_tip_oid`, or the merge commit matched from the issuer's own fetch) on the first-parent chain: from the last
// reconciled head to head every member of the first-parent chain has a receipt, every other commit is an ancestor of the second
// parent of a receipted merge, and anything else is receiptless. Source: the compare API (`base…head`) with full pagination, and if
// `total_commits` exceeds what was returned, the Commit List API (`sha=head`) backwards up to the policy limit (above it `unknown`);
// on a GHEC organization the audit log (`include=git`) as a supplement; the `push` webhook is secondary. If the ruleset history
// between two reconciliations shows `non_fast_forward` or `deletion` turned off, or a `disabled` ruleset, the interval is not
// verified.

export const PER_PAGE = 100;

/** The result: { state: 'verified' | 'receiptless' | 'unknown' | 'unverified', head, receiptless: [sha], read, total, reason } */
function result(o) { return { receiptless: [], read: 0, total: 0, reason: null, alerts: [], ...o }; }

async function readCompare(app, base, owner, repo, lastHead, head, { firstPageOnly }) {
  const commits = []; let total = null;
  for (let page = 1; ; page += 1) {
    const r = await app.call('GET', `${base}/compare/${lastHead}...${head}`, { query: { per_page: PER_PAGE, page } });
    if (r.status !== 200) return { ok: false, reason: `compare: HTTP ${r.status}` };
    total = r.body.total_commits;
    commits.push(...r.body.commits);
    if (r.body.commits.length < PER_PAGE || firstPageOnly) break;
  }
  return { ok: true, commits, total };
}

/** Commit List API backwards to the last reconciled head (up to the policy limit). */
async function walkCommitList(app, base, lastHead, head, limit) {
  const known = new Map();
  for (let page = 1; known.size <= limit + PER_PAGE; page += 1) {
    const r = await app.call('GET', `${base}/commits`, { query: { sha: head, per_page: PER_PAGE, page } });
    if (r.status !== 200) return { ok: false, reason: `Commit List: HTTP ${r.status}` };
    for (const c of r.body) known.set(c.sha, c);
    const range = rangeFrom(known, head, lastHead);
    if (range.complete) return { ok: true, commits: range.commits };
    if (r.body.length < PER_PAGE) return { ok: false, reason: 'the Commit List did not reach the last reconciled head' };
  }
  return { ok: false, reason: 'the range is larger than the policy limit' };
}

/** The commits known from head backwards over the parents to lastHead; complete if every edge runs into a known node or lastHead. */
function rangeFrom(known, head, lastHead) {
  const out = []; const seen = new Set(); const stack = [head];
  while (stack.length) {
    const s = stack.pop();
    if (s === lastHead || seen.has(s)) continue;
    const c = known.get(s);
    if (!c) return { complete: false };
    seen.add(s); out.push(c);
    stack.push(...c.parents.map((p) => p.sha));
  }
  return { complete: true, commits: out };
}

/** The receiptless commits, based on the first-parent chain and the ancestors of the second parent of receipted merges. */
export function classify(commits, { head, lastHead, receipted }) {
  const by = new Map(commits.map((c) => [c.sha, c]));
  const covered = new Set(); const receiptless = [];
  const chain = [];
  for (let s = head; s && s !== lastHead && by.has(s); s = by.get(s).parents[0]?.sha) chain.push(s);
  for (const s of chain) {
    if (!receipted.has(s)) { receiptless.push(s); continue; }
    covered.add(s);
    const second = by.get(s).parents[1]?.sha;
    const stack = second ? [second] : [];
    while (stack.length) {
      const x = stack.pop();
      if (!by.has(x) || covered.has(x) || chain.includes(x)) continue;
      covered.add(x);
      stack.push(...by.get(x).parents.map((p) => p.sha));
    }
  }
  for (const c of commits) if (!chain.includes(c.sha) && !covered.has(c.sha)) receiptless.push(c.sha);
  return receiptless;
}

/** The ruleset history between two reconciliations: a prohibition turned off or a disabled ruleset → unverified interval. */
async function protectionInterrupted(app, base, org, ref, since) {
  const list = await app.call('GET', `${base}/rulesets`, { query: { includes_parents: 'true' } });
  if (list.status !== 200) return { known: false, reason: `rulesets: HTTP ${list.status}` };
  let interrupted = null;
  for (const s of list.body) {
    const path = s.source_type === 'Organization' ? `/orgs/${org}/rulesets/${s.id}/history` : `${base}/rulesets/${s.id}/history`;
    const h = await app.call('GET', path);
    if (h.status !== 200) return { known: false, reason: `ruleset ${s.id} history: HTTP ${h.status}` };
    for (const v of h.body) {
      if (Date.parse(v.updated_at) / 1000 <= since) continue;
      const full = await app.call('GET', `${path}/${v.version_id}`);
      if (full.status !== 200) return { known: false, reason: `ruleset ${s.id} history ${v.version_id}: HTTP ${full.status}` };
      const st = full.body.state;
      if (!st.conditions?.ref_name?.include?.includes(ref)) continue;
      const types = st.rules.map((x) => x.type);
      if (st.enforcement !== 'active' || !types.includes('non_fast_forward') || !types.includes('deletion')) interrupted = `ruleset ${s.id}, version ${v.version_id}: ${st.enforcement !== 'active' ? 'ruleset disabled' : 'non_fast_forward or deletion prohibition turned off'} (${v.updated_at})`;
    }
  }
  return { known: true, interrupted };
}

/**
 * One reconciliation. @param o { app (issuer App), scope { org, owner, repo, ref }, lastHead, since, receipted (Set), limit, ghec,
 *   auditApp (the inventory App: the audit log with its installation token, Administration (organization) read), faults { firstPageOnly } }
 */
export async function reconcile(app, { scope, lastHead, since, receipted, limit, ghec = false, auditApp = app, faults = {} }) {
  const base = `/repos/${scope.owner}/${scope.repo}`;
  const ref = await app.call('GET', `${base}/git/ref/${scope.ref.replace(/^refs\//, '')}`);
  if (ref.status !== 200) return result({ state: 'unknown', reason: `ref: HTTP ${ref.status}` });
  const head = ref.body.object.sha;
  const prot = await protectionInterrupted(app, base, scope.org, scope.ref, since);
  if (!prot.known) return result({ state: 'unknown', head, reason: prot.reason });
  const alerts = [];
  if (ghec) {
    const audit = await auditApp.call('GET', `/orgs/${scope.org}/audit-log`, { query: { include: 'git', phrase: `repo:${scope.owner}/${scope.repo}` } });
    if (audit.status === 200) {
      for (const e of audit.body) {
        if (e.action === 'git.push' && e.created_at / 1000 > since && !receipted.has(e.after)) alerts.push({ kind: 'audit_push_without_receipt', sha: e.after, actor: e.actor });
      }
    }
  }
  if (head === lastHead) return result({ state: prot.interrupted ? 'unverified' : 'verified', head, reason: prot.interrupted, alerts });
  const cmp = await readCompare(app, base, scope.owner, scope.repo, lastHead, head, faults);
  if (!cmp.ok) return result({ state: 'unknown', head, reason: cmp.reason, alerts });
  let commits = cmp.commits;
  if (cmp.total > commits.length && !faults.firstPageOnly) {
    if (cmp.total > limit) return result({ state: 'unknown', head, read: commits.length, total: cmp.total, reason: `total_commits (${cmp.total}) is above the policy limit (${limit})`, alerts });
    const walk = await walkCommitList(app, base, lastHead, head, limit);
    if (!walk.ok) return result({ state: 'unknown', head, read: commits.length, total: cmp.total, reason: walk.reason, alerts });
    commits = walk.commits;
  }
  const receiptless = classify(commits, { head, lastHead, receipted });
  const state = prot.interrupted ? 'unverified' : receiptless.length ? 'receiptless' : 'verified';
  return result({ state, head, receiptless, read: commits.length, total: cmp.total, reason: prot.interrupted, alerts });
}

/** The fault-injection checker: fewer commits read than `total_commits` → error (MIP-CONF-572). */
export function completenessError(r) {
  return r.total > r.read ? `E_COMPARE_INCOMPLETE: ${r.read} of ${r.total} commits read (the next page was skipped)` : null;
}
