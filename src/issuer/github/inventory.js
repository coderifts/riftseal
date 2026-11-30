// The writer inventory (MIP-GIT-18, MIP-GIT-19, MIP-GIT-20, MIP-GIT-28): two independent App installations read the same data (the
// inventory App for the report and the issuer App for the snapshot diff, Administration write used read-only, with a separate key),
// and each checks the other: a difference not reported by one of them, or a ruleset mutation by either (from the OTHER App's
// history) means `tainted`; an outage or missing permission of either, and a ruleset event since the last inventory without a
// re-read, means `unknown`; `tainted` recovers only with the owner's signed reattestation. The webhook is secondary: a delivery
// failure does not relax anything.
// P3b (MIP-GIT-7, MIP-GIT-8): the ruleset of the separate Permit chain repo is also part of the inventory (without force push and
// deletion prohibitions on the chain ref, the branch refs/heads/coderifts/permits (CHAIN_REF, U-187), and since receipt-ref-2b on the
// receipt ref refs/heads/coderifts/receipts (MIP-GIT-30), each by its exact name without a bypass actor, the target is observe), the
// work repo must not hold `refs/coderifts/*` or a branch with either name (otherwise observe), and if the chain ref moved
// non-fast-forward between two inventories (or disappeared), the inventory is tainted. audit-3 (H12): a chain read that GitHub answers
// transiently (no answer, 404, 408, 429, 5xx) is no taint: the inventory is unknown, the head is not advanced, the next read walks it.
import { isDeepStrictEqual } from 'node:util';
import { CHAIN_REF, RESERVED_BRANCHES, walkChain, workRepoReservedRefs } from '../../executor/github-hook/permit-chain.js';
import { transientStatus } from '../../executor/github-hook/tree.js';
import { installationWriter } from './writer-baseline.js';

const WRITE_TEAM = ['push', 'maintain', 'admin'];
/** The events that make the inventory `unknown` (MIP-GIT-28): `repository_ruleset.*` and `protected_branch.*` (branch_protection_rule). */
export const INVENTORY_EVENTS = Object.freeze(['repository_ruleset', 'branch_protection_rule']);

const fail = (reason) => ({ ok: false, reason });

/** audit-2 (H8): the page size of the list reads, and the most pages one list may take (beyond it the list is not read in full). */
export const LIST_PER_PAGE = 100;
export const LIST_MAX_PAGES = 100;

/**
 * audit-2 (H8): a whole GitHub list, every page, in the shape of one call's answer ({ status, body }): `per_page` LIST_PER_PAGE and
 * `page`, the next page while the answer's Link header has rel="next" (without a Link header: while a page is full), through
 * app.call (the App clients and the self-test's token client alike). A failed page, a body that is not a list, or more than
 * LIST_MAX_PAGES pages is the failure of the list (MIP-GIT-20: a list not read in full is not a short one).
 */
export async function listAll(app, path, query = {}, key = null) {
  const items = [];
  for (let page = 1; page <= LIST_MAX_PAGES; page += 1) {
    const r = await app.call('GET', path, { query: { ...query, per_page: LIST_PER_PAGE, page } });
    if (r.status !== 200) return { status: r.status, body: null };
    const list = key ? r.body?.[key] : r.body;
    if (!Array.isArray(list)) return { status: 0, body: null, reason: `${path}: the answer is not a list` };
    items.push(...list);
    const link = r.headers?.link;
    const last = typeof link === 'string' ? !/<[^>]+>;\s*rel="next"/.test(link) : list.length < LIST_PER_PAGE;
    if (last) return { status: 200, body: key ? { [key]: items } : items };
  }
  return { status: 0, body: null, reason: `${path}: more than ${LIST_MAX_PAGES} pages` };
}

/** The collaborators with write access (push, maintain or admin), as the inventory reads them (MIP-GIT-18). */
export async function readWriteCollaborators(app, { owner, repo }) {
  const collab = await listAll(app, `/repos/${owner}/${repo}/collaborators`, { affiliation: 'all' });
  if (collab.status !== 200) return fail(`collaborators: HTTP ${collab.status}`);
  return { ok: true, collaborators: collab.body.filter((c) => c.permissions?.push || c.permissions?.admin || c.permissions?.maintain).map((c) => ({ login: c.login, role_name: c.role_name, permissions: c.permissions })) };
}

/**
 * One App read (MIP-GIT-18 list). Any failed call (missing permission, outage) → { ok: false } (MIP-GIT-20: not zero).
 * @returns { ok, reason?, snapshot?: { rulesets, history, collaborators, teams, keys, installations, head } }
 */
export async function readWriters(app, { org, owner, repo, ref, chain: chainScope = null }) {
  const base = `/repos/${owner}/${repo}`;
  const list = await listAll(app, `${base}/rulesets`, { includes_parents: 'true' });
  if (list.status !== 200) return fail(`ruleset list: HTTP ${list.status}`);
  const rulesets = []; const history = {};
  for (const s of list.body) {
    const d = await app.call('GET', `${base}/rulesets/${s.id}`);
    if (d.status !== 200) return fail(`ruleset ${s.id}: HTTP ${d.status}`);
    if (!Array.isArray(d.body.bypass_actors)) return fail(`ruleset ${s.id}: bypass_actors is not visible (Administration write missing, MIP-GIT-19)`);
    const org_ = s.source_type === 'Organization';
    const h = await listAll(app, org_ ? `/orgs/${org}/rulesets/${s.id}/history` : `${base}/rulesets/${s.id}/history`);
    if (h.status !== 200) return fail(`ruleset ${s.id} history${org_ ? ' (inherited from organization; Administration (organization, write))' : ''}: HTTP ${h.status}`);
    const versions = [];
    for (const v of h.body) {
      const full = await app.call('GET', org_ ? `/orgs/${org}/rulesets/${s.id}/history/${v.version_id}` : `${base}/rulesets/${s.id}/history/${v.version_id}`);
      if (full.status !== 200) return fail(`ruleset ${s.id} history ${v.version_id}: HTTP ${full.status}`);
      versions.push(full.body);
    }
    history[s.id] = versions;
    rulesets.push({ id: d.body.id, source_type: d.body.source_type, enforcement: d.body.enforcement, conditions: d.body.conditions, rules: d.body.rules, bypass_actors: d.body.bypass_actors });
  }
  const collab = await readWriteCollaborators(app, { owner, repo });
  if (!collab.ok) return collab;
  const keys = await listAll(app, `${base}/keys`);
  if (keys.status !== 200) return fail(`deploy keys: HTTP ${keys.status}`);
  const teams = await listAll(app, `${base}/teams`);
  if (teams.status !== 200) return fail(`teams: HTTP ${teams.status}`);
  const inst = await listAll(app, `/orgs/${org}/installations`, {}, 'installations');
  if (inst.status !== 200) return fail(`organization installations: HTTP ${inst.status}`);
  const head = await app.call('GET', `${base}/git/ref/${ref.replace(/^refs\//, '')}`);
  if (head.status !== 200) return fail(`ref (Contents read): HTTP ${head.status}`);
  const probe = await app.call('GET', `${base}/compare/${head.body.object.sha}...${head.body.object.sha}`, { query: { per_page: 1 } });
  if (probe.status !== 200) return fail(`compare API (Contents read): HTTP ${probe.status}`);
  const chain = chainScope ? await readChain(app, { owner, repo }, chainScope) : { ok: true, value: null };
  if (!chain.ok) return chain;
  return {
    ok: true,
    snapshot: {
      chain: chain.value,
      rulesets: rulesets.sort((a, b) => a.id - b.id), history,
      collaborators: collab.collaborators,
      teams: teams.body.filter((t) => WRITE_TEAM.includes(t.permission)).map((t) => ({ slug: t.slug, permission: t.permission })),
      keys: keys.body.map((k) => ({ id: k.id, title: k.title, read_only: k.read_only })),
      // U-188: the repository selection and its updated_at, for the owner-signed writer baseline (writer-baseline.js); updated_at is
      // kept as GitHub gives it (UTC to this App token) and compared as an instant against the baseline (the owner's time zone)
      installations: inst.body.installations.filter((i) => i.permissions?.contents === 'write').map((i) => ({ id: i.id, app_id: i.app_id, app_slug: i.app_slug, repository_selection: i.repository_selection ?? null, updated_at: i.updated_at ?? null })),
      head: head.body.object.sha,
    },
  };
}

/** The rulesets of the Permit chain repo, the chain ref head and the reserved refs of the work repo (MIP-GIT-7, MIP-GIT-8, U-187). */
async function readChain(app, work, chain) {
  const base = `/repos/${chain.owner}/${chain.repo}`;
  const list = await listAll(app, `${base}/rulesets`, { includes_parents: 'true' });
  if (list.status !== 200) return fail(`Permit chain repo rulesets: HTTP ${list.status}`);
  const rulesets = [];
  for (const s of list.body) {
    const d = await app.call('GET', `${base}/rulesets/${s.id}`);
    if (d.status !== 200 || !Array.isArray(d.body.bypass_actors)) return fail(`Permit chain ruleset ${s.id}: HTTP ${d.status}`);
    rulesets.push({ id: d.body.id, enforcement: d.body.enforcement, conditions: d.body.conditions, rules: d.body.rules, bypass_actors: d.body.bypass_actors });
  }
  const head = await app.call('GET', `${base}/git/ref/${CHAIN_REF.replace(/^refs\//, '')}`);
  if (![200, 404].includes(head.status)) return fail(`chain ref: HTTP ${head.status}`);
  const stray = await workRepoReservedRefs(app, work);
  if (!stray.ok) return fail(`work repo reserved refs fetch: ${stray.error}`);
  return { ok: true, value: { rulesets: rulesets.sort((a, b) => a.id - b.id), head: head.status === 200 ? head.body.object.sha : null, workRefs: stray.refs } };
}

/** The comparable items of a snapshot (without history and tip): `<part>:<id>` → value. */
function items(s) {
  const out = new Map();
  for (const r of s.rulesets) out.set(`ruleset:${r.id}`, r);
  for (const c of s.collaborators) out.set(`collaborator:${c.login}`, c);
  for (const t of s.teams) out.set(`team:${t.slug}`, t);
  for (const k of s.keys) out.set(`key:${k.id}`, k);
  for (const i of s.installations) out.set(`installation:${i.id}`, i);
  for (const r of s.chain?.rulesets ?? []) out.set(`chain-ruleset:${r.id}`, r);
  return out;
}

/** The differences between two snapshots (the item keys, sorted). */
export function diffSnapshots(prev, cur) {
  if (!prev) return [];
  const a = items(prev); const b = items(cur);
  return [...new Set([...a.keys(), ...b.keys()])].filter((k) => !isDeepStrictEqual(a.get(k), b.get(k))).sort();
}

/** The enforce conditions of the protected branch (MIP-GIT-15, MIP-GIT-17, MIP-GIT-18): without them the target is `observe`. */
export function protections(s, { ref, checkAppId }) {
  const active = s.rulesets.filter((r) => r.enforcement === 'active' && r.conditions?.ref_name?.include?.includes(ref));
  const rules = active.flatMap((r) => r.rules);
  const has = (t) => rules.some((x) => x.type === t);
  const mq = rules.find((x) => x.type === 'merge_queue')?.parameters;
  const mergeQueue = Boolean(mq && mq.max_entries_to_merge === 1 && mq.max_entries_to_build === 1 && mq.merge_method === 'MERGE');
  const requiredCheck = rules.some((x) => x.type === 'required_status_checks' && x.parameters.required_status_checks.some((c) => c.integration_id === checkAppId));
  const bypass = active.reduce((n, r) => n + r.bypass_actors.length, 0);
  const out = { non_fast_forward: has('non_fast_forward'), deletion: has('deletion'), merge_queue: mergeQueue, required_check: requiredCheck, bypass_actors: bypass };
  // P3b: force push and deletion prohibitions on the chain ref (in the chain repo), and no refs/coderifts/* and no chain-ref branch in
  // the work repo (MIP-GIT-8, U-187). receipt-ref-2b (MIP-GIT-30): the same for the receipt ref; each branch by its exact name in an
  // active ruleset without a bypass actor (~ALL, ~DEFAULT_BRANCH or a pattern does not count); a branch without both rules is named
  const rulesOf = (ref) => (s.chain?.rulesets ?? []).filter((r) => r.enforcement === 'active' && r.conditions?.ref_name?.include?.includes(ref) && !r.conditions?.ref_name?.exclude?.includes(ref) && r.bypass_actors.length === 0).flatMap((r) => r.rules.map((x) => x.type));
  const byRef = RESERVED_BRANCHES.map((ref) => ({ ref, rules: rulesOf(ref) }));
  const chain = s.chain ? {
    chain_non_fast_forward: byRef.every((x) => x.rules.includes('non_fast_forward')), chain_deletion: byRef.every((x) => x.rules.includes('deletion')),
    chain_unprotected: byRef.filter((x) => !(x.rules.includes('non_fast_forward') && x.rules.includes('deletion'))).map((x) => x.ref),
    work_repo_coderifts_refs: s.chain.workRefs.length,
  } : {};
  const chainOk = !s.chain || (chain.chain_non_fast_forward && chain.chain_deletion && chain.work_repo_coderifts_refs === 0);
  return { ...out, ...chain, mode: out.non_fast_forward && out.deletion && out.merge_queue && out.required_check && bypass === 0 && chainOk ? 'enforce' : 'observe' };
}

/** A collaborator with write access counts as a writer unless it is the owner identity (MIP-GIT-23, MIP 1.2ap U-72). */
export const collaboratorCounts = (c, ownerLogin) => c.login !== ownerLogin;

/**
 * agent-auth-1: where one login stands in the writer count, by the rule of writerKeys: `owner` (the owner identity, exempt),
 * `counted` (a collaborator with write access, a writer outside the executor) or `none` (no collaborator with write access).
 * @param o { collaborators (readWriteCollaborators), ownerLogin }
 */
export function loginWriterStatus(login, { collaborators, ownerLogin }) {
  if (login === ownerLogin) return 'owner';
  return collaborators.some((c) => c.login === login && collaboratorCounts(c, ownerLogin)) ? 'counted' : 'none';
}

/**
 * The writers of `writers_outside_executor` (MIP-GIT-18), with IDs: bypass actors, collaborators with write access, teams, non
 * read-only deploy keys, other `contents: write` Apps. MIP 1.2ap U-72 (MIP-GIT-23): the mandate owner identity (`ownerLogin`,
 * identified by name in the inventory) is excluded as a collaborator; as a bypass actor (on the `bypass_actors` list) it still counts.
 */
export function writerKeys(s, { ownAppIds, ownerLogin = null, baseline = null }) {
  return [
    ...s.rulesets.flatMap((r) => r.bypass_actors.map((b, i) => `bypass:${r.id}:${b.actor_type ?? ''}:${b.actor_id ?? i}:${b.bypass_mode ?? ''}`)),
    ...s.collaborators.filter((c) => collaboratorCounts(c, ownerLogin)).map((c) => `collaborator:${c.login}`),
    ...s.teams.map((t) => `team:${t.slug ?? t.name}`),
    ...s.keys.filter((k) => !k.read_only).map((k) => `key:${k.id}`),
    ...appWriters(s, { ownAppIds, baseline }).map((i) => `app:${i.app_id}`),
  ];
}

/**
 * MIP 1.2as U-188: the other Apps' `contents: write` installations that count as writers of the work repo: `repository_selection`
 * all always; selected unless the owner-signed writer baseline records the installation as not reaching the work repo with an
 * unchanged `updated_at` (writer-baseline.js installationWriter). @returns [{ ...installation, reason }]
 */
export function appWriters(s, { ownAppIds, baseline = null }) {
  return s.installations.filter((i) => !ownAppIds.includes(i.app_id)).map((i) => ({ ...i, ...installationWriter(i, baseline, 'work') })).filter((i) => i.writer);
}

export function writersOutsideExecutor(s, o) { return writerKeys(s, o).length; }

/** The history versions written by the given App installation (the actor is the App), after those already seen. */
function mutationsBy(snapshot, appId, seen) {
  const out = [];
  for (const [id, versions] of Object.entries(snapshot.history)) {
    for (const v of versions) {
      if (seen.has(`${id}:${v.version_id}`)) continue;
      if (v.actor?.type === 'Integration' && v.actor.id === appId) out.push(`${id}:${v.version_id}`);
    }
  }
  return out;
}

export class Inventory {
  /**
   * @param o { inventoryApp, issuerApp, scope { org, owner, repo, ref }, checkAppId, onAlert(kind, detail), faults { omit(snapshot) } }
   */
  constructor({ inventoryApp, issuerApp, scope, checkAppId, onAlert = () => {}, faults = {}, verifyReattestation, ownerLogin = null, executorAppIds = [], writerBaseline = null }) {
    // executorAppIds: the executor's own Apps (for example the Permit chain publishing App, MIP-GIT-8): not writers outside the executor
    // writerBaseline: the opened owner-signed writer baseline (U-188, writer-baseline.js) or null; both App reads use the same one
    Object.assign(this, { inventoryApp, issuerApp, scope, checkAppId, onAlert, faults, verifyReattestation, ownerLogin, executorAppIds, writerBaseline });
    this.state = 'unknown'; this.reason = 'no inventory';
    this.tainted = null; this.pendingEvents = 0;
    this.prevReport = null; this.prevOwn = null; this.seenVersions = new Set();
    this.mode = 'observe'; this.reads = 0;
  }

  /** Re-read (before every consumption, MIP-GIT-28). @returns the new state */
  async refresh() {
    this.reads += 1;
    const [rep, own] = [await readWriters(this.inventoryApp, this.scope), await readWriters(this.issuerApp, this.scope)];
    if (rep.ok && this.faults.omit) rep.snapshot = this.faults.omit(structuredClone(rep.snapshot));
    if (!rep.ok || !own.ok) {
      this.#set('unknown', [!rep.ok && `inventory App: ${rep.reason}`, !own.ok && `issuer App: ${own.reason}`].filter(Boolean).join('; '));
      this.writersMeasured = false; // agent-auth-2a: the writer count of an earlier read is not this read's
      return this.current();
    }
    // the mutation actor is the issuer App or inventory App installation: from the OTHER App's history
    const byInventory = mutationsBy(own.snapshot, this.inventoryApp.appId, this.seenVersions);
    const byIssuer = mutationsBy(rep.snapshot, this.issuerApp.appId, this.seenVersions);
    for (const s of [rep.snapshot, own.snapshot]) for (const [id, vs] of Object.entries(s.history)) for (const v of vs) this.seenVersions.add(`${id}:${v.version_id}`);
    if (byInventory.length) this.#taint(`the inventory App installation performed a ruleset mutation (issuer App history diff: ${byInventory.join(', ')})`);
    if (byIssuer.length) this.#taint(`the issuer App installation performed a ruleset mutation (inventory App history diff: ${byIssuer.join(', ')})`);
    // a difference not reported by one of them: the report must match the own snapshot diff (and the current state)
    const reported = diffSnapshots(this.prevReport, rep.snapshot); const observed = diffSnapshots(this.prevOwn, own.snapshot);
    const unreported = [...observed.filter((k) => !reported.includes(k)), ...reported.filter((k) => !observed.includes(k))];
    const now = diffSnapshots(rep.snapshot, own.snapshot);
    if (unreported.length || now.length) this.#taint(`unreported difference: ${[...new Set([...unreported, ...now])].join(', ')}`);
    // audit-3 (H12, MIP-GIT-7): a chain that could not be read is not read: unknown, not tainted; the next read walks it again
    const chainUnread = await this.#chainFastForward(own.snapshot.chain);
    if (chainUnread) {
      this.#set('unknown', `the Permit chain was not read (${chainUnread}); the next read walks it again`);
      this.writersMeasured = false;
      return this.current();
    }
    this.prevReport = rep.snapshot; this.prevOwn = own.snapshot;
    this.pendingEvents = 0;
    const prevProtections = this.protections ?? null;
    this.protections = protections(own.snapshot, { ref: this.scope.ref, checkAppId: this.checkAppId });
    // MIP 1.2ap U-73: removing merge_queue mid-run raises an alert to the owner (the target is observe)
    if (prevProtections?.merge_queue && !this.protections.merge_queue) this.onAlert('merge_queue_removed', { ref: this.scope.ref, repository: `${this.scope.owner}/${this.scope.repo}` });
    this.mode = this.protections.mode;
    const ownAppIds = [this.checkAppId, this.inventoryApp.appId, this.issuerApp.appId, ...this.executorAppIds];
    this.writerList = writerKeys(own.snapshot, { ownAppIds, ownerLogin: this.ownerLogin, baseline: this.writerBaseline });
    this.appWriters = appWriters(own.snapshot, { ownAppIds, baseline: this.writerBaseline });
    this.writers = this.writerList.length;
    this.writersMeasured = true;
    this.#set('clean', null);
    return this.current();
  }

  /**
   * Between two inventories the chain ref may only move fast-forward (MIP-GIT-7); disappearance or any other direction: tainted.
   * audit-3 (H12): a read GitHub answered transiently (no answer, 404, 408, 429, 5xx) is no taint: the walk returns why it did not
   * read the chain, and the head is not advanced, so the next read walks the same span again; only a chain read and found broken
   * taints. @returns null when the chain was read, else the reason it was not
   */
  async #chainFastForward(chain) {
    if (!chain) return null;
    const prev = this.chainHead ?? null;
    if (prev === chain.head) return null;
    if (!chain.head) { this.chainHead = chain.head; this.#taint(`the chain ref (${CHAIN_REF}) disappeared; previous head ${prev}`); return null; }
    if (prev) {
      const c = await this.issuerApp.call('GET', `/repos/${this.scope.chain.owner}/${this.scope.chain.repo}/compare/${prev}...${chain.head}`, { query: { per_page: 1 } });
      if (c.status !== 200 && transientStatus(c.status)) return `the compare ${prev}...${chain.head}: HTTP ${c.status}`;
      if (c.status !== 200 || c.body.status !== 'ahead') { this.chainHead = chain.head; this.#taint(`the chain ref (${CHAIN_REF}) history is not fast-forward: ${prev} → ${chain.head} (${c.status === 200 ? c.body.status : `HTTP ${c.status}`})`); return null; }
    }
    // MIP 1.2ao (MIP-GIT-7): on every read, an integrity walk of the new chain elements over the `previous` field; receipt-ref-1b
    // (1.2as U-199): on an indexed head also the jti index (every walked element but the head, and every entry checked before, the
    // earlier head's included, at this head); the first indexed head after an unindexed one is walked to the chain's start once
    const known = new Map([...(this.chainIndex ?? new Map()), ...(this.chainHeadEntry ? [[this.chainHeadEntry.jti, this.chainHeadEntry.sha]] : [])]);
    let w = await walkChain(this.issuerApp, this.scope.chain, { from: chain.head, to: prev, index: true, known: this.chainIndexed ? known : new Map() });
    if (w.ok && w.indexed && !this.chainIndexed && prev) w = await walkChain(this.issuerApp, this.scope.chain, { from: chain.head, to: null, index: true });
    if (!w.ok && w.transient) return w.reason;
    this.chainHead = chain.head;
    if (!w.ok) { this.#taint(`the chain ref (${CHAIN_REF}) integrity is broken: ${w.reason}`); return null; }
    this.chainIndexed = w.indexed;
    this.chainIndex = w.indexed ? w.entries : new Map();
    this.chainHeadEntry = w.head ?? this.chainHeadEntry;
    this.chainIndexNote = w.indexed ? `the Permit chain index holds the ${w.checked} earlier element(s), checked` : 'the Permit chain is not indexed yet (published before MIP 1.2as U-199; its next publication indexes it)';
    return null;
  }

  #set(state, reason) { this.state = state; this.reason = reason; }

  #taint(reason) {
    // receipt-ref-1c: a tainted inventory keeps no earlier "checked" sentence of the chain index
    this.chainIndexNote = null;
    if (!this.tainted) this.onAlert('inventory_tainted', { reason });
    this.tainted = this.tainted ?? { reason };
  }

  /** Webhook (secondary): a ruleset event → `unknown` until the re-read; if the sender is one of the two Apps, `tainted`. */
  onEvent(event, payload) {
    if (!INVENTORY_EVENTS.includes(event)) return;
    this.pendingEvents += 1;
    const login = payload?.sender?.login;
    for (const app of [this.inventoryApp, this.issuerApp]) {
      if (login === `${app.slug}[bot]`) this.#taint(`the actor of ${event}.${payload.action} is the ${app.name === 'inventory' ? 'inventory' : 'issuer'} App (${login})`);
    }
  }

  /** The inventory state at consumption (MIP-OBJ-23 enum): tainted > unknown > clean. */
  current() {
    if (this.tainted) return 'tainted';
    if (this.state !== 'clean' || this.pendingEvents > 0) return 'unknown';
    return 'clean';
  }

  /** Clears `tainted` only with the owner's signed reattestation (MIP-GIT-28); a re-read is required afterwards. */
  clearTaint(reattestation) {
    if (!this.verifyReattestation(reattestation)) throw new Error('E_REATTESTATION: a tainted inventory recovers only with the owner signed reattestation (MIP-GIT-28)');
    this.tainted = null;
    this.state = 'unknown'; this.reason = 'a re-read is required after reattestation';
  }
}
