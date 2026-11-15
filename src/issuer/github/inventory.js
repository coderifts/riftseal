// Az író-leltár (MIP-GIT-18, MIP-GIT-19, MIP-GIT-20, MIP-GIT-28): két független App-telepítés olvassa ugyanazt — a leltár-App
// (a jelentés) és a kibocsátó-App (a pillanatképek diffje, Administration write csak olvasásra, külön kulccsal) —, és egymás
// ellenőrei: egyikük által be nem jelentett eltérés, vagy bármelyikük ruleset-mutációja (a MÁSIK App history-jából) `tainted`;
// bármelyikük kiesése vagy hiányzó joga, és az utolsó leltár óta érkezett ruleset-esemény újraolvasás nélkül `unknown`; a
// `tainted` csak a tulajdonos aláírt újraattesztálásával áll vissza. A webhook másodlagos: a kézbesítés hibája nem lazít.
// P3b (MIP-GIT-7, MIP-GIT-8): a Permit-lánc külön repójának rulesetje is a leltár része (a `refs/coderifts/permits` force push- és
// törlés-tiltása nélkül a cél observe), a munkarepóban `refs/coderifts/*` nem állhat (különben observe), és ha a lánc-ref két
// leltár között nem fast-forward lépett (vagy eltűnt), a leltár tainted.
import { isDeepStrictEqual } from 'node:util';
import { walkChain } from '../../executor/github-hook/permit-chain.js';

export const CHAIN_REF = 'refs/coderifts/permits';

const WRITE_TEAM = ['push', 'maintain', 'admin'];
/** A leltárt `unknown`-ná tevő események (MIP-GIT-28): a `repository_ruleset.*` és a `protected_branch.*` (branch_protection_rule). */
export const INVENTORY_EVENTS = Object.freeze(['repository_ruleset', 'branch_protection_rule']);

const fail = (reason) => ({ ok: false, reason });

/**
 * Egy App olvasása (MIP-GIT-18 lista). Bármely hívás bukása (hiányzó jog, kiesés) → { ok: false } (MIP-GIT-20: nem nulla).
 * @returns { ok, reason?, snapshot?: { rulesets, history, collaborators, teams, keys, installations, head } }
 */
export async function readWriters(app, { org, owner, repo, ref, chain: chainScope = null }) {
  const base = `/repos/${owner}/${repo}`;
  const list = await app.call('GET', `${base}/rulesets`, { query: { includes_parents: 'true' } });
  if (list.status !== 200) return fail(`rulesetek listája: HTTP ${list.status}`);
  const rulesets = []; const history = {};
  for (const s of list.body) {
    const d = await app.call('GET', `${base}/rulesets/${s.id}`);
    if (d.status !== 200) return fail(`ruleset ${s.id}: HTTP ${d.status}`);
    if (!Array.isArray(d.body.bypass_actors)) return fail(`ruleset ${s.id}: a bypass_actors nem látható (Administration write hiányzik, MIP-GIT-19)`);
    const org_ = s.source_type === 'Organization';
    const h = await app.call('GET', org_ ? `/orgs/${org}/rulesets/${s.id}/history` : `${base}/rulesets/${s.id}/history`);
    if (h.status !== 200) return fail(`ruleset ${s.id} history${org_ ? ' (örökölt szervezeti; Administration (organization, write))' : ''}: HTTP ${h.status}`);
    const versions = [];
    for (const v of h.body) {
      const full = await app.call('GET', org_ ? `/orgs/${org}/rulesets/${s.id}/history/${v.version_id}` : `${base}/rulesets/${s.id}/history/${v.version_id}`);
      if (full.status !== 200) return fail(`ruleset ${s.id} history ${v.version_id}: HTTP ${full.status}`);
      versions.push(full.body);
    }
    history[s.id] = versions;
    rulesets.push({ id: d.body.id, source_type: d.body.source_type, enforcement: d.body.enforcement, conditions: d.body.conditions, rules: d.body.rules, bypass_actors: d.body.bypass_actors });
  }
  const collab = await app.call('GET', `${base}/collaborators`, { query: { affiliation: 'all' } });
  if (collab.status !== 200) return fail(`collaboratorok: HTTP ${collab.status}`);
  const keys = await app.call('GET', `${base}/keys`);
  if (keys.status !== 200) return fail(`deploy keyek: HTTP ${keys.status}`);
  const teams = await app.call('GET', `${base}/teams`);
  if (teams.status !== 200) return fail(`csapatok: HTTP ${teams.status}`);
  const inst = await app.call('GET', `/orgs/${org}/installations`);
  if (inst.status !== 200) return fail(`a szervezet installációi: HTTP ${inst.status}`);
  const head = await app.call('GET', `${base}/git/ref/${ref.replace(/^refs\//, '')}`);
  if (head.status !== 200) return fail(`a ref (Contents read): HTTP ${head.status}`);
  const probe = await app.call('GET', `${base}/compare/${head.body.object.sha}...${head.body.object.sha}`, { query: { per_page: 1 } });
  if (probe.status !== 200) return fail(`a compare API (Contents read): HTTP ${probe.status}`);
  const chain = chainScope ? await readChain(app, { owner, repo }, chainScope) : { ok: true, value: null };
  if (!chain.ok) return chain;
  return {
    ok: true,
    snapshot: {
      chain: chain.value,
      rulesets: rulesets.sort((a, b) => a.id - b.id), history,
      collaborators: collab.body.filter((c) => c.permissions?.push || c.permissions?.admin || c.permissions?.maintain).map((c) => ({ login: c.login, role_name: c.role_name, permissions: c.permissions })),
      teams: teams.body.filter((t) => WRITE_TEAM.includes(t.permission)).map((t) => ({ slug: t.slug, permission: t.permission })),
      keys: keys.body.map((k) => ({ id: k.id, title: k.title, read_only: k.read_only })),
      installations: inst.body.installations.filter((i) => i.permissions?.contents === 'write').map((i) => ({ id: i.id, app_id: i.app_id, app_slug: i.app_slug })),
      head: head.body.object.sha,
    },
  };
}

/** A Permit-lánc repójának rulesetjei, a lánc-ref feje és a munkarepó `refs/coderifts/*` refjei (MIP-GIT-7, MIP-GIT-8). */
async function readChain(app, work, chain) {
  const base = `/repos/${chain.owner}/${chain.repo}`;
  const list = await app.call('GET', `${base}/rulesets`, { query: { includes_parents: 'true' } });
  if (list.status !== 200) return fail(`a Permit-lánc repójának rulesetjei: HTTP ${list.status}`);
  const rulesets = [];
  for (const s of list.body) {
    const d = await app.call('GET', `${base}/rulesets/${s.id}`);
    if (d.status !== 200 || !Array.isArray(d.body.bypass_actors)) return fail(`a Permit-lánc ruleset ${s.id}: HTTP ${d.status}`);
    rulesets.push({ id: d.body.id, enforcement: d.body.enforcement, conditions: d.body.conditions, rules: d.body.rules, bypass_actors: d.body.bypass_actors });
  }
  const head = await app.call('GET', `${base}/git/ref/${CHAIN_REF.replace(/^refs\//, '')}`);
  if (![200, 404].includes(head.status)) return fail(`a lánc-ref: HTTP ${head.status}`);
  const stray = await app.call('GET', `/repos/${work.owner}/${work.repo}/git/matching-refs/coderifts`);
  if (stray.status !== 200) return fail(`a munkarepó refs/coderifts/* lekérése: HTTP ${stray.status}`);
  return { ok: true, value: { rulesets: rulesets.sort((a, b) => a.id - b.id), head: head.status === 200 ? head.body.object.sha : null, workRefs: stray.body.map((x) => x.ref).sort() } };
}

/** A pillanatkép összevethető tételei (a history és a tip nélkül): `<rész>:<azonosító>` → érték. */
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

/** Két pillanatkép eltérései (a tétel-kulcsok listája, rendezve). */
export function diffSnapshots(prev, cur) {
  if (!prev) return [];
  const a = items(prev); const b = items(cur);
  return [...new Set([...a.keys(), ...b.keys()])].filter((k) => !isDeepStrictEqual(a.get(k), b.get(k))).sort();
}

/** A védett ág enforce-feltételei (MIP-GIT-15, MIP-GIT-17, MIP-GIT-18): hiányukban a cél `observe`. */
export function protections(s, { ref, checkAppId }) {
  const active = s.rulesets.filter((r) => r.enforcement === 'active' && r.conditions?.ref_name?.include?.includes(ref));
  const rules = active.flatMap((r) => r.rules);
  const has = (t) => rules.some((x) => x.type === t);
  const mq = rules.find((x) => x.type === 'merge_queue')?.parameters;
  const mergeQueue = Boolean(mq && mq.max_entries_to_merge === 1 && mq.max_entries_to_build === 1 && mq.merge_method === 'MERGE');
  const requiredCheck = rules.some((x) => x.type === 'required_status_checks' && x.parameters.required_status_checks.some((c) => c.integration_id === checkAppId));
  const bypass = active.reduce((n, r) => n + r.bypass_actors.length, 0);
  const out = { non_fast_forward: has('non_fast_forward'), deletion: has('deletion'), merge_queue: mergeQueue, required_check: requiredCheck, bypass_actors: bypass };
  // P3b: a lánc-ref force push- és törlés-tiltása (a lánc repójában), és a munkarepóban nincs refs/coderifts/* (MIP-GIT-8)
  const chainRules = (s.chain?.rulesets ?? []).filter((r) => r.enforcement === 'active' && r.conditions?.ref_name?.include?.includes(CHAIN_REF) && r.bypass_actors.length === 0).flatMap((r) => r.rules.map((x) => x.type));
  const chain = s.chain ? { chain_non_fast_forward: chainRules.includes('non_fast_forward'), chain_deletion: chainRules.includes('deletion'), work_repo_coderifts_refs: s.chain.workRefs.length } : {};
  const chainOk = !s.chain || (chain.chain_non_fast_forward && chain.chain_deletion && chain.work_repo_coderifts_refs === 0);
  return { ...out, ...chain, mode: out.non_fast_forward && out.deletion && out.merge_queue && out.required_check && bypass === 0 && chainOk ? 'enforce' : 'observe' };
}

/**
 * A `writers_outside_executor` (MIP-GIT-18) írói, azonosítóval: bypass-szereplők, írási jogú collaboratorok, csapatok, nem read-only
 * deploy keyek, más `contents: write` Appok. MIP 1.2ap U-72 (MIP-GIT-23): a mandátum tulajdonosi identitása (`ownerLogin`, a leltárban
 * név szerint azonosítva) collaboratorként kimarad; bypass-szereplőként (a `bypass_actors` listáján) továbbra is számít.
 */
export function writerKeys(s, { ownAppIds, ownerLogin = null }) {
  return [
    ...s.rulesets.flatMap((r) => r.bypass_actors.map((b, i) => `bypass:${r.id}:${b.actor_type ?? ''}:${b.actor_id ?? i}:${b.bypass_mode ?? ''}`)),
    ...s.collaborators.filter((c) => c.login !== ownerLogin).map((c) => `collaborator:${c.login}`),
    ...s.teams.map((t) => `team:${t.slug ?? t.name}`),
    ...s.keys.filter((k) => !k.read_only).map((k) => `key:${k.id}`),
    ...s.installations.filter((i) => !ownAppIds.includes(i.app_id)).map((i) => `app:${i.app_id}`),
  ];
}

export function writersOutsideExecutor(s, o) { return writerKeys(s, o).length; }

/** A history azon verziói, amelyeket az adott App telepítése írt (az actor az App), a már látottak után. */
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
  constructor({ inventoryApp, issuerApp, scope, checkAppId, onAlert = () => {}, faults = {}, verifyReattestation, ownerLogin = null, executorAppIds = [] }) {
    // executorAppIds: a végrehajtó saját Appjai (például a Permit-lánc publikáló Appja, MIP-GIT-8): nem a végrehajtón kívüli írók
    Object.assign(this, { inventoryApp, issuerApp, scope, checkAppId, onAlert, faults, verifyReattestation, ownerLogin, executorAppIds });
    this.state = 'unknown'; this.reason = 'nincs leltár';
    this.tainted = null; this.pendingEvents = 0;
    this.prevReport = null; this.prevOwn = null; this.seenVersions = new Set();
    this.mode = 'observe'; this.reads = 0;
  }

  /** Újraolvasás (minden fogyasztás előtt, MIP-GIT-28). @returns az új állapot */
  async refresh() {
    this.reads += 1;
    const [rep, own] = [await readWriters(this.inventoryApp, this.scope), await readWriters(this.issuerApp, this.scope)];
    if (rep.ok && this.faults.omit) rep.snapshot = this.faults.omit(structuredClone(rep.snapshot));
    if (!rep.ok || !own.ok) {
      this.#set('unknown', [!rep.ok && `leltár-App: ${rep.reason}`, !own.ok && `kibocsátó-App: ${own.reason}`].filter(Boolean).join('; '));
      return this.current();
    }
    // a mutáció actor-ja a kibocsátó-App vagy a leltár-App telepítése: a MÁSIK App history-jából
    const byInventory = mutationsBy(own.snapshot, this.inventoryApp.appId, this.seenVersions);
    const byIssuer = mutationsBy(rep.snapshot, this.issuerApp.appId, this.seenVersions);
    for (const s of [rep.snapshot, own.snapshot]) for (const [id, vs] of Object.entries(s.history)) for (const v of vs) this.seenVersions.add(`${id}:${v.version_id}`);
    if (byInventory.length) this.#taint(`a leltár-App telepítése ruleset-mutációt végzett (a kibocsátó-App history-diffje: ${byInventory.join(', ')})`);
    if (byIssuer.length) this.#taint(`a kibocsátó-App telepítése ruleset-mutációt végzett (a leltár-App history-diffje: ${byIssuer.join(', ')})`);
    // egyikük által be nem jelentett eltérés: a jelentés és a saját pillanatkép-diff (és a jelen állapot) egyezése
    const reported = diffSnapshots(this.prevReport, rep.snapshot); const observed = diffSnapshots(this.prevOwn, own.snapshot);
    const unreported = [...observed.filter((k) => !reported.includes(k)), ...reported.filter((k) => !observed.includes(k))];
    const now = diffSnapshots(rep.snapshot, own.snapshot);
    if (unreported.length || now.length) this.#taint(`be nem jelentett eltérés: ${[...new Set([...unreported, ...now])].join(', ')}`);
    await this.#chainFastForward(own.snapshot.chain);
    this.prevReport = rep.snapshot; this.prevOwn = own.snapshot;
    this.pendingEvents = 0;
    const prevProtections = this.protections ?? null;
    this.protections = protections(own.snapshot, { ref: this.scope.ref, checkAppId: this.checkAppId });
    // MIP 1.2ap U-73: a merge_queue menet közbeni eltávolítása riasztás a tulajdonosnak (a cél observe)
    if (prevProtections?.merge_queue && !this.protections.merge_queue) this.onAlert('merge_queue_removed', { ref: this.scope.ref, repository: `${this.scope.owner}/${this.scope.repo}` });
    this.mode = this.protections.mode;
    this.writerList = writerKeys(own.snapshot, { ownAppIds: [this.checkAppId, this.inventoryApp.appId, this.issuerApp.appId, ...this.executorAppIds], ownerLogin: this.ownerLogin });
    this.writers = this.writerList.length;
    this.#set('clean', null);
    return this.current();
  }

  /** A lánc-ref két leltár között csak fast-forward léphet (MIP-GIT-7); eltűnés vagy más irány: tainted. */
  async #chainFastForward(chain) {
    if (!chain) return;
    const prev = this.chainHead ?? null;
    this.chainHead = chain.head;
    if (prev === chain.head) return;
    if (!chain.head) { this.#taint(`a lánc-ref (${CHAIN_REF}) eltűnt; előző fej ${prev}`); return; }
    if (prev) {
      const c = await this.issuerApp.call('GET', `/repos/${this.scope.chain.owner}/${this.scope.chain.repo}/compare/${prev}...${chain.head}`, { query: { per_page: 1 } });
      if (c.status !== 200 || c.body.status !== 'ahead') { this.#taint(`a lánc-ref (${CHAIN_REF}) története nem fast-forward: ${prev} → ${chain.head} (${c.status === 200 ? c.body.status : `HTTP ${c.status}`})`); return; }
    }
    // MIP 1.2ao (MIP-GIT-7): minden olvasáskor a lánc új elemeinek integritás-bejárása a `previous` mezőn
    const w = await walkChain(this.issuerApp, this.scope.chain, { from: chain.head, to: prev });
    if (!w.ok) this.#taint(`a lánc-ref (${CHAIN_REF}) integritása hibás: ${w.reason}`);
  }

  #set(state, reason) { this.state = state; this.reason = reason; }

  #taint(reason) {
    if (!this.tainted) this.onAlert('inventory_tainted', { reason });
    this.tainted = this.tainted ?? { reason };
  }

  /** Webhook (másodlagos): ruleset-esemény → `unknown` az újraolvasásig; ha a küldő a két App egyike, `tainted`. */
  onEvent(event, payload) {
    if (!INVENTORY_EVENTS.includes(event)) return;
    this.pendingEvents += 1;
    const login = payload?.sender?.login;
    for (const app of [this.inventoryApp, this.issuerApp]) {
      if (login === `${app.slug}[bot]`) this.#taint(`${event}.${payload.action} actor-ja a ${app.name === 'inventory' ? 'leltár' : 'kibocsátó'}-App (${login})`);
    }
  }

  /** A fogyasztáskori leltár-állapot (MIP-OBJ-23 enum): tainted > unknown > clean. */
  current() {
    if (this.tainted) return 'tainted';
    if (this.state !== 'clean' || this.pendingEvents > 0) return 'unknown';
    return 'clean';
  }

  /** A `tainted` feloldása kizárólag a tulajdonos aláírt újraattesztálásával (MIP-GIT-28); utána újraolvasás kell. */
  clearTaint(reattestation) {
    if (!this.verifyReattestation(reattestation)) throw new Error('E_REATTESTATION: a tainted leltár csak a tulajdonos aláírt újraattesztálásával áll vissza (MIP-GIT-28)');
    this.tainted = null;
    this.state = 'unknown'; this.reason = 'újraattesztálás után újraolvasás kell';
  }
}
