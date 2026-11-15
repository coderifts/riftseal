// A kibocsátó GitHub-integrációja (P3): a leltár (MIP-GIT-18/19/28), a post-merge egyeztetés és a receipt nélküli commit
// felfüggesztése (MIP-GIT-29), a receipt-párosítás, az `issuer_verified` saját lekérés az ellenjegyzéskor (MIP-GIT-25,
// MIP-VER-23), és a `cas_conflict` kötés kibocsátói saját lekérése (MIP-OBJ-26, MIP-PROTO-14; a MIP-DEF-25 halasztás megszűnése).
// A kibocsátó `config.inventory`-ja és `config.targetBlocker`-e ebből olvas.
import { createHash } from 'node:crypto';
import { decode } from '../../cbor.js';
import { verify as coseVerify } from '../../cose.js';
import { TYP } from '../constants.js';
import { bindingKey, bindingState, noteFailureReport } from '../bindings.js';
import { Inventory } from './inventory.js';
import { reconcile, completenessError } from './reconcile.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** A kibocsátó által ismert vetület-mezők, amelyeket saját lekéréssel `issuer_verified`-nek jelölhet (MIP-GIT-25, MIP-VER-23). */
export const ISSUER_PROJECTION = Object.freeze({ 1: Object.freeze(['new_tip_oid']) });
/** A bukás-jelentés MIP 1.2ao 2.1 kötelező mezői (MIP-GIT-17); a sor további mezői nem kötelezők. */
const FAILURE_REPORT_FIELDS = Object.freeze([7, 6, 'parent_oid', 'measured_head_oid', 'reason']);

export class GithubError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'GithubError'; this.code = code; }
}

export class GithubIntegration {
  /**
   * @param o { iss, issuerApp, inventoryApp, checkApp: { appId, installationId }, scope { org, owner, repo, ref, repositoryId },
   *   limit (a GIT-29 policy-korlát), ghec, faults }
   */
  constructor({ iss, issuerApp, inventoryApp, checkApp, scope, limit = 1000, ghec = false, faults = {}, ownerLogin = null, executorAppIds = [] }) {
    Object.assign(this, { iss, issuerApp, checkApp, scope, limit, ghec, faults, ownerLogin });
    // MIP 1.2ap U-72 (MIP-GIT-22): a tulajdonos aláírt újraattesztálása által nyugtázott írók; ezen kívüli író: writes_suspended
    this.acknowledgedWriters = new Set();
    this.inventory = new Inventory({
      inventoryApp, issuerApp, scope, checkAppId: checkApp.appId, faults: faults.inventory ?? {}, ownerLogin, executorAppIds,
      onAlert: (kind, detail) => iss.alert(kind, detail), verifyReattestation: (b) => Boolean(iss.openReattestation(b)),
    });
    this.receipted = new Map(); // commit OID → jti
    this.failureReports = new Map(); // jti → { bytes, sha256, reason, … } (P3b: a receipt-nyilvántartás mellett)
    this.suspended = new Map(); // receipt nélküli commit OID → ok
    this.lastHead = null; this.lastAt = null; this.target = 'unknown';
    iss.github = this;
    iss.config = { ...iss.config, inventory: () => this.inventory.current(), targetBlocker: (ts) => this.blocker(ts) };
  }

  /** A cél (a Permit target_scope-ja) ennek az integrációnak a repója és ága-e (MIP-OBJ-40 hosztolt alak). */
  covers(ts) {
    return ts instanceof Map && ts.get('repository_id') === this.scope.repositoryId && ts.get('installation_id') === this.checkApp.installationId && ts.get('ref') === this.scope.ref;
  }

  /** Miért nem adható új Permit a célra (null: adható): tainted leltár, felfüggesztett cél, nem igazolt intervallum. */
  blocker(ts) {
    if (!this.covers(ts)) return null;
    if (this.inventory.current() === 'tainted') return `a leltár tainted (${this.inventory.tainted.reason}); újraattesztálás nélkül nem áll vissza (MIP-GIT-28)`;
    const suspended = this.writesSuspended();
    if (suspended.length) return `writes_suspended: a leltárban nem nyugtázott író (${suspended.join(', ')}); a tulajdonos aláírt újraattesztálása oldja (MIP-GIT-22)`;
    if (this.suspended.size) return `receipt nélküli commit a védett ágon (${[...this.suspended.keys()].join(', ')}): utólagos emberi jóváhagyású receiptig vagy visszavonásig (MIP-GIT-29)`;
    if (this.target === 'unknown' && this.lastAt !== null) return 'az egyeztetés eredménye unknown: nem igazolt intervallum (MIP-GIT-29)';
    if (this.target === 'unverified') return 'a ruleset-history szerint a tiltás megszakadt: nem igazolt intervallum (MIP-GIT-29)';
    return null;
  }

  /** MIP 1.2ap U-72 (MIP-GIT-22): a leltár nem nyugtázott írói (üres: a cél nincs felfüggesztve). */
  writesSuspended() { return (this.inventory.writerList ?? []).filter((k) => !this.acknowledgedWriters.has(k)); }

  /** A `writes_suspended` feloldása kizárólag a tulajdonos aláírt újraattesztálásával: a jelen írói nyugtázva (MIP-GIT-22). */
  clearWritesSuspended(reattestation) {
    if (!this.iss.openReattestation(reattestation)) throw new GithubError('E_REATTESTATION', 'a writes_suspended csak a tulajdonos aláírt újraattesztálásával oldható (MIP-GIT-22)');
    this.acknowledgedWriters = new Set(this.inventory.writerList ?? []);
    return this.writesSuspended();
  }

  /** MIP-GIT-23: az observe mód csak `writers_outside_executor` = 0 mellett kapcsolható be (a tulajdonosi identitás kimarad). */
  observeAllowed() { return this.inventory.current() === 'clean' && this.inventory.writers === 0; }

  /** A hosztolt út enforce-a (MIP-GIT-17, MIP-GIT-28): clean leltár, enforce-képes ág és igazolt intervallum mellett. */
  enforceAllowed() {
    return this.inventory.current() === 'clean' && this.inventory.mode === 'enforce' && this.target === 'verified' && this.suspended.size === 0;
  }

  /** A kiinduló állapot (a telepítéskori fej). */
  async baseline() {
    const r = await this.issuerApp.call('GET', `/repos/${this.scope.owner}/${this.scope.repo}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
    if (r.status !== 200) throw new GithubError('E_GITHUB', `a ref nem olvasható (HTTP ${r.status})`);
    this.lastHead = r.body.object.sha; this.lastAt = this.iss.now(); this.target = 'verified';
    return this.lastHead;
  }

  /** Egy egyeztetés (MIP-GIT-29): a receipt nélküli commit felfüggeszt, a hiányos olvasás hiba (MIP-CONF-572). */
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
      this.suspended.set(s, 'receipt nélküli commit');
      this.iss.alert('receiptless_commit', { sha: s });
    }
    if (r.state === 'verified' || r.state === 'receiptless') this.target = 'verified';
    this.lastHead = r.head; this.lastAt = this.iss.now();
    return r;
  }

  /**
   * A felfüggesztés feloldása (MIP-GIT-29: más feoldás nincs): a commitra utólagos, emberi jóváhagyású receipt (a kibocsátó
   * párosította, és a Permitje `approvals_satisfied`), vagy a commit visszavonva (a védett ág tipjéről nem érhető el).
   */
  async resolve(sha) {
    if (!this.suspended.has(sha)) throw new GithubError('E_NOT_SUSPENDED', 'a commit nincs felfüggesztve');
    const jti = this.receipted.get(sha);
    if (jti && this.iss.permits.get(jti)?.payload.get('approvals_satisfied') === true) { this.suspended.delete(sha); return { resolved: 'receipt' }; }
    const base = `/repos/${this.scope.owner}/${this.scope.repo}`;
    const ref = await this.issuerApp.call('GET', `${base}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
    if (ref.status === 200) {
      const c = await this.issuerApp.call('GET', `${base}/compare/${sha}...${ref.body.object.sha}`, { query: { per_page: 1 } });
      if (c.status === 200 && c.body.status === 'diverged') { this.suspended.delete(sha); return { resolved: 'reverted' }; }
    }
    throw new GithubError('E_UNRESOLVED', 'a felfüggesztés csak utólagos, emberi jóváhagyású receipttel vagy a commit visszavonásával oldható fel (MIP-GIT-29)');
  }

  /** Webhook (másodlagos forrás): ruleset-esemény a leltárnak, push az egyeztetés indítására. */
  async onEvent(event, payload) {
    this.inventory.onEvent(event, payload);
    if (event === 'push' && payload.ref === this.scope.ref) return this.reconcile();
    return null;
  }

  // ---- bukás-jelentés (MIP-GIT-17, P3b) ----

  /**
   * A hosztolt check bukás-jelentése: COSE_Sign1 a fogyasztási pont regisztrált kulcsával (más kulccsal vagy aláíratlanul: nincs
   * hatás, MIP-CONF-699). Elfogadáskor a jelentés a receipt-nyilvántartás mellé kerül, a jti visszavonva (végleges elutasítás,
   * MIP-CONF-690), riasztás; a jelentés terminális: ugyanarra a jti-re a második jelentésnek nincs hatása. @returns { accepted, reason? }
   */
  recordFailureReport(bytes) {
    let p = null;
    for (const e of this.iss.executors) {
      try { p = decode(coseVerify(bytes, e.key, { expectedTyp: TYP['failure-report'] }).payload); break; } catch { /* következő kulcs */ }
    }
    if (!(p instanceof Map)) return { accepted: false, reason: 'aláíratlan, vagy nem a fogyasztási pont regisztrált kulcsával aláírt bukás-jelentés (MIP-CONF-699)' };
    const missing = FAILURE_REPORT_FIELDS.filter((k) => !p.has(k));
    if (missing.length) return { accepted: false, reason: `a bukás-jelentésből hiányzik: ${missing.join(', ')} (2.1)` };
    const jti = hex(p.get(7));
    if (!this.iss.permits.has(jti)) return { accepted: false, reason: 'nem e kibocsátó Permitje' };
    if (this.failureReports.has(jti)) return { accepted: false, reason: 'a bukás-jelentés terminális: ugyanarra a jti-re már van (MIP-GIT-17)' };
    const entry = { jti, bytes, sha256: createHash('sha256').update(bytes).digest('hex'), reason: p.get('reason'), checkRunId: p.get('check_run_id') ?? null, at: this.iss.now() };
    this.failureReports.set(jti, entry);
    this.iss.revoke(jti);
    noteFailureReport(this.iss, jti);
    this.iss.alert('failure_report', { jti, reason: entry.reason });
    return { accepted: true, entry };
  }

  // ---- ellenjegyzés saját lekéréssel ----

  #openReceipt(bytes) {
    for (const e of this.iss.executors) {
      try { return decode(coseVerify(bytes, e.key, { expectedTyp: TYP.receipt }).payload); } catch { /* következő kulcs */ }
    }
    throw new GithubError('E_RECEIPT', 'a receipt nem a végrehajtó regisztrált kulcsával aláírt');
  }

  /**
   * Ellenjegyzés a kibocsátó saját lekérésével (MIP-GIT-25): a receipt `new_tip_oid`-ja `issuer_verified`, ha a kibocsátó a
   * refről eléri, és a commit a Permit aktiválásakor mért szülőre (parent_oid) és fára (tree_oid) épül. A jelölést csak a
   * kibocsátó vetületében ismert mezőre adja (MIP-VER-23: új vetület-mezőre régi kibocsátó nem; vetületen kívüli mezőre
   * soha). A GitHub nem MIP-DEF-18 megbízható szerver: a jelölés szerverállítás, a plafon legfeljebb `proves: request`.
   * @returns { countersignature, issuerVerified: { new_tip_oid: bool }, paired }
   */
  async countersignVerified(receiptBytes, { fields = ['new_tip_oid'] } = {}) {
    const r = this.#openReceipt(receiptBytes);
    const known = ISSUER_PROJECTION[r.get('projection_version')];
    if (!known) throw new GithubError('E_PROJECTION_VERSION', `a receipt projection_version-je (${r.get('projection_version')}) újabb a kibocsátóénál: új vetület-mező régi kibocsátónál nem adhat issuer_verified-et (MIP-VER-23)`);
    const outside = fields.filter((f) => !known.includes(f));
    if (outside.length) throw new GithubError('E_NOT_PROJECTION', `vetületen kívüli mező nem jelölhető issuer_verified-ként: ${outside.join(', ')}`);
    const jti = hex(r.get('permit_ref').get('jti'));
    const p = this.iss.permits.get(jti);
    const merged = p ? await this.#pairMerge(p) : null;
    const tip = r.get('new_tip_oid');
    const verified = Boolean(merged && (tip === null || hex(tip) === merged));
    if (merged) this.receipted.set(merged, jti);
    const marked = tip !== null && verified && fields.includes('new_tip_oid');
    const countersignature = this.iss.countersign(new Map([['mip_version', r.get('mip_version')], ['receipt', receiptBytes]]), { issuerVerified: marked ? ['new_tip_oid'] : [] });
    return { countersignature, issuerVerified: { new_tip_oid: marked }, paired: merged };
  }

  /** A védett ág azon commitja, amelynek első szülője a Permit aktiválásakor mért parent_oid, fája a tree_oid (saját lekérés). */
  async #pairMerge(p) {
    const git = p.git;
    if (!(git instanceof Map) || !git.get('parent_oid')) return null;
    const base = `/repos/${this.scope.owner}/${this.scope.repo}`;
    const ref = await this.issuerApp.call('GET', `${base}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
    if (ref.status !== 200) return null;
    const parent = hex(git.get('parent_oid'));
    const c = await this.issuerApp.call('GET', `${base}/compare/${parent}...${ref.body.object.sha}`, { query: { per_page: 100, page: 1 } });
    if (c.status !== 200) return null;
    const tree = git.get('tree_oid') ? hex(git.get('tree_oid')) : null;
    const newTip = git.get('new_tip_oid') ? hex(git.get('new_tip_oid')) : null;
    // csak a ref first-parent láncán (a PR fej-commitja ugyanarra a szülőre és fára épül, de nem a védett ág tagja)
    const by = new Map(c.body.commits.map((x) => [x.sha, x]));
    for (let s = ref.body.object.sha; s && s !== parent && by.has(s); s = by.get(s).parents[0]?.sha) {
      const x = by.get(s);
      if (newTip ? x.sha === newTip : x.parents[0]?.sha === parent && x.commit.tree.sha === tree) return x.sha;
    }
    return null;
  }

  // ---- a cas_conflict kötés saját lekérése (MIP-DEF-25 megszűnik) ----

  /**
   * A REJECTED `cas_conflict` (giten a `wire_mismatch` is) levél kötésének felszabadítása a kibocsátó saját lekérésével: a
   * Permit célértéke (hosztolt úton a parent_oid-ra épülő tree_oid-fájú commit, hook-úton a new_tip_oid) a refről nem érhető
   * el, az eredeti előfeltétel (a ref = parent_oid) már nem teljesülhet, és a ruleset-history szerint az `attempted_at` és az
   * ellenőrzés között a `non_fast_forward` és a `deletion` tiltás megszakítás nélkül állt. @returns { released, reason }
   */
  async releaseCasConflict(jtiHex, { attemptedAt }) {
    const p = this.iss.permits.get(jtiHex);
    if (!p || !this.covers(p.payload.get('target_scope'))) return { released: false, reason: 'nem e repó hosztolt git-célja' };
    const b = bindingState(this.iss, bindingKey(p.packageDigest, p.bindingIndex));
    if (!b.hold || b.hold.jti !== jtiHex) return { released: false, reason: 'a kötést nem ez a REJECTED levél tartja' };
    const rec = [...this.iss.stores.values()].flatMap((st) => st.leafRecords).filter((x) => x.get('jti') && hex(x.get('jti')) === jtiHex).at(-1);
    if (!rec || rec.get('state') !== 'REJECTED' || !['cas_conflict', 'wire_mismatch'].includes(rec.get('reason'))) return { released: false, reason: 'nincs horgonyzott cas_conflict / wire_mismatch REJECTED levél' };
    const git = p.git;
    const base = `/repos/${this.scope.owner}/${this.scope.repo}`;
    const ref = await this.issuerApp.call('GET', `${base}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
    if (ref.status !== 200) return { released: false, reason: `a ref nem olvasható (HTTP ${ref.status})` };
    const head = ref.body.object.sha; const parent = hex(git.get('parent_oid'));
    if (head === parent) return { released: false, reason: 'az eredeti előfeltétel (a ref = parent_oid) még teljesülhet' };
    if (await this.#pairMerge(p)) return { released: false, reason: 'a Permit célértéke a refről elérhető' };
    const prot = await this.#protectionSince(attemptedAt);
    if (prot) return { released: false, reason: prot };
    b.hold = null; b.released = true;
    this.iss.audit.push({ kind: 'cas_conflict_released', jti: jtiHex, head });
    return { released: true, reason: null };
  }

  async #protectionSince(t) {
    const base = `/repos/${this.scope.owner}/${this.scope.repo}`;
    const list = await this.issuerApp.call('GET', `${base}/rulesets`, { query: { includes_parents: 'true' } });
    if (list.status !== 200) return `a rulesetek nem olvashatók (HTTP ${list.status})`;
    for (const s of list.body) {
      const path = s.source_type === 'Organization' ? `/orgs/${this.scope.org}/rulesets/${s.id}/history` : `${base}/rulesets/${s.id}/history`;
      const h = await this.issuerApp.call('GET', path);
      if (h.status !== 200) return `a ruleset-history nem olvasható (HTTP ${h.status})`;
      for (const v of h.body.filter((x) => Date.parse(x.updated_at) / 1000 >= t)) {
        const st = (await this.issuerApp.call('GET', `${path}/${v.version_id}`)).body?.state;
        const types = st?.rules?.map((x) => x.type) ?? [];
        if (!st || st.enforcement !== 'active' || !types.includes('non_fast_forward') || !types.includes('deletion')) return 'a ruleset-history szerint a tiltás megszakadt: a kötés a lejáratig foglalt';
      }
    }
    return null;
  }
}

/**
 * Installációs mandátum (P3): a tulajdonos a repó adminisztrátora (GET …/collaborators/{user}/permission), a hatókör a repó és az
 * ág, a `scope.workloads` a végrehajtó és a hosztolt check SPIFFE ID-ja (MIP 1.2ao, MIP-GIT-27). A payloadot a tulajdonos írja alá.
 * @param base a fixture mandátum-payload
 */
export async function installationMandate(issuerApp, { scope, adminLogin, workloads, base }) {
  if (!Array.isArray(workloads) || workloads.length === 0) throw new GithubError('E_WORKLOADS', 'a scope.workloads legalább egy SPIFFE ID (MIP-DEF-21)');
  const p = await issuerApp.call('GET', `/repos/${scope.owner}/${scope.repo}/collaborators/${adminLogin}/permission`);
  if (p.status !== 200 || p.body.permission !== 'admin') throw new GithubError('E_NOT_ADMIN', `a mandátum tulajdonosa a repó adminisztrátora (${adminLogin}: ${p.body?.permission ?? p.status})`);
  const repo = await issuerApp.call('GET', `/repos/${scope.owner}/${scope.repo}`);
  if (repo.status !== 200 || repo.body.id !== scope.repositoryId) throw new GithubError('E_REPO', 'a repository_id nem a lekért repóé');
  const s = new Map(base.get('scope'));
  s.set('repo', `${scope.owner}/${scope.repo}`); s.set('branch', scope.ref.replace(/^refs\/heads\//, '')); s.set('workloads', [...workloads]); // MIP 1.2ap U-115: a scope.branch rövid név (ref = refs/heads/<branch>)
  return new Map([...base, ['scope', s]]);
}
