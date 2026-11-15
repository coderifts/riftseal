// Az önüzemeltetett git-szerver fogyasztási pontja (`hook`, MIP-GIT-1…14): a pre-receive fogyaszt, a hook tára az egyetlen
// consume store. A logika a hosztolt checkével azonos építőkövekből áll: a ConsumptionPoint (helyi egyeztetés, aktiválás a
// kibocsátónál, ATTEMPTED, cél-ellenőrzés, REJECTED), a trailer-parser (trailers.js parseTrailers), a kanonikus fakódolás
// (tree.js treeSha256), a Permit-lánc (permit-chain.js, a helyi adapteren át) és a git-kötés digestje (package.js gitActionDigest).
// Eltérés a hosztolttól a MIP szerint: a bizonyíték push optionben érkezik (MIP-GIT-2), a nonce `parent_oid ‖ new_tip_oid`, a
// trailer CodeRifts-Permit és CodeRifts-Package (MIP-GIT-12), és a sikeres kimenetet (COMMITTED) a post-receive írja a ref-frissítés
// után (MIP-GIT-3); kimenet nélkül a jti RECONCILING, és a feloldás a ref visszaolvasása (MIP-GIT-4). Az elutasítások MIP-OBJ-42
// audit-rekordja `check_rejected` (a hook saját, aktiválás előtti elutasítása) vagy `activation_denied` (MIP-GIT-2 felsorolása).
import { realpathSync } from 'node:fs';
import { decode } from '../cbor.js';
import { parseTrailers } from '../executor/github-hook/trailers.js';
import { treeSha256, TreeError } from '../executor/github-hook/tree.js';
import { gitActionDigest } from '../executor/package.js';
import { gitReader, GitError, ZERO_OID } from './git.js';
import { parseRefLines, pushOptions, proofFromOptions, ReceiveError, CERT_STATUSES } from './receive.js';
import { findPermitByJti } from './chain.js';
import { ChainError } from '../executor/github-hook/permit-chain.js';
import { applyModeChange } from './mode.js';
import { openMandate, MandateError } from '../issuer/mandate.js';
import { workRepoViolations } from './install.js';
import { verify as coseVerify } from '../cose.js';
import { TYP } from '../issuer/constants.js';

export const RESERVED_PREFIX = 'refs/coderifts/';
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

/** A bizonyíték payloadja ellenőrzés nélkül (a kibocsátó ellenőriz): a nonce (40 bájt) és a target_scope_hash. */
function evidenceFields(proof) {
  try {
    const p = decode(decode(proof)[2]);
    return p instanceof Map && p.get('nonce')?.length === 40 ? { nonce: p.get('nonce'), tsh: p.get('target_scope_hash') } : null;
  } catch { return null; }
}

/** MIP-GIT-12: a trailerben a jti 32, a package_digest 64 kisbetűs hex. */
function hookTrailers(message) {
  const t = parseTrailers(message);
  const jti = t.get('CodeRifts-Permit'); const pkg = t.get('CodeRifts-Package');
  if (!/^[0-9a-f]{32}$/.test(jti ?? '') || !/^[0-9a-f]{64}$/.test(pkg ?? '')) return null;
  return { jti, packageDigest: pkg };
}

export class HookService {
  /**
   * @param o { repo (a munkarepó bare könyvtára), permitRepo (a Permit-lánc bare repója, MIP-GIT-8), cp (ConsumptionPoint a hook
   *   target_scope-jával: { repo_url_hash, server_identity_hash, ref }, MIP-OBJ-40), aud (e fogyasztó azonosítója, MIP-PROTO-24),
   *   repositoryId (a git-kötés action_digestjének repó-mezője), attesting (a tár TPM-es-e, MIP-GIT-6), ownerKeys (MIP-GIT-14),
   *   mode { mode, configVersion }, signedPush (a szerver push-tanúsítványt kér), writeReceipt(async o), faults }
   */
  constructor(o) {
    Object.assign(this, o);
    this.repo = realpathSync(o.repo);
    this.ref = o.cp.targetScope.get('ref');
    this.mode ??= { mode: 'enforce', configVersion: 0 };
    this.audit = [];
    this.pending = new Map();
    // P8 (MIP-GIT-3, MIP-CONF-783): a hook-kimenetek naplója a megfelelőség-ellenőrzéshez (conformance.js)
    this.writes = [];
    // P8 (MIP-DEF-21, MIP-PROTO-11 (0)): a tulajdonos által telepített teljes mandátum; nélküle minden Permit elutasítva
    this.installedMandate = null;
  }

  /**
   * A tulajdonos által aláírt teljes mandátum telepítése a hook fogyasztási pontjára (a kibocsátó openMandate-jével: pinelt
   * tulajdonosi kulcs, 2.1 séma, M-of-N, érvényesség); a verzió csak nőhet. A fogyasztási pont helyi egyeztetése ehhez mér.
   */
  installMandate(bytes) {
    let m = null; let last = null;
    for (const ownerKey of this.ownerKeys) {
      try { m = openMandate(bytes, { ownerKey, policy: this.policy?.payload ?? null }); break; } catch (e) { if (!(e instanceof MandateError)) throw e; last = e; }
    }
    if (!m) throw last;
    if (this.installedMandate && m.payload.get('mandate_version') <= this.installedMandate.payload.get('mandate_version')) throw new MandateError('E_MANDATE_VERSION', 'a mandate_version csak nőhet (MIP-PROTO-36, MIP-DEF-21)');
    this.installedMandate = m;
    this.cp.mandate = m.payload;
    this.cp.mandateDigest = m.digest;
    return m;
  }

  /**
   * MIP 1.2ap U-110 (MIP-PROTO-11 (0)): a tulajdonos aláírt policyja a hookon; a mandátum a policy `mandate_max_validity`-jéhez is mérve.
   * A policyt a pinelt tulajdonosi kulcs írta alá (`typ` policy).
   */
  installPolicy(bytes) {
    for (const key of this.ownerKeys) {
      try { this.policy = { bytes, payload: decode(coseVerify(bytes, key, { expectedTyp: TYP.policy }).payload) }; return this.policy; } catch { /* a következő tulajdonosi kulcs */ }
    }
    throw new MandateError('E_POLICY_SIGNATURE', 'a policyt nem a pinelt tulajdonosi kulcs írta alá (MIP-PROTO-11 (0))');
  }

  #write(jti, hook, state, reason = null) { this.writes.push({ jti, hook, state, reason }); }

  #deny(kind, detail, { jti = null, packageDigest = null } = {}) {
    this.audit.push({ jti, package_digest: packageDigest, at: this.cp.now(), reason: kind, retry: 'none', detail });
    return { exit: 1, stderr: `riftseal: push elutasítva (${kind}): ${detail}\n`, reason: kind, detail };
  }

  #reader(env) {
    if (typeof env.GIT_DIR !== 'string' || realpathSync(env.GIT_DIR) !== this.repo) throw new GitError('a hook más repóból hívva');
    return gitReader(this.repo, { env, faults: this.faults?.git ?? null });
  }

  /** @returns { exit, stderr, ... } a pre-receive döntése. */
  async preReceive({ stdin, env }) {
    let lines; let reader;
    try { lines = parseRefLines(stdin); reader = this.#reader(env); } catch (e) {
      if (e instanceof ReceiveError || e instanceof GitError) return this.#deny('check_rejected', e.message);
      throw e;
    }
    if (lines.length === 0) return this.#deny('check_rejected', 'a push 0 ref-sort tartalmaz (MIP-GIT-2: pontosan egy)');
    // MIP 1.2ap U-114 (MIP-GIT-13): hiányzó git-szintű tiltás mellett a hook telepítése hiányos, a hook nem fogad el pusht
    const missing = this.faults?.skipInstallCheck ? [] : workRepoViolations(this.repo);
    if (missing.length) return this.#deny('check_rejected', `a hook telepítése elutasítva: a munkarepón hiányzik ${missing.join(', ')} (MIP-GIT-13)`);
    if (lines.some((l) => l.ref.startsWith(RESERVED_PREFIX))) return this.#deny('check_rejected', `a munkarepóban ${RESERVED_PREFIX}* nem létezhet (MIP-GIT-8)`);
    if (!lines.some((l) => l.ref === this.ref)) return { exit: 0, stderr: '', passthrough: true };
    if (lines.length !== 1) return this.#deny('check_rejected', `egy push pontosan egy ref-sort tartalmaz a védett refen (${lines.length} érkezett, MIP-GIT-2)`);
    const line = lines[0];
    if (line.new === ZERO_OID) return this.#deny('check_rejected', `a védett ref (${this.ref}) törlése tiltott`);
    if (this.signedPush || env.GIT_PUSH_CERT_NONCE_STATUS !== undefined) {
      const s = env.GIT_PUSH_CERT_NONCE_STATUS;
      if (s !== 'OK') return this.#deny('check_rejected', `a push-tanúsítvány nonce-állapota ${CERT_STATUSES.includes(s) ? s : JSON.stringify(s)}, nem OK (MIP-GIT-2)`);
    }
    let head;
    try { head = reader.commit(line.new); } catch (e) { if (e instanceof GitError) return this.#deny('check_rejected', 'a push fej-commitja nem olvasható'); throw e; }
    const t = hookTrailers(head.message);
    if (!t) return this.#deny('check_rejected', 'nincs vagy hibás CodeRifts-Permit (32 hex) / CodeRifts-Package (64 hex) trailer (MIP-GIT-12)');
    const ids = { jti: t.jti, packageDigest: t.packageDigest };
    const proof = proofFromOptions(pushOptions(env));
    if (proof.error) return this.#deny(proof.kind, proof.error, ids);
    let found;
    try { found = await findPermitByJti(this.permitRepo, t.jti); } catch (e) {
      if (e instanceof ChainError) return this.#deny('check_rejected', `a Permit-lánc hibás: ${e.message} (MIP-GIT-7)`, ids);
      throw e;
    }
    if (!found) return this.#deny('check_rejected', 'a Permit a láncon nem található (MIP-GIT-7)', ids);
    const permit = { bytes: found.permitBytes, payload: found.permitPayload };
    if (hex(permit.payload.get('package_digest')) !== t.packageDigest) return this.#deny('check_rejected', 'a CodeRifts-Package nem a Permit package_digest-je (MIP-GIT-12)', ids);
    if (permit.payload.get('target_scope')?.get('ref') !== line.ref) return this.#deny('check_rejected', 'a ref-sort nem a Permit target_scope.ref-je fedi (MIP-GIT-2)', ids);
    if (permit.payload.get(3) !== this.aud) return this.#deny('activation_denied', `a Permit aud-ja nem e fogyasztó azonosítója (${this.aud}, MIP-PROTO-24)`, ids);
    if (!this.installedMandate || !(this.cp.mandate instanceof Map)) return this.#deny('activation_denied', 'a hookon nincs telepített teljes mandátum (csak digest vagy semmi; MIP-DEF-21, MIP-PROTO-11 (0))', ids);
    const ev = evidenceFields(proof.proof);
    if (!ev) return this.#deny('activation_denied', 'a push option nem activation-evidence (nonce: parent_oid ‖ new_tip_oid, 40 bájt)', ids);
    return this.#consume({ reader, line, head, permit, pkg: found.packagePayload, proof: proof.proof, ev, ids });
  }

  async #consume({ reader, line, head, permit, pkg, proof, ev, ids }) {
    const parent = hex(ev.nonce.slice(0, 20));
    // a célspecifikus ellenőrzés az aktiválás után, az ATTEMPTED előtt: bukásnál egyetlen REJECTED levél (MIP-GIT-2)
    const precheck = async () => this.#targetCheck({ reader, line, head, permit, pkg, parent });
    // a sikeres pre-receive után a ref-frissítés a gité; a COMMITTED-et a post-receive írja (MIP-GIT-3)
    const effect = async () => {
      this.pending.set(jtiOf(permit), { ref: line.ref, newTip: line.new, permit, at: this.cp.now() });
      return { deferred: true };
    };
    const r = await this.cp.consume({
      permitBytes: permit.bytes, permit: permit.payload, evidence: proof, targetScopeHash: ev.tsh, check: 'consume',
      git: new Map([['parent_oid', raw(parent)], ['new_tip_oid', raw(line.new)]]), targetKind: 'git', precheck, effect,
    });
    if (!r.activated) return this.#deny('activation_denied', `aktiválás elutasítva (${r.reason}, retry: ${r.retry}${r.detail ? `, ${r.detail}` : ''})`, ids);
    if (r.state === 'REJECTED') {
      this.#write(jtiOf(permit), 'pre-receive', 'REJECTED', r.reason);
      const cas = r.reason === 'cas_conflict' ? `; E_CAS_CONFLICT, friss kiinduló OID: ${line.old}, retry: human (MIP-PROTO-14)` : '';
      return { exit: 1, stderr: `riftseal: push elutasítva (state: REJECTED, reason: ${r.reason}): ${r.detail?.detail ?? r.reason}${cas}\n`, state: 'REJECTED', reason: r.reason, detail: r.detail?.detail ?? null };
    }
    this.#write(jtiOf(permit), 'pre-receive', 'ATTEMPTED');
    this.faults?.afterAttempt?.(line);
    if (this.faults?.crashAfterAttempt) return { exit: 1, stderr: 'riftseal: a hook összeomlott az ATTEMPTED után\n', state: 'ATTEMPTED', crashed: true };
    return { exit: 0, stderr: '', state: 'ATTEMPTED' };
  }

  /** A célspecifikus ellenőrzés (MIP-GIT-2, MIP-GIT-9…11, MIP-GIT-13); null: rendben. */
  #targetCheck({ reader, line, head, permit, pkg, parent }) {
    const diff = (d) => ({ reason: 'diff_mismatch', detail: d });
    if (head.parents.length !== 1 || head.parents[0] !== parent) return diff(`a fej-commit szülőlistája nem [parent_oid] (${head.parents.join(', ') || 'üres'})`);
    let tsha;
    try { tsha = treeSha256(reader.treeEntries(head.tree)); } catch (e) { if (e instanceof TreeError || e instanceof GitError) return diff(`a fa nem fakódolható: ${e.message}`); throw e; }
    const binding = pkg?.get('bindings')?.[permit.payload.get('binding_index')];
    const bound = binding && same(binding.get('action_digest'), gitActionDigest({ repositoryId: this.repositoryId, ref: line.ref, parentOid: raw(parent), treeSha256: tsha }));
    if (!bound) return diff('a push-olt fa tree_sha256-ja nem a Permitben kötött (MIP-GIT-9, MIP-GIT-10)');
    if (line.old !== parent) return { reason: 'cas_conflict', detail: `a ref aktuális értéke (${line.old}) nem a parent_oid (MIP-GIT-13)` };
    return null;
  }

  /** A post-receive (MIP-GIT-3): a sikeres ref-frissítés COMMITTED-je és a receipt; a visszaolvasás dönt. */
  async postReceive({ stdin, env }) {
    const reader = this.#reader(env);
    const out = [];
    for (const line of parseRefLines(stdin)) {
      const entry = [...this.pending].find(([, p]) => p.ref === line.ref && p.newTip === line.new);
      if (!entry) continue;
      const [jti, p] = entry;
      this.pending.delete(jti);
      // MIP-GIT-3: a post-receive csak a pre-receive ATTEMPTED-jére ír kimenetet, REJECTED-et soha
      if (this.cp.store.lastStateOf(raw(jti)) !== 'ATTEMPTED') { out.push({ jti, state: null, skipped: true }); continue; }
      const lease = this.cp.lease();
      if (reader.ref(line.ref) !== line.new) {
        this.cp.store.reconcile(raw(jti), lease);
        this.#write(jti, 'post-receive', 'RECONCILING');
        out.push({ jti, state: 'RECONCILING' });
        continue;
      }
      this.cp.store.commit(raw(jti), { outcome: 'TRANSITION_OBSERVED' }, lease);
      this.#write(jti, 'post-receive', 'COMMITTED');
      const enforcement = this.attesting && this.mode.mode === 'enforce' ? 'server_hook' : 'observe';
      const receipt = this.writeReceipt ? await this.writeReceipt({ permit: p.permit, outcome: 'TRANSITION_OBSERVED', newTipOid: raw(line.new), enforcement }) : null;
      out.push({ jti, state: 'COMMITTED', enforcement, receipt });
    }
    this.lastPost = out;
    return { exit: 0, stderr: '', results: out };
  }

  /** MIP-GIT-4: a Permit TTL-jén belül kimenet nélkül maradt (ATTEMPTED) jti RECONCILING-levéllel zárva. */
  reconcileStale() {
    const closed = [];
    for (const [jti, p] of this.pending) {
      if (this.cp.now() <= p.permit.payload.get(4)) continue;
      if (this.cp.store.lastStateOf(raw(jti)) !== 'ATTEMPTED') continue;
      this.cp.store.reconcile(raw(jti), this.cp.lease());
      this.#write(jti, 'reconcile', 'RECONCILING');
      closed.push(jti);
    }
    return closed;
  }

  /**
   * A RECONCILING feloldása (MIP-GIT-3): a ref visszaolvasása, emberi feloldással; frissült ref → COMMITTED, különben REJECTED
   * cas_conflict a MIP-PROTO-14 válaszával.
   */
  resolve(jti, { humanResolution }) {
    const p = this.pending.get(jti);
    if (!p) throw new GitError('a jti nem függő hook-kimenet');
    const current = gitReader(this.repo).ref(p.ref);
    const committed = current === p.newTip;
    this.cp.store.resolveReconciling(raw(jti), { humanResolution, committed }, this.cp.lease());
    this.#write(jti, 'resolve', committed ? 'COMMITTED' : 'REJECTED', committed ? null : 'cas_conflict');
    this.pending.delete(jti);
    return committed ? { state: 'COMMITTED' } : { state: 'REJECTED', reason: 'cas_conflict', code: 'E_CAS_CONFLICT', freshBase: current, retry: 'human' };
  }

  /** MIP-GIT-14: a mód csak aláírt, tulajdonosi konfiguráció-változással vált. */
  setMode(bytes) {
    this.mode = applyModeChange(bytes, { ownerKeys: this.ownerKeys, current: this.mode, ref: this.ref });
    return this.mode;
  }
}

const jtiOf = (permit) => hex(permit.payload.get(7));
