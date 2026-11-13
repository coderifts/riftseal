// A hosztolt fogyasztási pont (`app`, MIP-GIT-15, MIP-GIT-17, MIP-GIT-27): a GitHub-oldali required check. A webhook-esemény
// szerint: `pull_request` → olvasó check (aktiválás `check: read`, nem fogyaszt, döntése a fogyasztót nem helyettesíti);
// `merge_group` → fogyasztó check: a leltár újraolvasása (MIP-GIT-28), a PR fej-commitjának trailerei (Permit-Proof,
// CodeRifts-Permit, CodeRifts-Package), a teljes aktiválás a kibocsátónál (a nonce `parent_oid ‖ tree_oid`), ATTEMPTED a
// tárban, a cél-ellenőrzés (szülőlisták, fa, `tree_sha256`), a check-run `success` → a merge queue összevon, a ref
// visszaolvasása (COMMITTED TRANSITION_OBSERVED, vagy REJECTED cas_conflict), és a receipt a check-run outputjában a
// receipt-digesttel és a verifier-kimenettel; `push` → a kibocsátó egyeztetése (másodlagos forrás). Minden aktiválás előtti
// elutasítás a fogyasztási pont MIP-OBJ-42 audit-rekordja (`activation_denied`).
import { createHash } from 'node:crypto';
import { decode } from '../../cbor.js';
import { permitTrailers } from './trailers.js';
import { fetchTree, treeSha256, TreeError } from './tree.js';
import { gitActionDigest } from '../package.js';

export const CHECK_NAME = 'riftseal';
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

/** A bizonyíték (COSE_Sign1) payloadjának olvasása ellenőrzés nélkül: a nonce és a target_scope_hash (a kibocsátó ellenőriz). */
function evidenceFields(proof) {
  try {
    const p = decode(decode(proof)[2]);
    return p instanceof Map && p.get('nonce')?.length === 40 ? { nonce: p.get('nonce'), tsh: p.get('target_scope_hash') } : null;
  } catch { return null; }
}

export class HostedCheck {
  /**
   * @param o { app (a check App kliense), scope { owner, repo, ref, repositoryId }, cp (ConsumptionPoint), permitSource(jtiHex),
   *   packageSource(digestHex), refreshInventory(), enforceAllowed(), attesting (a tár TPM-es-e), writeReceipt(async o),
   *   onPush(payload) }
   */
  constructor(o) {
    Object.assign(this, o);
    this.aud = `${o.app.appId}:${o.app.installationId}`;
    this.audit = [];
    this.runs = [];
  }

  async handle(event, payload) {
    if (event === 'pull_request' && ['opened', 'synchronize', 'reopened'].includes(payload.action)) return this.pullRequest(payload);
    if (event === 'merge_group' && payload.action === 'checks_requested') return this.mergeGroup(payload);
    if (event === 'push') return this.onPush ? this.onPush(payload) : null;
    return { ignored: event };
  }

  #base() { return `/repos/${this.scope.owner}/${this.scope.repo}`; }

  async #commit(sha) {
    const r = await this.app.call('GET', `${this.#base()}/git/commits/${sha}`);
    return r.status === 200 ? r.body : null;
  }

  async #checkRun(headSha, { status = 'completed', conclusion, title, summary }) {
    const r = await this.app.call('POST', `${this.#base()}/check-runs`, { body: { name: CHECK_NAME, head_sha: headSha, status, ...(conclusion ? { conclusion } : {}), output: { title, summary } } });
    this.runs.push(r.body);
    return r.body;
  }

  #deny(headSha, reason, { jti = null, packageDigest = null } = {}) {
    this.audit.push({ jti, package_digest: packageDigest, at: this.cp.now(), reason: 'activation_denied', retry: 'none', detail: reason });
    return this.#checkRun(headSha, { conclusion: 'failure', title: 'RiftSeal: elutasítva', summary: reason }).then(() => ({ ok: false, reason }));
  }

  /** A trailerek, a Permit és a bizonyíték a PR fej-commitjából; hibánál { error }. */
  async #proofOf(prHead) {
    const c = await this.#commit(prHead);
    if (!c) return { error: 'a PR fej-commitja nem olvasható' };
    const t = permitTrailers(c.message);
    if (!t.ok) return { error: t.reason };
    const permit = this.permitSource(t.jti);
    if (!permit) return { error: 'a trailer jti-je nem ismert Permit', t };
    if (hex(permit.payload.get('package_digest')) !== t.packageDigest) return { error: 'a CodeRifts-Package nem a Permit package_digest-je (MIP-GIT-12)', t };
    if (permit.payload.get(3) !== this.aud) return { error: `a Permit aud-ja nem e fogyasztó azonosítója (${this.aud}, MIP-PROTO-24)`, t };
    const ev = evidenceFields(t.proof);
    if (!ev) return { error: 'a Permit-Proof nem activation-evidence (nonce: parent_oid ‖ tree_oid, 40 bájt)', t };
    return { commit: c, t, permit, ev, parent: hex(ev.nonce.slice(0, 20)), tree: hex(ev.nonce.slice(20)) };
  }

  /** Olvasó check (MIP-GIT-17): nem fogyaszt, a tárba nem ír. */
  async pullRequest(payload) {
    const head = payload.pull_request.head.sha;
    const x = await this.#proofOf(head);
    if (x.error) return this.#deny(head, x.error, { jti: x.t?.jti ?? null });
    if (x.commit.parents.length !== 1 || x.commit.parents[0].sha !== x.parent || x.commit.tree.sha !== x.tree) return this.#deny(head, 'a PR fej-commitjának szülőlistája nem [parent_oid], vagy a fája nem a tree_oid (MIP-GIT-11)', { jti: x.t.jti });
    const r = await this.cp.consume({ permitBytes: x.permit.bytes, permit: x.permit.payload, evidence: x.t.proof, targetScopeHash: x.ev.tsh, check: 'read', runId: `pr-${payload.pull_request.number}-${head}`, git: new Map([['parent_oid', raw(x.parent)], ['tree_oid', raw(x.tree)]]), effect: async () => ({ outcome: 'REQUEST_DISPATCHED' }) });
    if (!r.activated) return this.#deny(head, `olvasó aktiválás elutasítva (${r.reason}, retry: ${r.retry})`, { jti: x.t.jti });
    await this.#checkRun(head, { conclusion: 'success', title: 'RiftSeal: olvasó check', summary: 'a Permit érvényes; az olvasó check nem fogyaszt, a fogyasztás a merge_group checken történik (MIP-GIT-17)' });
    return { ok: true, read: true };
  }

  /** A merge group PR-száma: a base…head first-parent láncán a kétszülős (merge) commitok száma. */
  async #prCount(baseSha, headSha) {
    const r = await this.app.call('GET', `${this.#base()}/compare/${baseSha}...${headSha}`, { query: { per_page: 100, page: 1 } });
    if (r.status !== 200) return null;
    const by = new Map(r.body.commits.map((c) => [c.sha, c]));
    let n = 0;
    for (let s = headSha; s && s !== baseSha && by.has(s); s = by.get(s).parents[0]?.sha) if (by.get(s).parents.length > 1) n += 1;
    return n;
  }

  /** A cél-ellenőrzés az aktiválás után (MIP-GIT-11, MIP-GIT-17): bukás → REJECTED diff_mismatch. */
  async #targetCheck(head, x) {
    if (head.parents.length !== 2 || head.parents[0].sha !== x.parent) return 'a merge-eredmény commit szülőlistája nem [parent_oid, PR-fej] (a group alapja nem a parent_oid)';
    if (head.tree.sha !== x.tree) return 'a merge-eredmény fája nem a Permit-Proof tree_oid-ja';
    if (x.commit.parents.length !== 1 || x.commit.parents[0].sha !== x.parent) return 'a PR fej-commitjának szülőlistája nem [parent_oid]';
    const pkg = this.packageSource(hex(x.permit.payload.get('package_digest')));
    const binding = pkg?.get('bindings')[x.permit.payload.get('binding_index')];
    let tsha;
    try { tsha = treeSha256(await fetchTree(this.app, this.scope, head.tree.sha)); } catch (e) { if (e instanceof TreeError) return e.message; throw e; }
    const want = gitActionDigest({ repositoryId: this.scope.repositoryId, ref: this.scope.ref, parentOid: raw(x.parent), treeSha256: tsha });
    if (!binding || !same(binding.get('action_digest'), want)) return 'a merge-eredmény fájának tree_sha256-ja nem a Permitben kötött (MIP-GIT-9, MIP-GIT-10)';
    return null;
  }

  /** Fogyasztó check (MIP-GIT-17): a teljes aktiválás újrafuttatva; a merge a check `success`-e után. */
  async mergeGroup(payload) {
    const mg = payload.merge_group;
    const inventory = await this.refreshInventory();
    const head = await this.#commit(mg.head_sha);
    const prHead = head?.parents[1]?.sha;
    if (!prHead) return this.#deny(mg.head_sha, 'a merge_group commitjának nincs PR-feje (második szülő)');
    const x = await this.#proofOf(prHead);
    if (x.error) return this.#deny(mg.head_sha, x.error, { jti: x.t?.jti ?? null });
    const prCount = await this.#prCount(mg.base_sha, mg.head_sha);
    let reason = null; let merged = null;
    const effect = async () => {
      reason = await this.#targetCheck(head, x);
      if (reason) {
        await this.#checkRun(mg.head_sha, { conclusion: 'failure', title: 'RiftSeal: a cél-ellenőrzés bukott', summary: reason });
        return { rejected: true, reason: 'diff_mismatch' };
      }
      merged = await this.#checkRun(mg.head_sha, { conclusion: 'success', title: 'RiftSeal: fogyasztó check', summary: 'aktiválva; a receipt a merge után' });
      const ref = await this.app.call('GET', `${this.#base()}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
      if (ref.status === 200 && ref.body.object.sha === mg.head_sha) return { outcome: 'TRANSITION_OBSERVED' };
      reason = 'a ref nem a merge group fejére lépett (CAS-ütközés a visszaolvasáskor, MIP-GIT-3)';
      return { rejected: true, reason: 'cas_conflict' };
    };
    const r = await this.cp.consume({ permitBytes: x.permit.bytes, permit: x.permit.payload, evidence: x.t.proof, targetScopeHash: x.ev.tsh, check: 'consume', git: new Map([['parent_oid', raw(x.parent)], ['tree_oid', raw(x.tree)]]), targetKind: 'git', effect });
    if (!r.activated) return this.#deny(mg.head_sha, `aktiválás elutasítva (${r.reason}, retry: ${r.retry})`, { jti: x.t.jti, packageDigest: x.permit.payload.get('package_digest') });
    if (r.state !== 'COMMITTED') return { ok: false, state: r.state, reason: r.reason, detail: reason, prCount, inventory };
    const enforce = this.attesting && prCount === 1 && this.enforceAllowed();
    const receipt = await this.writeReceipt({ permit: x.permit, outcome: r.outcome, newTipOid: raw(mg.head_sha), enforcement: enforce ? 'required_check_post' : 'observe', prCount, inventory });
    const digestHex = createHash('sha256').update(receipt.bytes).digest('hex');
    const summary = JSON.stringify({ receipt_sha256: digestHex, verifier_exit: receipt.verifier.exitCode, verifier_output: receipt.verifier.output, enforcement: enforce ? 'required_check_post' : 'observe', pr_count: prCount });
    await this.app.call('PATCH', `${this.#base()}/check-runs/${merged.id}`, { body: { output: { title: 'RiftSeal: receipt', summary } } });
    return { ok: true, state: 'COMMITTED', outcome: r.outcome, receipt, prCount, enforce, inventory, checkRunId: merged.id, receiptDigest: digestHex };
  }
}

