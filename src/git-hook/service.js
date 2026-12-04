// The consumption point of the self-hosted git server (`hook`, MIP-GIT-1…14): pre-receive consumes, the hook store is the only
// consume store. The logic uses the same building blocks as the hosted check: the ConsumptionPoint (local matching, activation at the
// issuer, ATTEMPTED, target check, REJECTED), the trailer parser (trailers.js parseTrailers), the canonical tree encoding
// (tree.js treeSha256), the Permit chain (permit-chain.js, through the local adapter) and the git binding digest (package.js gitActionDigest).
// Differences from the hosted check per the MIP: the proof arrives in a push option (MIP-GIT-2), the nonce is `parent_oid ‖ new_tip_oid`,
// the trailers are CodeRifts-Permit and CodeRifts-Package (MIP-GIT-12), and post-receive writes the successful outcome (COMMITTED) after
// the ref update (MIP-GIT-3); without an outcome the jti is RECONCILING, and resolution is a read-back of the ref (MIP-GIT-4). The MIP-OBJ-42
// audit record of rejections is `check_rejected` (the hook's own rejection before activation) or `activation_denied` (the MIP-GIT-2 list).
import { realpathSync } from 'node:fs';
import { decode } from '../cbor.js';
import { parseTrailers } from '../executor/github-hook/trailers.js';
import { treeSha256, TreeError } from '../executor/github-hook/tree.js';
import { gitActionDigest } from '../executor/package.js';
import { gitReader, GitError, ZERO_OID } from './git.js';
import { oidBytes, OID_REASON } from '../git-oid.js';
import { parseRefLines, pushOptions, proofFromOptions, ReceiveError, CERT_STATUSES } from './receive.js';
import { findPermitByJti } from './chain.js';
import { ChainError, CHAIN_REF, RESERVED_NAMESPACE } from '../executor/github-hook/permit-chain.js';
import { applyModeChange } from './mode.js';
import { openMandate, MandateError } from '../issuer/mandate.js';
import { workRepoViolations } from './install.js';
import { verify as coseVerify } from '../cose.js';
import { TYP } from '../issuer/constants.js';

export const RESERVED_PREFIX = RESERVED_NAMESPACE;
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
/** audit-7 (U-217): the bytes of a git OID, only from its 40 lowercase hex characters (a 20-byte SHA-1 OID: MIP-GIT-2, the 2.2 exceptions). */
const oidRaw = (h) => {
  const b = oidBytes(h); // audit-7-f1: the one gate (src/git-oid.js)
  if (!b) throw new ReceiveError(`not a git OID of 40 lowercase hex characters: ${JSON.stringify(String(h)).slice(0, 80)} (MIP-GIT-2, the 2.2 exceptions; ${OID_REASON})`);
  return b;
};
const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

/** The proof payload without verification (the issuer verifies): the nonce (40 bytes) and the target_scope_hash. */
function evidenceFields(proof) {
  try {
    const p = decode(decode(proof)[2]);
    return p instanceof Map && p.get('nonce')?.length === 40 ? { nonce: p.get('nonce'), tsh: p.get('target_scope_hash') } : null;
  } catch { return null; }
}

/** MIP-GIT-12: in the trailer the jti is 32 and the package_digest 64 lowercase hex. */
function hookTrailers(message) {
  const t = parseTrailers(message);
  const jti = t.get('CodeRifts-Permit'); const pkg = t.get('CodeRifts-Package');
  if (!/^[0-9a-f]{32}$/.test(jti ?? '') || !/^[0-9a-f]{64}$/.test(pkg ?? '')) return null;
  return { jti, packageDigest: pkg };
}

export class HookService {
  /**
   * @param o { repo (the bare directory of the work repo), permitRepo (the bare repo of the Permit chain, MIP-GIT-8), cp (ConsumptionPoint
   *   with the hook target_scope: { repo_url_hash, server_identity_hash, ref }, MIP-OBJ-40), aud (the id of this consumer, MIP-PROTO-24),
   *   repositoryId (the repo field of the git binding action_digest), attesting (whether the store is TPM-backed, MIP-GIT-6), ownerKeys (MIP-GIT-14),
   *   mode { mode, configVersion }, signedPush (the server requests a push certificate), writeReceipt(async o), faults }
   */
  constructor(o) {
    Object.assign(this, o);
    this.repo = realpathSync(o.repo);
    this.ref = o.cp.targetScope.get('ref');
    this.mode ??= { mode: 'enforce', configVersion: 0 };
    this.audit = [];
    this.pending = new Map();
    // P8 (MIP-GIT-3, MIP-CONF-783): the log of hook outcomes for the conformance check (conformance.js)
    this.writes = [];
    // P8 (MIP-DEF-21, MIP-PROTO-11 (0)): the full mandate installed by the owner; without it every Permit is rejected
    this.installedMandate = null;
  }

  /**
   * Installs the owner-signed full mandate on the hook consumption point (with the issuer's openMandate: pinned owner key,
   * 2.1 schema, M-of-N, validity); the version can only increase. The local matching of the consumption point measures against it.
   */
  installMandate(bytes) {
    let m = null; let last = null;
    for (const ownerKey of this.ownerKeys) {
      try { m = openMandate(bytes, { ownerKey, policy: this.policy?.payload ?? null }); break; } catch (e) { if (!(e instanceof MandateError)) throw e; last = e; }
    }
    if (!m) throw last;
    if (this.installedMandate && m.payload.get('mandate_version') <= this.installedMandate.payload.get('mandate_version')) throw new MandateError('E_MANDATE_VERSION', 'the mandate_version can only increase (MIP-PROTO-36, MIP-DEF-21)');
    this.installedMandate = m;
    this.cp.mandate = m.payload;
    this.cp.mandateDigest = m.digest;
    return m;
  }

  /**
   * MIP 1.2ap U-110 (MIP-PROTO-11 (0)): the owner-signed policy on the hook; the mandate is also measured against the policy `mandate_max_validity`.
   * The policy is signed by the pinned owner key (`typ` policy).
   */
  installPolicy(bytes) {
    for (const key of this.ownerKeys) {
      try { this.policy = { bytes, payload: decode(coseVerify(bytes, key, { expectedTyp: TYP.policy }).payload) }; return this.policy; } catch { /* the next owner key */ }
    }
    throw new MandateError('E_POLICY_SIGNATURE', 'the policy is not signed by the pinned owner key (MIP-PROTO-11 (0))');
  }

  #write(jti, hook, state, reason = null) { this.writes.push({ jti, hook, state, reason }); }

  #deny(kind, detail, { jti = null, packageDigest = null } = {}) {
    this.audit.push({ jti, package_digest: packageDigest, at: this.cp.now(), reason: kind, retry: 'none', detail });
    return { exit: 1, stderr: `riftseal: push rejected (${kind}): ${detail}\n`, reason: kind, detail };
  }

  #reader(env) {
    if (typeof env.GIT_DIR !== 'string' || realpathSync(env.GIT_DIR) !== this.repo) throw new GitError('the hook was called from another repo');
    return gitReader(this.repo, { env, faults: this.faults?.git ?? null });
  }

  /** @returns { exit, stderr, ... } the pre-receive decision. */
  async preReceive({ stdin, env }) {
    let lines; let reader;
    try { lines = parseRefLines(stdin); reader = this.#reader(env); } catch (e) {
      if (e instanceof ReceiveError || e instanceof GitError) return this.#deny('check_rejected', e.message);
      throw e;
    }
    if (lines.length === 0) return this.#deny('check_rejected', 'the push contains 0 ref lines (MIP-GIT-2: exactly one)');
    // MIP 1.2ap U-114 (MIP-GIT-13): with a missing git-level denial the hook installation is incomplete, the hook accepts no push
    const missing = this.faults?.skipInstallCheck ? [] : workRepoViolations(this.repo);
    if (missing.length) return this.#deny('check_rejected', `hook installation rejected: missing on the work repo: ${missing.join(', ')} (MIP-GIT-13)`);
    if (lines.some((l) => l.ref.startsWith(RESERVED_PREFIX))) return this.#deny('check_rejected', `${RESERVED_PREFIX}* cannot exist in the work repo (MIP-GIT-8)`);
    // MIP 1.2as U-187: the chain ref is a branch of the Permit repo; a branch of that name does not exist in the work repo either
    if (lines.some((l) => l.ref === CHAIN_REF)) return this.#deny('check_rejected', `${CHAIN_REF} cannot exist in the work repo: it is the chain ref of the Permit repo (MIP-GIT-8, U-187)`);
    if (!lines.some((l) => l.ref === this.ref)) return { exit: 0, stderr: '', passthrough: true };
    if (lines.length !== 1) return this.#deny('check_rejected', `a push contains exactly one ref line on the protected ref (${lines.length} received, MIP-GIT-2)`);
    const line = lines[0];
    if (line.new === ZERO_OID) return this.#deny('check_rejected', `deleting the protected ref (${this.ref}) is forbidden`);
    if (this.signedPush || env.GIT_PUSH_CERT_NONCE_STATUS !== undefined) {
      const s = env.GIT_PUSH_CERT_NONCE_STATUS;
      if (s !== 'OK') return this.#deny('check_rejected', `the push certificate nonce status is ${CERT_STATUSES.includes(s) ? s : JSON.stringify(s)}, not OK (MIP-GIT-2)`);
    }
    let head;
    try { head = reader.commit(line.new); } catch (e) { if (e instanceof GitError) return this.#deny('check_rejected', 'the head commit of the push cannot be read'); throw e; }
    const t = hookTrailers(head.message);
    if (!t) return this.#deny('check_rejected', 'missing or malformed CodeRifts-Permit (32 hex) / CodeRifts-Package (64 hex) trailer (MIP-GIT-12)');
    const ids = { jti: t.jti, packageDigest: t.packageDigest };
    const proof = proofFromOptions(pushOptions(env));
    if (proof.error) return this.#deny(proof.kind, proof.error, ids);
    let found;
    try { found = await findPermitByJti(this.permitRepo, t.jti); } catch (e) {
      if (e instanceof ChainError) return this.#deny('check_rejected', `the Permit chain is malformed: ${e.message} (MIP-GIT-7)`, ids);
      throw e;
    }
    if (!found) return this.#deny('check_rejected', 'the Permit is not found on the chain (MIP-GIT-7)', ids);
    const permit = { bytes: found.permitBytes, payload: found.permitPayload };
    if (hex(permit.payload.get('package_digest')) !== t.packageDigest) return this.#deny('check_rejected', 'the CodeRifts-Package is not the package_digest of the Permit (MIP-GIT-12)', ids);
    if (permit.payload.get('target_scope')?.get('ref') !== line.ref) return this.#deny('check_rejected', 'the ref line is not covered by the Permit target_scope.ref (MIP-GIT-2)', ids);
    if (permit.payload.get(3) !== this.aud) return this.#deny('activation_denied', `the Permit aud is not the id of this consumer (${this.aud}, MIP-PROTO-24)`, ids);
    if (!this.installedMandate || !(this.cp.mandate instanceof Map)) return this.#deny('activation_denied', 'no full mandate is installed on the hook (only a digest or nothing; MIP-DEF-21, MIP-PROTO-11 (0))', ids);
    const ev = evidenceFields(proof.proof);
    if (!ev) return this.#deny('activation_denied', 'the push option is not activation-evidence (nonce: parent_oid ‖ new_tip_oid, 40 bytes)', ids);
    return this.#consume({ reader, line, head, permit, pkg: found.packagePayload, proof: proof.proof, ev, ids });
  }

  async #consume({ reader, line, head, permit, pkg, proof, ev, ids }) {
    const parent = hex(ev.nonce.slice(0, 20));
    // the target-specific check after activation, before ATTEMPTED: on failure a single REJECTED leaf (MIP-GIT-2)
    const precheck = async () => this.#targetCheck({ reader, line, head, permit, pkg, parent });
    // after a successful pre-receive the ref update belongs to git; post-receive writes COMMITTED (MIP-GIT-3)
    const effect = async () => {
      this.pending.set(jtiOf(permit), { ref: line.ref, newTip: line.new, permit, at: this.cp.now() });
      return { deferred: true };
    };
    const r = await this.cp.consume({
      permitBytes: permit.bytes, permit: permit.payload, evidence: proof, targetScopeHash: ev.tsh, check: 'consume',
      git: new Map([['parent_oid', oidRaw(parent)], ['new_tip_oid', oidRaw(line.new)]]), targetKind: 'git', precheck, effect,
    });
    if (!r.activated) return this.#deny('activation_denied', `activation rejected (${r.reason}, retry: ${r.retry}${r.detail ? `, ${r.detail}` : ''})`, ids);
    if (r.state === 'REJECTED') {
      this.#write(jtiOf(permit), 'pre-receive', 'REJECTED', r.reason);
      const cas = r.reason === 'cas_conflict' ? `; E_CAS_CONFLICT, fresh base OID: ${line.old}, retry: human (MIP-PROTO-14)` : '';
      return { exit: 1, stderr: `riftseal: push rejected (state: REJECTED, reason: ${r.reason}): ${r.detail?.detail ?? r.reason}${cas}\n`, state: 'REJECTED', reason: r.reason, detail: r.detail?.detail ?? null };
    }
    this.#write(jtiOf(permit), 'pre-receive', 'ATTEMPTED');
    this.faults?.afterAttempt?.(line);
    if (this.faults?.crashAfterAttempt) return { exit: 1, stderr: 'riftseal: the hook crashed after ATTEMPTED\n', state: 'ATTEMPTED', crashed: true };
    return { exit: 0, stderr: '', state: 'ATTEMPTED' };
  }

  /** The target-specific check (MIP-GIT-2, MIP-GIT-9…11, MIP-GIT-13); null: OK. */
  #targetCheck({ reader, line, head, permit, pkg, parent }) {
    const diff = (d) => ({ reason: 'diff_mismatch', detail: d });
    if (head.parents.length !== 1 || head.parents[0] !== parent) return diff(`the parent list of the head commit is not [parent_oid] (${head.parents.join(', ') || 'empty'})`);
    let tsha;
    try { tsha = treeSha256(reader.treeEntries(head.tree)); } catch (e) { if (e instanceof TreeError || e instanceof GitError) return diff(`the tree cannot be tree-encoded: ${e.message}`); throw e; }
    const binding = pkg?.get('bindings')?.[permit.payload.get('binding_index')];
    const bound = binding && same(binding.get('action_digest'), gitActionDigest({ repositoryId: this.repositoryId, ref: line.ref, parentOid: oidRaw(parent), treeSha256: tsha }));
    if (!bound) return diff('the tree_sha256 of the pushed tree is not the one bound in the Permit (MIP-GIT-9, MIP-GIT-10)');
    if (line.old !== parent) return { reason: 'cas_conflict', detail: `the current value of the ref (${line.old}) is not the parent_oid (MIP-GIT-13)` };
    return null;
  }

  /** post-receive (MIP-GIT-3): the COMMITTED of a successful ref update and the receipt; the read-back decides. */
  async postReceive({ stdin, env }) {
    const reader = this.#reader(env);
    const out = [];
    for (const line of parseRefLines(stdin)) {
      const entry = [...this.pending].find(([, p]) => p.ref === line.ref && p.newTip === line.new);
      if (!entry) continue;
      const [jti, p] = entry;
      this.pending.delete(jti);
      // MIP-GIT-3: post-receive writes an outcome only for a pre-receive ATTEMPTED, never REJECTED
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
      const receipt = this.writeReceipt ? await this.writeReceipt({ permit: p.permit, outcome: 'TRANSITION_OBSERVED', newTipOid: oidRaw(line.new), observedVia: 'push', enforcement }) : null;
      out.push({ jti, state: 'COMMITTED', enforcement, receipt });
    }
    this.lastPost = out;
    return { exit: 0, stderr: '', results: out };
  }

  /** MIP-GIT-4: a jti left without an outcome (ATTEMPTED) within the Permit TTL is closed with a RECONCILING leaf. */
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
   * Resolving RECONCILING (MIP-GIT-3): read-back of the ref, with human resolution; updated ref → COMMITTED, otherwise REJECTED
   * cas_conflict with the MIP-PROTO-14 reply.
   */
  resolve(jti, { humanResolution }) {
    const p = this.pending.get(jti);
    if (!p) throw new GitError('the jti is not a pending hook outcome');
    const current = gitReader(this.repo).ref(p.ref);
    const committed = current === p.newTip;
    this.cp.store.resolveReconciling(raw(jti), { humanResolution, committed }, this.cp.lease());
    this.#write(jti, 'resolve', committed ? 'COMMITTED' : 'REJECTED', committed ? null : 'cas_conflict');
    this.pending.delete(jti);
    return committed ? { state: 'COMMITTED' } : { state: 'REJECTED', reason: 'cas_conflict', code: 'E_CAS_CONFLICT', freshBase: current, retry: 'human' };
  }

  /** MIP-GIT-14: the mode switches only with a signed owner configuration change. */
  setMode(bytes) {
    this.mode = applyModeChange(bytes, { ownerKeys: this.ownerKeys, current: this.mode, ref: this.ref });
    return this.mode;
  }
}

const jtiOf = (permit) => hex(permit.payload.get(7));
