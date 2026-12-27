// deploy-gate-1 (MIP 1.2az, MIP-GIT-32…MIP-GIT-37, U-223): the second GitHub consumption point, the custom deployment protection rule
// of an environment. A workflow job that references the environment waits, with the environment's secrets, until the App answers
// (hook-apis-get-1, docs.github.com, measured 2026-12-27: the event deployment_protection_rule; the callback POST
// /repos/{owner}/{repo}/actions/runs/{run_id}/deployment_protection_rule with environment_name, state approved | rejected and a
// comment, 204; a report without state at most 10 times, 1024 characters; without an answer the job fails after 30 days).
// The path: the event → a pending record without a Permit (the deployment's sha, its tree_sha256 read through the check App, the run,
// the environment), persisted next to the store so that it survives a restart, and one status report → the Permit request at the
// issuer by the enrolled workload, a human decision through the approver service (an automatic Permit is refused for a deploy
// target: the callback is not idempotent and not reversible) → the Permit handed to this gate (the executor surface) → the
// consumption (cp.consume, targetKind deploy, the activation's run_id deploy-<run_id>-<environment>) whose effect is the POST with
// state approved → the receipt (enforcement observe, outcome REQUEST_DISPATCHED) with its bundle, sidecar and the unsigned deploy.json
// on the receipt ref → a second status report with the bundle's URL. A refusal (the approvers give no Permit) and the gate's own
// window (RIFTSEAL_RUNTIME_DEPLOY_WAIT_S) answer state rejected with a short comment, one log line and one alert; nothing is consumed.
// A callback that fails is one alert and is retried with the same bytes, the Permit stays consumed. One run and environment pair has
// one jti; a second event for the pair reads the record; a new run_id is a new record and needs a new Permit.
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { writeDurable } from '../../durable-file.js';
import { encode, decode } from '../../cbor.js';
import { verify as coseVerify } from '../../cose.js';
import { digest } from '../../digest.js';
import { isOid, oidBytes } from '../../git-oid.js';
import { deployActionDigest } from '../package.js';
import { activationEvidence } from '../receipt.js';
import { fetchTree, treeSha256 } from './tree.js';
import { httpOf } from '../../issuer/github/rest.js';

export const DEPLOY_EVENT = 'deployment_protection_rule';
export const DEPLOY_PENDING_FILE = 'deploy-pending.json';
export const DEPLOY_FILE = 'deploy.json';
/** The consumption point of the gate (its own activation kind: a fresh nonce, no git OIDs). */
export const DEPLOY_POINT_ID = 'cp-deploy-1';
/** The gate's own window for a decision; at most DEPLOY_WAIT_MAX_S (a day, below GitHub's 30 days). */
export const DEPLOY_WAIT_DEFAULT_S = 3600;
export const DEPLOY_WAIT_MAX_S = 86400;
/** The status reports (no state) this gate sends per rule: one at the pending record, one with the bundle URL (GitHub allows 10). */
export const DEPLOY_STATUS_REPORTS = 2;
export const COMMENT_MAX = 1024;
export const AWAITING_COMMENT = 'RiftSeal: awaiting an operator decision';
export const DECLINED_COMMENT = 'RiftSeal: no Permit (the approvers gave none)';
export const windowComment = (s) => `RiftSeal: no decision within ${s} s`;
const CALLBACK_PATH = /^\/repos\/([^/]+)\/([^/]+)\/actions\/runs\/(\d+)\/deployment_protection_rule$/;

const hex = (b) => Buffer.from(b).toString('hex');
const keyOf = (runId, environment) => `${runId}:${environment}`;
const clip = (s) => (s.length <= COMMENT_MAX ? s : `${s.slice(0, COMMENT_MAX - 3)}...`);

/** The gate's own window from the environment file (RIFTSEAL_RUNTIME_DEPLOY_WAIT_S), seconds; absent: the default. @throws RangeError */
export function deployWaitOf(value) {
  if (value === undefined || value === '') return DEPLOY_WAIT_DEFAULT_S;
  const n = /^[1-9][0-9]*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isSafeInteger(n) || n > DEPLOY_WAIT_MAX_S) throw new RangeError(`RIFTSEAL_RUNTIME_DEPLOY_WAIT_S must be a whole number of seconds from 1 to ${DEPLOY_WAIT_MAX_S}`);
  return n;
}

/** The translator material of a pending deployment (src/xlt/deploy.js), without the difference (the issuer reads that itself). */
export const deployMaterial = (rec) => ({
  repository_id: rec.repository_id, environment: rec.environment, ref: rec.ref, sha: rec.sha, message: rec.message, run_id: rec.run_id, tree_sha256: rec.tree_sha256,
});

/**
 * The atomicity domain of a deployment's binding: it names the run, so that the package (and its package_digest, which the Permit
 * signs) is the one run's; two runs of the same commit to the same environment have the same action_digest and differ here.
 */
export const deployDomain = ({ owner, repo }, runId, environment) => `github:${owner}/${repo}#deploy-${runId}-${environment}`;

/** The action_digest of a pending deployment's binding (MIP-OBJ-40 deploy target). */
export const pendingActionDigest = (rec) => deployActionDigest({ repositoryId: rec.repository_id, environment: rec.environment, sha: oidBytes(rec.sha), treeSha256: new Uint8Array(Buffer.from(rec.tree_sha256, 'hex')) });

export class DeployGate {
  /**
   * @param o { app (the check App), scope { owner, repo, repositoryId, ref }, cp (the consumption point), executorKey, issuerPublicKey,
   *   file (the pending records next to the store), waitS, now, log, step, alert (kind, detail), writeReceipt, publishReceipt,
   *   publishSidecar, publishDeploy, inventory () → state, writers () → { count }, evidence () → the evidence seed or null }
   */
  constructor(o) {
    Object.assign(this, o);
    this.waitS ??= DEPLOY_WAIT_DEFAULT_S;
    this.records = this.#load();
  }

  #load() {
    if (!this.file || !existsSync(this.file)) return {};
    try { return JSON.parse(readFileSync(this.file, 'utf8')); } catch (e) {
      this.log?.(`deploy: ${this.file} cannot be read (${e.message}); no pending deployment is resumed`);
      return {};
    }
  }

  #save() { if (this.file) writeDurable(this.file, `${JSON.stringify(this.records)}\n`); }

  #put(rec) { this.records = { ...this.records, [keyOf(rec.run_id, rec.environment)]: rec }; this.#save(); return rec; }

  /** The pending records (the enrolled workload's view of what to seal). */
  pending() { return Object.values(this.records).filter((r) => r.state === 'pending'); }

  record(runId, environment) { return this.records[keyOf(runId, environment)] ?? null; }

  /** The callback of a run, sent with the check App; null on success. */
  async #post(rec, body) {
    const r = await this.app.call('POST', rec.callback_path, { body });
    return r.status === 204 ? null : httpOf(r);
  }

  async #status(rec, comment) {
    if ((rec.status_reports ?? 0) >= DEPLOY_STATUS_REPORTS) return;
    let why;
    try { why = await this.#post(rec, { environment_name: rec.environment, comment: clip(comment) }); } catch (e) { why = e.message; }
    rec = this.#put({ ...rec, status_reports: (rec.status_reports ?? 0) + 1 });
    if (why) this.log?.(`deploy: the status report of run ${rec.run_id} (${rec.environment}) was not taken: ${why}`);
  }

  /** The deployment_protection_rule event. @returns { ok, state, idempotent? } */
  async handle(payload) {
    const environment = payload?.environment;
    const sha = payload?.sha;
    let url;
    try { url = new URL(payload?.deployment_callback_url); } catch { url = null; }
    const m = url ? CALLBACK_PATH.exec(url.pathname) : null;
    if (typeof environment !== 'string' || environment === '' || !isOid(sha) || typeof payload?.ref !== 'string' || !m) {
      this.log?.('deploy: the deployment_protection_rule event lacks an environment, a 40-hex sha, a ref or a callback URL of the form /repos/{o}/{r}/actions/runs/{id}/deployment_protection_rule; ignored');
      return { ok: false, state: 'IGNORED' };
    }
    if (m[1] !== this.scope.owner || m[2] !== this.scope.repo) {
      this.log?.(`deploy: the run is in ${m[1]}/${m[2]}, not in the work repository ${this.scope.owner}/${this.scope.repo}; ignored`);
      return { ok: false, state: 'IGNORED' };
    }
    const runId = m[3];
    const before = this.record(runId, environment);
    if (before) return { ok: before.state === 'consumed' ? true : null, state: before.state.toUpperCase(), idempotent: true, jti: before.jti ?? null };
    const base = { run_id: runId, environment, sha, ref: payload.ref, event: payload.event ?? null, callback_path: m[0], deployment_id: payload.deployment?.id ?? null,
      pull_requests: (payload.pull_requests ?? []).map((p) => p?.number).filter(Number.isSafeInteger), repository_id: this.scope.repositoryId, created_at: this.now(),
      deadline: this.now() + this.waitS, status_reports: 0 };
    // the commit and its tree, read through the check App (MIP-GIT-9 over the tree)
    let commit; let sha256;
    try {
      const c = await this.app.call('GET', `/repos/${this.scope.owner}/${this.scope.repo}/git/commits/${sha}`);
      if (c.status !== 200 || !isOid(c.body?.tree?.sha)) throw new Error(`GET the commit: ${httpOf(c)}`);
      commit = c.body;
      sha256 = treeSha256(await fetchTree(this.app, { owner: this.scope.owner, repo: this.scope.repo }, commit.tree.sha));
    } catch (e) {
      const rec = this.#put({ ...base, state: 'rejecting', reason: 'unread', post: { body: { environment_name: environment, state: 'rejected', comment: clip(`RiftSeal: the commit ${sha} cannot be read (${e.message})`) }, attempts: 0 } });
      this.alert?.('deploy_rejected', { run_id: runId, environment, cause: 'commit_unread', message: e.message });
      return this.#send(rec);
    }
    const rec = this.#put({ ...base, state: 'pending', tree_oid: commit.tree.sha, tree_sha256: hex(sha256), parent_oid: commit.parents?.[0]?.sha ?? null, message: String(commit.message ?? '').split('\n')[0] });
    this.step?.('deploy.pending');
    this.log?.(`deploy: run ${runId} waits on ${environment} for ${sha} (${payload.ref}); pending until ${new Date(rec.deadline * 1000).toISOString()}`);
    await this.#status(rec, AWAITING_COMMENT);
    return { ok: null, state: 'PENDING' };
  }

  /** The approvers gave no Permit: state rejected with the fixed comment; nothing is consumed. */
  async decline(runId, environment, cause = 'declined') {
    const rec = this.record(runId, environment);
    if (!rec || rec.state !== 'pending') return { ok: false, state: rec ? rec.state.toUpperCase() : 'UNKNOWN' };
    const comment = cause === 'window' ? windowComment(this.waitS) : DECLINED_COMMENT;
    const next = this.#put({ ...rec, state: 'rejecting', reason: cause, post: { body: { environment_name: environment, state: 'rejected', comment }, attempts: 0 } });
    this.log?.(`deploy: run ${runId} (${environment}) rejected: ${comment}`);
    this.alert?.('deploy_rejected', { run_id: runId, environment, cause, message: comment });
    return this.#send(next);
  }

  /** One send of the record's decided callback, with the bytes it holds; a failure is one alert, then retried by tick(). */
  async #send(rec) {
    let why;
    try { why = await this.#post(rec, rec.post.body); } catch (e) { why = e.message; }
    const attempts = rec.post.attempts + 1;
    if (!why) {
      const state = rec.post.body.state === 'approved' ? 'consumed' : 'rejected';
      const done = this.#put({ ...rec, state: rec.post.body.state === 'approved' ? 'dispatched' : state, post: { ...rec.post, attempts, sent_at: this.now(), status: 204 } });
      return { ok: rec.post.body.state === 'approved', state: done.state.toUpperCase(), jti: done.jti ?? null };
    }
    if (!rec.post.alerted) this.alert?.('deploy_callback_failed', { run_id: rec.run_id, environment: rec.environment, jti: rec.jti ?? null, cause: why });
    this.#put({ ...rec, post: { ...rec.post, attempts, alerted: true, error: why } });
    this.log?.(`deploy: the callback of run ${rec.run_id} (${rec.environment}) was not taken (attempt ${attempts}): ${why}; retried with the same bytes`);
    return { ok: null, state: rec.state.toUpperCase(), retry: true };
  }

  /**
   * The Permit for a pending deployment (from the executor surface, after the Permit request and the human decision): checked
   * against the record, the activation evidence signed with the executor key (a fresh nonce), the consumption, the callback approved,
   * the receipt. @param o { runId, environment, permitBytes, packagePayload }
   */
  async offer({ runId, environment, permitBytes, packagePayload }) {
    const rec = this.record(runId, environment);
    if (!rec) return { ok: false, refused: `no pending deployment of run ${runId} on ${environment}` };
    if (rec.state !== 'pending') return { ok: false, refused: `the deployment of run ${runId} on ${environment} is ${rec.state}${rec.jti ? ` (jti ${rec.jti})` : ''}: one run and environment have one Permit` };
    let permit;
    try { permit = decode(coseVerify(permitBytes, this.issuerPublicKey).payload); } catch { return { ok: false, refused: 'the permit is not a Permit signed by this issuer' }; }
    const ts = permit.get('target_scope');
    if (!(ts instanceof Map) || ts.get('environment') !== environment || ts.get('repository_id') !== rec.repository_id) return { ok: false, refused: `the Permit's target_scope is not the deployment's (repository_id ${rec.repository_id}, environment ${environment})` };
    const binding = (packagePayload?.get?.('bindings') ?? [])[permit.get('binding_index')];
    if (!(binding instanceof Map) || Buffer.compare(Buffer.from(binding.get('action_digest') ?? []), Buffer.from(pendingActionDigest(rec))) !== 0) return { ok: false, refused: 'the Permit\'s binding is not this deployment (its action_digest over repository_id, environment, sha and tree_sha256)' };
    if (binding.get('atomicity_domain') !== deployDomain(this.scope, runId, environment)) return { ok: false, refused: `the Permit's binding names another run (atomicity_domain ${binding.get('atomicity_domain')}, not ${deployDomain(this.scope, runId, environment)})` };
    if (this.now() > permit.get(4)) return { ok: false, refused: 'the Permit expired' };
    const jti = hex(permit.get(7));
    const packageDigest = permit.get('package_digest');
    const tsh = digest('target-scope', encode(new Map([...ts].filter(([k]) => k !== 'repository_full_name'))));
    // the consumer's own target of this deployment: the work repository, the check App's installation and the event's environment
    const own = new Map([['repository_id', rec.repository_id], ['installation_id', this.installationId], ['environment', environment]]);
    const evidence = activationEvidence({ jti: permit.get(7), aud: permit.get(3), iat: this.now(), packageDigest, consumptionPointId: DEPLOY_POINT_ID, targetScopeHash: tsh, nonce: new Uint8Array(randomBytes(32)) }, this.executorKey);
    let current = this.#put({ ...rec, state: 'consuming', jti, permit: hex(permitBytes) });
    const body = { environment_name: environment, state: 'approved', comment: clip(`RiftSeal: approved under Permit ${jti}`) };
    const r = await this.cp.consume({
      permitBytes, permit, evidence, targetScopeHash: tsh, ownTargetScope: own, check: 'consume', runId: `deploy-${runId}-${environment}`, git: null, targetKind: 'deploy',
      effect: async () => {
        current = this.#put({ ...current, post: { body, attempts: 0 } });
        const sent = await this.#send(current);
        current = this.record(runId, environment);
        return sent.retry ? { deferred: true } : { outcome: 'REQUEST_DISPATCHED' };
      },
    });
    if (!r.activated) {
      this.#put({ ...this.record(runId, environment), state: 'pending', jti: null, permit: null });
      return { ok: false, refused: `the activation was refused (${r.reason ?? r.state ?? 'activation_denied'})` };
    }
    if (r.state === 'ATTEMPTED') return { ok: null, state: 'ATTEMPTED', jti, retry: true };
    if (r.state !== 'COMMITTED') return { ok: false, state: r.state, jti };
    return this.#receipt(this.record(runId, environment));
  }

  /** The receipt of a dispatched deployment, its publications and the status report with the bundle's URL. */
  async #receipt(rec) {
    const permitBytes = new Uint8Array(Buffer.from(rec.permit, 'hex'));
    const permit = { bytes: permitBytes, payload: decode(decode(permitBytes)[2]) };
    const deploy = { format: 'riftseal-deploy/1', run_id: rec.run_id, environment: rec.environment, sha: rec.sha, ref: rec.ref, event: rec.event,
      deployment_id: rec.deployment_id, deployment_callback_path: rec.callback_path, callback_status: rec.post?.status ?? null, pull_requests: rec.pull_requests };
    let receipt;
    try {
      receipt = await this.writeReceipt({ permit, outcome: 'REQUEST_DISPATCHED', newTipOid: null, enforcement: 'observe', prCount: null,
        inventory: this.inventory?.() ?? 'unknown', writers: this.writers?.()?.count ?? null, evidence: this.evidenceOf(rec), deploy });
    } catch (e) {
      this.#put({ ...rec, state: 'receipt_pending', receipt_error: e.message });
      this.log?.(`deploy: the receipt of run ${rec.run_id} (${rec.environment}, jti ${rec.jti}) was not written: ${e.message}; retried`);
      return { ok: true, state: 'COMMITTED', jti: rec.jti, receipt: null };
    }
    const done = this.#put({ ...rec, state: 'consumed', receipt_path: receipt.path });
    const refs = await this.#publish(done, receipt);
    if (refs.bundle) await this.#status(this.record(rec.run_id, rec.environment), `RiftSeal: receipt bundle ${refs.bundle}`);
    return { ok: true, state: 'COMMITTED', jti: rec.jti, receipt, refs };
  }

  async #publish(rec, receipt) {
    const out = {};
    const tries = [['bundle', () => this.publishReceipt?.({ jti: rec.jti, bytes: receipt.bundleBytes })],
      ['sidecar', () => (receipt.sidecar ? this.publishSidecar?.({ jti: rec.jti, bytes: receipt.sidecar }) : null)],
      ['deploy', () => (receipt.deploy ? this.publishDeploy?.({ jti: rec.jti, bytes: receipt.deploy }) : null)]];
    for (const [name, f] of tries) {
      try { const r = await f(); if (r) out[name] = r.url; } catch (e) { this.log?.(`deploy: the ${name} of jti ${rec.jti} was not published: ${e.message}`); out[`${name}Error`] = e.message; }
    }
    this.#put({ ...this.record(rec.run_id, rec.environment), published: out });
    return out;
  }

  /** The evidence of a deployment receipt: the 13 fields of MIP-PROTO-51 with the deployment's values, the PR ones from the payload. */
  evidenceOf(rec) {
    const pr = rec.pull_requests?.[0] ?? null;
    return {
      pr_number: pr, pr_url: pr === null ? null : `https://github.com/${this.scope.owner}/${this.scope.repo}/pull/${pr}`, pr_source: 'deployment_protection_rule',
      pr_reason: pr === null ? 'the deployment_protection_rule payload names no pull request' : null, check_run_id: null,
      head_oid: rec.sha, pr_head_oid: null, parent_oid: rec.parent_oid ?? null, tree_oid: rec.tree_oid,
      other_checks: null, writer_keys: [],
    };
  }

  /** The gate's own window and the retries: an expired pending record is rejected, a failed callback sent again, a receipt retried. */
  async tick() {
    const out = [];
    for (const rec of Object.values(this.records)) {
      if (rec.state === 'pending' && this.now() >= rec.deadline) out.push(await this.decline(rec.run_id, rec.environment, 'window'));
      else if ((rec.state === 'rejecting' || rec.state === 'consuming') && rec.post && !rec.post.sent_at) {
        const sent = await this.#send(rec);
        if (sent.ok && rec.state === 'consuming') {
          this.cp.store.commit(new Uint8Array(Buffer.from(rec.jti, 'hex')), { outcome: 'REQUEST_DISPATCHED' }, this.cp.lease());
          out.push(await this.#receipt(this.record(rec.run_id, rec.environment)));
        } else out.push(sent);
      } else if (rec.state === 'dispatched' || rec.state === 'receipt_pending') out.push(await this.#receipt(rec));
    }
    return out;
  }

  start(intervalS = 15) { this.timer = setInterval(() => { this.tick().catch((e) => this.log?.(`deploy: ${e.message}`)); }, intervalS * 1000); this.timer.unref?.(); }

  stop() { if (this.timer) clearInterval(this.timer); this.timer = null; }
}
