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
// fix-081 (review-081, MIP 1.2bg): the gate goes by its records' intent (src/owed-records.js): a write that fails is owed to the tick,
// which writes first; the consumption waits for its record on the disk, an alert for the write that marks it. The approved callback is
// sent again until 60 s before the Permit's not_after (U-240), then the callback is rejected with one alert; the Permit stays consumed
// and no receipt is written. A receipt the verifier does not read with exit 0 is receipt_invalid: one alert, nothing published.
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { encode, decode } from '../../cbor.js';
import { verify as coseVerify } from '../../cose.js';
import { digest } from '../../digest.js';
import { isOid, oidBytes } from '../../git-oid.js';
import { deployActionDigest } from '../package.js';
import { activationEvidence } from '../receipt.js';
import { fetchTree, treeSha256 } from './tree.js';
import { httpOf } from '../../issuer/github/rest.js';
import { WINDOW_MARGIN_S } from '../../issuer/constants.js';
import { OwedRecords } from '../../owed-records.js';
import { StoreError } from '../../store/soft/store.js';
import { isDeployTarget } from '../../issuer/permit.js';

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
/** fix-081 (MIP-GIT-35, U-240): the last send of the approved callback comes this long before the Permit's not_after. */
export const CALLBACK_MARGIN_S = WINDOW_MARGIN_S;
export const COMMENT_MAX = 1024;
export const AWAITING_COMMENT = 'RiftSeal: awaiting an operator decision';
export const DECLINED_COMMENT = 'RiftSeal: no Permit (the approvers gave none)';
export const windowComment = (s) => `RiftSeal: no decision within ${s} s`;
export const LATE_COMMENT = 'RiftSeal: the approval was not delivered before the end of its Permit';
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

/** The payload of a record's Permit. */
const permitPayload = (rec) => decode(decode(new Uint8Array(Buffer.from(rec.permit, 'hex')))[2]);

export class DeployGate {
  /**
   * @param o { app (the check App), scope { owner, repo, repositoryId, ref }, cp (the consumption point), executorKey, issuerPublicKey,
   *   file (the pending records next to the store), waitS, now, log, step, alert (kind, detail), writeReceipt, publishReceipt,
   *   publishSidecar, publishDeploy, inventory () → state, writers () → { count }, evidence () → the evidence seed or null,
   *   apiBase (fix-050: the configured GitHub API, the only origin a callback URL may name; default https://api.github.com) }
   */
  constructor(o) {
    Object.assign(this, o);
    this.waitS ??= DEPLOY_WAIT_DEFAULT_S;
    this.pendings = new OwedRecords({ file: o.file, keyOf: (r) => keyOf(r.run_id, r.environment), records: this.#load(), log: (t) => this.log?.(`deploy: ${t}`) });
    // fix-050: the records a call is working on (an offer, a decline, a tick's step): another call leaves them alone until it ends
    this.held = new Set();
    this.ticking = null;
  }

  #load() {
    if (!this.file || !existsSync(this.file)) return {};
    // fix-082 (review-082): as at the other gates, a file that cannot be read stops the start by name instead of an empty start
    let v;
    try { v = JSON.parse(readFileSync(this.file, 'utf8')); } catch (e) { v = new Error(e.message); }
    if (v instanceof Error || !v || typeof v !== 'object' || Array.isArray(v)) {
      throw new StoreError('E_STORE_FILE', `${this.file} cannot be read as the deployment gate's pending records (${v instanceof Error ? v.message : 'not a JSON object'}): the pending and the consumed deployments would not go on; the service does not start`);
    }
    return v;
  }

  get records() { return this.pendings.records; }

  set records(v) { this.pendings.records = v; }

  #put(rec) { return this.pendings.put(rec); }

  /** One alert of a record (detail.run_id, detail.environment), once the write that marks it is durable. */
  #alert(kind, detail) { this.pendings.whenWritten(keyOf(detail.run_id, detail.environment), () => this.alert?.(kind, detail)); }

  /** fix-050: the record as it is now with `fields` over it (never an older snapshot of it). */
  #patch(runId, environment, fields) { return this.#put({ ...this.record(runId, environment), ...fields }); }

  /** fix-050: `fn` with the record held; a record another call holds is not touched (null). */
  async #hold(key, fn) {
    if (this.held.has(key)) return null;
    this.held.add(key);
    try { return await fn(); } finally { this.held.delete(key); }
  }

  /** The pending records (the enrolled workload's view of what to seal). */
  pending() { return Object.values(this.records).filter((r) => r.state === 'pending'); }

  record(runId, environment) { return this.records[keyOf(runId, environment)] ?? null; }

  /** The callback of a run, sent with the check App; null on success. */
  async #post(rec, body) {
    const r = await this.app.call('POST', rec.callback_path, { body });
    return r.status === 204 ? null : httpOf(r);
  }

  /**
   * MIP-GIT-37: a status report (a callback without state). fix-050: it is queued on the record and counted only once GitHub took it
   * (204); one not taken stays queued and the next tick sends it again; the reports taken and queued are at most DEPLOY_STATUS_REPORTS.
   */
  async #status(runId, environment, comment) {
    const rec = this.record(runId, environment);
    const queue = rec.status_queue ?? [];
    if ((rec.status_reports ?? 0) + queue.length >= DEPLOY_STATUS_REPORTS) return;
    this.#patch(runId, environment, { status_queue: [...queue, comment] });
    await this.#flushStatus(runId, environment);
  }

  async #flushStatus(runId, environment) {
    for (;;) {
      const rec = this.record(runId, environment);
      const [next] = rec.status_queue ?? [];
      if (next === undefined) return;
      let why;
      try { why = await this.#post(rec, { environment_name: environment, comment: clip(next) }); } catch (e) { why = e.message; }
      if (why) { this.log?.(`deploy: the status report of run ${runId} (${environment}) was not taken: ${why}; sent again at the next tick`); return; }
      const now = this.record(runId, environment);
      this.#patch(runId, environment, { status_reports: (now.status_reports ?? 0) + 1, status_queue: (now.status_queue ?? []).slice(1) });
    }
  }

  /**
   * fix-050: the callback URL of an event: the configured GitHub API's origin (https, its host and port, no userinfo) and the path
   * /repos/{owner}/{repo}/actions/runs/{run_id}/deployment_protection_rule. @returns { m } or { why }
   */
  #callbackOf(value) {
    let url;
    try { url = new URL(value); } catch { return { why: 'no callback URL' }; }
    const base = new URL(this.apiBase ?? 'https://api.github.com/');
    if (url.protocol !== 'https:' || url.username || url.password || url.host !== base.host) {
      return { why: `the callback URL names ${url.protocol}//${url.username || url.password ? '<userinfo>@' : ''}${url.host}, not the configured GitHub API ${base.origin}`, foreign: true };
    }
    const m = CALLBACK_PATH.exec(url.pathname);
    return m ? { m } : { why: 'a callback URL not of the form /repos/{o}/{r}/actions/runs/{id}/deployment_protection_rule' };
  }

  /** A record rejected at the event (its commit unread, or not the protected branch's head): state rejected, one alert. */
  async #rejectAt(base, cause, comment, message) {
    this.#put({ ...base, state: 'rejecting', reason: cause, post: { body: { environment_name: base.environment, state: 'rejected', comment: clip(comment) }, attempts: 0 } });
    this.#alert('deploy_rejected', { run_id: base.run_id, environment: base.environment, cause, message });
    return this.#send(base.run_id, base.environment);
  }

  /** The deployment_protection_rule event. @returns { ok, state, idempotent? } */
  async handle(payload) {
    const environment = payload?.environment;
    const sha = payload?.sha;
    const cb = this.#callbackOf(payload?.deployment_callback_url);
    if (cb.foreign) {
      this.log?.(`deploy: the deployment_protection_rule event: ${cb.why}; ignored`);
      return { ok: false, state: 'IGNORED' };
    }
    const m = cb.m ?? null;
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
    const repoPath = `/repos/${this.scope.owner}/${this.scope.repo}`;
    // fix-050 (MIP-GIT-32): the commit is the protected branch's head, read with GET at the event (not the payload's ref string)
    let head;
    try {
      const h = await this.app.call('GET', `${repoPath}/git/ref/${this.scope.ref.replace(/^refs\//, '')}`);
      if (h.status !== 200 || !isOid(h.body?.object?.sha)) throw new Error(`GET ${this.scope.ref}: ${httpOf(h)}`);
      head = h.body.object.sha;
    } catch (e) {
      return this.#rejectAt(base, 'ref_unread', `RiftSeal: the head of ${this.scope.ref} cannot be read (${e.message})`, e.message);
    }
    // hook-gate-1 (review-051, MIP-GIT-32): the event's ref is the protected branch itself; a deployment from another ref is rejected
    // also when its commit is the branch's head (a tag or another branch on the same commit is not the protected branch's run)
    if (payload.ref !== this.scope.ref) return this.#rejectAt(base, 'not_branch_ref', `RiftSeal: the deployment's ref ${payload.ref} is not ${this.scope.ref}`, `the event's ref is ${payload.ref}, not ${this.scope.ref}`);
    if (head !== sha) return this.#rejectAt(base, 'not_branch_head', `RiftSeal: the commit ${sha} is not the head of ${this.scope.ref} (${head})`, `the head of ${this.scope.ref} is ${head}`);
    // the commit and its tree, read through the check App (MIP-GIT-9 over the tree)
    let commit; let sha256;
    try {
      const c = await this.app.call('GET', `${repoPath}/git/commits/${sha}`);
      if (c.status !== 200 || !isOid(c.body?.tree?.sha)) throw new Error(`GET the commit: ${httpOf(c)}`);
      commit = c.body;
      sha256 = treeSha256(await fetchTree(this.app, { owner: this.scope.owner, repo: this.scope.repo }, commit.tree.sha));
    } catch (e) {
      return this.#rejectAt(base, 'commit_unread', `RiftSeal: the commit ${sha} cannot be read (${e.message})`, e.message);
    }
    const rec = this.#put({ ...base, state: 'pending', tree_oid: commit.tree.sha, tree_sha256: hex(sha256), parent_oid: commit.parents?.[0]?.sha ?? null, message: String(commit.message ?? '').split('\n')[0] });
    this.step?.('deploy.pending');
    this.log?.(`deploy: run ${runId} waits on ${environment} for ${sha} (${payload.ref}); pending until ${new Date(rec.deadline * 1000).toISOString()}`);
    await this.#hold(keyOf(runId, environment), () => this.#status(runId, environment, AWAITING_COMMENT));
    return { ok: null, state: 'PENDING' };
  }

  /** The approvers gave no Permit: state rejected with the fixed comment; nothing is consumed. */
  async decline(runId, environment, cause = 'declined') {
    const r = await this.#hold(keyOf(runId, environment), () => this.#decline(runId, environment, cause));
    return r ?? { ok: false, state: (this.record(runId, environment)?.state ?? 'unknown').toUpperCase(), busy: true };
  }

  async #decline(runId, environment, cause) {
    const rec = this.record(runId, environment);
    if (!rec || rec.state !== 'pending') return { ok: false, state: rec ? rec.state.toUpperCase() : 'UNKNOWN' };
    const comment = cause === 'window' ? windowComment(this.waitS) : DECLINED_COMMENT;
    this.#put({ ...rec, state: 'rejecting', reason: cause, post: { body: { environment_name: environment, state: 'rejected', comment }, attempts: 0 } });
    this.log?.(`deploy: run ${runId} (${environment}) rejected: ${comment}`);
    this.#alert('deploy_rejected', { run_id: runId, environment, cause, message: comment });
    return this.#send(runId, environment);
  }

  /**
   * fix-050 (MIP-GIT-35): a run GitHub no longer waits on (GET actions/runs/{run_id}: completed, or 404) takes no callback: the cause,
   * or null when it still waits or cannot be read.
   */
  async #runGone(rec) {
    try {
      const r = await this.app.call('GET', `/repos/${this.scope.owner}/${this.scope.repo}/actions/runs/${rec.run_id}`);
      if (r.status === 404) return 'run_missing';
      if (r.status === 200 && r.body?.status === 'completed') return 'run_completed';
    } catch { /* not known: sent again */ }
    return null;
  }

  /**
   * One send of the record's decided callback, with the bytes it holds; a failure is one alert, then retried by tick(). fix-050: the
   * record is read again after the POST, and a record another send has decided meanwhile is not written over; a run that is gone makes
   * the record rejected and terminal (one alert; a consumed Permit stays consumed and no receipt is written).
   */
  async #send(runId, environment) {
    const rec = this.record(runId, environment);
    if (!rec?.post || rec.post.sent_at || rec.post.terminal) return { ok: rec?.state === 'consumed' || rec?.state === 'dispatched', state: (rec?.state ?? 'unknown').toUpperCase(), jti: rec?.jti ?? null };
    if (this.#callbackLate(rec)) return this.#tooLate(rec);
    let why;
    try { why = await this.#post(rec, rec.post.body); } catch (e) { why = e.message; }
    const now = this.record(runId, environment);
    if (now.post?.sent_at || now.post?.terminal) return { ok: now.state === 'consumed' || now.state === 'dispatched', state: now.state.toUpperCase(), jti: now.jti ?? null };
    const attempts = (now.post.attempts ?? 0) + 1;
    const approved = now.post.body.state === 'approved';
    if (!why) {
      const done = this.#patch(runId, environment, { state: approved ? 'dispatched' : 'rejected', post: { ...now.post, attempts, sent_at: this.now(), status: 204 } });
      return { ok: approved, state: done.state.toUpperCase(), jti: done.jti ?? null };
    }
    const gone = await this.#runGone(now);
    if (gone) {
      const latest = this.record(runId, environment);
      this.#patch(runId, environment, { state: 'rejected', reason: gone, post: { ...latest.post, attempts, error: why, terminal: true } });
      // a rejected callback had its deploy_rejected alert when it was decided
      if (approved) this.#alert('deploy_rejected', { run_id: runId, environment, cause: gone, jti: latest.jti ?? null, message: `the callback was not taken (${why}) and the run ${gone === 'run_missing' ? 'is not there' : 'is completed'}${latest.jti ? `; the Permit ${latest.jti} stays consumed, no receipt` : ''}` });
      this.log?.(`deploy: run ${runId} (${environment}): the callback was not taken (${why}) and the run ${gone === 'run_missing' ? 'is not there' : 'is completed'}: rejected, nothing sent again`);
      return { ok: false, state: 'REJECTED', jti: latest.jti ?? null, terminal: true };
    }
    this.#patch(runId, environment, { post: { ...this.record(runId, environment).post, attempts, alerted: true, error: why } });
    if (!now.post.alerted) this.#alert('deploy_callback_failed', { run_id: runId, environment, jti: now.jti ?? null, cause: why });
    this.log?.(`deploy: the callback of run ${runId} (${environment}) was not taken (attempt ${attempts}): ${why}; retried with the same bytes`);
    return { ok: null, state: this.record(runId, environment).state.toUpperCase(), retry: true };
  }

  /** Whether an approved callback is past its last send. */
  #callbackLate(rec) { return rec.post.body.state === 'approved' && this.now() > permitPayload(rec).get(4) - CALLBACK_MARGIN_S; }

  /** The approved callback GitHub did not take in time: the callback rejected instead, one alert; the Permit stays consumed, no receipt. */
  async #tooLate(rec) {
    const { run_id: runId, environment, jti } = rec;
    this.#patch(runId, environment, { state: 'rejecting', reason: 'callback_window', post: { body: { environment_name: environment, state: 'rejected', comment: LATE_COMMENT }, attempts: 0, alerted: true } });
    const message = `the approved callback was not taken until ${CALLBACK_MARGIN_S} s before the end of the Permit ${jti} (${rec.post.error ?? 'no answer'}): rejected; the Permit stays consumed, no receipt`;
    this.#alert('deploy_rejected', { run_id: runId, environment, cause: 'callback_window', jti, message });
    this.log?.(`deploy: run ${runId} (${environment}): ${message}`);
    return this.#send(runId, environment);
  }

  /** The approved callback body of a Permit (the same bytes for every send). */
  static approvedBody(environment, jti) { return { environment_name: environment, state: 'approved', comment: clip(`RiftSeal: approved under Permit ${jti}`) }; }

  /**
   * The Permit for a pending deployment (from the executor surface, after the Permit request and the human decision): checked
   * against the record, the activation evidence signed with the executor key (a fresh nonce), the consumption, the callback approved,
   * the receipt. @param o { runId, environment, permitBytes, packagePayload }
   */
  async offer(o) {
    const r = await this.#hold(keyOf(o.runId, o.environment), () => this.#offer(o));
    return r ?? { ok: false, refused: `the deployment of run ${o.runId} on ${o.environment} is being handled by another request` };
  }

  async #offer({ runId, environment, permitBytes, packagePayload }) {
    const rec = this.record(runId, environment);
    if (!rec) return { ok: false, refused: `no pending deployment of run ${runId} on ${environment}` };
    if (rec.state !== 'pending') return { ok: false, refused: `the deployment of run ${runId} on ${environment} is ${rec.state}${rec.jti ? ` (jti ${rec.jti})` : ''}: one run and environment have one Permit` };
    // fix-050 (MIP-GIT-34): past the gate's window nothing is consumed, also before the tick that rejects it
    if (this.now() >= rec.deadline) {
      await this.#decline(runId, environment, 'window');
      return { ok: false, refused: `the gate's window for run ${runId} on ${environment} ended at ${new Date(rec.deadline * 1000).toISOString()}: rejected, nothing consumed (MIP-GIT-34)` };
    }
    let permit;
    try { permit = decode(coseVerify(permitBytes, this.issuerPublicKey).payload); } catch { return { ok: false, refused: 'the permit is not a Permit signed by this issuer' }; }
    const ts = permit.get('target_scope');
    if (!isDeployTarget(ts) || ts.get('environment') !== environment || ts.get('repository_id') !== rec.repository_id) return { ok: false, refused: `the Permit's target_scope is not the deployment's (repository_id ${rec.repository_id}, environment ${environment})` };
    const binding = (packagePayload?.get?.('bindings') ?? [])[permit.get('binding_index')];
    if (!(binding instanceof Map) || Buffer.compare(Buffer.from(binding.get('action_digest') ?? []), Buffer.from(pendingActionDigest(rec))) !== 0) return { ok: false, refused: 'the Permit\'s binding is not this deployment (its action_digest over repository_id, environment, sha and tree_sha256)' };
    if (binding.get('atomicity_domain') !== deployDomain(this.scope, runId, environment)) return { ok: false, refused: `the Permit's binding names another run (atomicity_domain ${binding.get('atomicity_domain')}, not ${deployDomain(this.scope, runId, environment)})` };
    if (this.now() > permit.get(4)) return { ok: false, refused: 'the Permit expired' };
    if (this.now() > permit.get(4) - CALLBACK_MARGIN_S) return { ok: false, refused: `the Permit ends in less than ${CALLBACK_MARGIN_S} s: it is not consumed, a new one is needed` };
    const jti = hex(permit.get(7));
    const packageDigest = permit.get('package_digest');
    const tsh = digest('target-scope', encode(new Map([...ts].filter(([k]) => k !== 'repository_full_name'))));
    // the consumer's own target of this deployment: the work repository, the check App's installation and the event's environment
    const own = new Map([['repository_id', rec.repository_id], ['installation_id', this.installationId], ['environment', environment]]);
    const evidence = activationEvidence({ jti: permit.get(7), aud: permit.get(3), iat: this.now(), packageDigest, consumptionPointId: DEPLOY_POINT_ID, targetScopeHash: tsh, nonce: new Uint8Array(randomBytes(32)) }, this.executorKey);
    // fix-050: the consuming record and its callback in one durable write (a restart finds both: the tick goes on by the store's record)
    this.#put({ ...rec, state: 'consuming', jti, permit: hex(permitBytes), post: { body: DeployGate.approvedBody(environment, jti), attempts: 0 } });
    if (this.pendings.owes(keyOf(runId, environment))) {
      const why = this.pendings.failure?.message;
      this.#put(rec);
      return { ok: false, refused: `the gate cannot write its record (${why}): the Permit is not consumed; the deployment stays pending` };
    }
    const r = await this.cp.consume({
      permitBytes, permit, evidence, targetScopeHash: tsh, ownTargetScope: own, check: 'consume', runId: `deploy-${runId}-${environment}`, git: null, targetKind: 'deploy',
      effect: async () => {
        const sent = await this.#send(runId, environment);
        return sent.ok ? { outcome: 'REQUEST_DISPATCHED' } : { deferred: true };
      },
    });
    if (!r.activated) {
      this.#patch(runId, environment, { state: 'pending', jti: null, permit: null, post: null });
      return { ok: false, refused: `the activation was refused (${r.reason ?? r.state ?? 'activation_denied'})` };
    }
    const after = this.record(runId, environment);
    if (after.post?.terminal) return { ok: false, state: 'REJECTED', jti, refused: `the run ${runId} is gone (${after.reason}): the callback is not taken; the Permit ${jti} stays consumed, no receipt` };
    if (r.state === 'ATTEMPTED') return { ok: null, state: 'ATTEMPTED', jti, retry: true };
    if (r.state !== 'COMMITTED') return { ok: false, state: r.state, jti };
    return this.#receipt(after);
  }

  /** The receipt of a dispatched deployment, its publications and the status report with the bundle's URL. */
  async #receipt(rec) {
    const permit = { bytes: new Uint8Array(Buffer.from(rec.permit, 'hex')), payload: permitPayload(rec) };
    const deploy = { format: 'riftseal-deploy/1', run_id: rec.run_id, environment: rec.environment, sha: rec.sha, ref: rec.ref, event: rec.event,
      deployment_id: rec.deployment_id, deployment_callback_path: rec.callback_path, callback_status: rec.post?.status ?? null, pull_requests: rec.pull_requests };
    let receipt;
    try {
      receipt = await this.writeReceipt({ permit, outcome: 'REQUEST_DISPATCHED', newTipOid: null, enforcement: 'observe', prCount: null,
        inventory: this.inventory?.() ?? 'unknown', writers: this.writers?.()?.count ?? null, evidence: this.evidenceOf(rec), deploy });
    } catch (e) {
      const alerted = this.record(rec.run_id, rec.environment).receipt_alerted === true;
      this.#patch(rec.run_id, rec.environment, { state: 'receipt_pending', receipt_error: e.message, receipt_alerted: true });
      if (!alerted) this.#alert('deploy_receipt_failed', { run_id: rec.run_id, environment: rec.environment, jti: rec.jti, message: `the receipt was not written: ${e.message}` });
      this.log?.(`deploy: the receipt of run ${rec.run_id} (${rec.environment}, jti ${rec.jti}) was not written: ${e.message}; retried`);
      return { ok: true, state: 'COMMITTED', jti: rec.jti, receipt: null };
    }
    if (receipt.verifier?.exitCode !== 0) return this.#receiptInvalid(rec, receipt);
    const done = this.#patch(rec.run_id, rec.environment, { state: 'consumed', receipt_path: receipt.path });
    const refs = await this.#publish(done, receipt);
    if (refs.bundle) await this.#status(rec.run_id, rec.environment, `RiftSeal: receipt bundle ${refs.bundle}`);
    return { ok: true, state: 'COMMITTED', jti: rec.jti, receipt, refs };
  }

  /** As the merge queue's observer: a receipt its own verifier does not accept is not published and not written again; it stays for inspection. */
  #receiptInvalid(rec, receipt) {
    const v = receipt.verifier ?? {};
    const why = [`verifier exit ${v.exitCode ?? 'unknown'}`, v.output?.receipt_verdict, v.reason ? `${v.reason.code}: ${v.reason.message}` : null].filter(Boolean).join(', ');
    this.#patch(rec.run_id, rec.environment, { state: 'receipt_invalid', receipt_path: receipt.path, receipt_error: why });
    this.step?.('deploy.receipt_invalid');
    this.#alert('deploy_receipt_invalid', { run_id: rec.run_id, environment: rec.environment, jti: rec.jti, path: receipt.path, message: why });
    this.log?.(`deploy: the receipt of run ${rec.run_id} (${rec.environment}, jti ${rec.jti}) is not published: ${why}; it stays in the receipt directory for inspection`);
    return { ok: true, state: 'COMMITTED', jti: rec.jti, receipt, receiptInvalid: true, refs: {} };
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

  /**
   * The gate's own window and the retries: an expired pending record is rejected, a failed callback sent again, a receipt retried.
   * fix-050: one tick at a time (a tick while one runs waits for it), each record held while the tick works on it (a record an offer or
   * a decline holds is left to it); a consuming record goes on by the store's record of its jti: none (the restart came before the
   * ATTEMPTED record) is pending again, ATTEMPTED sends the approved callback, then commits once and writes the receipt.
   */
  async tick() {
    if (this.ticking) return this.ticking;
    this.ticking = (async () => {
      const out = [];
      this.pendings.write();
      for (const key of Object.keys(this.records)) {
        try {
          const r = await this.#hold(key, () => this.#tickOne(key));
          if (r) out.push(r);
        } catch (e) { this.log?.(`deploy: ${key}: ${e.message}`); }
      }
      return out;
    })();
    try { return await this.ticking; } finally { this.ticking = null; }
  }

  async #tickOne(key) {
    const rec = this.records[key];
    if (!rec) return null;
    const { run_id: runId, environment } = rec;
    let out = null;
    if (rec.state === 'pending' && this.now() >= rec.deadline) out = await this.#decline(runId, environment, 'window');
    else if (rec.state === 'rejecting' && rec.post && !rec.post.sent_at && !rec.post.terminal) out = await this.#send(runId, environment);
    else if (rec.state === 'consuming') out = await this.#resume(rec);
    else if (rec.state === 'dispatched' || rec.state === 'receipt_pending') out = await this.#dispatched(rec);
    if ((this.record(runId, environment)?.status_queue ?? []).length) await this.#flushStatus(runId, environment);
    return out;
  }

  /**
   * hook-gate-1 (review-051, MIP-GIT-35): a dispatched record (the callback taken) goes on by the store's record of its jti: ATTEMPTED (a
   * restart between the callback's 204 and the commit) is committed first, then the receipt; COMMITTED writes the receipt; any other
   * record is left for the operator and no receipt is written.
   */
  async #dispatched(rec) {
    const jti = rec.jti ? new Uint8Array(Buffer.from(rec.jti, 'hex')) : null;
    const state = jti ? this.cp.store.recordOf(jti)?.get?.('state') ?? null : null;
    if (state === 'ATTEMPTED') this.cp.store.commit(jti, { outcome: 'REQUEST_DISPATCHED' }, this.cp.lease());
    else if (state === 'COMMITTED') this.cp.store.check(this.cp.lease()); // one whose write failed is in the store's memory alone: written again
    else {
      this.log?.(`deploy: run ${rec.run_id} (${rec.environment}): the store's record of jti ${rec.jti} is ${state ?? 'missing'}; no receipt, left for the operator`);
      return null;
    }
    return this.#receipt(this.record(rec.run_id, rec.environment));
  }

  /** fix-050: a consuming record after a restart, a failed callback or a failed write, by the store's record of its jti. */
  async #resume(rec) {
    const { run_id: runId, environment } = rec;
    const stored = rec.jti ? this.cp.store.recordOf(new Uint8Array(Buffer.from(rec.jti, 'hex'))) : null;
    const state = stored?.get?.('state') ?? null;
    if (!state) {
      this.#patch(runId, environment, { state: 'pending', jti: null, permit: null, post: null });
      this.log?.(`deploy: run ${runId} (${environment}): the consumption of jti ${rec.jti} has no ATTEMPTED record (it stopped before it): pending again, a new Permit is needed`);
      return { ok: null, state: 'PENDING' };
    }
    // a store write that failed left its record in the store's memory: written again first, and until then no callback goes out for it
    if (state === 'ATTEMPTED' || state === 'COMMITTED') this.cp.store.check(this.cp.lease());
    if (state === 'COMMITTED') return this.#receipt(this.#patch(runId, environment, { state: 'dispatched' }));
    if (state !== 'ATTEMPTED') { this.log?.(`deploy: run ${runId} (${environment}): the store's record of jti ${rec.jti} is ${state}; left for the operator`); return null; }
    // a record of 0.5.0 has no post yet: the approved body of its Permit
    if (!rec.post) this.#patch(runId, environment, { post: { body: DeployGate.approvedBody(environment, rec.jti), attempts: 0 } });
    const sent = await this.#send(runId, environment);
    if (!sent.ok || this.record(runId, environment).state !== 'dispatched') return sent;
    this.cp.store.commit(new Uint8Array(Buffer.from(rec.jti, 'hex')), { outcome: 'REQUEST_DISPATCHED' }, this.cp.lease());
    return this.#receipt(this.record(runId, environment));
  }

  start(intervalS = 15) { this.timer = setInterval(() => { this.tick().catch((e) => this.log?.(`deploy: ${e.message}`)); }, intervalS * 1000); this.timer.unref?.(); }

  /** The ticks end; what is owed is tried once more. */
  stop() { if (this.timer) clearInterval(this.timer); this.timer = null; this.pendings.write(); }
}
