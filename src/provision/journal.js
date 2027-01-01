// The provisioning journal (`provision-journal.json` in the runtime directory): the state of each `riftseal provision` step, so that
// a rerun adopts what is done and restarts what is not. A step is `started` before it writes anything and `done` only after every
// file it produces is in place; a rerun skips a done step ("adopt existing") and runs a started one again from its beginning (every
// step overwrites its own outputs, so a half-written step leaves nothing that the rerun keeps; audit-6 (M12): except the owner key
// and the authenticator state, which a rerun does not overwrite either). The journal itself is written
// atomically (a temporary file in the same directory, then rename; audit-6: fsynced) with mode 0600; it holds no secret, only paths, identifiers,
// fingerprints and the non-secret answers of the operator.
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { writeDurable } from '../durable-file.js';
import { join } from 'node:path';

export const JOURNAL_FILE = 'provision-journal.json';
export const JOURNAL_FORMAT = 'riftseal-provision-journal/1';
/** The steps in their order; `agents` is the list of approved agents, not a step state. */
// approver-3: the approver step before env; hygiene-1: the writers step (the owner-signed writer baseline, U-188) before sign, so
// that sign requires it and "all steps done" includes it; a journal of an earlier version without it has the step pending (fail
// closed: run measures it, sign alone refuses until it is done)
export const STEPS = Object.freeze(['keys', 'apps', 'writers', 'sign', 'store', 'approver', 'env']);

export class ProvisionError extends Error {
  /** provision-nts-1: `code` null is a refusal named by its message alone (no code of the closed lists fits it). */
  constructor(code, message) { super(code === null ? message : `${code}: ${message}`); this.name = 'ProvisionError'; this.code = code; }
}

/**
 * Writes `data` to `path` atomically: a temporary file next to it (same directory, so the rename is atomic), then rename.
 * audit-6 (M6, U-216): durably, through src/durable-file.js (the temporary file fsynced before the rename, the directory after it).
 */
export function writeAtomic(path, data, mode = 0o600, { beforeRename = () => {} } = {}) {
  writeDurable(path, data, { mode, beforeRename });
}

export class Journal {
  /** @param runtimeDir the absolute runtime directory (created with mode 0700 if missing) */
  constructor(runtimeDir) {
    this.dir = runtimeDir;
    this.path = join(runtimeDir, JOURNAL_FILE);
    mkdirSync(runtimeDir, { recursive: true, mode: 0o700 });
    this.data = existsSync(this.path) ? Journal.#parse(readFileSync(this.path, 'utf8'), this.path) : { format: JOURNAL_FORMAT, steps: {}, agents: [], answers: {} };
  }

  static #parse(text, path) {
    let d;
    try { d = JSON.parse(text); } catch { throw new ProvisionError('E_JOURNAL', `${path} is not JSON`); }
    if (d?.format !== JOURNAL_FORMAT || typeof d.steps !== 'object' || !Array.isArray(d.agents) || typeof d.answers !== 'object') throw new ProvisionError('E_JOURNAL', `${path} is not a ${JOURNAL_FORMAT} journal`);
    if (d.invitations !== undefined && !Array.isArray(d.invitations)) throw new ProvisionError('E_JOURNAL', `${path}: invitations is not a list`);
    return d;
  }

  #save() { writeAtomic(this.path, `${JSON.stringify(this.data, null, 2)}\n`); }

  state(step) { return this.data.steps[step]?.state ?? 'pending'; }
  result(step) { return this.data.steps[step]?.result ?? null; }
  done(step) { return this.state(step) === 'done'; }

  /** gate-provision-1 (U-245): whether the signed mandate is the one for gates without GitHub (src/provision/gate-sign.js). */
  signedForGates() { return this.done('sign') && this.result('sign')?.gates === true; }

  begin(step, at) {
    this.data = { ...this.data, steps: { ...this.data.steps, [step]: { state: 'started', at } } };
    this.#save();
  }

  finish(step, at, result) {
    this.data = { ...this.data, steps: { ...this.data.steps, [step]: { state: 'done', at, result } } };
    this.#save();
  }

  /** A non-secret answer of the operator, kept so that a rerun does not ask again. */
  answer(key) { return this.data.answers[key]; }
  remember(answers) {
    this.data = { ...this.data, answers: { ...this.data.answers, ...answers } };
    this.#save();
  }

  /** hygiene-1 (MIP-DIV-21): the recorded removal of the owner signing key from this machine { path, fingerprint, removed_at }, or null. */
  ownerKeyRemoved() { return this.data.owner_key_removed ?? null; }
  recordOwnerKeyRemoved(entry) {
    this.data = { ...this.data, owner_key_removed: entry };
    this.#save();
  }

  /**
   * render-hardening-1 (audit M11): the open sign { mandate_version, previous_step, targets } (src/provision/sign-staged.js), or null.
   * It is written before the sign writes anything and closed in the save that records the sign step done.
   */
  signInProgress() { return this.data.sign_in_progress ?? null; }
  openSign(open) {
    this.data = { ...this.data, sign_in_progress: open };
    this.#save();
  }
  finishSign(at, result) {
    const { sign_in_progress: _open, ...rest } = this.data;
    this.data = { ...rest, steps: { ...rest.steps, sign: { state: 'done', at, result } } };
    this.#save();
  }
  /** The rollback: the sign step's record goes back to the one before the open sign (none: the step is pending). */
  dropSign() {
    const { sign_in_progress: open, ...rest } = this.data;
    const { sign: _sign, ...steps } = rest.steps;
    this.data = { ...rest, steps: open?.previous_step ? { ...steps, sign: open.previous_step } : steps };
    this.#save();
  }

  /** schema-4 (1.2at U-200): the owner key changes of `owner-key rotate`, in generation order. */
  ownerKeyRotations() { return this.data.owner_key_rotations ?? []; }

  /**
   * hygiene-1 (2): the open owner key rotate { generation, reason, owner_key_path, staged_key_path, owner_fingerprint, targets:
   * [{ file, staged, old_digest, new_digest }], entry }, or null. It is written before the rotate writes anything and closed in the
   * same save that records the key change, so that a rotate stopped in between is completed or rolled back by the next one.
   */
  ownerKeyRotationInProgress() { return this.data.owner_key_rotation_in_progress ?? null; }
  openOwnerKeyRotation(open) {
    this.data = { ...this.data, owner_key_rotation_in_progress: open };
    this.#save();
  }
  closeOwnerKeyRotation(entry) {
    const { owner_key_rotation_in_progress: _open, ...rest } = this.data;
    this.data = { ...rest, owner_key_rotations: [...this.ownerKeyRotations(), entry] };
    this.#save();
  }
  dropOwnerKeyRotation() {
    const { owner_key_rotation_in_progress: _open, ...rest } = this.data;
    this.data = rest;
    this.#save();
  }

  /** The current owner signing key { path, fingerprint }: the last key change's, else the keys step's (null before it). */
  currentOwnerKey() {
    const last = this.ownerKeyRotations().at(-1);
    if (last) return { path: last.owner_key_path, fingerprint: last.owner_fingerprint };
    const keys = this.result('keys');
    return keys?.owner_key_path ? { path: keys.owner_key_path, fingerprint: keys.owner_fingerprint } : null;
  }

  /** installer-1: the rulesets step's record { work, chain: { id, name, digest, by }, at }, or null. */
  rulesets() { return this.data.rulesets ?? null; }
  recordRulesets(entry) {
    this.data = { ...this.data, rulesets: entry };
    this.#save();
  }

  /** installer-1: the tunnel step's record { config, hostname, service, measured_at }, or null. */
  tunnel() { return this.data.tunnel ?? null; }
  recordTunnel(entry) {
    this.data = { ...this.data, tunnel: entry };
    this.#save();
  }

  /** installer-2: the issuer endpoint's recorded decision { listen, san, adopted?, at }, or null (a journal of an earlier version). */
  issuer() { return this.data.issuer ?? null; }
  recordIssuer(entry) {
    this.data = { ...this.data, issuer: entry };
    this.#save();
  }

  /**
   * installer-2b: the changed decision, one save. The issuer record and the RIFTSEAL_ISSUER_LISTEN answer are written together.
   * `beforeSave` runs after both are staged and before the write; a throw leaves the previous file and the previous journal in
   * memory (installer-2c: the staged data is taken over only with the save, so a later save in this process cannot write it).
   */
  recordIssuerDecision(entry, beforeSave = () => {}) {
    const next = { ...this.data, issuer: entry, answers: { ...this.data.answers, RIFTSEAL_ISSUER_LISTEN: entry.listen } };
    beforeSave();
    this.data = next;
    this.#save();
  }

  agents() { return this.data.agents; }
  addAgent(entry) {
    this.data = { ...this.data, agents: [...this.data.agents.filter((a) => a.spiffe_id !== entry.spiffe_id), entry] };
    this.#save();
  }

  /**
   * audit-3 (H10): the agent invitations (src/provision/agent.js): { id, spiffe_id, fingerprint, expires_at, failures, state (open,
   * used, refused, expired) }. No secret: the invitation's private key is a 0600 file next to the deployment CA key.
   */
  invitations() { return this.data.invitations ?? []; }
  putInvitation(entry) {
    this.data = { ...this.data, invitations: [...this.invitations().filter((x) => x.id !== entry.id), entry] };
    this.#save();
  }

  /** The step order: every earlier step is done (a mandate signed for gates is not the hosted sign). @throws ProvisionError E_STEP_ORDER */
  requireBefore(step) {
    const missing = STEPS.slice(0, STEPS.indexOf(step)).filter((s) => !this.done(s) || (s === 'sign' && this.signedForGates()));
    if (missing.length) throw new ProvisionError('E_STEP_ORDER', `${step} needs ${missing.join(', ')} done first (riftseal-provision status)`);
  }
}
