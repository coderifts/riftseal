// hook-gate-1 (MIP 1.2bb, MIP-HOOK-1…MIP-HOOK-9, U-225, U-226): the Claude Code hook gate, a consumption point on the developer's
// machine. The PreToolUse hook of a tool call (src/hook/ipc.js, bin/riftseal-hook.js) reaches this service with its stdin:
//   PreToolUse → a pending record (hook-pending.json next to the store, writeDurable) → the package sealed over the hook binding and
//   the request at the approver service (it renders the binding itself, hook/1) → the approvals → the Permit from the in-process
//   issuer (a human decision: a hook target takes no automatic Permit) → the consumption at cp-hook-1 (ATTEMPTED) → exit 0 without a
//   decision (the gate does not take Claude Code's own question away: it never answers permissionDecision allow).
//   No Permit, a refusal, or the end of the window: exit 2 with permissionDecision deny and the reason; nothing is consumed, no receipt.
//   PostToolUse or PostToolUseFailure of the same tool_use_id → COMMITTED with the observed outcome → the receipt, its bundle and the
//   unsigned hook.json under receipts/. No Post within the window after the consumption: RECONCILING and one hook_unobserved alert.
// fix-060 (MIP 1.2bc, review-060): a record follows the store's record of its jti after a stop. A consuming record (the store write
//   of the consumption is durable before the record's next write) is attempted with the store's ATTEMPTED record and refused, with one
//   hook_rejected alert and nothing consumed, without one; a Post's observed outcome is durable before the store's COMMITTED, so an
//   attempted record whose store record is COMMITTED is committed and its receipt written (not unobserved); a committed record whose
//   receipt is not marked is written again, and the receipt chain reads the receipt directory (src/hook/receipt.js). A record is
//   receipted only with the verifier's exit 0; else it stays receipt_pending with one hook_receipt_failed alert. A pending record past
//   its window at the tick gets the hook_rejected alert of a refusal. A pending file that cannot be read stops the service
//   (E_STORE_FILE): the store's ATTEMPTED records would not go on. The tick leaves alone the records a call is working on.
// fix-081 (review-081, MIP 1.2bg): the gate goes by its records' intent (src/owed-records.js): a write that fails is owed to the tick,
//   which writes first. The consumption, and the store's COMMITTED of an observed Post, wait for the record on the disk; an alert waits
//   for the write that marks it. The Permit's TTL is the window and 60 s (U-240), so a Post within the window has a valid receipt.
// The hook runs with the developer's rights from the developer's settings file; the developer can turn it off (disableAllHooks, the
// entry removed), and the gate does not measure that (MIP-HOOK-6): the receipt is `enforcement: observe`, `proves: decision`.
import { existsSync, readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { decode, encode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { hookBinding, sealPackage } from '../executor/package.js';
import { activationEvidence } from '../executor/receipt.js';
import { permitRequest } from '../executor/stub.js';
import { targetScopeHash } from '../issuer/activation.js';
import { GATE_WINDOW_MAX_S } from '../issuer/constants.js';
import { Rejection } from '../issuer/rejection.js';
import { OwedRecords } from '../owed-records.js';
import { descriptorOf, newestBuiltin, translatorDigest } from '../xlt/registry.js';
import { pinnedRegistry } from '../xlt/pinned.js';
import { canonicalPath, hookCall, hookTargetScope, HookInputError, readHookInput } from './input.js';
import { hookRecord, keyClassOf, responseDigest, writeHookReceipt } from './receipt.js';

export const HOOK_PENDING_FILE = 'hook-pending.json';
export const HOOK_POINT_ID = 'cp-hook-1';
/** MIP-HOOK-5: the service's window for a decision, RIFTSEAL_HOOK_WAIT_S, default 300 s, 1 to 3540 (the Permit TTL's ceiling less 60 s). */
export const HOOK_WAIT_VAR = 'RIFTSEAL_HOOK_WAIT_S';
export const HOOK_WAIT_DEFAULT_S = 300;
export const HOOK_WAIT_MAX_S = GATE_WINDOW_MAX_S;
/** MIP-HOOK-5: the settings entry's timeout is at least the window and this margin. */
export const HOOK_TIMEOUT_MARGIN_S = 30;
const HOOK = newestBuiltin('hook');
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

/** The window from its environment value (seconds); absent: the default. @throws RangeError */
export function hookWaitOf(value) {
  if (value === undefined || value === '') return HOOK_WAIT_DEFAULT_S;
  const n = /^[1-9][0-9]*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isSafeInteger(n) || n > HOOK_WAIT_MAX_S) throw new RangeError(`${HOOK_WAIT_VAR} must be a whole number of seconds from 1 to ${HOOK_WAIT_MAX_S}`);
  return n;
}

/**
 * MIP-HOOK-5: the one form of the PreToolUse settings entry the gate is installed with: type command, onFailure "block" (without it a
 * hook that times out does not block the call outside Code Mode), timeout at least the window + 30 s. @returns null or the reason
 */
export function hookSettingsIssue(entry, waitS = HOOK_WAIT_DEFAULT_S) {
  if (!entry || typeof entry !== 'object') return 'the entry is not an object';
  if (entry.type !== 'command') return `type is ${JSON.stringify(entry.type)}, not "command"`;
  if (typeof entry.command !== 'string' || entry.command === '') return 'command is not a non-empty string';
  if (entry.onFailure !== 'block') return `onFailure is ${JSON.stringify(entry.onFailure)}, not "block": a hook that times out or fails would not block the call`;
  if (!Number.isSafeInteger(entry.timeout) || entry.timeout < waitS + HOOK_TIMEOUT_MARGIN_S) return `timeout is ${JSON.stringify(entry.timeout)}, not at least the window ${waitS} s + ${HOOK_TIMEOUT_MARGIN_S} s`;
  if (entry.async === true || entry.asyncRewake === true) return 'an async hook cannot block the call';
  return null;
}

/** The PreToolUse answer that blocks the call: exit 2, permissionDecision deny with the reason (stderr carries the same reason). */
export function denial(reason) {
  const text = `riftseal: ${reason}`;
  const out = { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: text } };
  return { exit: 2, stdout: `${JSON.stringify(out)}\n`, stderr: `${text}\n` };
}

/** The PreToolUse answer that lets Claude Code's own permission flow go on: exit 0 and no decision. */
const PASS = Object.freeze({ exit: 0, stdout: '', stderr: '' });

/** The blast radius of one tool call (the consumer's count, MIP-XLT-11): a file for Edit and Write, nothing counted otherwise. */
/** fix-060 (review-060 Note 5): the pending file cannot be read; the service does not start. */
export class HookStateError extends Error {
  constructor(message) { super(message); this.name = 'HookStateError'; this.code = 'E_STORE_FILE'; }
}

const blastOf = (toolName) => (['Edit', 'Write'].includes(toolName) ? { files: 1, hunks: 1, tables: 0, hosts: 0 } : { files: 0, hunks: 0, tables: 0, hosts: 0 });

export class HookService {
  /**
   * @param o { iss (the in-process issuer), cp (the ConsumptionPoint cp-hook-1), executorKey, executorKid, workloadId, workspace (the
   *   canonical CLAUDE_PROJECT_DIR the service serves), file (hook-pending.json), receiptDir, waitS, now, sleep (ms), pollS, approver
   *   ({ submit, take }: the approver service's agent API, src/approver/client.js), sameMachine (MIP-HOOK-7, the operator's statement),
   *   owner, issuerKey, policyBytes, mandateBytes, mandateHistory, inventory, log, alert (kind, detail) }
   */
  constructor(o) {
    Object.assign(this, o);
    this.waitS ??= HOOK_WAIT_DEFAULT_S;
    this.pollS ??= 1;
    this.sleep ??= (ms) => new Promise((r) => setTimeout(r, ms));
    this.workspace = canonicalPath(o.workspace, 'the workspace');
    this.pending = new OwedRecords({ file: o.file, records: this.#load(), log: (t) => this.log?.(`hook: ${t}`) });
    this.alerts = [];
    // fix-060: the records a call (a PreToolUse) or a tick's step is working on; the tick leaves them alone until it ends
    this.held = new Set();
    this.unwritten = new Set(); // fix-082: the domains whose store RECONCILING may be in the store's memory alone
    // MIP-HOOK-9 (U-226): the issuer's material source is this service's pending record, written from the PreToolUse stdin
    this.iss.config = { ...this.iss.config, xlt: this.materialSource() };
  }

  /** The issuer's material source (MIP-XLT-10): the record whose sealed package this is; the registry the owner pinned. */
  materialSource() {
    const registry = pinnedRegistry({ policy: this.iss.policy.payload, mandate: this.iss.mandate.payload });
    const find = (packageDigest) => Object.values(this.records).find((r) => r.package_digest === hex(packageDigest) && r.state === 'pending') ?? null;
    return {
      registry, schemas: {},
      material: (packageDigest, bindingIndex) => (bindingIndex === 0 ? find(packageDigest)?.material ?? null : null),
      missing: (packageDigest) => (find(packageDigest) ? null : 'no pending tool call of this gate is the package (the material comes from the PreToolUse stdin, MIP-HOOK-9)'),
    };
  }

  /** fix-060 (review-060 Note 5): an unreadable pending file stops the service by name instead of starting empty. */
  #load() {
    if (!this.file || !existsSync(this.file)) return {};
    let v;
    try { v = JSON.parse(readFileSync(this.file, 'utf8')); } catch (e) { v = new Error(e.message); }
    if (v instanceof Error || !v || typeof v !== 'object' || Array.isArray(v)) {
      throw new HookStateError(`E_STORE_FILE: ${this.file} cannot be read as the gate's pending records (${v instanceof Error ? v.message : 'not a JSON object'}): the consumed tool calls of the store would not go on; the service does not start`);
    }
    return v;
  }

  get records() { return this.pending.records; }

  #put(rec) { return this.pending.put(rec); }

  #patch(domain, fields) { return this.pending.patch(domain, fields); }

  /** One alert of a record, once the write that marks it is durable. */
  #alert(domain, kind, detail) {
    this.pending.whenWritten(domain, () => {
      this.alerts = [...this.alerts, { kind, detail, at: this.now() }];
      this.alert?.(kind, detail);
    });
  }

  record(sessionId, toolUseId) { return Object.values(this.records).find((r) => r.session_id === sessionId && r.tool_use_id === toolUseId) ?? null; }

  /** The one entry point of the socket: { event, stdin, projectDir } → { exit, stdout, stderr }. */
  async handle({ event, stdin, projectDir }) {
    let input;
    try { input = readHookInput(stdin, { event }); } catch (e) {
      if (!(e instanceof HookInputError)) throw e;
      this.log?.(`hook: ${event}: ${e.message}`);
      return event === 'PreToolUse' ? denial(e.message) : { exit: 1, stdout: '', stderr: `riftseal: ${e.message}\n` };
    }
    return event === 'PreToolUse' ? this.pre(input, projectDir) : this.post(input);
  }

  /** MIP-HOOK-4, PreToolUse. */
  async pre(input, projectDir) {
    let workspace;
    try { workspace = canonicalPath(projectDir, 'CLAUDE_PROJECT_DIR'); } catch (e) { return denial(e.message); }
    if (workspace !== this.workspace) return denial(`E_INPUT: CLAUDE_PROJECT_DIR ${workspace} is not the workspace this gate serves (${this.workspace})`);
    const call = hookCall(input);
    if (this.records[call.domain]) {
      // one tool_use_id, one decision: a second PreToolUse of it is refused and consumes nothing
      return denial(`the tool_use_id ${input.toolUseId} of this session was seen before (${this.records[call.domain].state}): one tool call has one decision`);
    }
    this.held.add(call.domain);
    try { return await this.#pre(input, call, workspace); } finally { this.held.delete(call.domain); }
  }

  async #pre(input, call, workspace) {
    const now = this.now();
    const rec = this.#put({
      domain: call.domain, session_id: input.sessionId, tool_use_id: input.toolUseId, tool_name: input.toolName, cwd: input.cwd,
      permission_mode: input.permissionMode, created_at: now, deadline: now + this.waitS, state: 'pending', action_digest: hex(call.actionDigest),
      material: call.material, translator_digest: hex(translatorDigest(HOOK)),
    });
    const sealed = sealPackage({
      bindings: [hookBinding({ toolName: input.toolName, toolInput: input.toolInput, cwd: input.cwd, sessionId: input.sessionId, toolUseId: input.toolUseId })],
      policyDigest: this.iss.policy.digest, mandateDigest: this.iss.mandate.digest, workloadId: this.workloadId, executorId: HOOK_POINT_ID,
      expiresAt: now + this.iss.config.packageDeadline, commitments: [{ path: ['hook', 'tool_use_id'], value: input.toolUseId }],
      translators: [descriptorOf(HOOK)], blastRadius: blastOf(input.toolName),
    });
    this.#patch(call.domain, { package_hex: hex(encode(sealed.pkg)), package_digest: hex(sealed.digest) });
    const permit = await this.#permit(rec, sealed, workspace);
    if (permit.refused) return this.#refuse(call.domain, permit.cause, permit.refused);
    // MIP-HOOK-5: a Permit after the window is not consumed (also when it came before the tick that ends the record)
    if (this.now() >= this.records[call.domain].deadline) return this.#refuse(call.domain, 'window', `a Permit came after the window of ${this.waitS} s: it is not consumed`);
    return this.#consume(call.domain, permit, workspace);
  }

  /** The approvals and the Permit within the window. @returns { bytes, payload } or { refused, cause } */
  async #permit(rec, sealed, workspace) {
    let put;
    try { put = await this.approver.submit({ package_hex: hex(encode(sealed.pkg)), binding_index: 0, material: rec.material }); } catch (e) {
      return { refused: `the approver service does not answer (${e.message})`, cause: 'approver' };
    }
    if (put?.status !== 201 || typeof put.json?.id !== 'string') return { refused: `the approval request was not taken (HTTP ${put?.status}${put?.json?.error ? `: ${put.json.error}` : ''})`, cause: 'approver' };
    this.log?.(`hook: ${rec.tool_name} ${rec.tool_use_id}: approval request ${put.json.id}, until ${rec.deadline}`);
    let records = null;
    while (!records) {
      if (this.now() >= rec.deadline) return { refused: `no decision within ${this.waitS} s`, cause: 'window' };
      let r;
      try { r = await this.approver.take(put.json.id); } catch (e) { r = { status: null, json: { error: e.message } }; }
      if (r?.status === 200 && r.json?.state === 'ready') records = r.json.records_hex.map((h) => decode(raw(h)));
      else if (r?.status !== 200) return { refused: `the approval records cannot be taken (HTTP ${r?.status}${r?.json?.error ? `: ${r.json.error}` : ''})`, cause: 'approver' };
      else await this.sleep(this.pollS * 1000);
    }
    const content = records[0]?.get?.('content');
    const display = Array.isArray(content) ? content[2] : null;
    this.#patch(rec.domain, { display_digest: display instanceof Uint8Array ? hex(display) : null });
    const req = permitRequest({
      pkg: sealed.pkg, aud: this.iss.config.aud, executorKid: this.executorKid, targetScope: hookTargetScope({ workspace, toolName: rec.tool_name }),
      approvals: records, displayDigest: display, taskId: `hook-${rec.session_id}-${rec.tool_use_id}`,
    });
    for (;;) {
      if (this.now() >= rec.deadline) return { refused: `no Permit within ${this.waitS} s`, cause: 'window' };
      try {
        const bytes = this.iss.requestPermit(req, { workloadId: this.workloadId });
        return { bytes, payload: decode(coseVerify(bytes, this.issuerKey.publicKey).payload) };
      } catch (e) {
        if (!(e instanceof Rejection)) return { refused: `the issuer did not answer (${e.message})`, cause: 'issuer' };
        // the veto window (MIP-PROTO-5) and the lease queue: wait within the window
        if (e.code === 'E_HUMAN_PENDING' && e.retryable && e.nextAction === 'retry_after') { await this.sleep(Math.max(1, e.extra?.retry_after ?? this.pollS) * 1000); continue; }
        return { refused: `no Permit: ${e.code}${e.fieldPath ? ` (${e.fieldPath})` : ''}: ${e.hint}`, cause: 'refused' };
      }
    }
  }

  /** A refusal: the record refused, one hook_rejected alert, exit 2 with permissionDecision deny. */
  #refuse(domain, cause, reason) {
    const rec = this.#patch(domain, { state: 'refused', reason: cause, refused_at: this.now() });
    this.#alert(domain, 'hook_rejected', { session_id: rec.session_id, tool_use_id: rec.tool_use_id, tool_name: rec.tool_name, cause, message: reason });
    this.log?.(`hook: ${rec.tool_name} ${rec.tool_use_id} refused: ${reason}`);
    return denial(reason);
  }

  async #consume(domain, permit, workspace) {
    const rec = this.records[domain];
    const own = hookTargetScope({ workspace, toolName: rec.tool_name });
    const tsh = targetScopeHash(own);
    const jti = hex(permit.payload.get(7));
    const evidence = activationEvidence({ jti: permit.payload.get(7), aud: permit.payload.get(3), iat: this.now(), packageDigest: permit.payload.get('package_digest'), consumptionPointId: HOOK_POINT_ID, targetScopeHash: tsh, nonce: new Uint8Array(randomBytes(32)) }, this.executorKey);
    // the record names the jti before the store's write, so that after a stop the tick finds the store's record (fix-060)
    this.#patch(domain, { state: 'consuming', jti, permit: hex(permit.bytes) });
    if (this.pending.owes(domain)) return this.#refuse(domain, 'gate', `the gate cannot write its record (${this.pending.failure?.message}): the Permit is not consumed`);
    const r = await this.cp.consume({
      permitBytes: permit.bytes, permit: permit.payload, evidence, targetScopeHash: tsh, ownTargetScope: own, check: 'consume', runId: null, git: null, targetKind: 'hook',
      effect: async () => ({ deferred: true }),
    });
    if (!r.activated || r.state !== 'ATTEMPTED') {
      return this.#refuse(domain, 'activation', `the consumption was refused (${r.reason ?? r.state ?? 'activation_denied'}${r.detail && typeof r.detail === 'string' ? `, ${r.detail}` : ''})`);
    }
    this.#patch(domain, { state: 'attempted', attempted_at: this.now() });
    this.log?.(`hook: ${rec.tool_name} ${rec.tool_use_id}: Permit ${jti} consumed (ATTEMPTED); Claude Code's own permission flow goes on`);
    return PASS;
  }

  /** MIP-HOOK-4, PostToolUse and PostToolUseFailure: COMMITTED with the observed outcome, then the receipt. */
  async post(input) {
    const rec = this.record(input.sessionId, input.toolUseId);
    if (!rec || rec.state !== 'attempted') {
      this.log?.(`hook: ${input.event} of ${input.toolUseId}: no consumed tool call of this id (${rec?.state ?? 'none'}); nothing written`);
      return { exit: 0, stdout: '', stderr: '' };
    }
    const failed = input.event === 'PostToolUseFailure';
    const stored = this.cp.store.lastStateOf(raw(rec.jti));
    if (stored !== 'ATTEMPTED' && stored !== 'COMMITTED') {
      this.log?.(`hook: ${input.event} of ${input.toolUseId}: the store's record of jti ${rec.jti} is ${stored}; left for the operator`);
      return { exit: 0, stdout: '', stderr: '' };
    }
    const outcome = failed ? 'failed' : 'ok';
    const responseDigestHex = responseDigest(failed ? { error: input.error, is_interrupt: input.isInterrupt } : input.toolResponse);
    // fix-060 (review-060 Low 2): the observed outcome is durable before the store's COMMITTED, so a stop between the two is finished
    // by the tick with this outcome
    this.#patch(rec.domain, { outcome, observed_at: this.now(), tool_response_digest: responseDigestHex });
    return this.#commitObserved(rec.domain);
  }

  /** An attempted record with its observed outcome: the store's COMMITTED (unless it is there), the record committed, the receipt. */
  async #commitObserved(domain) {
    const rec = this.records[domain];
    if (this.pending.owes(domain)) {
      this.log?.(`hook: ${rec.tool_use_id}: the observed outcome is not on the disk yet; the tick writes it and then commits`);
      return { exit: 0, stdout: '', stderr: '' };
    }
    const jti = raw(rec.jti);
    const stored = this.cp.store.lastStateOf(jti);
    if (stored === 'ATTEMPTED') this.cp.store.commit(jti, { outcome: 'REQUEST_DISPATCHED' }, this.cp.lease());
    else if (stored === 'COMMITTED') this.cp.store.check(this.cp.lease()); // one whose write failed is in the store's memory alone: written again
    else {
      this.log?.(`hook: ${rec.tool_use_id}: the store's record of jti ${rec.jti} is ${stored}; left for the operator`);
      return { exit: 0, stdout: '', stderr: '' };
    }
    this.#patch(domain, { state: 'committed', committed_at: this.now() });
    return this.#receipt(domain);
  }

  async #receipt(domain) {
    const rec = this.records[domain];
    const permitBytes = raw(rec.permit);
    const permit = { bytes: permitBytes, payload: decode(decode(permitBytes)[2]) };
    const hook = hookRecord(rec, { outcome: rec.outcome, responseDigestHex: rec.tool_response_digest, sameMachine: this.sameMachine, keyClass: keyClassOf(permit.payload, this.iss.mandate.payload) });
    let receipt;
    try {
      receipt = writeHookReceipt({
        iss: this.iss, cp: this.cp, executorKey: this.executorKey, workloadId: this.workloadId, owner: this.owner, issuerKey: this.issuerKey,
        policyBytes: this.policyBytes, mandateBytes: this.mandateBytes, mandateHistory: this.mandateHistory, receiptDir: this.receiptDir, now: this.now,
        inventory: this.inventory, rec, permit, hook,
      });
    } catch (e) {
      this.#receiptFailed(domain, { receipt_error: e.message }, `the receipt of ${rec.tool_use_id} (jti ${rec.jti}) was not written: ${e.message}`);
      return { exit: 0, stdout: '', stderr: '' };
    }
    this.lastReceipt = receipt;
    // fix-060 (review-060 Note 7): receipted only when the verifier reads the receipt's bundle with exit 0
    if (receipt.verifier.exitCode !== 0) {
      const why = `the verifier reads the receipt ${receipt.path} with exit ${receipt.verifier.exitCode}${receipt.verifier.output?.receipt_verdict ? ` (${receipt.verifier.output.receipt_verdict})` : ''}`;
      this.#receiptFailed(domain, { receipt_path: receipt.path, receipt_error: why }, `the receipt of ${rec.tool_use_id} (jti ${rec.jti}): ${why}`);
      return { exit: 0, stdout: '', stderr: '' };
    }
    this.#patch(domain, { state: 'receipted', receipt_path: receipt.path, receipt_error: null });
    return { exit: 0, stdout: '', stderr: '' };
  }

  /** A receipt not written, or not read with exit 0: receipt_pending with the reason, one hook_receipt_failed alert per record. */
  #receiptFailed(domain, fields, message) {
    const rec = this.#patch(domain, { state: 'receipt_pending', ...fields });
    this.log?.(`hook: ${message}; retried at the next tick`);
    if (rec.receipt_alerted) return;
    this.#patch(domain, { receipt_alerted: true });
    this.#alert(domain, 'hook_receipt_failed', { session_id: rec.session_id, tool_use_id: rec.tool_use_id, tool_name: rec.tool_name, jti: rec.jti, path: rec.receipt_path ?? null, message });
  }

  /**
   * First the writes that are owed; then the window's end and the retries: a consumed call without its Post within the window after the consumption is RECONCILING with
   * one hook_unobserved alert; a receipt not written is written again. fix-060: a record goes on by the store's record of its jti
   * (a consuming record, an attempted one whose Post was observed, a committed one without its receipt), a pending record past its
   * window is refused with one hook_rejected alert, and the records a call is working on are left alone.
   */
  async tick() {
    const out = [];
    this.pending.write();
    for (const domain of Object.keys(this.records)) {
      if (this.held.has(domain)) continue;
      this.held.add(domain);
      try {
        const r = await this.#tickOne(domain);
        if (r) out.push({ domain, state: r });
      } catch (e) { this.log?.(`hook: ${domain}: ${e.message}`); } finally { this.held.delete(domain); }
    }
    return out;
  }

  /** One record at the tick. @returns the new state's name (upper case) or null */
  async #tickOne(domain) {
    const rec = this.records[domain];
    if (rec.state === 'consuming') return this.#resume(rec);
    if (rec.state === 'attempted') {
      const jti = raw(rec.jti);
      const stored = this.cp.store.lastStateOf(jti);
      // fix-060 (review-060 Low 2): the Post was observed (its outcome is durable) and the record stopped before it was committed
      if (rec.outcome && (stored === 'ATTEMPTED' || stored === 'COMMITTED')) { await this.#commitObserved(domain); return this.records[domain].state.toUpperCase(); }
      if (stored === 'COMMITTED') {
        this.log?.(`hook: ${rec.tool_use_id}: the store's record of jti ${rec.jti} is COMMITTED and the record has no observed outcome; left for the operator`);
        return null;
      }
      if (this.now() < rec.attempted_at + this.waitS) return null;
      this.#patch(domain, { state: 'reconciling', outcome: 'unobserved' });
      this.#reconcileStore(domain);
      this.#alert(domain, 'hook_unobserved', { session_id: rec.session_id, tool_use_id: rec.tool_use_id, tool_name: rec.tool_name, jti: rec.jti, message: `no PostToolUse or PostToolUseFailure within ${this.waitS} s after the consumption: RECONCILING` });
      return 'RECONCILING';
    }
    if (rec.state === 'reconciling') { this.#reconcileStore(domain); return null; }
    if (rec.state === 'pending' && this.now() >= rec.deadline) {
      // fix-060 (review-060 Note 4): the refusal of the window, with its hook_rejected alert, as a PreToolUse that is still waiting gives
      this.#refuse(domain, 'window', `no decision within ${this.waitS} s`);
      return 'REFUSED';
    }
    // fix-060 (review-060 Low 3): a committed record whose receipt is not marked (a stop after the receipt directory's rename) goes on
    if (rec.state === 'receipt_pending' || rec.state === 'committed') {
      await this.#receipt(domain);
      return this.records[domain].state.toUpperCase();
    }
    return null;
  }

  /** fix-082 (the tool gate's pattern): the store's RECONCILING once the record is durable; one whose write failed is written again. */
  #reconcileStore(domain) {
    if (this.pending.owes(domain)) return;
    const jti = raw(this.records[domain].jti);
    const { store } = this.cp;
    try {
      const stored = store.lastStateOf(jti);
      if (stored === 'ATTEMPTED') store.reconcile(jti, this.cp.lease());
      else if (stored === 'RECONCILING' && this.unwritten.has(domain)) store.check(this.cp.lease());
      this.unwritten.delete(domain);
    } catch (e) {
      this.unwritten.add(domain);
      this.log?.(`hook: ${domain}: the store's RECONCILING failed (${e.message}); done again at the tick`);
    }
  }

  /** fix-060 (review-060 Low 1, the pattern of the deployment gate's #resume): a consuming record by the store's record of its jti. */
  async #resume(rec) {
    const stored = rec.jti ? this.cp.store.recordOf(raw(rec.jti)) : null;
    const state = stored?.get?.('state') ?? null;
    if (!state) {
      this.#refuse(rec.domain, 'restart', `the consumption of jti ${rec.jti} has no store record (it stopped before it): the Permit was not consumed`);
      return 'REFUSED';
    }
    if (state === 'ATTEMPTED') {
      this.cp.store.check(this.cp.lease()); // one whose write failed is in the store's memory alone: written again first
      const at = stored.get('attempted_at');
      this.#patch(rec.domain, { state: 'attempted', attempted_at: Number.isSafeInteger(at) ? at : this.now() });
      this.log?.(`hook: ${rec.tool_name} ${rec.tool_use_id}: the consumption of jti ${rec.jti} is ATTEMPTED in the store; the record is attempted`);
      return 'ATTEMPTED';
    }
    // gitea-gate-1 (MIP 1.2bd, review-061 Note b): a store record in another state (REJECTED, RECONCILING, COMMITTED) is no consumption
    // this call goes on with: the record is refused with its hook_rejected alert, not left with a log line only
    this.#refuse(rec.domain, 'restart', `the consumption of jti ${rec.jti} is ${state} in the store (it stopped before the record was attempted): the call is refused`);
    return 'REFUSED';
  }

  start(intervalS = 15) { this.timer = setInterval(() => { this.tick().catch((e) => this.log?.(`hook: ${e.message}`)); }, intervalS * 1000); this.timer.unref?.(); }

  /** The ticks end; what is owed is tried once more. */
  stop() { if (this.timer) clearInterval(this.timer); this.timer = null; this.pending.write(); }
}
