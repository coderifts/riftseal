// tool-gate-1 (MIP 1.2be, MIP-TOOL-1…MIP-TOOL-8, U-233…U-237): the MCP tool gate, a consumption point (cp-tool-1) between an MCP client
// and one stdio MCP server. The client starts the shim (src/tool/shim.js), the shim talks to this service over a unix socket
// (src/tool/channel.js), the service starts the real server per connection (src/tool/upstream.js) and carries every message between the
// two but a tools/call (src/tool/session.js). The path of one tools/call:
//   a durable pending record → the package over the tool binding → the approver service (it renders the binding itself, mcp/1) → the
//   Permit (a human decision) → consuming, durable → the consumption at cp-tool-1 (ATTEMPTED) → forwarding, durable → the call sent to
//   the server → its response: the outcome and the response's digest durable on the record → COMMITTED (REQUEST_DISPATCHED) → the
//   response to the client → the receipt, its bundle, the sidecar and the unsigned tool.json under receipts/.
//   No Permit, the window's end, a client that cancelled or left: nothing is consumed and nothing is sent; the client gets a tool result
//   with isError that names the gate (a cancelled call gets none).
//   A call that was sent and whose response is not observed (no response within the response window, the server's end, a failed write, a
//   cancel, a stop of the gate): RECONCILING, one tool_unobserved alert, never sent again (MIP-MCP-2). A response that comes later has its
//   digest put on the record; the store does not step back.
// The response is the server's text, not an observed transition: the receipt is enforcement observe, proves at most decision (MIP-TOOL-6).
// Every step after a stop goes by the record and the store's record of its jti: tick().
// fix-080, fix-081 (review-080, review-081): the gate goes by its records' intent (src/owed-records.js): a write that fails is owed to the
// tick, which writes first and then does what is left. The client's answer to a refusal and to an unknown result goes out all the same;
// the consumption, the call to the server and the store's COMMITTED wait for their record on the disk, and an alert for the write that
// marks it. A stop before that write loses what is owed: the record then ends by the rules for a stop, and its alert is the one.
// U-240: the Permit's TTL is the response window and 60 s, and a response is waited for until the Permit's end at the latest, so the
// receipt of a response the gate took is not an expired one.
// fix-082 (review-082): a write that fails before the call is sent refuses the call, also after the consumption (the store REJECTED).
import { randomBytes } from 'node:crypto';
import { encode } from '../cbor.js';
import { jsonDigest, sealPackage, toolActionDigest, toolBinding } from '../executor/package.js';
import { consumeForge, decide, PendingRecords, permitOf, storeStateOf, writeForgeReceipt } from '../forge/core.js';
import { GATE_WINDOW_MAX_S } from '../issuer/constants.js';
import { keyClassOf, responseDigest } from '../hook/receipt.js';
import { descriptorOf, newestBuiltin, translatorDigest } from '../xlt/registry.js';
import { pinnedRegistry } from '../xlt/pinned.js';
import { answerOf, clientInfoOf, CLIENT_INFO_KEY, filterMeta, forwardedCall, gateResult, keptId, progressLine, progressTokenOf, TOOL_USE_KEY } from './frame.js';
import { ToolSession } from './session.js';
import { NO_RESPONSE_DIGEST, TOOL_FILE, toolRecord } from './receipt.js';

export const TOOL_POINT_ID = 'cp-tool-1';
export const TOOL_PENDING_FILE = 'tool-pending.json';
/** MIP-TOOL-5: the window for a decision (below the approver service's 900 s) and the window for the server's response. */
export const TOOL_WAIT_VAR = 'RIFTSEAL_TOOL_WAIT_S';
export const TOOL_WAIT_DEFAULT_S = 300;
export const TOOL_WAIT_MAX_S = 900;
export const TOOL_RESPONSE_WAIT_VAR = 'RIFTSEAL_TOOL_RESPONSE_WAIT_S';
export const TOOL_RESPONSE_WAIT_DEFAULT_S = 1800;
export const TOOL_RESPONSE_WAIT_MAX_S = GATE_WINDOW_MAX_S;
export const TOOL_TICK_S = 15;
export const TOOL_PROGRESS_S = 30;
const GATE = 'RiftSeal tool gate';
const MCP_XLT = newestBuiltin('mcp');
/** A part of the claude-code atomicity domain: as src/hook/input.js takes the hook's two ids. */
const DOMAIN_ID = /^[\x21-\x22\x24-\x7e]{1,256}$/;
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

function windowOf(value, name, byDefault, max) {
  if (value === undefined || value === '') return byDefault;
  const n = /^[1-9][0-9]*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isSafeInteger(n) || n > max) throw new RangeError(`${name} must be a whole number of seconds from 1 to ${max}`);
  return n;
}
/** The two windows from their environment values (seconds). @throws RangeError */
export const toolWaitOf = (value) => windowOf(value, TOOL_WAIT_VAR, TOOL_WAIT_DEFAULT_S, TOOL_WAIT_MAX_S);
export const toolResponseWaitOf = (value) => windowOf(value, TOOL_RESPONSE_WAIT_VAR, TOOL_RESPONSE_WAIT_DEFAULT_S, TOOL_RESPONSE_WAIT_MAX_S);

/** MIP-TOOL-1: the tool target of one call. */
export const toolTargetScope = ({ identityHash, toolName }) => new Map([['server_identity_hash', identityHash], ['tool_name', toolName]]);

export class ToolGate {
  /**
   * @param o { iss, cp, executorKey, executorKid, workloadId, approver, file, receiptDir, server (src/tool/upstream.js resolveServer),
   *   startUpstream ({ onLine, onBad, onErr, onExit }) → the running server, gateId, sameMachine, waitS, responseWaitS, progressS, now,
   *   sleep (ms), pollS, uid (the serve's), ownerPin, issuerKey, policyBytes, mandateBytes, mandateHistory, log, alert (kind, detail) }
   */
  constructor(o) {
    Object.assign(this, o);
    this.waitS ??= TOOL_WAIT_DEFAULT_S;
    this.responseWaitS ??= TOOL_RESPONSE_WAIT_DEFAULT_S;
    this.progressS ??= TOOL_PROGRESS_S;
    this.pollS ??= 1;
    this.sleep ??= (ms) => new Promise((r) => setTimeout(r, ms));
    this.store = new PendingRecords(o.file, (t) => this.log?.(`tool: ${t}`));
    this.alerts = [];
    this.live = new Map(); // domain → the call this process works on
    this.held = new Map(); // domain → { call, line }: a response that waits for the store's COMMITTED
    this.unwritten = new Set(); // the domains whose COMMITTED, RECONCILING or REJECTED may be in the store's memory alone
    this.stopping = false;
    this.sessions = new Set();
    this.running = new Set();
    // MIP-TOOL-6: the gate reads no inventory; the issuer's answer is unknown, never clean
    this.iss.config = { ...this.iss.config, xlt: this.materialSource(), inventory: () => 'unknown' };
  }

  /** The record as the gate goes by it: what is owed counts. */
  record(domain) { return this.store.get(domain); }

  /** One alert of a record (detail.domain), once the write that marks it is durable. */
  #alert(kind, detail) {
    this.store.whenWritten(detail.domain, () => {
      this.alerts = [...this.alerts, { kind, detail, at: this.now() }];
      this.alert?.(kind, detail);
    });
  }

  /** MIP-XLT-10: the binding's material from the pending record whose sealed package this is. */
  materialSource() {
    const registry = pinnedRegistry({ policy: this.iss.policy.payload, mandate: this.iss.mandate.payload });
    const find = (pd) => this.store.all().find((r) => r.package_digest === hex(pd) && r.state === 'pending') ?? null;
    return {
      registry, schemas: {},
      material: (pd, bi) => (bi === 0 ? find(pd)?.material ?? null : null),
      missing: (pd) => (find(pd) ? null : 'no pending tools/call of this gate is the package (the material comes from the client\'s request, MIP-TOOL-2)'),
    };
  }

  /** One shim connection (src/tool/channel.js serveToolGate). @returns the session, or null when the gate is stopping */
  connect(conn) {
    if (this.stopping) { conn.end('stopping'); return null; }
    const session = new ToolSession(this, conn);
    this.sessions.add(session);
    session.start();
    return session;
  }

  /** One tools/call of a session, in the background; `call` is src/tool/frame.js readCall with { session, key }. */
  take(call) {
    const p = this.#call(call).finally(() => this.running.delete(p));
    this.running.add(p);
  }

  /** Every background step done (a test, a close). */
  async settled() { while (this.running.size) await Promise.all([...this.running]); }

  /** MIP-TOOL-2 (U-233): the atomicity domain; a tool use id that has a record already (a retry under the same id) gets the gate's own. */
  #domainOf(sessionId, toolUseId) {
    const own = () => `tool:${this.gateId}#${randomBytes(16).toString('hex')}`;
    if (!DOMAIN_ID.test(sessionId ?? '') || !DOMAIN_ID.test(toolUseId ?? '')) return own();
    const domain = `claude-code:${sessionId}#${toolUseId}`;
    if (!this.record(domain)) return domain;
    this.log?.(`tool: the tool use id ${toolUseId} of this session has a record (${this.record(domain).state}); the call gets a domain of the gate`);
    return own();
  }

  /** The durable pending record of a call, before anything else happens with it. */
  #open(call) {
    const { session } = call;
    const given = call.meta?.[TOOL_USE_KEY];
    const toolUseId = keptId(given);
    if (typeof given === 'string' && toolUseId === null) this.log?.(`tool: ${call.name}: a tool use id of ${given.length} characters is not kept; the call gets a domain of the gate`);
    const { dropped } = filterMeta(call.meta);
    if (dropped.length) this.log?.(`tool: ${call.name}: _meta keys outside the closed list are not sent on: ${dropped.map((k) => JSON.stringify(k).slice(0, 120)).join(', ')} (U-235)`);
    const parts = {
      toolName: call.name, argumentsDigest: jsonDigest(call.args), serverIdentityHash: this.server.identityHash,
      inputResponsesDigest: call.inputResponses === undefined ? null : jsonDigest(call.inputResponses), requestStateDigest: call.requestState === undefined ? null : jsonDigest(call.requestState),
    };
    const action = hex(toolActionDigest(parts));
    const before = this.store.all().filter((r) => r.action_digest === action);
    const last = before.reduce((a, r) => (a === null || r.created_at >= a.created_at ? r : a), null);
    const now = this.now();
    return this.store.put({
      domain: this.#domainOf(session.sessionId, toolUseId), state: 'pending', tool_name: call.name, era: call.era, request_id: call.id, session_id: session.sessionId, tool_use_id: toolUseId,
      client_info: clientInfoOf(call.meta?.[CLIENT_INFO_KEY]) ?? session.clientInfo, created_at: now, deadline: now + this.waitS, action_digest: action,
      arguments_digest: hex(parts.argumentsDigest), server_identity_hash: hex(this.server.identityHash), server_command_digest: session.upstream?.commandDigest ?? this.server.commandDigest,
      translator_digest: hex(translatorDigest(MCP_XLT)),
      material: {
        kind: 'mcp',
        body: {
          tool_name: call.name, arguments: call.args, server: { command: this.server.command, args: [...this.server.args], cwd: this.server.cwd }, era: call.era,
          ...(call.inputResponses === undefined ? {} : { input_responses: call.inputResponses }), ...(call.requestState === undefined ? {} : { request_state: call.requestState }),
          ...(last ? { repeat: { count: before.length, last_at: last.created_at, last_state: last.state } } : {}),
        },
      },
    });
  }

  async #call(call) {
    try {
      const rec = this.#open(call);
      Object.assign(call, { domain: rec.domain, progressAt: rec.created_at, token: progressTokenOf(call.meta) });
      this.live.set(rec.domain, call);
      this.store.assertWritten(rec.domain); // MIP-TOOL-4: the record is durable before any other step
      await this.#decide(call);
    } catch (e) { this.#broken(call, e); }
  }

  /** A step that threw (a write that failed): the call ends by what the store says. */
  #broken(call, e) {
    this.log?.(`tool: ${call.name}: ${e.message}`);
    const rec = call.domain ? this.record(call.domain) : null;
    if (!rec) {
      call.session.reply(call, this.refusal(call, `the gate failed before the call was sent: ${e.message}`));
      call.session.idle();
      return;
    }
    if (call.sent) this.unobserved(rec.domain, call.cancelled ? 'cancelled' : 'unobserved', call.cancelled ?? `the gate failed: ${e.message}`);
    else this.#unsent(rec.domain, call.cancelled ? 'cancelled' : 'gate', call.cancelled ?? `the gate failed before the call was sent: ${e.message}`);
  }

  /** The gate's own result for a call it does not send. */
  refusal(call, why) { return gateResult({ id: call.id, era: call.era, denied: true, text: `${GATE}: the call of ${call.name} was refused and not sent to the server: ${why}` }); }

  #unknown(call, why) { return gateResult({ id: call.id, era: call.era, denied: false, text: `${GATE}: dispatched, result unknown: ${why}. The tool ${call.name} may have run; the gate does not send the call again` }); }

  /** The sleep of the wait for a decision: in steps of a second, with the progress notifications (MIP-TOOL-4) and an early end. */
  async #wait(call, ms) {
    for (let left = ms; left > 0 && this.record(call.domain).state === 'pending'; left -= 1000) {
      await this.sleep(Math.min(left, 1000));
      const rec = this.record(call.domain);
      if (call.token === null || rec.state !== 'pending' || this.now() < call.progressAt + this.progressS) continue;
      call.progressAt = this.now();
      const s = this.now() - rec.created_at;
      // the value increases and stays below 0, so the server's own progress on the same token, from 0 on, still increases
      call.session.out(progressLine(call.token, Math.min(s - rec.deadline + rec.created_at, 0) - 1, `RiftSeal: awaiting an operator decision, ${s} s`));
    }
  }

  /** Until the client's lines are read again, and one step more, in which the ones that waited are read; the window ends it. */
  async #clientRead(call) {
    const { session, domain } = call;
    const deadline = this.record(domain).deadline;
    if (!session.waiting()) return;
    this.log?.(`tool: ${domain}: lines of the client wait unread; the Permit is not consumed before they are read`);
    const open = () => this.record(domain).state === 'pending' && this.now() < deadline;
    // new lines of a busy client are no reason to wait (review-080); a client held again in the last step is
    do {
      while (session.waiting() && open()) await this.#wait(call, 1000);
      if (open()) await this.#wait(call, 1000);
    } while (session.waiting() && open());
  }

  async #decide(call) {
    const { domain } = call;
    const rec = this.record(domain);
    const sealed = sealPackage({
      bindings: [toolBinding({ domain, actionDigest: raw(rec.action_digest) })], policyDigest: this.iss.policy.digest, mandateDigest: this.iss.mandate.digest,
      workloadId: this.workloadId, executorId: TOOL_POINT_ID, expiresAt: this.now() + this.iss.config.packageDeadline,
      commitments: [{ path: ['tool', 'tool_name'], value: rec.tool_name }], translators: [descriptorOf(MCP_XLT)], blastRadius: { files: 0, hunks: 0, tables: 0, hosts: 0 },
    });
    this.store.patch(domain, { package_hex: hex(encode(sealed.pkg)), package_digest: hex(sealed.digest) });
    const targetScope = toolTargetScope({ identityHash: this.server.identityHash, toolName: rec.tool_name });
    const d = await decide({
      approver: this.approver, iss: this.iss, rec, sealed, targetScope, executorKid: this.executorKid, workloadId: this.workloadId, now: this.now, sleep: (ms) => this.#wait(call, ms),
      pollS: this.pollS, waitS: this.waitS, log: this.log, label: 'tool', aborted: () => (this.record(domain).state === 'pending' ? null : 'the call is not pending any more'),
    });
    // tool-gate-2: while lines of the client wait unread a cancel may be among them: the Permit waits, within the window
    if (d.bytes) await this.#clientRead(call);
    // MIP-TOOL-5: refused in the meantime (a cancel, the client's or the server's end, the window at the tick): a late Permit is dropped
    if (this.record(domain).state !== 'pending') { if (d.bytes) this.log?.(`tool: ${domain}: a Permit came after the call was refused: it is dropped, not consumed`); return; }
    if (d.refused) { this.refuse(domain, d.cause, d.refused); return; }
    if (this.now() >= rec.deadline) { this.refuse(domain, 'window', `a Permit came after the window of ${this.waitS} s: it is not consumed`); return; }
    if (!call.session.upstream?.alive()) { this.refuse(domain, 'upstream', 'the server is not running; the Permit is not consumed'); return; }
    await this.#consume(call, d, targetScope);
  }

  /** consuming → ATTEMPTED → forwarding → the call to the server; each mark is durable before the step it leads. */
  async #consume(call, permit, targetScope) {
    const { domain, session } = call;
    const line = forwardedCall(call); // before the consumption: a line that cannot be written consumes nothing
    this.store.patch(domain, { state: 'consuming', jti: hex(permit.payload.get(7)), permit: hex(permit.bytes), display_digest: permit.display ? hex(permit.display) : null });
    this.store.assertWritten(domain);
    const r = await consumeForge({ cp: this.cp, permit, executorKey: this.executorKey, pointId: TOOL_POINT_ID, ownTargetScope: targetScope, now: this.now, targetKind: 'tool', effect: async () => ({ deferred: true }) });
    if (!r.activated || r.state !== 'ATTEMPTED') { this.refuse(domain, call.cancelled ? 'cancelled' : 'activation', call.cancelled ?? `the consumption was refused (${r.reason ?? r.state ?? 'activation_denied'})`); return; }
    if (call.cancelled) { this.unobserved(domain, 'cancelled', `${call.cancelled}, after the consumption and before the call was sent`); return; }
    if (!session.upstream.alive()) { this.unobserved(domain, 'unobserved', 'the server ended after the consumption'); return; }
    this.store.patch(domain, { state: 'forwarding', forwarded_at: this.now() });
    this.store.assertWritten(domain);
    this.log?.(`tool: ${call.name}: Permit ${this.record(domain).jti} consumed (ATTEMPTED); the call is sent to the server`);
    call.sent = true;
    const e = await session.upstream.send(line);
    if (e) this.unobserved(domain, 'unobserved', `the write to the server failed (${e.code ?? e.message})`);
  }

  /**
   * The call is not sent: the record refused, the client told (unless it cancelled or left), one tool_rejected alert. fix-083: when its
   * Permit is consumed already, the same write says that the store's ATTEMPTED is still to end (store_open), so that a stop after it
   * leaves the next start what it needs to write the REJECTED.
   */
  refuse(domain, cause, message) {
    const before = this.record(domain);
    if (!['pending', 'consuming'].includes(before.state)) return;
    const open = Boolean(before.jti) && storeStateOf(this.cp, before.jti) === 'ATTEMPTED';
    const call = this.live.get(domain) ?? null;
    const rec = this.store.patch(domain, { state: 'refused', reason: cause, message, refused_at: this.now(), material: null, ...(open ? { store_open: true } : {}) });
    this.live.delete(domain);
    this.log?.(`tool: ${rec.tool_name} (${domain}) refused (${cause}): ${message}`);
    if (cause !== 'cancelled') {
      call?.session.reply(call, this.refusal(call, message));
      this.#alert('tool_rejected', { domain, tool_name: rec.tool_name, cause, message });
    } else call?.session.forget(call);
    if (open) this.#rejectStore(domain);
    call?.session.idle();
  }

  /**
   * fix-082 (review-082): a step failed in this process before the call went to the server, so it is refused, also when its Permit is
   * consumed already: the store's ATTEMPTED then ends REJECTED (other), and the Permit is not used again.
   */
  #unsent(domain, cause, message) {
    const rec = this.record(domain);
    if (rec.state === 'forwarding' && !rec.outcome) this.store.patch(domain, { state: 'consuming' });
    this.refuse(domain, cause, message);
  }

  /** The store's REJECTED of a consumed call that was not sent, once its record is durable; one whose write failed is written again. */
  #rejectStore(domain) {
    if (this.store.owes(domain)) return;
    const { jti } = this.record(domain);
    const { store } = this.cp;
    try {
      const stored = storeStateOf(this.cp, jti);
      if (stored === 'ATTEMPTED') store.reject(raw(jti), { reason: 'other' }, this.cp.lease());
      else if (stored === 'REJECTED' && this.unwritten.has(domain)) store.check(this.cp.lease());
      this.unwritten.delete(domain);
      this.store.patch(domain, { store_open: false });
    } catch (e) {
      this.unwritten.add(domain);
      this.log?.(`tool: ${domain}: the store's REJECTED failed (${e.message}); done again at the tick`);
    }
  }

  /**
   * Consumed, and the response not observed: the record reconciling first, then the store's RECONCILING, one tool_unobserved alert. The
   * client is told, unless it cancelled. A record that has its end keeps it (a write error that is known late), and one with a durable
   * outcome waits for COMMITTED alone: its client stops waiting. @param outcome 'unobserved' | 'cancelled'
   */
  unobserved(domain, outcome, why) {
    const before = this.record(domain);
    if (!['consuming', 'forwarding'].includes(before.state)) return;
    if (before.outcome) { this.#stopHolding(domain, outcome === 'cancelled' ? null : why); return; }
    const call = this.live.get(domain) ?? null;
    const rec = this.store.patch(domain, { state: 'reconciling', outcome, reason: why, reconciling_at: this.now(), material: null });
    this.live.delete(domain);
    this.#alert('tool_unobserved', { domain, tool_name: rec.tool_name, jti: rec.jti, outcome, message: `${why}: RECONCILING` });
    this.log?.(`tool: ${rec.tool_name} (${domain}): ${why}: RECONCILING, not sent again`);
    if (!this.store.owes(domain)) this.#reconcileStore(rec);
    if (!call) return;
    call.session.late.set(call.key, domain);
    if (outcome === 'cancelled') call.session.forget(call);
    else call.session.reply(call, this.#unknown(call, why));
    call.session.idle();
  }

  /** The store's RECONCILING (unless it is there); one whose write failed may be in the store's memory alone and is written again. */
  #reconcileStore(rec) {
    const { store } = this.cp;
    try {
      const stored = storeStateOf(this.cp, rec.jti);
      if (stored === 'ATTEMPTED') store.reconcile(raw(rec.jti), this.cp.lease());
      else if (stored === 'RECONCILING' && this.unwritten.has(rec.domain)) store.check(this.cp.lease());
      this.unwritten.delete(rec.domain);
    } catch (e) {
      this.unwritten.add(rec.domain);
      this.log?.(`tool: ${rec.domain}: the store's RECONCILING failed (${e.message}); done again at the tick`);
    }
  }

  /** The server's response to a call that was sent: durable, then COMMITTED, then the client, then the receipt. */
  response(call, msg, line) {
    const { domain } = call;
    const { isError, value } = answerOf(msg);
    this.store.patch(domain, {
      outcome: isError ? 'error' : 'ok', is_error: isError, ...this.#digestOf(domain, value, 'response_digest'),
      result_type: typeof msg.result?.resultType === 'string' ? msg.result.resultType.slice(0, 64) : null, observed_at: this.now(),
    });
    this.live.delete(domain);
    this.held.set(domain, { call, line });
    this.#complete(domain);
  }

  /** The digest of a response onto the field `name`, or null with the reason beside it, named in the log. */
  #digestOf(domain, value, name) {
    const digest = responseDigest(value);
    if (digest !== null) return { [name]: digest };
    this.log?.(`tool: ${domain}: ${NO_RESPONSE_DIGEST}`);
    return { [name]: null, [`${name}_reason`]: NO_RESPONSE_DIGEST };
  }

  /** A record with its outcome, once that is durable: COMMITTED, then the response to the client that waits for it, then the receipt (MIP-TOOL-4). */
  #complete(domain) {
    if (this.store.owes(domain)) return; // the tick writes the outcome first
    try { this.#commit(domain); } catch (e) {
      this.unwritten.add(domain);
      this.log?.(`tool: ${domain}: the commit failed (${e.message}); done again at the tick`);
    }
    if (this.record(domain).state !== 'committed') return;
    const { call, line } = this.held.get(domain) ?? {};
    this.held.delete(domain);
    call?.session.answer(call, line);
    this.#receipt(domain);
    call?.session.idle();
  }

  /** The client does not wait for COMMITTED any more: told that the result is unknown, or (why null: it cancelled) not told. */
  #stopHolding(domain, why) {
    const { call } = this.held.get(domain) ?? {};
    if (!call) return;
    this.held.delete(domain);
    if (why === null) call.session.forget(call);
    else call.session.reply(call, this.#unknown(call, `the server answered, and ${this.store.owes(domain) ? 'the gate\'s record of the answer' : 'the store\'s COMMITTED'} could not be written: ${why}`));
    call.session.idle();
  }

  /** MIP-TOOL-5: a response after RECONCILING: its digest on the record, the store as it is. */
  lateResponse(domain, msg) {
    const rec = this.record(domain);
    if (!rec || rec.late_response_at) return;
    this.store.patch(domain, { ...this.#digestOf(domain, answerOf(msg)?.value ?? msg.result ?? null, 'late_response_digest'), late_response_at: this.now() });
    this.log?.(`tool: ${rec.tool_name} (${domain}): the server's response came after RECONCILING: its digest is on the record, the store stays`);
  }

  /** The durable outcome into the store (unless it is there). A COMMITTED whose write failed may be in the store's memory alone: written again. */
  #commit(domain) {
    const rec = this.record(domain);
    const stored = storeStateOf(this.cp, rec.jti);
    if (stored === 'COMMITTED' && this.unwritten.has(domain)) this.cp.store.check(this.cp.lease());
    else if (stored === 'ATTEMPTED') this.cp.store.commit(raw(rec.jti), { outcome: 'REQUEST_DISPATCHED' }, this.cp.lease());
    else if (stored !== 'COMMITTED') { this.log?.(`tool: ${domain}: the store's record of jti ${rec.jti} is ${stored}; left for the operator`); return; }
    this.store.patch(domain, { state: 'committed', committed_at: this.now() });
    this.unwritten.delete(domain);
  }

  #receipt(domain) {
    const rec = this.record(domain);
    let receipt;
    try {
      const permit = permitOf(rec);
      receipt = writeForgeReceipt({
        iss: this.iss, cp: this.cp, executorKey: this.executorKey, workloadId: this.workloadId, owner: this.ownerPin, issuerKey: this.issuerKey, policyBytes: this.policyBytes,
        mandateBytes: this.mandateBytes, mandateHistory: this.mandateHistory, receiptDir: this.receiptDir, now: this.now, rec, permit, outcome: 'REQUEST_DISPATCHED',
        observedTipOid: null, observedVia: null, inventoryAtConsumption: 'unknown', writers: null, evidence: null,
        extra: { name: TOOL_FILE, json: toolRecord(rec, { sameMachine: this.sameMachine, keyClass: keyClassOf(permit.payload, this.iss.mandate.payload) }) },
      });
    } catch (e) { this.#receiptFailed(domain, `the receipt was not written: ${e.message}`); return; }
    if (receipt.verifier.exitCode !== 0) { this.#receiptFailed(domain, `the verifier reads the receipt ${receipt.path} with exit ${receipt.verifier.exitCode}`, receipt.path); return; }
    this.store.patch(domain, { state: 'receipted', receipt_path: receipt.path, receipt_error: null, material: null });
    this.log?.(`tool: ${rec.tool_name} (${domain}): the receipt ${receipt.path} (${rec.outcome})`);
  }

  #receiptFailed(domain, message, path = null) {
    const alerted = this.record(domain).receipt_alerted === true;
    const rec = this.store.patch(domain, { state: 'receipt_pending', receipt_error: message, receipt_path: path, receipt_alerted: true });
    this.log?.(`tool: ${message}; retried at the next tick`);
    if (!alerted) this.#alert('tool_receipt_failed', { domain, tool_name: rec.tool_name, jti: rec.jti, message });
  }

  /** First the writes that are owed; then the windows' ends, the retries, and the records a stop left behind. */
  async tick() {
    const out = [];
    this.store.write();
    for (const domain of Object.keys(this.store.records)) {
      const before = this.store.get(domain).state;
      try { this.#tickOne(domain); } catch (e) { this.log?.(`tool: ${domain}: ${e.message}`); }
      const after = this.store.get(domain).state;
      if (after !== before) out.push({ domain, state: after.toUpperCase() });
    }
    return out;
  }

  #tickOne(domain) {
    const rec = this.record(domain);
    const live = this.live.has(domain);
    if (rec.state === 'pending') {
      if (!live) this.refuse(domain, 'restart', 'the gate stopped before the decision; the client\'s connection is gone and nothing was consumed');
      else if (this.now() >= rec.deadline) this.refuse(domain, 'window', `no decision within ${this.waitS} s`);
    } else if (rec.state === 'consuming' && !live) this.#resume(rec);
    else if (rec.state === 'forwarding') {
      // the outcome is durable: only the store's COMMITTED is missing
      if (rec.outcome) {
        this.#complete(domain);
        if (this.now() >= this.#responseEnd(rec)) this.#stopHolding(domain, `it was tried until the end of the response window (${this.#responseEnd(rec) - rec.forwarded_at} s)`);
      } else if (!live) this.unobserved(domain, 'unobserved', 'the gate stopped before the response was durable');
      else if (this.now() >= this.#responseEnd(rec)) this.unobserved(domain, 'unobserved', `no response within ${this.#responseEnd(rec) - rec.forwarded_at} s`);
    } else if (rec.state === 'reconciling') { if (!this.store.owes(domain)) this.#reconcileStore(rec); }
    else if (rec.state === 'refused' && rec.store_open) this.#rejectStore(domain);
    else if (rec.state === 'committed' || rec.state === 'receipt_pending') this.#receipt(domain);
  }

  /** The end of the wait for a response: the window, and not after the Permit (one that waited for the client's lines has less left). */
  #responseEnd(rec) { return Math.min(rec.forwarded_at + this.responseWaitS, permitOf(rec).payload.get(4)); }

  /** A consuming record after a stop, by the store's record of its jti. */
  #resume(rec) {
    const state = storeStateOf(this.cp, rec.jti);
    if (!state) this.refuse(rec.domain, 'restart', `the consumption of jti ${rec.jti} has no store record (it stopped before it): the Permit was not consumed`);
    // without the durable forwarding mark the call was not sent, but a missing mark is no evidence (MIP-WIRE-8): RECONCILING, not sent
    else if (state === 'ATTEMPTED') this.unobserved(rec.domain, 'unobserved', 'the gate stopped after the consumption');
    else this.refuse(rec.domain, 'restart', `the consumption of jti ${rec.jti} is ${state} in the store`);
  }

  start(intervalS = TOOL_TICK_S) { this.timer = setInterval(() => { this.tick().catch((e) => this.log?.(`tool: ${e.message}`)); }, intervalS * 1000); this.timer.unref?.(); }

  /** Every connection ended: a pending call is refused, a sent one is RECONCILING; from here on no connection and no call is taken. */
  async stop() {
    this.stopping = true;
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await Promise.all([...this.sessions].map((s) => s.close('the gate stops')));
    await this.settled();
    this.store.write();
  }
}
