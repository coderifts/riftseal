// tool-gate-1 (MIP 1.2be, MIP-TOOL-4, MIP-TOOL-5, MIP-TOOL-8): one connection of the tool gate: one shim (one client session) and one
// running server. Every message but a tools/call goes on in its order: a client message as the gate read it (written again from its JSON
// object, src/tool/frame.js), a server message as the server's bytes. The gate answers a tools/call only when it refuses it or does not
// know its result. A client id is taken once while it is open: a request with the id of an open request, or of a sent call whose response
// may still come, is refused, so a response always belongs to one request (a cancelled request keeps its id until the server answers it).
// A server response to a call that was not sent, or under an id nobody asked with, is dropped. No line of either side ends the service.
// tool-gate-2: a tasks/ request of the client does not go on, and the server's answer to server/discover and initialize goes on without the
// tasks capability (U-238); release-080-prep: the client's own statement goes on without it too. While one side's unsent bytes are over the channel's limit the other side is not read (src/tool/channel.js
// readHold): the client's lines wait for the server, the server's output for the client; the windows and the tick do not wait.
// fix-080 (review-080): a notification with an id is refused before anything else is done with it; the client's statement of tasks is
// taken out of every line that goes on; the gate's own results count for the client's side of the channel as its error lines do; a
// server line that is neither a request, a notification nor a response is dropped; a stopping gate takes no new call.
// fix-081 (review-081): during a stop a tools/call gets the gate's refusal and a cancel is heard; a server line with an id alone is no
// response: it is dropped and named in the log, and the call it names waits on.
import { answerOf, CAPABILITY_METHODS, clientInfoOf, clientWithoutTasks, errorLine, idKey, isServerMessage, keptId, parseClientLine, readCall, TASKS_PREFIX, ToolFrameError, validId, withoutTasks } from './frame.js';

const NOTIFICATIONS = 'notifications/';

export class ToolSession {
  /** @param conn { hello { uid, pid, session_id }, out (line), refuse (a line of the gate's own: a result or an error), err (text),
   *  end (why), hold (the client's lines wait, or go on), held () → whether they wait } */
  constructor(gate, conn) {
    this.gate = gate;
    this.conn = conn;
    this.sessionId = keptId(conn.hello?.session_id);
    this.clientInfo = null; // of initialize (the legacy era)
    this.calls = new Map(); // id → the open tools/call
    this.passing = new Map(); // id → the method of an open request that went on
    this.late = new Map(); // id → the domain of a sent call that is RECONCILING
    this.tasksNamed = false; // the log named the client's tasks capability
    this.upstream = null;
    this.left = false; // the client's EOF
    this.ending = null; // the server's or the gate's end, while a consumption is under way
    this.closing = false; // the gate stops: the connection stays open until the server stopped
    this.ended = false;
  }

  start() {
    const { gate, conn } = this;
    const uid = conn.hello?.uid;
    gate.log?.(`tool: a client connected (shim pid ${Number(conn.hello?.pid) || 'unknown'}, uid ${Number.isSafeInteger(uid) ? uid : 'unknown'})`);
    const given = conn.hello?.session_id;
    if (typeof given === 'string' && this.sessionId === null) gate.log?.(`tool: a session id of ${given.length} characters is not kept; the calls of this connection get domains of the gate`);
    if (Number.isSafeInteger(uid) && uid === gate.uid) gate.log?.(`tool: WARNING: the shim runs as uid ${uid}, the uid of this serve: the client can read the server's configuration and environment file and start the server without the gate (MIP-TOOL-7)`);
    try {
      this.upstream = gate.startUpstream({ onLine: (l) => this.#fromServer(l), onBad: (_c, why) => gate.log?.(`tool: the server wrote ${why}; dropped`), onErr: (t) => { if (!this.left) conn.err(t); }, onExit: (why) => this.#serverEnded(why), onHold: (held) => conn.hold?.(held) });
    } catch (e) { this.#serverEnded(e.message); }
  }

  out(line) { if (!this.left && !this.ended) this.conn.out(line); }

  /** A line of the gate's own (an error, a result): with a client that does not read them, its next lines wait too. */
  #own(line) { if (!this.left && !this.ended) (this.conn.refuse ?? this.conn.out)(line); }

  /** Whether lines of the client wait unread: a cancel may be among them. */
  waiting() { return !this.left && this.conn.held?.() === true; }

  /** The client does not take its lines (true) or took them (false): the server's output waits. A client that left holds nothing. */
  hold(held) { if (held && !this.left) this.upstream?.pause?.(); else this.upstream?.resume?.(); }

  /** The answer of an open call: the server's line, and the gate's own result. */
  answer(call, line) { this.forget(call); this.out(line); }

  reply(call, line) { this.forget(call); this.#own(line); }

  forget(call) { if (this.calls.get(call.key) === call) this.calls.delete(call.key); }

  bad(code, why) { this.#own(errorLine(null, new ToolFrameError(code, why))); }

  /** One line of the client. */
  line(text) {
    if (this.ended || this.left) return;
    let msg = null;
    try {
      msg = parseClientLine(text);
      if (this.gate.stopping) { this.#whileStopping(msg); return; }
      if (msg.method === undefined) { this.#pass(this.#withoutTasks(msg)); return; }
      const request = 'id' in msg;
      if (request) this.#checkId(msg.id);
      if (request && msg.method.startsWith(NOTIFICATIONS)) throw new ToolFrameError('E_MCP_FRAME', 'a notification has no id');
      if (msg.method.startsWith(TASKS_PREFIX)) { this.#tasks(msg.method, request); return; }
      msg = this.#withoutTasks(msg);
      if (msg.method === 'notifications/cancelled') { this.#cancelled(msg); return; }
      if (msg.method === 'tools/call') { this.#toolsCall(msg, request); return; }
      if (request) this.passing.set(idKey(msg.id), msg.method);
      if (msg.method === 'initialize') this.clientInfo = clientInfoOf(msg.params?.clientInfo);
      this.#pass(msg);
    } catch (e) {
      const known = e instanceof ToolFrameError ? e : new ToolFrameError('E_MCP_FRAME', `the gate cannot process the message (${e.name})`);
      this.gate.log?.(`tool: a client line was refused: ${e.message}`);
      if (e instanceof ToolFrameError || (msg?.method !== undefined && validId(msg?.id))) this.#own(errorLine(e.openId ? null : msg?.id, known));
    }
  }

  /** fix-081: during a stop a new call is refused by name and a cancel of a sent one is heard; nothing else is read. */
  #whileStopping(msg) {
    if (msg.method === 'notifications/cancelled' && !('id' in msg)) { this.#cancelled(msg); return; }
    if (msg.method !== 'tools/call' || !('id' in msg)) return;
    this.#checkId(msg.id);
    this.#own(this.gate.refusal(readCall(msg), 'the gate is stopping'));
  }

  #checkId(id) {
    const k = validId(id) ? idKey(id) : null;
    if (k === null) throw new ToolFrameError('E_MCP_FRAME', 'the id of a request is a string or an integer');
    if (!this.calls.has(k) && !this.passing.has(k) && !this.late.has(k)) return;
    // an answer under an open id would be taken for that request's: the error carries no id then
    throw Object.assign(new ToolFrameError('E_MCP_FRAME', `the id ${k.slice(0, 80)} is the id of an open request`), { openId: !this.late.has(k) });
  }

  #toolsCall(msg, request) {
    // without an id there is nobody to answer; it does not go on either
    if (!request) { this.gate.log?.('tool: E_MCP_FRAME: a tools/call without an id was dropped, not sent on'); return; }
    const call = Object.assign(readCall(msg), { session: this, key: idKey(msg.id), cancelled: null });
    this.calls.set(call.key, call);
    this.gate.take(call);
  }

  /** U-238: a request of the tasks extension is refused by name; the server does not get it. */
  #tasks(method, request) {
    const name = JSON.stringify(method.slice(0, 80));
    if (request) throw new ToolFrameError('E_MCP_METHOD', `${name} is not passed to the server: the tool gate does not gate the tasks extension`);
    this.gate.log?.(`tool: E_MCP_METHOD: ${name} without an id was dropped, not sent on`);
  }

  /** U-238: the client's own statement goes on without the tasks capability, so the server is not asked for a task; the log names it once. */
  #withoutTasks(msg) {
    const less = clientWithoutTasks(msg);
    if (!less) return msg;
    if (!this.tasksNamed) this.gate.log?.(`tool: the tasks capability was taken out of the client's ${msg.method === undefined ? 'answer' : JSON.stringify(msg.method.slice(0, 80))}, and is from every message of this connection (U-238)`);
    this.tasksNamed = true;
    return less;
  }

  #pass(msg) { this.upstream?.send(JSON.stringify(msg)).then((e) => { if (e) this.gate.log?.(`tool: a message was not taken by the server (${e.code ?? e.message})`); }); }

  /** MIP-TOOL-5: notifications/cancelled of a gated call, by where the call is; of another request it goes on. */
  #cancelled(msg) {
    const id = msg.params?.requestId;
    const k = validId(id) ? idKey(id) : null;
    const call = k === null ? null : this.calls.get(k);
    if (!call) { this.#pass(msg); return; } // the id stays taken: the server's answer may still come
    const reason = typeof msg.params.reason === 'string' ? `: ${JSON.stringify(msg.params.reason.slice(0, 200))}` : '';
    if (this.#stopCall(call, `the client cancelled the call${reason}`)) this.#pass(msg);
  }

  /** The client does not want this call any more. @returns whether the call had been sent */
  #stopCall(call, why) {
    const state = this.gate.record(call.domain)?.state;
    if (state === 'forwarding') { this.gate.unobserved(call.domain, 'cancelled', why); return true; }
    call.cancelled = why; // a consumption under way ends RECONCILING without being sent
    if (state === 'pending') this.gate.refuse(call.domain, 'cancelled', why);
    return false;
  }

  /** The client's EOF: the calls not yet sent are cancelled; the server runs until the sent ones are answered. */
  gone() {
    if (this.left || this.ended) return;
    this.left = true;
    this.upstream?.resume?.(); // nobody is waited for any more: a sent call's response is still read
    for (const call of [...this.calls.values()]) if (this.gate.record(call.domain)?.state !== 'forwarding') this.#guard(() => this.#stopCall(call, 'the client closed the connection'));
    this.idle();
  }

  /** After the client's EOF, with no call left: the server is stopped and the connection ends. */
  idle() {
    if (this.ended || this.calls.size > 0) return;
    if (this.closing) return; // close() ends it
    if (this.ending !== null) this.#finish(this.ending);
    else if (this.left) this.close('the client closed the connection');
  }

  /** A step out of an event (a write to the disk that failed): the log, not the end of the service; the record goes on at the tick. */
  #guard(fn) { try { fn(); } catch (e) { this.gate.log?.(`tool: ${e.message}`); } }

  #fromServer(line) {
    let v;
    try { v = JSON.parse(line); } catch { this.gate.log?.('tool: the server wrote a line that is not JSON; dropped'); return; }
    // a batch (an older revision's server) message by message
    this.#guard(() => { if (Array.isArray(v)) for (const m of v) this.#serverMessage(m, JSON.stringify(m)); else this.#serverMessage(v, line); });
  }

  #serverMessage(msg, line) {
    if (!isServerMessage(msg)) { this.gate.log?.('tool: the server wrote a line that is neither a request, a notification nor a response; dropped'); return; }
    if (msg.method !== undefined || !validId(msg.id)) { this.out(line); return; }
    const k = idKey(msg.id);
    const call = this.calls.get(k);
    if (call) {
      const rec = this.gate.record(call.domain);
      // the first response waits for the store's COMMITTED (MIP-TOOL-4): it is the call's, another is not
      if (rec?.outcome) this.gate.log?.(`tool: the server answered ${call.name} a second time; dropped`);
      else if (rec?.state === 'forwarding') {
        if (answerOf(msg)) this.gate.response(call, msg, line);
        else this.gate.unobserved(call.domain, 'unobserved', 'the server\'s answer has neither a result nor an error');
      } else this.gate.log?.(`tool: the server answered ${call.name}, a call that was not sent; dropped`);
      return;
    }
    if (this.late.has(k)) { this.gate.lateResponse(this.late.get(k), msg); this.late.delete(k); return; }
    const method = this.passing.get(k);
    if (!this.passing.delete(k)) { this.gate.log?.('tool: the server answered under an id that is no open request\'s; dropped'); return; }
    const less = CAPABILITY_METHODS.includes(method) ? withoutTasks(msg) : null;
    if (less) this.gate.log?.(`tool: the tasks capability was taken out of the server's answer to ${method} (U-238)`);
    this.out(less ? JSON.stringify(less) : line);
  }

  /** The server's end: a call not yet sent is refused, a sent one is RECONCILING, then the connection ends. */
  #serverEnded(why) {
    if (this.ended || this.ending !== null) return;
    this.gate.log?.(`tool: ${why}`);
    this.#endCalls(why);
  }

  /** Every open call by where it is; one whose consumption is under way answers first (idle() then ends the connection). */
  #endCalls(why) {
    this.ending = why;
    for (const call of [...this.calls.values()]) this.#guard(() => this.#endCall(call, why));
    this.idle();
  }

  #endCall(call, why) {
    const state = this.gate.record(call.domain)?.state;
    if (state === 'pending') this.gate.refuse(call.domain, 'upstream', why);
    else if (state === 'forwarding') this.gate.unobserved(call.domain, 'unobserved', why);
  }

  #finish(why) {
    if (this.ended) return;
    this.ended = true;
    this.gate.sessions.delete(this);
    this.conn.end(why);
  }

  /** The gate ends the connection. */
  async close(why) {
    this.closing = this.gate.stopping; // a client that left has nothing to be told
    if (this.ending === null) this.#endCalls(why);
    await this.upstream?.stop();
    this.#finish(why);
  }
}

