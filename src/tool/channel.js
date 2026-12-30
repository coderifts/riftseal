// tool-gate-1 (MIP 1.2be, MIP-TOOL-4): the channel between the shim the client starts and the serve, a unix socket that carries many
// messages in order for as long as the client's session lasts (src/hook/ipc.js is one request and one answer). Each side writes one JSON
// object per line: the shim { t: hello, uid, pid, session_id }, then { t: m, line } per line of the client, or { t: bad, code, why } for
// a line it could not read; the serve { t: m, line } to the client's stdout, { t: e, text } to its stderr (the server's stderr) and
// { t: end, why }. The bytes are kept as Buffers and decoded per whole line, so a multi-byte character on a chunk boundary stays one.
// The end of the shim's side (the client's EOF, or the shim gone) is the client's EOF for the gate.
// tool-gate-2: a side that does not take its bytes stops the reading of the other side (readHold): over MAX_UNSENT unsent bytes on a stream
// its source is not read until the stream is drained. A socket that is not read does not tell that its peer is gone, so while the
// client's lines wait the serve writes an empty { t: e } line every HOLD_PROBE_MS: to a shim that is gone the write fails and the
// connection closes. A client that is held longer than HOLD_MAX_MS is ended: its EOF cannot be read, and the shim waits behind it.
import net from 'node:net';

const NL = 0x0a;
/** The longest MCP line the gate reads, in bytes, and the longest channel line: the JSON string of a line that is JSON at most doubles it
 *  (quotes, backslashes, tabs). A raw control character takes six bytes there and is in no JSON: such a line, when it is too long for the
 *  channel, is refused by the shim as E_MCP_JSON (fix-080, src/tool/shim.js). */
export const MAX_LINE = 16 << 20;
export const MAX_CHANNEL_LINE = 2 * MAX_LINE + 4096;
export const HELLO_TIMEOUT_MS = 10000;
/** The unsent bytes a stream may hold before its source is not read, and the probe of a client whose lines wait. */
export const MAX_UNSENT = 8 << 20;
export const HOLD_PROBE_MS = 5000;
export const HOLD_MAX_MS = 300000;
const DECODER = new TextDecoder('utf-8', { fatal: true });

/** Splits a byte stream into lines: onLine(text); onBad(code, why) for a line too long or not UTF-8 (the rest of it is skipped). */
export class LineReader {
  constructor({ max = MAX_LINE, onLine, onBad }) {
    Object.assign(this, { max, onLine, onBad, chunks: [], size: 0, skipping: false });
  }

  push(chunk) {
    let rest = chunk;
    for (let at = rest.indexOf(NL); at >= 0; at = rest.indexOf(NL)) {
      this.#keep(rest.subarray(0, at));
      this.#end();
      rest = rest.subarray(at + 1);
    }
    this.#keep(rest);
  }

  #keep(b) {
    if (this.skipping || b.length === 0) return;
    this.chunks.push(b);
    this.size += b.length;
    if (this.size > this.max) { this.chunks = []; this.skipping = true; }
  }

  #end() {
    const { skipping, chunks, size } = this;
    this.chunks = []; this.size = 0; this.skipping = false;
    if (skipping) { this.onBad('E_MCP_FRAME', `a line longer than ${this.max} bytes`); return; }
    if (size === 0) return;
    let text;
    try { text = DECODER.decode(Buffer.concat(chunks, size)); } catch { this.onBad('E_MCP_JSON', 'a line that is not UTF-8'); return; }
    if (text.trim() !== '') this.onLine(text);
  }
}

/**
 * Holds a source while a sink it feeds has more than `limit` unsent bytes: hold(true) at the first such sink, hold(false) when every one
 * of them is drained, closed or failed. wrote(sink) after each write. The bytes over the limit are those of the one chunk being read.
 */
export function readHold(hold, limit = MAX_UNSENT) {
  const over = new Set();
  return {
    wrote(sink) {
      if (over.has(sink) || sink.destroyed || sink.writableLength <= limit) return;
      over.add(sink);
      const events = ['drain', 'close', 'error'];
      const free = () => {
        for (const e of events) sink.off(e, free);
        over.delete(sink);
        if (over.size === 0) hold(false);
      };
      for (const e of events) sink.on(e, free);
      if (over.size === 1) hold(true);
    },
  };
}

/** One object per line on a socket or stream that may be gone. */
export const writer = (stream) => (obj) => { if (!stream.destroyed && stream.writable) stream.write(`${JSON.stringify(obj)}\n`); };

/**
 * The serve's side: gate.connect({ hello, out (line), refuse (line), err (text), end (why), hold (held),
 * held () (whether the client's lines wait) }) → a session with line (text),
 * bad (code, why), gone (), hold (held); or null, when the gate has ended the connection (it is stopping).
 * @returns Promise<net.Server> (its `sockets` the open connections)
 */
export function serveToolGate(gate, socketPath, { helloTimeoutMs = HELLO_TIMEOUT_MS, probeMs = HOLD_PROBE_MS, holdMaxMs = HOLD_MAX_MS } = {}) {
  const sockets = new Set();
  const server = net.createServer({ allowHalfOpen: true }, (sock) => {
    sockets.add(sock);
    const send = writer(sock);
    let session = null;
    let ended = false; // the gate took no session
    const timer = setTimeout(() => { if (!session) sock.destroy(); }, helloTimeoutMs);
    timer.unref?.();
    // two reasons not to read the client: the server does not take its lines, or the client does not take the gate's own lines
    const reasons = new Set();
    let timers = null;
    const free = () => { clearInterval(timers?.probe); clearTimeout(timers?.max); timers = null; reasons.clear(); sock.resume(); };
    const holdClient = (reason, held) => {
      if (held) reasons.add(reason); else reasons.delete(reason);
      if (reasons.size === 0) { free(); return; }
      sock.pause();
      timers ??= {
        probe: setInterval(() => send({ t: 'e', text: '' }), probeMs).unref(),
        max: setTimeout(() => { gate.log?.(`tool: the client's lines waited ${holdMaxMs / 1000} s for a side that does not read; the connection is ended`); sock.destroy(); }, holdMaxMs).unref(),
      };
    };
    const output = readHold((held) => session?.hold(held));
    const refusals = readHold((held) => holdClient('refusals', held));
    const toClient = (obj) => { send(obj); output.wrote(sock); };
    const end = (why) => { send({ t: 'end', why }); sock.end(); free(); };
    const reader = new LineReader({
      max: MAX_CHANNEL_LINE,
      onBad: () => sock.destroy(),
      onLine: (text) => {
        if (ended) return;
        let m;
        try { m = JSON.parse(text); } catch { sock.destroy(); return; }
        if (!session) {
          if (m?.t !== 'hello') { sock.destroy(); return; }
          clearTimeout(timer);
          session = gate.connect({
            hello: m, out: (line) => toClient({ t: 'm', line }), err: (t) => toClient({ t: 'e', text: t }), end, hold: (held) => holdClient('server', held), held: () => reasons.size > 0,
            refuse: (line) => { toClient({ t: 'm', line }); refusals.wrote(sock); },
          });
          ended = session === null;
        } else if (m?.t === 'm' && typeof m.line === 'string') session.line(m.line);
        else if (m?.t === 'bad') session.bad(m.code === 'E_MCP_JSON' ? 'E_MCP_JSON' : 'E_MCP_FRAME', String(m.why).slice(0, 200));
        else sock.destroy();
      },
    });
    sock.on('data', (d) => reader.push(d));
    sock.on('error', () => {});
    sock.on('end', () => { if (session) session.gone(); else sock.destroy(); });
    sock.on('close', () => { clearTimeout(timer); free(); sockets.delete(sock); session?.gone(); });
  });
  server.sockets = sockets;
  return new Promise((ok, fail) => { server.once('error', fail); server.listen(socketPath, () => ok(server)); });
}
