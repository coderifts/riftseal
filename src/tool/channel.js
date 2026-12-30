// tool-gate-1 (MIP 1.2be, MIP-TOOL-4): the channel between the shim the client starts and the serve, a unix socket that carries many
// messages in order for as long as the client's session lasts (src/hook/ipc.js is one request and one answer). Each side writes one JSON
// object per line: the shim { t: hello, uid, pid, session_id }, then { t: m, line } per line of the client, or { t: bad, code, why } for
// a line it could not read; the serve { t: m, line } to the client's stdout, { t: e, text } to its stderr (the server's stderr) and
// { t: end, why }. The bytes are kept as Buffers and decoded per whole line, so a multi-byte character on a chunk boundary stays one.
// The end of the shim's side (the client's EOF, or the shim gone) is the client's EOF for the gate.
import net from 'node:net';

const NL = 0x0a;
/** The longest MCP line the gate reads, in bytes, and the longest channel line (a JSON string of that line at most doubles it). */
export const MAX_LINE = 16 << 20;
export const MAX_CHANNEL_LINE = 2 * MAX_LINE + 4096;
export const HELLO_TIMEOUT_MS = 10000;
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

/** One object per line on a socket or stream that may be gone. */
export const writer = (stream) => (obj) => { if (!stream.destroyed && stream.writable) stream.write(`${JSON.stringify(obj)}\n`); };

/**
 * The serve's side: gate.connect({ hello, out (line), err (text), end (why) }) → a session with line (text), bad (code, why), gone ().
 * @returns Promise<net.Server> (its `sockets` the open connections)
 */
export function serveToolGate(gate, socketPath, { helloTimeoutMs = HELLO_TIMEOUT_MS } = {}) {
  const sockets = new Set();
  const server = net.createServer({ allowHalfOpen: true }, (sock) => {
    sockets.add(sock);
    const send = writer(sock);
    let session = null;
    const timer = setTimeout(() => { if (!session) sock.destroy(); }, helloTimeoutMs);
    timer.unref?.();
    const end = (why) => { send({ t: 'end', why }); sock.end(); };
    const reader = new LineReader({
      max: MAX_CHANNEL_LINE,
      onBad: () => sock.destroy(),
      onLine: (text) => {
        let m;
        try { m = JSON.parse(text); } catch { sock.destroy(); return; }
        if (!session) {
          if (m?.t !== 'hello') { sock.destroy(); return; }
          clearTimeout(timer);
          session = gate.connect({ hello: m, out: (line) => send({ t: 'm', line }), err: (t) => send({ t: 'e', text: t }), end });
        } else if (m?.t === 'm' && typeof m.line === 'string') session.line(m.line);
        else if (m?.t === 'bad') session.bad(m.code === 'E_MCP_JSON' ? 'E_MCP_JSON' : 'E_MCP_FRAME', String(m.why).slice(0, 200));
        else sock.destroy();
      },
    });
    sock.on('data', (d) => reader.push(d));
    sock.on('error', () => {});
    sock.on('end', () => { if (session) session.gone(); else sock.destroy(); });
    sock.on('close', () => { clearTimeout(timer); sockets.delete(sock); session?.gone(); });
  });
  server.sockets = sockets;
  return new Promise((ok, fail) => { server.once('error', fail); server.listen(socketPath, () => ok(server)); });
}
