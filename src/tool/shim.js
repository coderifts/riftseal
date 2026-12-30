// tool-gate-1 (MIP 1.2be, MIP-TOOL-4, MIP-TOOL-7): the shim the MCP client starts as its stdio server (riftseal-tool shim --tool-dir
// <dir>). It holds no key, no configuration and no command of the real server: it carries the client's lines to the serve's socket and
// the serve's lines back. Of its environment it sends one value, CLAUDE_CODE_SESSION_ID (the atomicity domain, U-233), beside its uid and
// pid; no other name or value of the environment leaves the process (the client's variables hold API keys). When the serve is not there,
// or ends the connection, the shim says so on stderr and exits 1: the client then has no server, and no tool call goes anywhere.
// fix-080: a line whose form on the channel is longer than the channel takes has raw control characters, so it is no JSON: E_MCP_JSON.
// tool-gate-2: it reads neither side while the other side has more than 8 MiB it did not take (src/tool/channel.js readHold).
import net from 'node:net';
import { LineReader, MAX_CHANNEL_LINE, readHold, writer } from './channel.js';

export const SESSION_VAR = 'CLAUDE_CODE_SESSION_ID';

/** @param o { socketPath, stdin, stdout, stderr, env, uid, pid } @returns Promise<exit code> */
export function runShim({ socketPath, stdin, stdout, stderr, env, uid = process.getuid?.() ?? null, pid = process.pid }) {
  return new Promise((done) => {
    const sock = net.createConnection(socketPath);
    const send = writer(sock);
    let connected = false;
    let clientEnded = false;
    let error = null;
    let why = null;
    const input = readHold((held) => (held ? stdin.pause() : stdin.resume()));
    const output = readHold((held) => (held ? sock.pause() : sock.resume()));
    const toServe = (obj) => { send(obj); input.wrote(sock); };
    const toClient = (stream, text) => { stream.write(text); output.wrote(stream); };
    const carry = (line) => {
      const m = { t: 'm', line };
      toServe(Buffer.byteLength(JSON.stringify(m)) <= MAX_CHANNEL_LINE ? m : { t: 'bad', code: 'E_MCP_JSON', why: 'a line with control characters' });
    };
    const fromClient = new LineReader({ onLine: carry, onBad: (code, w) => toServe({ t: 'bad', code, why: w }) });
    const fromServe = new LineReader({
      max: MAX_CHANNEL_LINE,
      onBad: () => sock.destroy(),
      onLine: (text) => {
        let m;
        try { m = JSON.parse(text); } catch { sock.destroy(); return; }
        if (m.t === 'm') toClient(stdout, `${m.line}\n`);
        else if (m.t === 'e') toClient(stderr, m.text);
        else if (m.t === 'end') why = m.why;
      },
    });
    const eof = () => { if (!clientEnded) { clientEnded = true; sock.end(); } };
    sock.on('connect', () => {
      connected = true;
      send({ t: 'hello', uid, pid, session_id: env[SESSION_VAR] ?? null });
      stdin.on('data', (d) => fromClient.push(d));
      stdin.on('end', eof);
      stdin.on('error', eof);
    });
    stdout.on('error', eof); // the client closed its end
    stderr.on('error', () => {}); // nobody reads it: the messages go on
    sock.on('data', (d) => fromServe.push(d));
    sock.on('error', (e) => { error = e.code ?? e.message; });
    sock.on('close', () => {
      if (clientEnded) { done(0); return; }
      stderr.write(`riftseal-tool shim: ${connected ? `the tool gate ended the connection${why ? ` (${why})` : ''}` : `the tool gate's serve is not reachable (${error} at ${socketPath}); start riftseal-tool serve`}\n`);
      done(1);
    });
  });
}
