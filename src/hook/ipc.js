// hook-gate-1 (MIP 1.2bb, MIP-HOOK-4): the channel between the Claude Code hook process and the hook service, as src/git-hook/ipc.js
// is for git. Claude Code starts the command hook for every tool call; the consumption store, the lease and the in-process issuer
// live in the long-running service. The hook process sends one JSON line { event, stdin, project_dir } over a unix socket and gets one
// JSON line back { exit, stdout, stderr }, which it hands to Claude Code. The only environment value sent is CLAUDE_PROJECT_DIR (the
// workspace of the target, MIP-HOOK-1). A service that is not reachable, or a reply that is not JSON, is exit 2 for PreToolUse (the
// call is blocked, with the reason on stderr) and exit 1 for the two Post events (they cannot block).
// fix-060 (MIP 1.2bc, review-060 Note 10): both sides keep the chunks as bytes and read the JSON from the whole byte sequence (a
// multi-byte UTF-8 character on a chunk boundary stays one character); the hook process waits at most the window + 60 s
// (HOOK_CALL_MARGIN_S), then it is exit 2 on PreToolUse and exit 1 on a Post event. review-060 Note 8: the line { "ping": true } is
// answered with { "pong": true, "workspace" } (riftseal-hook check (c)).
// gitea-gate-1 (MIP 1.2bd, review-061 Note d): the service side closes a connection whose request line has not ended within the window
// + 60 s (HOOK_CALL_MARGIN_S), so a client that sends no newline does not hold a connection open.
import net from 'node:net';
import { EVENTS, MAX_INPUT_BYTES } from './input.js';
import { HOOK_WAIT_DEFAULT_S } from './service.js';

/** The longest request line the service reads, in bytes (the stdin and the envelope). */
export const MAX_LINE = MAX_INPUT_BYTES + 65536;
/** fix-060: the hook process's own deadline is the window and this margin (the settings entry's timeout is the window + 30 s). */
export const HOOK_CALL_MARGIN_S = 60;
const NL = 0x0a;

const unreachable = (event, why) => (event === 'PreToolUse'
  ? { exit: 2, stdout: '', stderr: `riftseal: the hook service is not reachable (${why}); the tool call is blocked\n` }
  : { exit: 1, stdout: '', stderr: `riftseal: the hook service is not reachable (${why})\n` });

/**
 * The service side: { event, stdin, project_dir } → service.handle(...) → { exit, stdout, stderr }. A handler error is exit 2 on
 * PreToolUse (never an allow), exit 1 otherwise.
 */
export function serveHookGate(service, socketPath, { deadlineMs = hookCallDeadlineMs(service?.waitS ?? HOOK_WAIT_DEFAULT_S) } = {}) {
  const server = net.createServer((sock) => {
    const chunks = [];
    let size = 0;
    let taken = false;
    // gitea-gate-1 (MIP 1.2bd, review-061 Note d): a connection whose request line does not end within the window + 60 s (no newline,
    // below MAX_LINE) is closed; the timer stops when the line is there
    const timer = setTimeout(() => { if (!taken) { taken = true; sock.destroy(); } }, deadlineMs);
    timer.unref?.();
    sock.on('close', () => clearTimeout(timer));
    sock.on('error', () => {});
    sock.on('data', async (d) => {
      if (taken) return; // one request per connection
      const at = d.indexOf(NL);
      chunks.push(d);
      size += d.length;
      if ((at < 0 ? size : size - d.length + at) > MAX_LINE) { taken = true; clearTimeout(timer); sock.end(`${JSON.stringify(unreachable('PreToolUse', 'the request is too long'))}\n`); return; }
      if (at < 0) return;
      taken = true;
      clearTimeout(timer);
      const line = Buffer.concat(chunks, size).subarray(0, size - d.length + at).toString('utf8');
      let req = null;
      let res;
      try {
        req = JSON.parse(line);
        if (req?.ping === true && Object.keys(req).length === 1) { sock.end(`${JSON.stringify({ pong: true, workspace: service.workspace ?? null })}\n`); return; }
        if (!EVENTS.includes(req?.event)) throw new Error(`unknown hook event: ${String(req?.event).slice(0, 64)}`);
        res = await service.handle({ event: req.event, stdin: String(req.stdin ?? ''), projectDir: req.project_dir ?? null });
      } catch (e) {
        res = { exit: req?.event === 'PreToolUse' || !req ? 2 : 1, stdout: '', stderr: `riftseal: hook service error: ${e.message}\n` };
      }
      sock.end(`${JSON.stringify({ exit: res.exit, stdout: res.stdout ?? '', stderr: res.stderr ?? '' })}\n`);
    });
  });
  return new Promise((ok, fail) => { server.once('error', fail); server.listen(socketPath, () => ok(server)); });
}

/** One line to the socket and the one line back, as bytes, within `deadlineMs`. @returns { line } or { error } */
function exchange(socketPath, line, deadlineMs) {
  return new Promise((ok) => {
    const sock = net.createConnection(socketPath);
    const chunks = [];
    let done = false;
    const finish = (r) => { if (done) return; done = true; clearTimeout(timer); sock.destroy(); ok(r); };
    const timer = setTimeout(() => finish({ error: `no answer within ${Math.ceil(deadlineMs / 1000)} s` }), deadlineMs);
    sock.on('connect', () => sock.write(line));
    sock.on('data', (d) => { chunks.push(d); });
    sock.on('end', () => finish({ line: Buffer.concat(chunks).toString('utf8') }));
    sock.on('error', (e) => finish({ error: e.code ?? e.message }));
  });
}

/** fix-060: the hook process's deadline for one call, in ms: the window + HOOK_CALL_MARGIN_S. */
export const hookCallDeadlineMs = (waitS = HOOK_WAIT_DEFAULT_S) => (waitS + HOOK_CALL_MARGIN_S) * 1000;

/** The hook process side. @param o { event, socketPath, stdin, projectDir, waitS (the window), deadlineMs (default: the window + 60 s) } */
export async function callHookGate({ event, socketPath, stdin, projectDir, waitS = HOOK_WAIT_DEFAULT_S, deadlineMs = hookCallDeadlineMs(waitS) }) {
  const x = await exchange(socketPath, `${JSON.stringify({ event, stdin, project_dir: projectDir ?? null })}\n`, deadlineMs);
  if (x.error) return unreachable(event, x.error);
  try {
    const r = JSON.parse(x.line);
    if (!Number.isSafeInteger(r.exit) || typeof r.stdout !== 'string' || typeof r.stderr !== 'string') throw new Error('shape');
    return r;
  } catch { return unreachable(event, 'a malformed reply'); }
}

/** fix-060 (review-060 Note 8): one ping request. @returns { workspace } or { error } */
export async function pingHookGate(socketPath, { deadlineMs = 5000 } = {}) {
  const x = await exchange(socketPath, `${JSON.stringify({ ping: true })}\n`, deadlineMs);
  if (x.error) return { error: x.error };
  try {
    const r = JSON.parse(x.line);
    if (r?.pong !== true) throw new Error('shape');
    return { workspace: typeof r.workspace === 'string' ? r.workspace : null };
  } catch { return { error: 'the answer is not a pong' }; }
}
