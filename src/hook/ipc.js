// hook-gate-1 (MIP 1.2bb, MIP-HOOK-4): the channel between the Claude Code hook process and the hook service, as src/git-hook/ipc.js
// is for git. Claude Code starts the command hook for every tool call; the consumption store, the lease and the in-process issuer
// live in the long-running service. The hook process sends one JSON line { event, stdin, project_dir } over a unix socket and gets one
// JSON line back { exit, stdout, stderr }, which it hands to Claude Code. The only environment value sent is CLAUDE_PROJECT_DIR (the
// workspace of the target, MIP-HOOK-1). A service that is not reachable, or a reply that is not JSON, is exit 2 for PreToolUse (the
// call is blocked, with the reason on stderr) and exit 1 for the two Post events (they cannot block).
import net from 'node:net';
import { EVENTS, MAX_INPUT_BYTES } from './input.js';

/** The longest request line the service reads (the stdin and the envelope). */
export const MAX_LINE = MAX_INPUT_BYTES + 65536;

const unreachable = (event, why) => (event === 'PreToolUse'
  ? { exit: 2, stdout: '', stderr: `riftseal: the hook service is not reachable (${why}); the tool call is blocked\n` }
  : { exit: 1, stdout: '', stderr: `riftseal: the hook service is not reachable (${why})\n` });

/**
 * The service side: { event, stdin, project_dir } → service.handle(...) → { exit, stdout, stderr }. A handler error is exit 2 on
 * PreToolUse (never an allow), exit 1 otherwise.
 */
export function serveHookGate(service, socketPath) {
  const server = net.createServer((sock) => {
    let buf = '';
    let taken = false;
    sock.on('error', () => {});
    sock.on('data', async (d) => {
      if (taken) return; // one request per connection
      buf += d;
      if (buf.length > MAX_LINE) { taken = true; sock.end(`${JSON.stringify(unreachable('PreToolUse', 'the request is too long'))}\n`); return; }
      const nl = buf.indexOf('\n');
      if (nl < 0) return;
      taken = true;
      let req = null;
      let res;
      try {
        req = JSON.parse(buf.slice(0, nl));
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

/** The hook process side. */
export function callHookGate({ event, socketPath, stdin, projectDir }) {
  return new Promise((ok) => {
    const sock = net.createConnection(socketPath);
    let buf = '';
    sock.on('connect', () => sock.write(`${JSON.stringify({ event, stdin, project_dir: projectDir ?? null })}\n`));
    sock.on('data', (d) => { buf += d; });
    sock.on('end', () => {
      try {
        const r = JSON.parse(buf);
        if (!Number.isSafeInteger(r.exit) || typeof r.stdout !== 'string' || typeof r.stderr !== 'string') throw new Error('shape');
        ok(r);
      } catch { ok(unreachable(event, 'a malformed reply')); }
    });
    sock.on('error', (e) => ok(unreachable(event, e.code ?? e.message)));
  });
}
