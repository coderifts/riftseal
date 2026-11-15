// The channel between the hook process and the consumption point service. git starts the hook as a separate process for every push,
// but the consume store, the lease and the issuer client live in the long-running service on the hook server: the hook process sends
// stdin and the closed list of the hook environment over a unix socket (one JSON line), and returns the reply (exit code, stderr) to
// git. Relative paths (in the hook GIT_DIR is often ".") are made absolute against the hook working directory.
import net from 'node:net';
import { resolve } from 'node:path';

export const HOOKS = Object.freeze(['pre-receive', 'post-receive']);
const PATH_KEYS = ['GIT_DIR', 'GIT_QUARANTINE_PATH', 'GIT_OBJECT_DIRECTORY'];
const PASS = /^(GIT_DIR|GIT_QUARANTINE_PATH|GIT_OBJECT_DIRECTORY|GIT_ALTERNATE_OBJECT_DIRECTORIES|GIT_PUSH_OPTION_COUNT|GIT_PUSH_OPTION_\d+|GIT_PUSH_CERT|GIT_PUSH_CERT_SIGNER|GIT_PUSH_CERT_KEY|GIT_PUSH_CERT_STATUS|GIT_PUSH_CERT_NONCE|GIT_PUSH_CERT_NONCE_STATUS|GIT_PUSH_CERT_NONCE_SLOP)$/;

/** The closed list of the hook environment, with paths in absolute form. */
export function hookEnv(env, cwd) {
  const out = Object.fromEntries(Object.entries(env).filter(([k, v]) => PASS.test(k) && typeof v === 'string'));
  for (const k of PATH_KEYS) if (out[k]) out[k] = resolve(cwd, out[k]);
  if (out.GIT_ALTERNATE_OBJECT_DIRECTORIES) out.GIT_ALTERNATE_OBJECT_DIRECTORIES = out.GIT_ALTERNATE_OBJECT_DIRECTORIES.split(':').map((p) => resolve(cwd, p)).join(':');
  return out;
}

/** The service side: { hook, stdin, env } → { exit, stderr }. A handler error is a rejection (non-zero), not an allow. */
export function serveHooks(service, socketPath) {
  const server = net.createServer((sock) => {
    let buf = '';
    let taken = false;
    sock.on('data', async (d) => {
      if (taken) return; // one request per connection: bytes after the line do not start a second handling
      buf += d;
      const nl = buf.indexOf('\n');
      if (nl < 0) return;
      taken = true;
      let res;
      try {
        const req = JSON.parse(buf.slice(0, nl));
        if (!HOOKS.includes(req.hook)) throw new Error(`unknown hook: ${req.hook}`);
        res = await (req.hook === 'pre-receive' ? service.preReceive(req) : service.postReceive(req));
      } catch (e) {
        res = { exit: 1, stderr: `riftseal: hook service error: ${e.message}\n` };
      }
      sock.end(`${JSON.stringify({ exit: res.exit, stderr: res.stderr })}\n`);
    });
  });
  return new Promise((ok, fail) => { server.once('error', fail); server.listen(socketPath, () => ok(server)); });
}

/** The hook process side. If the service is unreachable, pre-receive rejects (exit 1). */
export function callHookService({ hook, socketPath, stdin, env }) {
  return new Promise((ok) => {
    const sock = net.createConnection(socketPath);
    let buf = '';
    sock.on('connect', () => sock.write(`${JSON.stringify({ hook, stdin, env })}\n`));
    sock.on('data', (d) => { buf += d; });
    sock.on('end', () => {
      try { ok(JSON.parse(buf)); } catch { ok({ exit: 1, stderr: 'riftseal: malformed hook service reply\n' }); }
    });
    sock.on('error', (e) => ok({ exit: 1, stderr: `riftseal: hook service unreachable (${e.code ?? e.message})\n` }));
  });
}
