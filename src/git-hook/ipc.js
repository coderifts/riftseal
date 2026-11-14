// A hook-folyamat és a fogyasztási pont szolgáltatása közti csatorna. A git a hookot külön folyamatként indítja minden pushra, a
// consume store, a lease és a kibocsátói kliens viszont a hook szerverének hosszan futó szolgáltatásában él: a hook-folyamat a
// stdin-t és a hook-környezet zárt listáját egy unix socketen küldi (egy JSON-sor), és a választ (kilépési kód, stderr) adja vissza a
// gitnek. A relatív utak (a hookban a GIT_DIR gyakran „.”) a hook munkakönyvtárához képest abszolútak lesznek.
import net from 'node:net';
import { resolve } from 'node:path';

export const HOOKS = Object.freeze(['pre-receive', 'post-receive']);
const PATH_KEYS = ['GIT_DIR', 'GIT_QUARANTINE_PATH', 'GIT_OBJECT_DIRECTORY'];
const PASS = /^(GIT_DIR|GIT_QUARANTINE_PATH|GIT_OBJECT_DIRECTORY|GIT_ALTERNATE_OBJECT_DIRECTORIES|GIT_PUSH_OPTION_COUNT|GIT_PUSH_OPTION_\d+|GIT_PUSH_CERT|GIT_PUSH_CERT_SIGNER|GIT_PUSH_CERT_KEY|GIT_PUSH_CERT_STATUS|GIT_PUSH_CERT_NONCE|GIT_PUSH_CERT_NONCE_STATUS|GIT_PUSH_CERT_NONCE_SLOP)$/;

/** A hook-környezet zárt listája, az utak abszolút alakban. */
export function hookEnv(env, cwd) {
  const out = Object.fromEntries(Object.entries(env).filter(([k, v]) => PASS.test(k) && typeof v === 'string'));
  for (const k of PATH_KEYS) if (out[k]) out[k] = resolve(cwd, out[k]);
  if (out.GIT_ALTERNATE_OBJECT_DIRECTORIES) out.GIT_ALTERNATE_OBJECT_DIRECTORIES = out.GIT_ALTERNATE_OBJECT_DIRECTORIES.split(':').map((p) => resolve(cwd, p)).join(':');
  return out;
}

/** A szolgáltatás oldala: { hook, stdin, env } → { exit, stderr }. A kezelő hibája elutasítás (nem 0), nem engedés. */
export function serveHooks(service, socketPath) {
  const server = net.createServer((sock) => {
    let buf = '';
    let taken = false;
    sock.on('data', async (d) => {
      if (taken) return; // kapcsolatonként egy kérés: a sor utáni bájtok nem indítanak második kezelést
      buf += d;
      const nl = buf.indexOf('\n');
      if (nl < 0) return;
      taken = true;
      let res;
      try {
        const req = JSON.parse(buf.slice(0, nl));
        if (!HOOKS.includes(req.hook)) throw new Error(`ismeretlen hook: ${req.hook}`);
        res = await (req.hook === 'pre-receive' ? service.preReceive(req) : service.postReceive(req));
      } catch (e) {
        res = { exit: 1, stderr: `riftseal: a hook-szolgáltatás hibája: ${e.message}\n` };
      }
      sock.end(`${JSON.stringify({ exit: res.exit, stderr: res.stderr })}\n`);
    });
  });
  return new Promise((ok, fail) => { server.once('error', fail); server.listen(socketPath, () => ok(server)); });
}

/** A hook-folyamat oldala. Elérhetetlen szolgáltatásnál a pre-receive elutasít (exit 1). */
export function callHookService({ hook, socketPath, stdin, env }) {
  return new Promise((ok) => {
    const sock = net.createConnection(socketPath);
    let buf = '';
    sock.on('connect', () => sock.write(`${JSON.stringify({ hook, stdin, env })}\n`));
    sock.on('data', (d) => { buf += d; });
    sock.on('end', () => {
      try { ok(JSON.parse(buf)); } catch { ok({ exit: 1, stderr: 'riftseal: a hook-szolgáltatás válasza hibás\n' }); }
    });
    sock.on('error', (e) => ok({ exit: 1, stderr: `riftseal: a hook-szolgáltatás nem érhető el (${e.code ?? e.message})\n` }));
  });
}
