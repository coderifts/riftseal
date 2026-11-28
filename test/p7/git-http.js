// HTTP side of the self-hosted git server for the P7 isolation measurements (MIP-GIT-8): `git http-backend` as CGI (argv, no
// shell), with per-repo authentication. The work repo is publicly readable; the Permit repo and the executor mirror are reachable
// only with the executor identity (Basic auth): 401 without authentication, 403 with another identity (MIP-CONF-221, MIP-CONF-393, MIP-CONF-447).
import http from 'node:http';
import { spawn } from 'node:child_process';
import { trackChild, trackServer } from '../bounded-after.js';

/**
 * @param o { root (the GIT_PROJECT_ROOT), repos: { name: { auth: null | 'user:pass' } }, mirror: { auth } }
 * @returns { url(name), close() }
 */
export async function gitHttpServer({ root, repos, mirror }) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const name = url.pathname.split('/')[1];
    const conf = name === 'mirror' ? mirror : repos[name];
    if (!conf) { res.writeHead(404); res.end(); return; }
    if (conf.auth) {
      const h = req.headers.authorization ?? '';
      if (!h.startsWith('Basic ')) { res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="riftseal"' }); res.end(); return; }
      if (Buffer.from(h.slice(6), 'base64').toString('utf8') !== conf.auth) { res.writeHead(403); res.end(); return; }
    }
    if (name === 'mirror') { res.writeHead(200, { 'content-type': 'application/octet-stream' }); res.end('mirror'); return; }
    const cgi = trackChild(spawn('git', ['http-backend'], {
      env: {
        PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', HOME: root, GIT_PROJECT_ROOT: root, GIT_HTTP_EXPORT_ALL: '1', PATH_INFO: url.pathname,
        REQUEST_METHOD: req.method, QUERY_STRING: url.search.slice(1), CONTENT_TYPE: req.headers['content-type'] ?? '',
        HTTP_CONTENT_ENCODING: req.headers['content-encoding'] ?? '', HTTP_GIT_PROTOCOL: req.headers['git-protocol'] ?? '', REMOTE_USER: conf.auth ? conf.auth.split(':')[0] : '',
      },
    }));
    req.pipe(cgi.stdin);
    const chunks = [];
    cgi.stdout.on('data', (c) => chunks.push(c));
    cgi.on('close', () => {
      const out = Buffer.concat(chunks);
      let sep = out.indexOf('\r\n\r\n'); let skip = 4;
      if (sep < 0) { sep = out.indexOf('\n\n'); skip = 2; }
      const headers = out.slice(0, sep).toString('latin1').split(/\r?\n/).filter(Boolean).map((l) => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 1).trim()]);
      const status = Number(headers.find(([k]) => k.toLowerCase() === 'status')?.[1].split(' ')[0] ?? 200);
      res.writeHead(status, Object.fromEntries(headers.filter(([k]) => k.toLowerCase() !== 'status')));
      res.end(out.slice(sep + skip));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  trackServer(server); // ci-flake-1: closed by the file's bounded after hook if a test leaves it open
  const base = `http://127.0.0.1:${server.address().port}`;
  return { base, url: (name) => `${base}/${name}`, close: () => { server.closeAllConnections?.(); return new Promise((r) => server.close(r)); } };
}
