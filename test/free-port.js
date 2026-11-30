// audit-5 F1 (M23): the ports of the tests. A server the test owns listens on port 0 and takes its port from address() (listenZero):
// nothing can take that port in between. A service of src/ that must be given its port before it listens (its origin URL or its Host
// check is built from the configuration, src/approver/service.js) gets ports from freePort, and its start is made again with fresh
// ports when one was taken in the meantime (EADDRINUSE), at most START_ATTEMPTS times (withFreshPorts); the failed start is closed
// before the next one, so no listener is left behind.
import { createServer } from 'node:net';

export const START_ATTEMPTS = 5;

/** Listens `server` on port 0 of `host`; resolves with the port the system gave. */
export function listenZero(server, host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () => { server.off('error', reject); resolve(server.address().port); });
  });
}

/** A port that was free a moment ago (listen on 0, then close): only for a src/ service that needs its port in advance. */
export async function freePort() {
  const s = createServer();
  const port = await listenZero(s);
  await new Promise((r) => { s.close(r); });
  return port;
}

const inUse = (e) => e?.code === 'EADDRINUSE' || /EADDRINUSE/.test(String(e?.message ?? ''));

/**
 * Starts something that needs `n` ports in advance: `start(ports)` with fresh ports, again on EADDRINUSE (the start must close what it
 * opened before it throws), at most `attempts` times; another error, or the last EADDRINUSE, is thrown.
 */
export async function withFreshPorts(n, start, attempts = START_ATTEMPTS) {
  for (let i = 1; ; i += 1) {
    const ports = [];
    while (ports.length < n) { const p = await freePort(); if (!ports.includes(p)) ports.push(p); }
    try { return await start(ports); } catch (e) { if (!inUse(e) || i >= attempts) throw e; }
  }
}
