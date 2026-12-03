// The PostgreSQL server of the P10 DB tests: with `RIFTSEAL_PG_URL` (the CI `services: postgres`) that one, otherwise an own,
// fresh `docker.io/library/postgres:16-alpine` container (`docker run -d --rm -p 127.0.0.1:0:5432`), the assigned port from `docker port`,
// waiting for the startup response (TCP connection and successful authentication, without `pg_isready`), and `docker stop` at
// the end. If neither is available (or `RIFTSEAL_NO_DOCKER=1`), the DB tests are skipped (the swtpm pattern, test/p2a/tpm-world.js).
// The helper does not touch the running `demo-db-1` container: it only starts and stops its own unnamed container.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { PgClient } from '../../src/db/pg-client.js';
import { plainTransportForTests } from './db-world.js';

// audit-7: the image by its full reference. On Docker Desktop's containerd image store (Docker 29.1.3, measured 2026-12-03) the
// short name stopped resolving after a run of the DB tests (`docker image inspect postgres:16-alpine`: No such image, while
// `docker images` listed it and the full reference resolved), so the detector skipped 43 tests on a machine that had the image.
export const IMAGE = 'docker.io/library/postgres:16-alpine';
const URL_ENV = process.env.RIFTSEAL_PG_URL;

export function dockerAvailable() {
  if (process.env.RIFTSEAL_NO_DOCKER === '1') return false;
  try { execFileSync('docker', ['image', 'inspect', IMAGE], { stdio: 'ignore', timeout: 15000 }); return true; } catch { return false; }
}

export const PG_SKIP = URL_ENV ? false : dockerAvailable() ? false : `no PostgreSQL: neither RIFTSEAL_PG_URL nor a local ${IMAGE} image with Docker (the DB tests are skipped)`;

const sleep = (ms) => new Promise((ok) => { setTimeout(ok, ms); });

async function waitReady(conn, deadlineMs) {
  const start = Date.now();
  let last = null;
  while (Date.now() - start < deadlineMs) {
    try {
      const c = await PgClient.connect({ ...conn, transport: plainTransportForTests, connectTimeoutMs: 2000 });
      await c.simple('select 1');
      await c.close();
      return Date.now() - start;
    } catch (e) { last = e; await sleep(200); }
  }
  throw new Error(`PostgreSQL did not respond within ${deadlineMs} ms: ${last?.message}`);
}

/** @returns { admin: { host, port, user, password, database }, startupMs, containerId, stop } */
export async function startPg() {
  if (URL_ENV) {
    const u = new URL(URL_ENV);
    const admin = { host: u.hostname, port: Number(u.port || 5432), user: decodeURIComponent(u.username), password: decodeURIComponent(u.password), database: u.pathname.slice(1) || 'postgres' };
    return { admin, startupMs: await waitReady(admin, 60000), containerId: null, stop: async () => {} };
  }
  const password = randomBytes(18).toString('hex');
  const t0 = Date.now();
  const id = execFileSync('docker', ['run', '-d', '--rm', '-p', '127.0.0.1:0:5432', '-e', `POSTGRES_PASSWORD=${password}`, IMAGE], { encoding: 'utf8' }).trim();
  try {
    const port = Number(execFileSync('docker', ['port', id, '5432/tcp'], { encoding: 'utf8' }).trim().split('\n')[0].split(':').pop());
    const admin = { host: '127.0.0.1', port, user: 'postgres', password, database: 'postgres' };
    await waitReady(admin, 60000);
    return { admin, startupMs: Date.now() - t0, containerId: id, stop: async () => { execFileSync('docker', ['stop', id], { stdio: 'ignore' }); } };
  } catch (e) {
    execFileSync('docker', ['stop', id], { stdio: 'ignore' });
    throw e;
  }
}
