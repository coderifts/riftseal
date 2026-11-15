// A P10 DB-tesztjeinek PostgreSQL-szervere: a `RIFTSEAL_PG_URL` (a CI `services: postgres`-e) mellett az, különben egy saját,
// friss `postgres:16-alpine` konténer (`docker run -d --rm -p 127.0.0.1:0:5432`), a kiosztott port a `docker port`-ból, a
// várakozás a startup-válaszig (TCP-kapcsolat és sikeres hitelesítés, `pg_isready` nélkül), és a végén `docker stop`. Ha egyik
// sem elérhető (vagy `RIFTSEAL_NO_DOCKER=1`), a DB-tesztek skip-pel futnak (a swtpm-minta, test/p2a/tpm-world.js). A futó
// `demo-db-1` konténerhez a helper nem nyúl: csak a saját, név nélküli konténerét indítja és állítja le.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { PgClient } from '../../src/db/pg-client.js';
import { plainTransportForTests } from './db-world.js';

export const IMAGE = 'postgres:16-alpine';
const URL_ENV = process.env.RIFTSEAL_PG_URL;

export function dockerAvailable() {
  if (process.env.RIFTSEAL_NO_DOCKER === '1') return false;
  try { execFileSync('docker', ['image', 'inspect', IMAGE], { stdio: 'ignore', timeout: 15000 }); return true; } catch { return false; }
}

export const PG_SKIP = URL_ENV ? false : dockerAvailable() ? false : `nincs PostgreSQL: sem RIFTSEAL_PG_URL, sem helyi ${IMAGE} image Dockerrel (a DB-tesztek skip-pel futnak)`;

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
  throw new Error(`a PostgreSQL nem válaszolt ${deadlineMs} ms alatt: ${last?.message}`);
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
