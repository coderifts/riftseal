// The PostgreSQL servers of the P10b TLS tests: the test world generates a CA, a server certificate (SAN: localhost,
// 127.0.0.1) and a key (P-256, random scalar; src/fixtures/x509.js) in code, writes them under os.tmpdir() only until the
// container starts, copies them into the container (the key owned by the postgres user, 0600), and starts with `ssl=on`. The pg_hba:
// `hostnossl … reject`, `hostssl … scram-sha-256`, so a plaintext connection is rejected by the server (28000), and it is
// measurable that the client goes over TLS. Test only.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { keyMaterial, buildCertificate, name, toPem, OIDS } from '../../src/fixtures/x509.js';
import { scalarFromLabel } from '../../src/fixtures/ecdsa-p256.js';
import { spkiSha256, tlsPinnedTransport } from '../../src/db/transport.js';
import { PgClient } from '../../src/db/pg-client.js';
import { IMAGE, dockerAvailable } from './pg-server.js';

// the TLS tests start their own container (the CI postgres service is plaintext); skipped without Docker
export const TLS_SKIP = dockerAvailable() ? false : `no Docker / local ${IMAGE} image: the TLS tests are skipped`;

const now = () => Math.floor(Date.now() / 1000);
const freshKey = (label) => keyMaterial(scalarFromLabel(`p10b/${label}/${randomBytes(16).toString('hex')}`));

/** A test CA: { key, name, pem } */
export function testCa(label = 'ca') {
  const key = freshKey(label);
  const caName = name([[OIDS.o, 'RiftSeal P10b test'], [OIDS.cn, `RiftSeal P10b ${label}`]]);
  const der = buildCertificate({ serial: 1, issuer: caName, subject: caName, notBefore: now() - 3600, notAfter: now() + 86400, subjectKey: key, issuerKey: key, ca: true, pathLen: 0 });
  return { key, name: caName, pem: toPem(der) };
}

/** A server certificate issued by the CA: { certPem, keyPem, spki (SHA-256 a SPKI-n) } */
export function serverCert(ca, { cn = 'localhost', san = [{ dns: 'localhost' }, { ip: '127.0.0.1' }], serial = 2 } = {}) {
  const key = freshKey(`server-${serial}`);
  const der = buildCertificate({ serial, issuer: ca.name, subject: name([[OIDS.cn, cn]]), notBefore: now() - 3600, notAfter: now() + 86400, subjectKey: key, issuerKey: ca.key, ca: false, eku: [OIDS.serverAuth], san });
  return { certPem: toPem(der), keyPem: key.pem, spki: spkiSha256(der), der };
}

const HBA = 'local all all trust\nhostnossl all all all reject\nhostssl all all all scram-sha-256\n';

/**
 * TLS PostgreSQL container with the given certificate (with `cert: null` without TLS, with the default pg_hba).
 * @returns { admin, transport, pin: { ca_pem, spki_sha256 }, port, startupMs, stop }
 */
export async function startTlsPg({ ca, cert }) {
  const password = randomBytes(18).toString('hex');
  const dir = mkdtempSync(join(tmpdir(), 'rs-pgtls-'));
  const t0 = Date.now();
  let id = null;
  try {
    writeFileSync(join(dir, 'server.crt'), cert.certPem);
    writeFileSync(join(dir, 'server.key'), cert.keyPem, { mode: 0o600 });
    writeFileSync(join(dir, 'pg_hba.conf'), HBA);
    const script = 'mkdir -p /tmp/tls && cp /rs-tls/* /tmp/tls/ && chown postgres:postgres /tmp/tls/* && chmod 600 /tmp/tls/server.key && '
      + 'exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/tls/server.crt -c ssl_key_file=/tmp/tls/server.key '
      + '-c hba_file=/tmp/tls/pg_hba.conf -c ssl_min_protocol_version=TLSv1.2';
    id = execFileSync('docker', ['run', '-d', '--rm', '-p', '127.0.0.1:0:5432', '-e', `POSTGRES_PASSWORD=${password}`, '-v', `${dir}:/rs-tls:ro`, '--entrypoint', 'sh', IMAGE, '-c', script], { encoding: 'utf8' }).trim();
    const port = Number(execFileSync('docker', ['port', id, '5432/tcp'], { encoding: 'utf8' }).trim().split('\n')[0].split(':').pop());
    const pin = { ca_pem: ca.pem, spki_sha256: cert.spki };
    const transport = tlsPinnedTransport(pin);
    const admin = { host: 'localhost', port, user: 'postgres', password, database: 'postgres', transport };
    await waitTls(admin);
    return { admin, transport, pin, port, startupMs: Date.now() - t0, stop: async () => { execFileSync('docker', ['stop', id], { stdio: 'ignore' }); } };
  } catch (e) {
    if (id) execFileSync('docker', ['stop', id], { stdio: 'ignore' });
    throw e;
  } finally {
    // the key and the certificate stay on the host only until the container starts (the container copied them into its own)
    rmSync(dir, { recursive: true, force: true });
  }
}

async function waitTls(conn) {
  const start = Date.now();
  let last = null;
  while (Date.now() - start < 60000) {
    try {
      const c = await PgClient.connect({ ...conn, connectTimeoutMs: 2000 });
      await c.simple('select 1');
      await c.close();
      return;
    } catch (e) { last = e; await new Promise((ok) => { setTimeout(ok, 250); }); }
  }
  throw new Error(`the TLS PostgreSQL did not respond: ${last?.message}`);
}
