// The transport layer of the DB adapter (MIP-DB-15): before startup the PostgreSQL client gets the open, bidirectional (Duplex)
// connection from a `transport(host, port)` function. The production path is pinned TLS: SSLRequest (8 bytes, code 80877103), on the
// server's `S` reply `node:tls` on the raw socket (`servername` = the host, at least TLS 1.2, without renegotiation), verification
// of the certificate chain against the deployment CA (verify-full: chain and host name), and a SHA-256 pin of the server SPKI. Any
// mismatch, the server's `N` reply (TLS not supported) or another reply is E_DB_TRANSPORT, before startup: the client reads nothing from the server.
// The pin is deployment adapter configuration, not a policy field: { dsn_hash, ca_pem?, spki_sha256 } (the policy row is the 1.2aq decision).
import { connect as netConnect } from 'node:net';
import { connect as tlsConnect, checkServerIdentity } from 'node:tls';
import { createHash, X509Certificate } from 'node:crypto';
import { PgClientError } from './pg-client.js';

const SSL_REQUEST = Buffer.from([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]); // Int32 8, Int32 80877103
const fail = (message) => new PgClientError('E_DB_TRANSPORT', `${message} (MIP-DB-15)`);
const hex = (b) => Buffer.from(b).toString('hex');

/** The SHA-256 of the certificate SPKI (DER SubjectPublicKeyInfo). */
export function spkiSha256(certDer) {
  const spki = new X509Certificate(certDer).publicKey.export({ type: 'spki', format: 'der' });
  return new Uint8Array(createHash('sha256').update(spki).digest());
}

function openTcp(host, port, timeoutMs) {
  return new Promise((ok, no) => {
    const s = netConnect({ host, port });
    const t = setTimeout(() => { s.destroy(); no(fail(`timeout: ${host}:${port}`)); }, timeoutMs);
    s.once('connect', () => { clearTimeout(t); ok(s); });
    s.once('error', (e) => { clearTimeout(t); no(fail(`TCP: ${e.message}`)); });
  });
}

/** The one-byte SSLRequest reply (the first byte; more bytes are a protocol violation). */
function sslAnswer(socket, timeoutMs) {
  return new Promise((ok, no) => {
    const t = setTimeout(() => { socket.destroy(); no(fail('no reply to the SSLRequest')); }, timeoutMs);
    socket.once('data', (d) => {
      clearTimeout(t);
      if (d.length !== 1) { socket.destroy(); no(fail('the SSLRequest reply is not one byte (buffer injection?)')); return; }
      ok(String.fromCharCode(d[0]));
    });
    socket.once('error', (e) => { clearTimeout(t); no(fail(`TCP: ${e.message}`)); });
    socket.write(SSL_REQUEST);
  });
}

/**
 * @param pin { dsn_hash, ca_pem?, spki_sha256 } or null
 * @returns (host, port, { connectTimeoutMs }) → Promise<TLSSocket> (after verifying the chain, the host name and the SPKI pin)
 */
export function tlsPinnedTransport(pin) {
  return async (host, port, { connectTimeoutMs = 10000 } = {}) => {
    if (!pin || !(pin.spki_sha256 instanceof Uint8Array) || pin.spki_sha256.length !== 32) throw fail('no SPKI SHA-256 pin');
    const raw = await openTcp(host, port, connectTimeoutMs);
    const answer = await sslAnswer(raw, connectTimeoutMs);
    if (answer !== 'S') { raw.destroy(); throw fail(answer === 'N' ? 'the server does not support TLS (SSLRequest → N)' : `unexpected SSLRequest reply: ${answer}`); }
    return new Promise((ok, no) => {
      const tls = tlsConnect({
        socket: raw, servername: host, minVersion: 'TLSv1.2', rejectUnauthorized: true, ...(pin.ca_pem ? { ca: pin.ca_pem } : {}),
        checkServerIdentity: (h, cert) => {
          const err = checkServerIdentity(h, cert);
          if (err) return err;
          const got = spkiSha256(cert.raw);
          return hex(got) === hex(pin.spki_sha256) ? undefined : new Error(`the SPKI SHA-256 is not the pinned one: ${hex(got)}`);
        },
      });
      const t = setTimeout(() => { tls.destroy(); no(fail('TLS handshake timeout')); }, connectTimeoutMs);
      tls.once('secureConnect', () => {
        clearTimeout(t);
        tls.disableRenegotiation();
        ok(tls);
      });
      tls.once('error', (e) => { clearTimeout(t); tls.destroy(); no(fail(`TLS: ${e.code ?? ''} ${e.message}`.trim())); });
    });
  };
}
