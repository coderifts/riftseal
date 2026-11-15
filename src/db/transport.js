// A DB-adapter szállítási rétege (MIP-DB-15): a PostgreSQL-kliens a startup előtt egy `transport(host, port)` függvénytől kapja a
// nyitott, kétirányú (Duplex) kapcsolatot. A production-út a pinelt TLS: SSLRequest (8 bájt, kód 80877103), a szerver `S`
// válaszára `node:tls` a nyers socketen (`servername` = a hoszt, legalább TLS 1.2, renegotiation nélkül), a tanúsítvány-lánc
// ellenőrzése a telepítési CA-ra (verify-full: lánc és hosztnév), és a szerver SPKI-jának SHA-256 pinje. Bármely eltérés, a
// szerver `N` válasza (TLS nem támogatott) vagy más válasz E_DB_TRANSPORT, a startup előtt: a kliens a szervertől semmit nem olvas.
// A pin telepítési adapter-konfiguráció, nem policy-mező: { dsn_hash, ca_pem?, spki_sha256 } (a policy-sor az 1.2aq döntése).
import { connect as netConnect } from 'node:net';
import { connect as tlsConnect, checkServerIdentity } from 'node:tls';
import { createHash, X509Certificate } from 'node:crypto';
import { PgClientError } from './pg-client.js';

const SSL_REQUEST = Buffer.from([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]); // Int32 8, Int32 80877103
const fail = (message) => new PgClientError('E_DB_TRANSPORT', `${message} (MIP-DB-15)`);
const hex = (b) => Buffer.from(b).toString('hex');

/** A tanúsítvány SPKI-jának (DER SubjectPublicKeyInfo) SHA-256-ja. */
export function spkiSha256(certDer) {
  const spki = new X509Certificate(certDer).publicKey.export({ type: 'spki', format: 'der' });
  return new Uint8Array(createHash('sha256').update(spki).digest());
}

function openTcp(host, port, timeoutMs) {
  return new Promise((ok, no) => {
    const s = netConnect({ host, port });
    const t = setTimeout(() => { s.destroy(); no(fail(`időtúllépés: ${host}:${port}`)); }, timeoutMs);
    s.once('connect', () => { clearTimeout(t); ok(s); });
    s.once('error', (e) => { clearTimeout(t); no(fail(`TCP: ${e.message}`)); });
  });
}

/** Az SSLRequest egybájtos válasza (az első bájt; ha több jön, az a protokoll megsértése). */
function sslAnswer(socket, timeoutMs) {
  return new Promise((ok, no) => {
    const t = setTimeout(() => { socket.destroy(); no(fail('nincs válasz az SSLRequest-re')); }, timeoutMs);
    socket.once('data', (d) => {
      clearTimeout(t);
      if (d.length !== 1) { socket.destroy(); no(fail('az SSLRequest válasza nem egy bájt (puffer-injektálás?)')); return; }
      ok(String.fromCharCode(d[0]));
    });
    socket.once('error', (e) => { clearTimeout(t); no(fail(`TCP: ${e.message}`)); });
    socket.write(SSL_REQUEST);
  });
}

/**
 * @param pin { dsn_hash, ca_pem?, spki_sha256 } vagy null
 * @returns (host, port, { connectTimeoutMs }) → Promise<TLSSocket> (a lánc, a hosztnév és az SPKI-pin ellenőrzése után)
 */
export function tlsPinnedTransport(pin) {
  return async (host, port, { connectTimeoutMs = 10000 } = {}) => {
    if (!pin || !(pin.spki_sha256 instanceof Uint8Array) || pin.spki_sha256.length !== 32) throw fail('nincs SPKI SHA-256 pin');
    const raw = await openTcp(host, port, connectTimeoutMs);
    const answer = await sslAnswer(raw, connectTimeoutMs);
    if (answer !== 'S') { raw.destroy(); throw fail(answer === 'N' ? 'a szerver TLS-t nem támogat (SSLRequest → N)' : `váratlan SSLRequest-válasz: ${answer}`); }
    return new Promise((ok, no) => {
      const tls = tlsConnect({
        socket: raw, servername: host, minVersion: 'TLSv1.2', rejectUnauthorized: true, ...(pin.ca_pem ? { ca: pin.ca_pem } : {}),
        checkServerIdentity: (h, cert) => {
          const err = checkServerIdentity(h, cert);
          if (err) return err;
          const got = spkiSha256(cert.raw);
          return hex(got) === hex(pin.spki_sha256) ? undefined : new Error(`az SPKI SHA-256 nem a pinelt: ${hex(got)}`);
        },
      });
      const t = setTimeout(() => { tls.destroy(); no(fail('TLS-kézfogás időtúllépés')); }, connectTimeoutMs);
      tls.once('secureConnect', () => {
        clearTimeout(t);
        tls.disableRenegotiation();
        ok(tls);
      });
      tls.once('error', (e) => { clearTimeout(t); tls.destroy(); no(fail(`TLS: ${e.code ?? ''} ${e.message}`.trim())); });
    });
  };
}
