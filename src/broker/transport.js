// A broker saját kimenő HTTP-rétege (MIP-MCP-2, MIP-MCP-9): egyetlen TLS-kapcsolat a validált IP-re (névfeloldás nélkül, a
// tanúsítványt a hoszt nevére ellenőrizve), egyetlen keret, újraküldés és átirányítás-követés nincs. A kapcsolatbontás a kimenetet
// bizonytalanná teszi (`sent` jelzi, hogy a keret a socketre került-e), és a réteg nem próbálkozik újra.
import { connect } from 'node:tls';
import { parseResponse } from './wire.js';

/** @param o { ip, port, servername, ca, bytes, timeoutMs, inject: { dropAfterWrite } } */
export function sendOnce({ ip, port, servername, ca, bytes, timeoutMs = 5000, inject = {} }) {
  return new Promise((resolve) => {
    let sent = false;
    let done = false;
    const chunks = [];
    const finish = (r) => { if (!done) { done = true; resolve(r); } };
    const sock = connect({ host: ip, port, servername, ca, rejectUnauthorized: true, timeout: timeoutMs }, () => {
      sock.write(Buffer.from(bytes), () => {
        sent = true;
        if (inject.dropAfterWrite) sock.destroy();
      });
    });
    sock.on('data', (c) => chunks.push(c));
    sock.on('timeout', () => sock.destroy(new Error('időtúllépés')));
    sock.on('error', (e) => finish({ sent, lost: true, error: e.message }));
    sock.on('close', () => {
      if (!chunks.length) return finish({ sent, lost: true, error: 'a kapcsolat válasz nélkül zárult' });
      try { finish({ sent: true, lost: false, response: parseResponse(new Uint8Array(Buffer.concat(chunks))) }); } catch (e) { finish({ sent, lost: true, error: e.message }); }
    });
  });
}
