// The broker's own outgoing HTTP layer (MIP-MCP-2, MIP-MCP-9): one TLS connection to the validated IP (no name resolution, the
// certificate verified against the host name), one frame, no resend and no redirect following. A dropped connection makes the
// outcome uncertain (`sent` tells whether the frame reached the socket), and the layer does not retry.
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
    sock.on('timeout', () => sock.destroy(new Error('timeout')));
    sock.on('error', (e) => finish({ sent, lost: true, error: e.message }));
    sock.on('close', () => {
      if (!chunks.length) return finish({ sent, lost: true, error: 'the connection closed without a response' });
      try { finish({ sent: true, lost: false, response: parseResponse(new Uint8Array(Buffer.concat(chunks))) }); } catch (e) { finish({ sent, lost: true, error: e.message }); }
    });
  });
}
