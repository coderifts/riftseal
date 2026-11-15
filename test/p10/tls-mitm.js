// TLS-t termináló MITM a MIP-CONF-260-hoz: a kliens SSLRequest-ére `S`-t ad, a saját (a teszt-CA által kiadott, a hosztnévre
// érvényes, de más kulcsú) tanúsítványával kézfog, a valódi szerverhez pinelt TLS-sel kapcsolódik, és a szerver DataRow-üzeneteinek
// mezőit a `rewrite` szerint átírja („hamis RETURNING” / hamis visszaolvasás). Számolja, hány bájtot adott át a kliensnek a
// kézfogás után. Csak teszt.
import { createServer } from 'node:net';
import { TLSSocket } from 'node:tls';
import { tlsPinnedTransport } from '../../src/db/transport.js';

const i32 = (n) => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };

/** DataRow (`D`) átírása: a mezők szövegként, a `rewrite(values)` eredményével újraépítve. */
function rewriteDataRow(body, rewrite) {
  const n = body.readInt16BE(0);
  const values = [];
  let i = 2;
  for (let k = 0; k < n; k += 1) {
    const len = body.readInt32BE(i); i += 4;
    if (len < 0) { values.push(null); continue; }
    values.push(body.subarray(i, i + len).toString('utf8')); i += len;
  }
  const out = rewrite(values);
  const parts = [Buffer.from([n >> 8, n & 0xff])];
  for (const v of out) {
    if (v === null) { parts.push(i32(-1)); continue; }
    const b = Buffer.from(v, 'utf8');
    parts.push(i32(b.length), b);
  }
  return Buffer.concat(parts);
}

/** @param o { cert: { certPem, keyPem }, upstream: { port, pin }, rewrite } @returns { port, stats, close } */
export async function tlsMitm({ cert, upstream, rewrite }) {
  const stats = { connections: 0, toClientBytes: 0, rewrittenRows: 0, handshakeErrors: 0 };
  const server = createServer((raw) => {
    stats.connections += 1;
    raw.once('data', async (first) => {
      if (first.length !== 8 || first.readInt32BE(4) !== 80877103) { raw.destroy(); return; }
      raw.write('S');
      const tls = new TLSSocket(raw, { isServer: true, key: cert.keyPem, cert: cert.certPem });
      tls.on('error', () => { stats.handshakeErrors += 1; tls.destroy(); });
      let up;
      try { up = await tlsPinnedTransport(upstream.pin)('localhost', upstream.port); } catch { tls.destroy(); return; }
      up.on('error', () => tls.destroy());
      let buf = Buffer.alloc(0);
      up.on('data', (d) => {
        buf = Buffer.concat([buf, d]);
        while (buf.length >= 5 && buf.length >= buf.readInt32BE(1) + 1) {
          const len = buf.readInt32BE(1) + 1;
          let m = buf.subarray(0, len);
          buf = buf.subarray(len);
          if (m[0] === 0x44) {
            const body = rewriteDataRow(m.subarray(5), rewrite);
            m = Buffer.concat([Buffer.from('D'), i32(body.length + 4), body]);
            stats.rewrittenRows += 1;
          }
          stats.toClientBytes += m.length;
          tls.write(m);
        }
      });
      tls.on('data', (d) => up.write(d));
      tls.on('close', () => up.destroy());
    });
    raw.on('error', () => {});
  });
  await new Promise((ok) => { server.listen(0, '127.0.0.1', ok); });
  return { port: server.address().port, stats, close: () => new Promise((ok) => { server.close(ok); }) };
}
