// Transaction-mode mini pooler for MIP-CONF-344 (the pgbouncer `pool_mode = transaction` behavior): it gives the client its own
// startup response (AuthenticationOk, ParameterStatus, BackendKeyData with the pid of the first backend, ReadyForQuery), holds
// two pre-authenticated backend connections to the server, and after every idle ReadyForQuery (`I`) it sends the next request
// batch to the other backend. Test only.
import { createServer } from 'node:net';
import { PgClient } from '../../src/db/pg-client.js';

const i32 = (n) => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };
const msg = (type, body) => Buffer.concat([Buffer.from(type, 'ascii'), i32(body.length + 4), body]);
const param = (k, v) => msg('S', Buffer.from(`${k}\0${v}\0`, 'utf8'));

/** @returns { port, close } */
export async function miniPooler(target) {
  const backends = [await PgClient.connect(target), await PgClient.connect(target)];
  const server = createServer((client) => {
    let started = false;
    let cbuf = Buffer.alloc(0);
    let cur = 0;
    const bbufs = [Buffer.alloc(0), Buffer.alloc(0)];
    backends.forEach((b, i) => {
      b.socket.removeAllListeners('data');
      b.socket.on('data', (d) => {
        bbufs[i] = Buffer.concat([bbufs[i], d]);
        while (bbufs[i].length >= 5 && bbufs[i].length >= bbufs[i].readInt32BE(1) + 1) {
          const len = bbufs[i].readInt32BE(1) + 1;
          const m = bbufs[i].subarray(0, len);
          bbufs[i] = bbufs[i].subarray(len);
          client.write(m);
          if (m[0] === 0x5a && m[5] === 0x49) cur = 1 - cur; // ReadyForQuery 'I': the next batch goes to the other backend
        }
      });
    });
    client.on('data', (d) => {
      cbuf = Buffer.concat([cbuf, d]);
      if (!started) {
        if (cbuf.length < 4 || cbuf.length < cbuf.readInt32BE(0)) return;
        cbuf = cbuf.subarray(cbuf.readInt32BE(0));
        started = true;
        const key = Buffer.concat([i32(backends[0].backendPid), i32(0)]);
        client.write(Buffer.concat([msg('R', i32(0)), param('server_version', '16'), param('client_encoding', 'UTF8'), msg('K', key), msg('Z', Buffer.from('I'))]));
      }
      while (cbuf.length >= 5 && cbuf.length >= cbuf.readInt32BE(1) + 1) {
        const len = cbuf.readInt32BE(1) + 1;
        const m = cbuf.subarray(0, len);
        cbuf = cbuf.subarray(len);
        if (m[0] === 0x58) { client.end(); return; } // Terminate: the backends stay with the pool
        backends[cur].socket.write(m);
      }
    });
    client.on('error', () => {});
  });
  await new Promise((ok) => { server.listen(0, '127.0.0.1', ok); });
  return {
    port: server.address().port,
    pids: backends.map((b) => b.backendPid),
    close: async () => { server.close(); await Promise.all(backends.map((b) => b.close())); },
  };
}
