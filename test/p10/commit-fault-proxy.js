// audit-9 (4b): a TCP relay in front of the test PostgreSQL that refuses the COMMIT the way a server does on a serialization failure,
// a deadlock or a deferred constraint: the client's simple-query `commit` goes to the server as `rollback` (so nothing is committed),
// and the server's answer to it is replaced by an ErrorResponse with the given SQLSTATE and a ReadyForQuery `I` (the transaction is
// over). Everything else is relayed byte for byte (startup, SCRAM, the extended queries). Test only.
import { createServer, connect } from 'node:net';

const i32 = (n) => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };
const msg = (type, body) => Buffer.concat([Buffer.from(type, 'ascii'), i32(body.length + 4), body]);
const field = (code, value) => Buffer.concat([Buffer.from(code, 'ascii'), Buffer.from(value, 'utf8'), Buffer.from([0])]);
const isCommit = (m) => m[0] === 0x51 && m.subarray(5).toString('utf8').replace(/\0$/, '').trim().toLowerCase() === 'commit';

/** @returns { port, refused (the COMMITs answered with the code), close } */
export async function commitFaultProxy(target, { code, message = 'injected at the COMMIT (test)' }) {
  const state = { refused: 0 };
  const sockets = new Set();
  const server = createServer((client) => {
    const backend = connect({ host: target.host, port: target.port });
    sockets.add(client); sockets.add(backend);
    let started = false;
    let swallow = false;
    let cbuf = Buffer.alloc(0);
    let bbuf = Buffer.alloc(0);
    client.on('data', (d) => {
      cbuf = Buffer.concat([cbuf, d]);
      if (!started) {
        if (cbuf.length < 4 || cbuf.length < cbuf.readInt32BE(0)) return;
        const len = cbuf.readInt32BE(0);
        backend.write(cbuf.subarray(0, len));
        cbuf = cbuf.subarray(len);
        started = true;
      }
      while (cbuf.length >= 5 && cbuf.length >= cbuf.readInt32BE(1) + 1) {
        const len = cbuf.readInt32BE(1) + 1;
        const m = cbuf.subarray(0, len);
        cbuf = cbuf.subarray(len);
        if (isCommit(m)) { swallow = true; backend.write(msg('Q', Buffer.from('rollback\0', 'utf8'))); continue; }
        backend.write(m);
      }
    });
    backend.on('data', (d) => {
      bbuf = Buffer.concat([bbuf, d]);
      while (bbuf.length >= 5 && bbuf.length >= bbuf.readInt32BE(1) + 1) {
        const len = bbuf.readInt32BE(1) + 1;
        const m = bbuf.subarray(0, len);
        bbuf = bbuf.subarray(len);
        if (!swallow) { client.write(m); continue; }
        if (m[0] !== 0x5a) continue; // the server's ROLLBACK answer up to its ReadyForQuery
        swallow = false;
        state.refused += 1;
        const body = Buffer.concat([field('S', 'ERROR'), field('V', 'ERROR'), field('C', code), field('M', message), Buffer.from([0])]);
        client.write(Buffer.concat([msg('E', body), msg('Z', Buffer.from('I'))]));
      }
    });
    const end = () => { client.destroy(); backend.destroy(); };
    client.on('error', end); backend.on('error', end); client.on('close', end); backend.on('close', end);
  });
  await new Promise((ok) => { server.listen(0, '127.0.0.1', ok); });
  return {
    port: server.address().port,
    get refused() { return state.refused; },
    close: async () => { for (const s of sockets) s.destroy(); await new Promise((ok) => { server.close(ok); }); },
  };
}
