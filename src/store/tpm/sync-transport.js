// Szinkron TPM-szállítás a swtpm TCP-csatornáira: a szoftveres tár felülete szinkron (src/store/soft/store.js), ezért a
// socket-I/O egy worker-szálban fut, a hívó szál Atomics.wait-tel vár a válaszra (SharedArrayBuffer). A parancs- és a
// vezérlőport külön: a vezérlőport a swtpm saját protokollja (CMD_INIT = 2: TPM-reset / init).
import { Worker } from 'node:worker_threads';

const SLOT = 1 << 16; // a legnagyobb TPM-üzenet
const WORKER = `
const { parentPort, workerData } = require('node:worker_threads');
const net = require('node:net');
const { sab, host } = workerData;
const ctl = new Int32Array(sab, 0, 4);
const buf = new Uint8Array(sab, 16);
function call(port, msg, expectTpm) {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, host);
    const chunks = [];
    let total = 0;
    s.on('data', (d) => {
      chunks.push(d); total += d.length;
      const all = Buffer.concat(chunks);
      const need = expectTpm ? (all.length >= 6 ? all.readUInt32BE(2) : Infinity) : 4;
      if (all.length >= need) { s.end(); resolve(all.subarray(0, need)); }
    });
    s.on('error', reject);
    s.write(Buffer.from(msg));
  });
}
parentPort.on('message', async ({ port, len, tpm }) => {
  try {
    const out = await call(port, buf.slice(0, len), tpm);
    buf.set(out, 0); Atomics.store(ctl, 1, out.length); Atomics.store(ctl, 2, 0);
  } catch (e) {
    Atomics.store(ctl, 1, 0); Atomics.store(ctl, 2, 1);
  }
  Atomics.store(ctl, 0, 1); Atomics.notify(ctl, 0);
});
`;

export class SyncTransport {
  /** @param o { host, port (parancsport), ctrlPort } */
  constructor({ host = '127.0.0.1', port, ctrlPort, timeoutMs = 10000 }) {
    this.sab = new SharedArrayBuffer(16 + SLOT);
    this.ctl = new Int32Array(this.sab, 0, 4);
    this.buf = new Uint8Array(this.sab, 16);
    this.worker = new Worker(WORKER, { eval: true, workerData: { sab: this.sab, host } });
    this.worker.unref();
    Object.assign(this, { port, ctrlPort, timeoutMs });
  }

  #roundTrip(port, msg, tpm) {
    Atomics.store(this.ctl, 0, 0);
    this.buf.set(msg, 0);
    this.worker.postMessage({ port, len: msg.length, tpm });
    const r = Atomics.wait(this.ctl, 0, 0, this.timeoutMs);
    if (r === 'timed-out') throw new Error('a TPM nem válaszolt');
    if (Atomics.load(this.ctl, 2) !== 0) throw new Error('a TPM-kapcsolat hibás');
    return new Uint8Array(this.buf.slice(0, Atomics.load(this.ctl, 1)));
  }

  /** TPM-parancs a parancsporton (a válasz a fejléc méret-mezője szerint). */
  send(cmd) { return this.#roundTrip(this.port, cmd, true); }

  /** swtpm vezérlőparancs: 4 bájtos kód + paraméter; a válasz 4 bájtos eredménykód. */
  control(code, param = new Uint8Array(0)) {
    const b = Buffer.alloc(4 + param.length);
    b.writeUInt32BE(code, 0);
    Buffer.from(param).copy(b, 4);
    const out = this.#roundTrip(this.ctrlPort, new Uint8Array(b), false);
    return Buffer.from(out).readUInt32BE(0);
  }

  close() { return this.worker.terminate(); }
}

export const CTRL = Object.freeze({ INIT: 0x02, SHUTDOWN: 0x03 });
