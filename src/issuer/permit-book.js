// mip-window-1 (MIP 1.2at U-208): the Permits this issuer issued, persisted next to the store (`issued-permits.json` in the store
// directory), so that a Permit issued before a restart is still a Permit of this issuer after it: the activation finds it, and its
// epochs (MIP-OBJ-5, from the epochs file) decide. Each entry is the signed Permit bytes, verified against the issuer key again on
// load, with the issuance facts the bytes do not carry (auto, the solo descriptor). A Permit past not_after + leeway is dropped on
// load. A file that cannot be read, an entry that does not follow the form or whose Permit does not verify, stops the start by name
// (E_EPOCH_FILE, the same issuer state as the epochs); it is never emptied silently. Written under a temporary name and renamed.
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { decode, encode } from '../cbor.js';
import { EpochFileError } from './epochs.js';

export const ISSUED_PERMITS_FILE = 'issued-permits.json';
const HEX_RE = /^([0-9a-f]{2})+$/;
const hex = (b) => Buffer.from(b).toString('hex');
const bytesOf = (h) => new Uint8Array(Buffer.from(h, 'hex'));

export class PermitBook {
  /** @param o { file, openPermit (bytes → payload Map or null: the issuer key check), now, leeway } */
  constructor({ file, openPermit, now, leeway }) {
    Object.assign(this, { file, openPermit, now, leeway });
    this.entries = new Map();
    if (!existsSync(file)) return;
    let doc;
    try { doc = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { throw new EpochFileError(`${file} is not a readable issued-Permit book (${e.message}); it is not emptied silently`); }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new EpochFileError(`${file} is not a map of jti to issued Permit`);
    for (const [jtiHex, e] of Object.entries(doc)) {
      const keys = e && typeof e === 'object' && !Array.isArray(e) ? Object.keys(e).sort().join(',') : '';
      const payload = keys === 'auto,permit,solo' && HEX_RE.test(e.permit) && typeof e.auto === 'boolean' && (e.solo === null || HEX_RE.test(e.solo)) ? this.openPermit(bytesOf(e.permit)) : null;
      if (!payload || hex(payload.get(7)) !== jtiHex) throw new EpochFileError(`${file}: the entry ${jtiHex} is not a Permit of this issuer with its issuance facts`);
      if (this.now() > payload.get(4) + leeway) continue;
      this.entries.set(jtiHex, { ...e, payload });
    }
    this.#write();
  }

  /** The loaded Permits as recordPermit arguments (restored: not written again). */
  restored() {
    return [...this.entries.values()].map((e) => ({
      jti: e.payload.get(7), payload: e.payload, bytes: bytesOf(e.permit), packageDigest: e.payload.get('package_digest'),
      bindingIndex: e.payload.get('binding_index'), auto: e.auto, solo: e.solo === null ? null : decode(bytesOf(e.solo)), restored: true,
    }));
  }

  /** The highest policy and mandate epoch among the loaded Permits (an epochs file below them stepped back). */
  highestEpochs() {
    const all = [...this.entries.values()];
    return { policy: Math.max(0, ...all.map((e) => e.payload.get('policy_epoch'))), mandate: Math.max(0, ...all.map((e) => e.payload.get('mandate_epoch'))) };
  }

  record({ jtiHex, bytes, payload, auto, solo }) {
    this.entries.set(jtiHex, { permit: hex(bytes), auto: Boolean(auto), solo: solo ? hex(encode(solo)) : null, payload });
    this.#write();
  }

  #write() {
    const doc = Object.fromEntries([...this.entries].map(([k, e]) => [k, { permit: e.permit, auto: e.auto, solo: e.solo }]));
    const tmp = `${this.file}.tmp-${process.pid}`;
    writeFileSync(tmp, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 });
    renameSync(tmp, this.file);
  }
}
