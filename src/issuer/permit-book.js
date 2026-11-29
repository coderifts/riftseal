// mip-window-1 (MIP 1.2at U-208): the Permits this issuer issued, persisted next to the store (`issued-permits.json` in the store
// directory), so that a Permit issued before a restart is still a Permit of this issuer after it: the activation finds it, and its
// epochs (MIP-OBJ-5, from the epochs file) decide. Each entry is the signed Permit bytes, verified against the issuer key again on
// load, with the issuance facts the bytes do not carry (auto, the solo descriptor). A Permit past not_after + leeway is dropped on
// load. A file that cannot be read, an entry that does not follow the form or whose Permit does not verify, stops the start by name
// (E_EPOCH_FILE, the same issuer state as the epochs); it is never emptied silently. Written under a temporary name and renamed.
// mip-window-1b (the Grok review of mip-window-1): an entry also carries `activated` (written by markActivated before the
// activation answers; a restored Permit is activated when the bit is set or the store has a record of its jti, either is enough)
// and, for an interactive Permit, `interactive` { task_id, pattern } (the MIP-UI-2 count budget is rebuilt from the kept Permits).
// The book is read with lstat: an entry in the directory that is not a readable regular file (a dangling symlink, a directory) is
// E_EPOCH_FILE; only a missing entry is an empty book. It is written by save(), not on load, so that a start that stops on the
// epoch comparison leaves the file as it was. Whoever writes both the book and the store can still clear the bit.
// audit-1 (H4, MIP-OBJ-27): an entry also carries `revoked` (the reason code of the revocation, written by iss.revoke at once): a
// revoked Permit comes back revoked, and its jti stays in the revocation snapshot after a restart. A revoked jti outlives its
// Permit's window (a receipt of it can still be presented): an expired revoked entry is kept as { revoked } alone, and a jti the
// book has no Permit of is recorded the same way.
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { decode, encode } from '../cbor.js';
import { EpochFileError, statIssuerFile } from './epochs.js';
import { restoreInteractiveUse } from './permit.js';

export const ISSUED_PERMITS_FILE = 'issued-permits.json';
const HEX_RE = /^([0-9a-f]{2})+$/;
const REQUIRED = ['auto', 'permit', 'solo'];
const OPTIONAL = ['activated', 'interactive', 'revoked'];
const REASON_RE = /^[a-z_]{1,64}$/;
const hex = (b) => Buffer.from(b).toString('hex');
const bytesOf = (h) => new Uint8Array(Buffer.from(h, 'hex'));

const interactiveOk = (v) => v === null || (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(',') === 'pattern,task_id'
  && typeof v.task_id === 'string' && typeof v.pattern === 'string');

/** The entry's form: the three fields of mip-window-1, the two of mip-window-1b optional (an earlier book has neither). */
function entryOk(e) {
  if (!e || typeof e !== 'object' || Array.isArray(e)) return false;
  const keys = Object.keys(e);
  if (!REQUIRED.every((k) => keys.includes(k)) || !keys.every((k) => REQUIRED.includes(k) || OPTIONAL.includes(k))) return false;
  return HEX_RE.test(e.permit) && typeof e.auto === 'boolean' && (e.solo === null || HEX_RE.test(e.solo))
    && (e.activated === undefined || typeof e.activated === 'boolean') && (e.interactive === undefined || interactiveOk(e.interactive))
    && (e.revoked === undefined || e.revoked === null || REASON_RE.test(e.revoked));
}

/** audit-1: an entry that records a revocation only (an expired revoked Permit, or a jti the book has no Permit of). */
const revokedOnly = (e) => e && typeof e === 'object' && !Array.isArray(e) && Object.keys(e).join(',') === 'revoked' && REASON_RE.test(e.revoked);

export class PermitBook {
  /** @param o { file, openPermit (bytes → payload Map or null: the issuer key check), now, leeway } */
  constructor({ file, openPermit, now, leeway }) {
    Object.assign(this, { file, openPermit, now, leeway });
    this.entries = new Map();
    if (!statIssuerFile(file, 'issued-Permit book')) return;
    let doc;
    try { doc = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { throw new EpochFileError(`${file} is not a readable issued-Permit book (${e.message}); it is not emptied silently`); }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new EpochFileError(`${file} is not a map of jti to issued Permit`);
    for (const [jtiHex, e] of Object.entries(doc)) {
      if (/^[0-9a-f]{32}$/.test(jtiHex) && revokedOnly(e)) { this.entries.set(jtiHex, { revoked: e.revoked, payload: null }); continue; }
      const payload = entryOk(e) ? this.openPermit(bytesOf(e.permit)) : null;
      if (!payload || hex(payload.get(7)) !== jtiHex) throw new EpochFileError(`${file}: the entry ${jtiHex} is not a Permit of this issuer with its issuance facts`);
      const revoked = e.revoked ?? null;
      if (this.now() > payload.get(4) + leeway) {
        if (revoked) this.entries.set(jtiHex, { revoked, payload: null }); // the revocation outlives the window (MIP-OBJ-27)
        continue;
      }
      this.entries.set(jtiHex, { permit: e.permit, auto: e.auto, solo: e.solo, activated: e.activated === true, interactive: e.interactive ?? null, revoked, payload });
    }
  }

  /** The loaded Permits as recordPermit arguments (restored: not written again), with the activated bit and the interactive use. */
  restored() {
    return [...this.entries.values()].filter((e) => e.payload).map((e) => ({
      jti: e.payload.get(7), payload: e.payload, bytes: bytesOf(e.permit), packageDigest: e.payload.get('package_digest'),
      bindingIndex: e.payload.get('binding_index'), auto: e.auto, solo: e.solo === null ? null : decode(bytesOf(e.solo)), restored: true,
      activated: e.activated, interactive: e.interactive, revoked: e.revoked,
    }));
  }

  /** audit-1 (H4): every jti the book records as revoked (a kept Permit's, and the revocation-only entries). */
  revokedJtis() {
    return [...this.entries].filter(([, e]) => e.revoked).map(([jtiHex]) => jtiHex);
  }

  /** The highest policy and mandate epoch among the loaded Permits (an epochs file below them stepped back). */
  highestEpochs() {
    const all = [...this.entries.values()].filter((e) => e.payload);
    return { policy: Math.max(0, ...all.map((e) => e.payload.get('policy_epoch'))), mandate: Math.max(0, ...all.map((e) => e.payload.get('mandate_epoch'))) };
  }

  record({ jtiHex, bytes, payload, auto, solo, interactive = null }) {
    this.entries.set(jtiHex, { permit: hex(bytes), auto: Boolean(auto), solo: solo ? hex(encode(solo)) : null, activated: false, interactive, revoked: null, payload });
    this.save();
  }

  /** The activated bit of a kept Permit, written at once (the activation answers after this). */
  markActivated(jtiHex) {
    const e = this.entries.get(jtiHex);
    if (!e || e.activated) return;
    this.entries.set(jtiHex, { ...e, activated: true });
    this.save();
  }

  /** audit-1 (H4): the revocation of a jti with its reason code, written at once (a jti without a kept Permit: a revocation-only entry). */
  markRevoked(jtiHex, reason) {
    const e = this.entries.get(jtiHex);
    if (e?.revoked) return;
    // audit-2 F2 (U-208): the file first, the entries after it: a save that throws leaves the book in memory as it was
    const next = new Map(this.entries).set(jtiHex, e ? { ...e, revoked: reason } : { revoked: reason, payload: null });
    this.save(next);
    this.entries = next;
  }

  /** The book on disk (the loaded entries without the expired ones, and what was recorded since). */
  save(entries = this.entries) {
    const form = (e) => (e.payload ? { permit: e.permit, auto: e.auto, solo: e.solo, activated: e.activated, interactive: e.interactive, ...(e.revoked ? { revoked: e.revoked } : {}) } : { revoked: e.revoked });
    const doc = Object.fromEntries([...entries].map(([k, e]) => [k, form(e)]));
    const tmp = `${this.file}.tmp-${process.pid}`;
    writeFileSync(tmp, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 });
    renameSync(tmp, this.file);
  }
}

/**
 * The Permits of the book back in the issuer (recordPermit, restored). A Permit is activated when the book's bit is set or the store
 * has a record of its jti (`recordOf`), either is enough; the MIP-UI-2 count of the interactive ones is rebuilt; a revoked jti
 * (audit-1) is revoked again.
 * @param book { restored() } @param o { recordOf (jti → record | null), storeId }
 */
export function restoreIssuedPermits(iss, book, { recordOf, storeId }) {
  const restored = book.restored();
  for (const r of restored) {
    iss.recordPermit(r);
    const rec = recordOf(r.jti);
    if (r.activated || rec) iss.markActivated(hex(r.jti), { storeId, writerEpoch: rec?.get('writer_epoch') ?? null });
  }
  // audit-1 (H4, MIP-OBJ-27): the revoked jtis back into the issuer's revocation set (and so into its snapshot)
  for (const jtiHex of book.revokedJtis?.() ?? []) iss.revokedJtis.add(jtiHex);
  restoreInteractiveUse(iss, restored.filter((r) => r.interactive).map((r) => ({ taskId: r.interactive.task_id, pattern: r.interactive.pattern, issuedAt: r.payload.get(6) })));
  return restored;
}
