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
// audit-6 (M6b, M3, MIP 1.2at U-216): the book is signed by the issuer, so that the next start believes only what this issuer
// wrote. Format `riftseal-issued-permits/2`: { format, entries: { jti → entry with `prev` }, counters, head, signature }. The
// entries are chained in jti order: each carries `prev`, the digest of the entry before it (64 zeros for the first), the digest
// of an entry is sha256 over its domain, its prev, its jti and its fields in a fixed order; `head` is the last entry's digest
// (zeros for an empty book), and the signature (the issuer key's raw signature, the Permit's key) covers the head and the
// counters. The counters are the retry count per task (retry_limit, MIP-PROTO-32) and the MIP-UI-2 interactive use, which now
// outlive the window of the Permits that used them. On load a chain link, the head or the signature that does not hold, a field
// outside the form, or a book of the earlier, unsigned form, stops the start by name (E_EPOCH_FILE); an entry changed, removed or
// added by anyone without the issuer key is such a stop. What the signature does not cover: the whole file removed (a missing book
// is an empty one) or put back to an earlier signed book; and whoever reads the issuer key file can sign a book.
import { createHash, verify as cryptoVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { decode, encode } from '../cbor.js';
import { writeDurable } from '../durable-file.js';
import { EpochFileError, statIssuerFile } from './epochs.js';
import { restoreInteractiveUse } from './permit.js';

export const ISSUED_PERMITS_FILE = 'issued-permits.json';
/** audit-6 (M6b): the signed form of the book. */
export const BOOK_FORMAT = 'riftseal-issued-permits/2';
const LINK_DOMAIN = 'riftseal issued-Permit book entry\u0000';
const HEAD_DOMAIN = 'riftseal issued-Permit book head\u0000';
const ZERO = '00'.repeat(32);
const DIGEST_RE = /^[0-9a-f]{64}$/;
const HEX_RE = /^([0-9a-f]{2})+$/;
const JTI_RE = /^[0-9a-f]{32}$/;
const REQUIRED = ['auto', 'permit', 'solo'];
const OPTIONAL = ['activated', 'interactive', 'revoked'];
/** The fields of an entry in the order their digest takes them. */
const FIELD_ORDER = ['permit', 'auto', 'solo', 'activated', 'interactive', 'revoked'];
const REASON_RE = /^[a-z_]{1,64}$/;
const hex = (b) => Buffer.from(b).toString('hex');
const bytesOf = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const sha = (text) => createHash('sha256').update(text).digest('hex');
const ordered = (e) => Object.fromEntries(FIELD_ORDER.filter((k) => e[k] !== undefined).map((k) => [k, e[k]]));
const linkDigest = (prev, jtiHex, e) => sha(`${LINK_DOMAIN}${JSON.stringify([prev, jtiHex, ordered(e)])}`);
const headMessage = (head, counters) => Buffer.from(`${HEAD_DOMAIN}${JSON.stringify([BOOK_FORMAT, head, counters])}`);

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

/** audit-6 (M3): the counters in their signed form (sorted by key); `interactive` values are a count or { first }. */
function countersForm(attempts, interactive) {
  const sorted = (m) => [...m].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return { attempts: sorted(attempts), interactive: sorted(interactive).map(([k, v]) => [k, typeof v === 'number' ? v : { first: v.first }]) };
}

const countOk = (n) => Number.isSafeInteger(n) && n >= 0;
function countersOf(c, file) {
  const pairs = (v) => Array.isArray(v) && v.every((x) => Array.isArray(x) && x.length === 2 && typeof x[0] === 'string');
  const ok = c && typeof c === 'object' && !Array.isArray(c) && Object.keys(c).sort().join(',') === 'attempts,interactive' && pairs(c.attempts) && pairs(c.interactive)
    && c.attempts.every(([, n]) => countOk(n))
    && c.interactive.every(([, v]) => countOk(v) || (v && typeof v === 'object' && Object.keys(v).join(',') === 'first' && Number.isSafeInteger(v.first)));
  if (!ok) throw new EpochFileError(`${file}: the counters are not { attempts, interactive } of this book's form`);
  return { attempts: new Map(c.attempts), interactive: new Map(c.interactive.map(([k, v]) => [k, typeof v === 'number' ? v : { first: v.first }])) };
}

function signatureOk(publicKey, message, sigHex) {
  if (typeof sigHex !== 'string' || !HEX_RE.test(sigHex)) return false;
  const sig = Buffer.from(sigHex, 'hex');
  try {
    return publicKey.asymmetricKeyType === 'ed25519' ? cryptoVerify(null, message, publicKey, sig)
      : cryptoVerify('sha256', message, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sig);
  } catch { return false; }
}

export class PermitBook {
  /**
   * @param o { file, openPermit (bytes → payload Map or null: the issuer key check), signer ({ signRaw, publicKey }: the issuer's
   *   key, audit-6: it signs the book and checks it on load), now, leeway }
   */
  constructor({ file, openPermit, signer, now, leeway }) {
    Object.assign(this, { file, openPermit, signer, now, leeway });
    this.entries = new Map();
    this.counters = { attempts: new Map(), interactive: new Map() };
    if (!statIssuerFile(file, 'issued-Permit book')) return;
    let doc;
    try { doc = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { throw new EpochFileError(`${file} is not a readable issued-Permit book (${e.message}); it is not emptied silently`); }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new EpochFileError(`${file} is not a map of jti to issued Permit`);
    if (doc.format !== BOOK_FORMAT) throw new EpochFileError(`${file} is not a signed issued-Permit book (${BOOK_FORMAT}; a book of the earlier, unsigned form is not taken): the start stops, the file is left as it is`);
    if (Object.keys(doc).sort().join(',') !== 'counters,entries,format,head,signature' || !doc.entries || typeof doc.entries !== 'object' || Array.isArray(doc.entries) || !DIGEST_RE.test(doc.head ?? '')) {
      throw new EpochFileError(`${file} is not a ${BOOK_FORMAT} book { format, entries, counters, head, signature }`);
    }
    const counters = countersOf(doc.counters, file);
    // the chain in jti order: each prev the digest of the entry before it, the last one the head; then the issuer's signature
    let prev = ZERO;
    const jtis = Object.keys(doc.entries);
    if (jtis.some((j, i) => i > 0 && !(jtis[i - 1] < j))) throw new EpochFileError(`${file}: the entries are not in jti order`);
    for (const jtiHex of jtis) {
      const { prev: p, ...e } = doc.entries[jtiHex] ?? {};
      if (p !== prev) throw new EpochFileError(`${file}: the entry ${jtiHex} does not continue the chain of the book (its prev is not the digest of the entry before it): the book was changed without the issuer key`);
      prev = linkDigest(prev, jtiHex, e);
    }
    if (prev !== doc.head) throw new EpochFileError(`${file}: the head is not the digest of the last entry: the book was changed without the issuer key`);
    if (!signatureOk(this.signer.publicKey, headMessage(doc.head, doc.counters), doc.signature)) throw new EpochFileError(`${file}: the signature is not this issuer's over the book's head and counters: the book was changed without the issuer key`);
    this.counters = counters;
    for (const jtiHex of jtis) {
      const { prev: _p, ...e } = doc.entries[jtiHex];
      if (JTI_RE.test(jtiHex) && revokedOnly(e)) { this.entries.set(jtiHex, { revoked: e.revoked, payload: null }); continue; }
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

  /**
   * audit-6 (M3): a task's retry count (retry_limit), written before the request goes on (the file first, the memory after it).
   * audit-6 Folytatás 2: the count never goes down: a count not above the book's is not written, the book keeps the larger one.
   */
  recordAttempt(task, n) {
    if (n <= (this.counters.attempts.get(task) ?? 0)) return;
    const next = { ...this.counters, attempts: new Map(this.counters.attempts).set(task, n) };
    this.save(this.entries, next);
    this.counters = next;
  }

  /** audit-6 (M3): the MIP-UI-2 interactive use after an interactive Permit (the issuer's whole table, the file first). */
  recordInteractive(usage) {
    const next = { ...this.counters, interactive: new Map(usage) };
    this.save(this.entries, next);
    this.counters = next;
  }

  /** The book on disk (the loaded entries without the expired ones, and what was recorded since), chained and signed (audit-6). */
  save(entries = this.entries, counters = this.counters) {
    const form = (e) => (e.payload ? { permit: e.permit, auto: e.auto, solo: e.solo, activated: e.activated, interactive: e.interactive, ...(e.revoked ? { revoked: e.revoked } : {}) } : { revoked: e.revoked });
    writeSignedBook(this.file, this.signer, new Map([...entries].map(([k, e]) => [k, form(e)])), countersForm(counters.attempts, counters.interactive));
  }
}

/** The signed book on disk: the entries (jti → stored fields) chained in jti order, the head and the counters signed (audit-6). */
function writeSignedBook(file, signer, forms, counters) {
  let prev = ZERO;
  const out = {};
  for (const jtiHex of [...forms.keys()].sort()) {
    const e = ordered(forms.get(jtiHex));
    out[jtiHex] = { prev, ...e };
    prev = linkDigest(prev, jtiHex, e);
  }
  const signature = hex(signer.signRaw(headMessage(prev, counters)));
  // audit-6 (M6, U-216): fsync, rename, directory fsync
  writeDurable(file, `${JSON.stringify({ format: BOOK_FORMAT, entries: out, counters, head: prev, signature }, null, 2)}\n`);
}

/** audit-6 Folytatás 1: where `signUnsignedBook` keeps the unsigned book's bytes (next to the book, never read by the serve). */
export const unsignedBookCopy = (file) => `${file}.book.v1`;

/**
 * audit-6 Folytatás 1 (U-216): the owner's step for a book of the earlier, unsigned form (riftseal-issued-permits/1, a map of jti to
 * entry): every entry is checked as the serve checks it (its form; a Permit entry's Permit signed by this issuer and of this jti)
 * and kept with its content unchanged, an expired one included (the serve drops it at its next load, as it did); the entries are
 * chained and signed with the issuer key into the signed form, with no counters (the unsigned form had none). The unsigned bytes are
 * first kept durably as `<file>.book.v1`, then the book is replaced (durable-file), so a stop on the way leaves either form whole.
 * A book already in the signed form is checked (the PermitBook load) and left as it is. @param o { file, signer, openPermit, now,
 * leeway, beforeWrite (audit-6 Folytatás 2: called right before the first write; it throws to stop the step, nothing written) }
 * @returns { state: 'missing' | 'signed-before' | 'signed', entries, revoked, activated }
 */
export function signUnsignedBook({ file, signer, openPermit, now, leeway, beforeWrite = () => {} }) {
  if (!statIssuerFile(file, 'issued-Permit book')) return { state: 'missing', entries: 0, revoked: 0, activated: 0 };
  const bytes = readFileSync(file);
  let doc;
  try { doc = JSON.parse(bytes.toString('utf8')); } catch (e) { throw new EpochFileError(`${file} is not a readable issued-Permit book (${e.message})`); }
  const counts = (entries) => ({ entries: entries.length, revoked: entries.filter(([, e]) => e.revoked).length, activated: entries.filter(([, e]) => e.activated === true).length });
  if (doc && typeof doc === 'object' && !Array.isArray(doc) && doc.format === BOOK_FORMAT) {
    new PermitBook({ file, openPermit, signer, now, leeway }); // the load is the check (chain, head, signature)
    return { state: 'signed-before', ...counts(Object.entries(doc.entries)) };
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc) || 'format' in doc) throw new EpochFileError(`${file} is neither an unsigned issued-Permit book (a map of jti to entry) nor a ${BOOK_FORMAT} book`);
  const entries = Object.entries(doc);
  for (const [jtiHex, e] of entries) {
    if (!JTI_RE.test(jtiHex)) throw new EpochFileError(`${file}: ${JSON.stringify(jtiHex).slice(0, 80)} is not a jti`);
    if (revokedOnly(e)) continue;
    const payload = entryOk(e) ? openPermit(bytesOf(e.permit)) : null;
    if (!payload || hex(payload.get(7)) !== jtiHex) throw new EpochFileError(`${file}: the entry ${jtiHex} is not a Permit of this issuer with its issuance facts; nothing was signed`);
  }
  const copy = unsignedBookCopy(file);
  if (statIssuerFile(copy, 'unsigned issued-Permit book copy') && !readFileSync(copy).equals(bytes)) {
    throw new EpochFileError(`${copy} exists and holds other bytes than ${file}: nothing was signed (move it away first)`);
  }
  beforeWrite();
  writeDurable(copy, bytes);
  writeSignedBook(file, signer, new Map(entries), countersForm(new Map(), new Map()));
  new PermitBook({ file, openPermit, signer, now, leeway }); // the written book loads as the serve loads it
  return { state: 'signed', ...counts(entries) };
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
  // audit-6 (M3, U-216): the signed counters back, beyond the window of the Permits that used them: the retry count per task, and
  // the interactive use (the larger count and the earlier first time of the counter and of the kept Permits)
  const counters = book.counters ?? { attempts: new Map(), interactive: new Map() };
  for (const [task, n] of counters.attempts) iss.attempts.set(task, Math.max(n, iss.attempts.get(task) ?? 0));
  if (counters.interactive.size) {
    const next = new Map(iss.interactiveUsage ?? []);
    for (const [k, v] of counters.interactive) {
      const have = next.get(k);
      next.set(k, typeof v === 'number' ? Math.max(v, have ?? 0) : { first: Math.min(v.first, have?.first ?? v.first) });
    }
    iss.interactiveUsage = next;
  }
  return restored;
}
