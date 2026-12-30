// A software store persisted to files (`store_backend: soft`, the last sentence of MIP-PROTO-19: the software store does not
// attest). Two files in the store directory: `counter.json` (the software counter and head chain indexes, SoftTpm) and `disk.json`
// (the store's records, heads, epoch, bindings: SoftStore.disk). After every mutating store call both files are written as one
// recoverable write (audit-6, below: the counter file renamed first, then the disk file, around a commit record).
// On load the counter, the head chain and the recomputed store_root must be those of the last head (the check of MIP-PROTO-19):
// a disk file put back from an older state, or a counter file that went back, makes the store unusable (E_STORE_ROLLBACK) and
// the runtime does not start. Software anti-rollback holds only against restoring one of the two files; restoring both together
// is not detectable without a TPM, which is why a software store is observe-only on the hosted path (MIP-GIT-17).
// issuer-sweep-1 (1): one directory, one writer at a time. Every mutating call (and the opening) holds the directory's write lock
// (src/store/soft/file-lock.js), and a mutating call first reads both files again: if they are not the bytes this object last read
// or wrote (another store object or process wrote since), or their epoch is newer, the call is refused with E_STALE_EPOCH and
// nothing is written; the writer opens the store again from the files.
// audit-6 (M5, M6, MIP 1.2at U-216): the two files change as one. A write puts both new contents under `<file>.next` (each fsynced),
// then the commit record `store-commit.json` (the sha256 of both new contents, written durably: src/durable-file.js), then renames
// the two files and fsyncs the directory, then removes the record. The opening finishes an interrupted write first: with a commit
// record, each file is either already its recorded content or its `.next` file is, and is renamed into place (rolled forward);
// anything else stops the opening by name (E_STORE_FILE), nothing is changed. Without a record a `.next` file is a write that never
// committed and is removed. So a stop between the two renames (the counter renamed, the disk not) no longer leaves a counter ahead
// of the disk, which the load check took for a put-back file (E_STORE_ROLLBACK) and the store could not be opened again.
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { syncDir, writeDurable, writeSynced } from '../../durable-file.js';
import { E_STALE_EPOCH, SoftStore, StoreError } from './store.js';
import { withStoreLock } from './file-lock.js';
import { SoftTpm } from './soft-tpm.js';
import { mth } from './merkle.js';
import { recordBytes } from './record.js';

export const STORE_FILES = Object.freeze({ counter: 'counter.json', disk: 'disk.json' });
/** audit-6 (M5): the commit record of a write of the two files (present only while one is under way or was interrupted). */
export const STORE_COMMIT_FILE = 'store-commit.json';
const COMMIT_FORMAT = 'riftseal-store-commit/1';
const nextOf = (path) => `${path}.next`;
const sha256 = (text) => createHash('sha256').update(text).digest('hex');
const shaOf = (path) => (existsSync(path) ? sha256(readFileSync(path)) : null);

/** The store methods that change the disk or the software indexes; after each one both files are written. */
const MUTATING = Object.freeze(['provision', 'setEpoch', 'revokeEpoch', 'check', 'finish', 'recover', 'attempt', 'rejectDirect', 'commit', 'reject',
  'reconcile', 'resolveReconciling', 'importLeaves', 'markReconciling', 'importCanary', 'releaseBinding', 'anchorSubmission', 'markAnchored']);

/** JSON with tags for the values JSON has no form for: bytes { $b: hex }, Map { $m: [[k, v]] }. Frozen objects come back unfrozen. */
export function encodeState(value) {
  return JSON.stringify(value, (k, v) => {
    if (v instanceof Uint8Array) return { $b: Buffer.from(v).toString('hex') };
    if (v instanceof Map) return { $m: [...v.entries()] };
    if (typeof v === 'bigint' || typeof v === 'function') throw new StoreError('E_STORE_FILE', `a ${typeof v} value cannot be persisted (${k})`);
    return v;
  });
}

export function decodeState(text) {
  return JSON.parse(text, (k, v) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const keys = Object.keys(v);
      if (keys.length === 1 && keys[0] === '$b' && typeof v.$b === 'string') return new Uint8Array(Buffer.from(v.$b, 'hex'));
      if (keys.length === 1 && keys[0] === '$m' && Array.isArray(v.$m)) return new Map(v.$m);
    }
    return v;
  });
}

/** audit-6 (M5, M6): both files as one write: the two `.next` files, the commit record, the two renames, the record removed. */
function writeBoth(dir, paths, next) {
  writeSynced(nextOf(paths.counter), next.counter);
  writeSynced(nextOf(paths.disk), next.disk);
  writeDurable(join(dir, STORE_COMMIT_FILE), `${JSON.stringify({ format: COMMIT_FORMAT, counter: sha256(next.counter), disk: sha256(next.disk) })}\n`);
  renameSync(nextOf(paths.counter), paths.counter);
  renameSync(nextOf(paths.disk), paths.disk);
  syncDir(dir);
  rmSync(join(dir, STORE_COMMIT_FILE));
  syncDir(dir);
}

/**
 * audit-6 (M5): an interrupted write of the two files finished before the opening reads them (rolled forward to the recorded
 * contents), or the `.next` files of a write that never committed removed. A file that is neither its recorded content nor has it
 * in its `.next` file stops the opening (E_STORE_FILE); nothing is changed then.
 */
function finishInterruptedWrite(dir, paths) {
  const commitFile = join(dir, STORE_COMMIT_FILE);
  if (!existsSync(commitFile)) {
    for (const p of Object.values(paths)) rmSync(nextOf(p), { force: true });
    return;
  }
  let rec;
  try { rec = JSON.parse(readFileSync(commitFile, 'utf8')); } catch (e) { throw new StoreError('E_STORE_FILE', `${commitFile} cannot be read (${e.message}): the interrupted store write is not finished, nothing was changed`); }
  if (rec?.format !== COMMIT_FORMAT || !/^[0-9a-f]{64}$/.test(rec.counter ?? '') || !/^[0-9a-f]{64}$/.test(rec.disk ?? '')) throw new StoreError('E_STORE_FILE', `${commitFile} is not a ${COMMIT_FORMAT} record: the interrupted store write is not finished, nothing was changed`);
  const plan = [];
  for (const k of ['counter', 'disk']) {
    if (shaOf(paths[k]) === rec[k]) continue;
    if (shaOf(nextOf(paths[k])) !== rec[k]) throw new StoreError('E_STORE_FILE', `the interrupted store write cannot be finished: ${STORE_FILES[k]} is neither the content ${STORE_COMMIT_FILE} records nor has it in ${STORE_FILES[k]}.next; nothing was changed`);
    plan.push(() => renameSync(nextOf(paths[k]), paths[k]));
  }
  for (const f of plan) f();
  for (const p of Object.values(paths)) rmSync(nextOf(p), { force: true });
  syncDir(dir);
  rmSync(commitFile);
  syncDir(dir);
}

const tpmState = (t) => ({ hostSeed: t.hostSeed, counter: t.counter, chain: t.chain, written: t.written });

/** The software counter and head chain of a decoded counter.json (also read by `riftseal-tool check`, which does not open the store). */
export function loadTpm(state) {
  const t = new SoftTpm(state.hostSeed);
  Object.assign(t, { counter: state.counter, chain: state.chain, written: { ...state.written } });
  return t;
}

const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

/**
 * Opens (or, if the directory has neither file, provisions) the persisted store. @param o { dir, storeId, signingKey, now,
 * anchorInterval, verifyReattestation, evidenceVerifier } @returns { store, fresh } — `fresh`: provisioned in this call
 */
export function openFileStore(o) {
  mkdirSync(o.dir, { recursive: true, mode: 0o700 });
  return withStoreLock(o.dir, () => openLocked(o));
}

function openLocked({ dir, storeId, signingKey, now, anchorInterval = 3600, verifyReattestation = () => false, evidenceVerifier = () => false }) {
  const paths = { counter: join(dir, STORE_FILES.counter), disk: join(dir, STORE_FILES.disk) };
  finishInterruptedWrite(dir, paths);
  const have = { counter: existsSync(paths.counter), disk: existsSync(paths.disk) };
  if (have.counter !== have.disk) throw new StoreError('E_STORE_FILES', `the store directory has ${have.counter ? STORE_FILES.counter : STORE_FILES.disk} without ${have.counter ? STORE_FILES.disk : STORE_FILES.counter}`);
  const fresh = !have.counter;
  let tpm;
  let disk = null;
  // the bytes of both files as this object last read or wrote them (null: not there)
  const seen = { counter: null, disk: null };
  const readBoth = () => ({ counter: existsSync(paths.counter) ? readFileSync(paths.counter, 'utf8') : null, disk: existsSync(paths.disk) ? readFileSync(paths.disk, 'utf8') : null });
  if (fresh) {
    tpm = new SoftTpm(new Uint8Array(randomBytes(32)));
  } else {
    try {
      Object.assign(seen, readBoth());
      tpm = loadTpm(decodeState(seen.counter));
      disk = decodeState(seen.disk);
    } catch (e) {
      throw new StoreError('E_STORE_FILE', `the store files cannot be read: ${e.message}`);
    }
  }
  const persist = (store) => {
    const next = { counter: encodeState(tpmState(store.tpm)), disk: encodeState(store.disk) };
    writeBoth(dir, paths, next);
    Object.assign(seen, next);
  };
  // issuer-sweep-1 (1): the files are still the ones this object read or wrote, else E_STALE_EPOCH (nothing written)
  const current = (store) => {
    const now = readBoth();
    if (now.counter === seen.counter && now.disk === seen.disk) return;
    let epoch = null;
    try { epoch = now.disk === null ? null : decodeState(now.disk).epoch; } catch { epoch = null; }
    throw new StoreError(E_STALE_EPOCH, epoch !== null && epoch > store.disk.epoch
      ? `the persisted epoch of ${dir} is ${epoch}, this writer's is ${store.disk.epoch}: the write is refused, nothing was written; open the store again (MIP-PROTO-9)`
      : `the store files of ${dir} were written by another writer since this one read them (epoch ${epoch ?? 'unreadable'}, this writer's ${store.disk.epoch}): the write is refused, nothing was written; open the store again (MIP-PROTO-9)`);
  };
  // a mutating call inside another one (check → recover) is part of the outer call: it holds the lock already. audit-6 (M5, M6):
  // the files are written once, when the outermost call ends (its finally writes on a throw too), not again after each inner call
  let depth = 0;
  const mutate = (store, m, args) => {
    depth += 1;
    try { return SoftStore.prototype[m].apply(store, args); } finally { depth -= 1; if (depth === 0) persist(store); }
  };
  class FileStore extends SoftStore {}
  for (const m of MUTATING) {
    FileStore.prototype[m] = function persisted(...args) {
      if (depth > 0) return mutate(this, m, args);
      return withStoreLock(dir, () => { current(this); return mutate(this, m, args); });
    };
  }
  const store = new FileStore({ storeId, tpm, signingKey, now, anchorInterval, verifyReattestation, evidenceVerifier });
  if (fresh) {
    mutate(store, 'provision', []); // inside the opening, which holds the lock already
    return { store, fresh };
  }
  store.disk = disk;
  // the MIP-PROTO-19 check on load: the indexes, the last head and the records agree
  const t = tpm.read();
  const h = store.lastHead;
  const reg = disk.registered;
  if (!reg || !h) throw new StoreError('E_STORE_FILE', 'the persisted store has no registration or no head');
  if (!same(t.counterId, reg.counterId) || !same(t.chainId, reg.chainId)) throw new StoreError('E_STORE_ROLLBACK', 'the counter file does not belong to this store (counter_id / chain_id)');
  if (!disk.inFlight) {
    if (t.counter !== h.counter || !same(t.chain, h.chain)) throw new StoreError('E_STORE_ROLLBACK', `the counter (${t.counter}) or the head chain is not that of the last head (${h.counter}): a store file was put back`);
    if (!same(mth(disk.records.map(recordBytes)), h.storeRoot) || disk.records.length !== h.size) throw new StoreError('E_STORE_ROLLBACK', 'the records do not give the store_root of the last head');
  }
  if (t.counter < disk.lastSeenCounter) throw new StoreError('E_STORE_ROLLBACK', 'the counter is lower than the last one seen');
  if (disk.status === 'RECONCILING') throw new StoreError('E_RECONCILING', `the persisted store is RECONCILING: ${disk.statusReason}`);
  return { store, fresh };
}
