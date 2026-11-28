// A software store persisted to files (`store_backend: soft`, the last sentence of MIP-PROTO-19: the software store does not
// attest). Two files in the store directory: `counter.json` (the software counter and head chain indexes, SoftTpm) and `disk.json`
// (the store's records, heads, epoch, bindings: SoftStore.disk). After every mutating store call the counter file is written first,
// then the disk file, each atomically (temporary file, then rename), so a crash leaves the counter ahead of the disk at worst.
// On load the counter, the head chain and the recomputed store_root must be those of the last head (the check of MIP-PROTO-19):
// a disk file put back from an older state, or a counter file that went back, makes the store unusable (E_STORE_ROLLBACK) and
// the runtime does not start. Software anti-rollback holds only against restoring one of the two files; restoring both together
// is not detectable without a TPM, which is why a software store is observe-only on the hosted path (MIP-GIT-17).
// issuer-sweep-1 (1): one directory, one writer at a time. Every mutating call (and the opening) holds the directory's write lock
// (src/store/soft/file-lock.js), and a mutating call first reads both files again: if they are not the bytes this object last read
// or wrote (another store object or process wrote since), or their epoch is newer, the call is refused with E_STALE_EPOCH and
// nothing is written; the writer opens the store again from the files.
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { E_STALE_EPOCH, SoftStore, StoreError } from './store.js';
import { withStoreLock } from './file-lock.js';
import { SoftTpm } from './soft-tpm.js';
import { mth } from './merkle.js';
import { recordBytes } from './record.js';

export const STORE_FILES = Object.freeze({ counter: 'counter.json', disk: 'disk.json' });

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

function writeAtomic(path, text) {
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, text, { mode: 0o600 });
  renameSync(tmp, path);
}

const tpmState = (t) => ({ hostSeed: t.hostSeed, counter: t.counter, chain: t.chain, written: t.written });

function loadTpm(state) {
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
    writeAtomic(paths.counter, next.counter);
    writeAtomic(paths.disk, next.disk);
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
  // a mutating call inside another one (check → recover) is part of the outer call: it holds the lock already
  let depth = 0;
  const mutate = (store, m, args) => {
    depth += 1;
    try { return SoftStore.prototype[m].apply(store, args); } finally { depth -= 1; persist(store); }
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
