// Szoftveres Riftlock-tár (`store_backend: soft`, nevesített megfigyelő mód, MIP-PROTO-19 utolsó mondata): consume-rekordok
// a 2.1 sora szerint, `store_root` a mutáció-sorszám szerint, writer_epoch fencing és CAS (MIP-PROTO-9), kötés-egyszeriség
// (MIP-OBJ-26), a mutációs sorrend (1)–(5) a számláló és a fejlánc szoftveres szimulációján, összeomlás-feloldás
// (a)–(d), és a horgonyzáskori benyújtás (MIP-PROTO-44). A tár nem attesztál: a fejet a végrehajtói szoftverkulcs írja alá.
import { digest } from '../../digest.js';
import { jtiRecord, canaryRecord, recordBytes, validateRecord, seqOf, REASONS, RecordError } from './record.js';
import { mth, consistencyProof, isConsistent, EMPTY_ROOT } from './merkle.js';
import { chainInput, E0 } from './soft-tpm.js';
import { makeHead } from './head.js';
import { checkResolution } from './recovery.js';

export class StoreError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'StoreError';
    this.code = code;
  }
}

/** A hibainjektáló tesztek összeomlás-pontja (a mutációs sorrend lépései után). */
export class CrashError extends Error {
  constructor(point) {
    super(`összeomlás: ${point}`);
    this.name = 'CrashError';
    this.point = point;
  }
}

export const CRASH_POINTS = Object.freeze(['after-record', 'after-extend', 'after-increment', 'after-head']);
export const bindingKey = (pkg, idx) => `${Buffer.from(pkg).toString('hex')}:${idx}`;
const jtiHex = (jti) => Buffer.from(jti).toString('hex');
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

function freshDisk() {
  return {
    records: [], heads: [], inFlight: null, epoch: 0, revokedEpochs: [], reattestationRequired: false,
    bindings: {}, idemFirst: {}, status: 'OK', statusReason: null, lastAnchor: null, lastSeenCounter: 0,
    pendingTriples: [], registered: null, nextSeq: 1,
  };
}

export class SoftStore {
  /**
   * @param o { storeId, tpm: SoftTpm, signingKey (végrehajtói szoftverkulcs), now: () => s, role: 'primary' | 'replica',
   *   anchorInterval (s; a horgonyzási kötelezettség, legalább a Permit TTL-je), verifyReattestation, evidenceVerifier, faults }
   */
  constructor({ storeId, tpm, signingKey, now, role = 'primary', anchorInterval = 300, verifyReattestation = () => false, evidenceVerifier = () => false, faults = {} }) {
    Object.assign(this, { storeId, tpm, signingKey, now, role, anchorInterval, verifyReattestation, evidenceVerifier, faults });
    this.disk = freshDisk();
  }

  // ---- állapot, mentés ----

  get status() { return this.disk.status; }
  get records() { return this.disk.records; }
  get root() { return mth(this.disk.records.map(recordBytes)); }
  get lastHead() { return this.disk.heads.at(-1) ?? null; }
  backup() { return structuredClone(this.disk); }
  restore(snapshot) { this.disk = structuredClone(snapshot); }

  #reconciling(reason) {
    this.disk.status = 'RECONCILING';
    this.disk.statusReason = reason;
    throw new StoreError('E_RECONCILING', reason);
  }

  /** Provisioning (MIP-PROTO-19): léptetés és provisioning-extend, a WRITTEN utáni azonosítók, a nulladik fej. */
  provision() {
    this.tpm.provision();
    const t = this.tpm.read();
    this.disk.registered = { counterId: t.counterId, chainId: t.chainId };
    this.#pushHead({ counter: t.counter, chain: t.chain, prevChain: E0, inFlight: null });
    this.disk.lastAnchor = { size: 0, root: EMPTY_ROOT, counter: t.counter, chain: t.chain, time: this.now() };
    this.disk.lastSeenCounter = t.counter;
    return this.disk.registered;
  }

  /** Az aktuális epoch (fencing token) a vezérlőtől; visszavont epoch után csak újraattesztálással (MIP-PROTO-9). */
  setEpoch(epoch, { reattestation } = {}) {
    if (epoch <= this.disk.epoch) throw new StoreError('E_EPOCH_ORDER', 'az epoch csak monoton nőhet');
    if (this.disk.reattestationRequired && !(reattestation && this.verifyReattestation(reattestation, this.storeId))) {
      throw new StoreError('E_REATTESTATION_REQUIRED', 'visszavonás után új epoch csak a tulajdonos aláírt újraattesztálásával');
    }
    this.disk.reattestationRequired = false;
    this.disk.epoch = epoch;
  }

  revokeEpoch(epoch) {
    this.disk.revokedEpochs.push(epoch);
    if (epoch === this.disk.epoch) this.disk.reattestationRequired = true;
  }

  // ---- írás-kapu: lease, fencing, replika ----

  #gate(lease) {
    if (this.role !== 'primary') throw new StoreError('E_REPLICA', 'replikán nincs írás (MIP-PROTO-9)');
    if (!lease) throw new StoreError('E_NO_LEASE', 'lease nélküli írás (MIP-PROTO-9)');
    if (lease.storeId !== this.storeId) throw new StoreError('E_LEASE_STORE', 'a lease más tárra szól');
    if (this.disk.revokedEpochs.includes(lease.epoch) || this.disk.reattestationRequired) throw new StoreError('E_EPOCH_REVOKED', 'visszavont epochú tárba nem írható (MIP-PROTO-9)');
    if (lease.epoch !== this.disk.epoch) throw new StoreError('E_STALE_EPOCH', `az írás epochja ${lease.epoch}, a tár aktuális epochja ${this.disk.epoch} (MIP-PROTO-9)`);
    if (this.now() >= lease.expiresAt - (lease.marginSeconds ?? 0)) throw new StoreError('E_LEASE_EXPIRED', 'lejárt lease (a time_error_bound tartalékkal)');
  }

  /** Minden fogyasztás előtt: a számláló és a fejlánc újraolvasása, és az utolsó fejjel összevetés (MIP-PROTO-19). */
  check(lease) {
    if (this.disk.status === 'RECONCILING') throw new StoreError('E_RECONCILING', this.disk.statusReason);
    if (this.faults.skipCheck) return { resolved: null }; // hibainjektálás: a fogyasztás előtti újraolvasás elmarad
    if (this.disk.inFlight) return this.recover(lease);
    const t = this.tpm.read();
    const h = this.lastHead;
    const reg = this.disk.registered;
    if (!same(t.counterId, reg.counterId) || !same(t.chainId, reg.chainId)) {
      // a WRITTEN előtti Name-ből számolt regisztrált azonosító provisioning-hiba, nem RECONCILING (MIP-PROTO-19, MIP-CONF-527)
      const pre = this.tpm.idsBeforeWritten?.();
      if (pre && same(pre.counterId, reg.counterId) && same(pre.chainId, reg.chainId)) throw new StoreError('E_PROVISIONING', 'a regisztrált counter_id / chain_id az első írás előtti NV Name-ből számolt; a fogyasztási pont nem fogyaszt');
      return this.#reconciling('eltérő counter_id vagy chain_id');
    }
    if (t.counter < this.disk.lastSeenCounter) return this.#reconciling('a számláló kisebb az utoljára látottnál');
    if (t.counter !== h.counter || !same(t.chain, h.chain)) return this.#reconciling('a számláló vagy a fejlánc nem az utolsó fejé, in_flight nélkül');
    if (!same(this.root, h.storeRoot) || this.disk.records.length !== h.size) return this.#reconciling('a tárból újraszámolt gyökér eltér a fej store_root-jától');
    return { resolved: null };
  }

  // ---- a mutációs sorrend ----

  #pushHead({ counter, chain, prevChain, inFlight, nonce = null }) {
    const head = makeHead({
      ids: this.disk.registered, counter, chain, prevChain, storeRoot: this.root, size: this.disk.records.length,
      writerEpoch: this.disk.epoch, inFlight, nonce, signingKey: this.signingKey,
      attester: this.tpm.attest ? (qd) => this.tpm.attest(qd) : null, qualify: this.faults.qualify,
    });
    if (!nonce) this.disk.heads.push(head);
    return head;
  }

  #crash(point, crashAt) { if (crashAt === point) throw new CrashError(point); }

  /** A (2)–(5) lépés a `from` lépéstől (a feloldás is ezt hívja). */
  finish(from, crashAt) {
    const id = this.disk.inFlight;
    const prev = this.disk.heads.filter((h) => !h.inFlight || !sameId(h.inFlight, id)).at(-1);
    const d = chainInput(this.root, this.disk.epoch);
    if (from <= 2) { this.tpm.extend(d); this.#crash('after-extend', crashAt); }
    if (from <= 3) { this.tpm.increment(); this.#crash('after-increment', crashAt); }
    if (from <= 4) {
      const t = this.tpm.read();
      const head = this.#pushHead({ counter: t.counter, chain: t.chain, prevChain: prev.chain, inFlight: id });
      this.disk.pendingTriples.push({ counter: head.counter, storeRoot: head.storeRoot, writerEpoch: head.writerEpoch, chain: head.chain, size: head.size, head });
      this.#crash('after-head', crashAt);
    }
    this.disk.inFlight = null;
    this.disk.lastSeenCounter = this.tpm.read().counter;
  }

  #mutate(record, lease, crashAt) {
    this.#gate(lease);
    this.check(lease);
    validateRecord(record);
    if (seqOf(record.get('id')) !== this.disk.nextSeq) throw new StoreError('E_SEQ', 'a sorszám a következő hozzáfűzési hely');
    this.disk.records.push(record);
    this.disk.nextSeq += 1;
    this.disk.inFlight = record.get('id');
    this.#crash('after-record', crashAt);
    this.finish(2, crashAt);
    return record;
  }

  /** Összeomlás utáni feloldás: (a)–(d), a MIP-PROTO-44 feltételeivel; különben RECONCILING. */
  recover(lease) {
    if (this.disk.status === 'RECONCILING') throw new StoreError('E_RECONCILING', this.disk.statusReason);
    const r = checkResolution(this, { lease });
    if (!r.ok) return this.#reconciling(r.reason);
    this.finish(r.from);
    return { resolved: r.case };
  }

  // ---- fogyasztási műveletek ----

  #recordsOf(jti) { return this.disk.records.filter((r) => r.get('jti') && same(r.get('jti'), jti)); }
  lastStateOf(jti) { return this.#recordsOf(jti).at(-1)?.get('state') ?? null; }
  recordOf(jti) { return this.#recordsOf(jti).at(-1) ?? null; }
  /** A kötés idempotencia-kulcsának első használata (a kötés ELSŐ `attempted_at`-ja, MIP-WIRE-8 (c), MIP-OBJ-26); null, ha nincs. */
  firstAttemptedAt(packageDigest, bindingIndex) { return this.disk.idemFirst[bindingKey(packageDigest, bindingIndex)] ?? null; }
  /** A csomag valamely kötése COMMITTED-e e tárban (MIP-WIRE-8 (a)). */
  packageCommitted(packageDigest) { return this.disk.records.some((r) => r.get('state') === 'COMMITTED' && same(r.get('package_digest'), packageDigest)); }

  #base(o, type, extra = {}) {
    return jtiRecord({
      jti: o.jti, type, seq: this.disk.nextSeq, packageDigest: o.packageDigest, bindingIndex: o.bindingIndex,
      writerEpoch: this.disk.epoch, attemptedAt: o.attemptedAt, timeErrorBound: o.timeErrorBound, ...extra,
    });
  }

  /** Szabad-e a kötés (MIP-OBJ-26): nincs tartó rekord, ellenőrzött bizonyíték, horgonyzott lejárt REJECTED, tulajdonosi feloldás. */
  bindingFree(b) {
    if (!b) return true;
    if (b.released) return true;
    const state = this.lastStateOf(Buffer.from(b.holder, 'hex'));
    if (state === null) return true;
    if (state !== 'REJECTED') return false;
    if (b.evidenceVerified) return true;
    const rec = this.recordOf(Buffer.from(b.holder, 'hex'));
    const anchored = this.disk.records.indexOf(rec) < (this.disk.lastAnchor?.size ?? 0);
    return anchored && this.now() > b.heldUntil;
  }

  /**
   * ATTEMPTED (MIP-PROTO-11 (2)): a kötés-egyszeriség foglalása ugyanabban a mutációban; foglalt kötésnél a jti
   * REJECTED `store_conflict` levelet kap, a célra írás nélkül (MIP-OBJ-26).
   * @param o { jti, packageDigest, bindingIndex, attemptedAt, timeErrorBound, heldUntil, targetKind }
   */
  attempt(o, lease, { crashAt } = {}) {
    this.#gate(lease);
    if (this.#recordsOf(o.jti).length) throw new StoreError('E_REPLAY', 'a jti-nek már van rekordja; második fogyasztás nincs');
    const k = bindingKey(o.packageDigest, o.bindingIndex);
    const b = this.disk.bindings[k];
    if (b && b.holder !== jtiHex(o.jti) && !this.bindingFree(b)) {
      this.#mutate(this.#base(o, 'REJECTED', { reason: 'store_conflict', outcome: 'APPROVED_REQUEST' }), lease, crashAt);
      return { state: 'REJECTED', reason: 'store_conflict' };
    }
    this.disk.bindings[k] = { holder: jtiHex(o.jti), heldUntil: o.heldUntil, targetKind: o.targetKind ?? 'atomic', evidenceVerified: false, released: false };
    this.disk.idemFirst[k] ??= o.attemptedAt;
    this.#mutate(this.#base(o, 'ATTEMPTED'), lease, crashAt);
    return { state: 'ATTEMPTED' };
  }

  /**
   * P7 (MIP-GIT-2): a git-hook célspecifikus bukása (fa, digest, szülő-OID: `diff_mismatch`; a ref értéke ≠ parent_oid:
   * `cas_conflict`) a sikeres aktiválás után egyetlen, közvetlenül írt REJECTED levél `attempted_at`-tal, ATTEMPTED nélkül; a
   * kötés-egyszeriség foglalása ugyanabban a mutációban (a REJECTED levél szabálya szerint a Permit lejáratáig, MIP-OBJ-26).
   * @param o { jti, packageDigest, bindingIndex, attemptedAt, timeErrorBound, heldUntil, targetKind }
   */
  rejectDirect(o, { reason, outcome = 'APPROVED_REQUEST' }, lease, { crashAt } = {}) {
    this.#gate(lease);
    if (this.#recordsOf(o.jti).length) throw new StoreError('E_REPLAY', 'a jti-nek már van rekordja; második fogyasztás nincs');
    if (!REASONS.includes(reason)) throw new RecordError(`ismeretlen reason: ${reason} (MIP-OBJ-26)`);
    const k = bindingKey(o.packageDigest, o.bindingIndex);
    const b = this.disk.bindings[k];
    if (b && b.holder !== jtiHex(o.jti) && !this.bindingFree(b)) {
      this.#mutate(this.#base(o, 'REJECTED', { reason: 'store_conflict', outcome: 'APPROVED_REQUEST' }), lease, crashAt);
      return { state: 'REJECTED', reason: 'store_conflict' };
    }
    this.disk.bindings[k] = { holder: jtiHex(o.jti), heldUntil: o.heldUntil, targetKind: o.targetKind ?? 'atomic', evidenceVerified: false, released: false };
    this.disk.idemFirst[k] ??= o.attemptedAt;
    this.#mutate(this.#base(o, 'REJECTED', { reason, outcome }), lease, crashAt);
    return { state: 'REJECTED', reason };
  }

  #requireState(jti, allowed) {
    const s = this.lastStateOf(jti);
    if (!allowed.includes(s) && !this.faults.anyTransition) throw new StoreError('E_STATE', `a jti állapota ${s}, a mutáció ebből nem írható`);
    return this.recordOf(jti);
  }

  #from(rec, o) {
    return { jti: rec.get('jti'), packageDigest: rec.get('package_digest'), bindingIndex: rec.get('binding_index'), attemptedAt: rec.get('attempted_at'), timeErrorBound: rec.get('time_error_bound'), ...o };
  }

  commit(jti, { outcome = 'REQUEST_DISPATCHED' } = {}, lease, { crashAt } = {}) {
    const rec = this.#requireState(jti, ['ATTEMPTED']);
    return this.#mutate(this.#base(this.#from(rec, {}), 'COMMITTED', { outcome }), lease, crashAt);
  }

  /**
   * REJECTED a fogyasztási pont aktiválás utáni elutasítására. A `evidence` a tárolt bizonyíték változatlan COSE-bájtja;
   * a levél ennek 2.2 `input`-digestjét hordozza, és a kötés csak a kibocsátó ellenőrzése után szabadul (DB-célon soha).
   */
  reject(jti, { reason, outcome = 'APPROVED_REQUEST', evidence = null, cause = null }, lease, { crashAt } = {}) {
    if (reason === 'other' && REASONS.includes(cause) && cause !== 'other') throw new RecordError(`felsorolt okra (${cause}) írt other (MIP-OBJ-26)`);
    const rec = this.#requireState(jti, ['ATTEMPTED', 'RECONCILING']);
    const hash = evidence ? digest('input', evidence) : null;
    const out = this.#mutate(this.#base(this.#from(rec, {}), 'REJECTED', { reason, outcome, wireEvidenceHash: hash }), lease, crashAt);
    const b = this.disk.bindings[bindingKey(rec.get('package_digest'), rec.get('binding_index'))];
    if (b && b.holder === jtiHex(jti) && evidence && b.targetKind !== 'db') {
      b.evidenceVerified = this.evidenceVerifier({ evidence, reason, record: out, targetKind: b.targetKind, firstAttemptedAt: this.disk.idemFirst[bindingKey(rec.get('package_digest'), rec.get('binding_index'))] }) === true;
    }
    return out;
  }

  /** RECONCILING levél (összeomlás az ATTEMPTED és a kimenet között, MIP-PROTO-12; kimenet nélküli jti, MIP-GIT-4). */
  reconcile(jti, lease, { crashAt } = {}) {
    const rec = this.#requireState(jti, ['ATTEMPTED']);
    return this.#mutate(this.#base(this.#from(rec, {}), 'RECONCILING', { outcome: 'UNCERTAIN' }), lease, crashAt);
  }

  /** A RECONCILING emberi feloldása a tár írójának külön mutációjával (MIP-GIT-3): COMMITTED vagy REJECTED cas_conflict. */
  resolveReconciling(jti, { humanResolution, committed, outcome = 'TRANSITION_OBSERVED' }, lease) {
    if (!humanResolution) throw new StoreError('E_HUMAN_REQUIRED', 'RECONCILING csak emberi feloldással zárható (MIP-PROTO-13)');
    const rec = this.#requireState(jti, ['RECONCILING']);
    if (committed) return this.#mutate(this.#base(this.#from(rec, {}), 'COMMITTED', { outcome }), lease);
    return this.#mutate(this.#base(this.#from(rec, {}), 'REJECTED', { reason: 'cas_conflict', outcome: 'APPROVED_REQUEST' }), lease);
  }

  /**
   * Előd-import (MIP-PROTO-43): az előd rekordjai változatlan levelekként, egyetlen mutációban, az üres új tárba
   * (az első gyökér így az előd gyökere, és konzisztens az előd utolsó horgonyzott gyökeréhez).
   */
  importLeaves(records, lease) {
    this.#gate(lease);
    this.check(lease);
    if (this.disk.records.length) throw new StoreError('E_IMPORT_NOT_EMPTY', 'előd-import csak üres tárba');
    if (!records.length) return;
    records.forEach((r, i) => {
      validateRecord(r);
      if (seqOf(r.get('id')) !== i + 1) throw new StoreError('E_SEQ', 'az előd levelei a sorszám szerinti hozzáfűzési sorrendben');
    });
    this.disk.records.push(...records);
    this.disk.nextSeq = records.length + 1;
    this.disk.inFlight = records.at(-1).get('id');
    this.finish(2);
  }

  /** RECONCILING levél bármely előzmény után (előd-import, elveszett tartalmú előd nyitott jti-je, MIP-PROTO-43). */
  markReconciling({ jti, packageDigest, bindingIndex, timeErrorBound = 0 }, lease) {
    const rec = jtiRecord({ jti, type: 'RECONCILING', seq: this.disk.nextSeq, packageDigest, bindingIndex, writerEpoch: this.disk.epoch, attemptedAt: this.now(), timeErrorBound, outcome: 'UNCERTAIN' });
    this.disk.bindings[bindingKey(packageDigest, bindingIndex)] ??= { holder: jtiHex(jti), heldUntil: Infinity, targetKind: 'atomic', evidenceVerified: false, released: false };
    return this.#mutate(rec, lease);
  }

  /** Kanári-import: egyetlen CANARY_IMPORT levél a lista hashével (MIP-PROTO-15). */
  importCanary(listHash, lease) {
    return this.#mutate(canaryRecord(this.disk.nextSeq, listHash), lease);
  }

  /** Tulajdonosi feloldás (MIP-OBJ-27 `release_binding`, a kibocsátó ellenőrzése után). */
  releaseBinding(packageDigest, bindingIndex, holderJti) {
    const b = this.disk.bindings[bindingKey(packageDigest, bindingIndex)];
    if (!b || b.holder !== jtiHex(holderJti)) throw new StoreError('E_RELEASE_MISMATCH', 'a kötést nem ez a jti zárja');
    b.released = true;
  }

  // ---- horgonyzás (MIP-PROTO-44) ----

  /** A benyújtás: az utolsó horgony óta minden mutáció hármasa sorrendben, a friss nonce-os fej, a konzisztencia-bizonyíték. */
  anchorSubmission(nonce) {
    this.check();
    const last = this.disk.lastAnchor;
    const data = this.disk.records.map(recordBytes);
    const t = this.tpm.read();
    const head = this.#pushHead({ counter: t.counter, chain: t.chain, prevChain: this.lastHead.prevChain, inFlight: null, nonce });
    return {
      storeId: this.storeId, counterId: this.disk.registered.counterId, chainId: this.disk.registered.chainId,
      previous: { ...last }, triples: this.disk.pendingTriples.map(({ head: h, ...x }) => ({ ...x, head: h })),
      head, size: data.length, root: mth(data), consistency: consistencyProof(last.size, data),
      records: this.disk.records.slice(last.size),
    };
  }

  markAnchored(time) {
    const h = this.lastHead;
    this.disk.lastAnchor = { size: this.disk.records.length, root: this.root, counter: h.counter, chain: h.chain, time };
    this.disk.pendingTriples = [];
  }

  /** A tárból újraszámolt gyökér konzisztens-e az utolsó horgonyzott gyökérrel (minden fejváltásnál, MIP-PROTO-19). */
  consistentWithAnchor() {
    const a = this.disk.lastAnchor;
    const data = this.disk.records.map(recordBytes);
    if (data.length < a.size) return false;
    return isConsistent(a.size, a.root, data.length, mth(data), consistencyProof(a.size, data));
  }
}

export function sameId(a, b) {
  return Array.isArray(a) && Array.isArray(b) && a[1] === b[1] && same(a[2], b[2]) && ((a[0] === null && b[0] === null) || (a[0] && b[0] && same(a[0], b[0])));
}

