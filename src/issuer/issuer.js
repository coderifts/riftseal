// A kibocsátó (P2a): a Permit-kör, az aktiválás, az ellenjegyzés, a pillanatképek, a tulajdonosi objektumok és a
// horgonyzáskori fej-benyújtás állapota és műveletei. Az idő a `now()` (egész másodperc); a hálózati réteg a server.js.
import { createHash } from 'node:crypto';
import { encode, decode } from '../cbor.js';
import { digest } from '../digest.js';
import { signWith, verify as coseVerify } from '../cose.js';
import { checkPayload } from '../verifier/schema.js';
import { keyEntry, sameBytes } from '../verifier/keys.js';
import { TYP, ISSUER_NAME, MIP_VERSION } from './constants.js';
import { loadPolicySet, checkTiming, PolicyLoadError } from './policy-loader.js';
import { seal18Issues } from './policy-tables.js';
import { openMandate, widens, MandateError } from './mandate.js';
import { NonceBook } from './webauthn.js';
import { CanaryList } from './canary.js';
import { AppendLog, AnchorSink } from './registries.js';
import { KeyRegister } from './key-register.js';
import { LeaseQueue } from './lease-queue.js';
import { TimeLock } from './solo.js';
import { bindingKey, bindingState } from './bindings.js';
import { requestPermit } from './permit.js';
import { activate } from './activation.js';
import { ownerObject } from './owner.js';
import { verifyAnchorSubmission } from './anchor-check.js';
import { verifyEvidence } from './evidence.js';
import { countersign } from './countersign.js';
import { mth as merkleRoot } from '../store/soft/merkle.js';
import { tpmChallenge, registerTpmStore } from './tpm-registration.js';

const hex = (b) => Buffer.from(b).toString('hex');

export class IssuerError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'IssuerError';
    this.code = code;
  }
}

export const DEFAULT_CONFIG = Object.freeze({
  permitTtl: 300, vetoWindow: 0, leaseQueueMax: 60, margin: 30, packageDeadline: 3600,
  aud: 'executor:exec-test-1', attestationProfile: 'none-test', enforcement: 'observe', profile: 'team', soloTimelock: 3600,
  consumptionPoints: {
    'cp-broker-1': { kind: 'broker', storeId: 'exec-store-1' }, 'cp-db-1': { kind: 'db', storeId: 'exec-store-1' },
    'cp-git-1': { kind: 'git_hook', storeId: 'exec-store-1' }, 'cp-hosted-1': { kind: 'hosted_check', storeId: 'exec-store-1' },
  },
  rpId: 'approver.riftseal.test',
  inventory: () => 'clean',
  // P3: a cél (target_scope) kibocsátói blokkolása (tainted leltár, MIP-GIT-28; receipt nélküli commit, MIP-GIT-29); null: nincs
  targetBlocker: () => null,
});

/**
 * MIP 1.2aq-c (MIP-SOLO-9): a jóváhagyó app telepítési originje (`approvalOrigin`, a `clientDataJSON.origin` mérőpontja). Szóló
 * profilban kötelező: hiányában a kibocsátó nem indul (fail-closed, nem hagyja ki némán az ellenőrzést); csapat-profilban megadva
 * mér, megadás nélkül a mérés elmarad (MIP-SOLO-9 SHOULD). Megadott érték csak `https://` origin lehet (út, query nélkül).
 */
export function checkApprovalOrigin(config) {
  const o = config.approvalOrigin;
  if (o === undefined || o === null) {
    if (config.profile === 'solo') throw new IssuerError('E_APPROVAL_ORIGIN', 'szóló profilban az approval_origin kötelező telepítési adat (MIP-SOLO-9)');
    return true;
  }
  let u = null;
  try { u = typeof o === 'string' ? new URL(o) : null; } catch { u = null; }
  if (!u || u.protocol !== 'https:' || u.origin !== o) throw new IssuerError('E_APPROVAL_ORIGIN', `az approval_origin nem https:// origin: ${String(o)} (MIP-SOLO-9)`);
  return true;
}

export class Issuer {
  /**
   * @param o { signer: { alg, kid, signRaw, publicKey, coseKey }, ownerKey (KeyObject: a tulajdonosi aláírókulcs pinje),
   *   executorKeys: [coseKey], now, config, canaryCheck?: (pkg) => bool, def17Log?: { latest(storeId) } }
   */
  constructor({ signer, ownerKey, executorKeys, now, config = {}, canaryCheck, def17Log = null, sink = new AnchorSink(), tsa = null }) {
    Object.assign(this, { signer, ownerKey, now, def17Log, sink, tsa });
    this.config = { ...DEFAULT_CONFIG, ...config };
    checkTiming(this.config);
    checkApprovalOrigin(this.config);
    this.executors = executorKeys.map((k) => keyEntry(k));
    this.rpIdHash = new Uint8Array(createHash('sha256').update(this.config.rpId).digest());
    this.policy = null; this.mandate = null; this.widestMandate = null;
    this.policyEpoch = 1; this.mandateEpoch = 0;
    this.nonces = new NonceBook();
    this.canary = new CanaryList();
    this.canaryCheck = canaryCheck ?? ((pkg) => this.canary.has(pkg));
    this.registries = { activation: new AppendLog('activation'), committed: new AppendLog('committed'), anchors: new AppendLog('anchors'), ownerObjects: new AppendLog('owner-objects'), keyRegister: new AppendLog('key-register') };
    this.keyRegister = new KeyRegister();
    this.keyRegister.add(signer.kid, signer.coseKey);
    for (const e of this.executors) this.keyRegister.add(e.kid, e.coseKey);
    this.leases = new LeaseQueue({ now });
    this.timelock = new TimeLock({ now, timelock: this.config.soloTimelock });
    Object.assign(this, {
      packages: new Map(), bindings: new Map(), permits: new Map(), attempts: new Map(), stores: new Map(),
      revokedJtis: new Set(), revokedWriterEpochs: [], alerts: [], alertReceipts: [], audit: [], ownerStore: [],
      readDecisions: new Map(), seenNonces: new Set(), anchorNonces: new Map(), kssChain: [], tpmPending: new Map(),
    });
  }

  // ---- policy, mandátum, kulcsok ----

  loadPolicy(bytes) {
    const opened = coseVerify(bytes, this.ownerKey, { expectedTyp: TYP.policy });
    const payload = decode(opened.payload);
    checkPayload('policy', payload);
    // MIP-SEAL-18: a három besorolási tábla diszjunkt, a modell-szolgáltató hosztja csak az inference_allowlist-ben
    const tables = seal18Issues(payload);
    if (tables.length) throw new PolicyLoadError('E_POLICY_TABLES', `${tables.map((x) => x.detail).join('; ')} (MIP-SEAL-18)`);
    // MIP-PROTO-1–3 (MIP 1.2an): a három időzítési paraméter a tulajdonos által aláírt policy mezője; a betöltő elutasít
    const timing = { vetoWindow: payload.get('veto_window'), leaseQueueMax: payload.get('lease_queue_max'), margin: payload.get('margin') };
    checkTiming({ ...this.config, ...timing });
    const set = loadPolicySet(payload.get('cedar_policy'));
    this.config = { ...this.config, ...timing };
    this.policy = { payload, bytes, digest: digest('policy-digest', opened.payload), cedarText: set.text };
    return this.policy;
  }

  /** Új mandátum (MIP-PROTO-36): növekvő verzió, a tágítás csak a tulajdonos új aláírásával; elfogadáskor mandate_epoch++. */
  installMandate(bytes) {
    const m = openMandate(bytes, { ownerKey: this.ownerKey, policy: this.policy?.payload, profile: this.config.profile });
    if (this.mandate) {
      // a tágítás (és minden módosítás) csak új, a pinelt tulajdonosi kulccsal aláírt mandátummal, nagyobb verzióval
      if (m.payload.get('mandate_version') <= this.mandate.payload.get('mandate_version')) throw new MandateError('E_MANDATE_VERSION', 'a mandate_version csak nőhet (MIP-PROTO-36, MIP-DEF-21)');
    }
    this.mandate = m;
    if (!this.widestMandate || widens(m.payload, this.widestMandate.payload)) this.widestMandate = m;
    this.mandateEpoch += 1;
    return m;
  }

  executorByKid(kid) { return kid instanceof Uint8Array ? this.executors.find((e) => sameBytes(e.kid, kid)) ?? null : null; }
  executorKeyFor(_store) { return this.executors[0]; }

  // ---- tárak ----

  /** A tár regisztrálása a tulajdonos aláírt újraattesztálásával (MIP-PROTO-43, MIP-PROTO-9); a szoftveres tár nem-attesztáló. */
  registerStore({ storeId, reattestation, backend = 'soft', epoch, predecessor = null }) {
    const r = this.openReattestation(reattestation);
    if (!r) throw new IssuerError('E_REATTESTATION', 'a tárat a tulajdonos aláírt újraattesztálása regisztrálja (MIP-PROTO-43)');
    const st = {
      storeId, counterId: r.get('counter_id'), chainId: r.get('chain_id'), backend, attesting: backend !== 'soft',
      validEpochs: new Set([epoch]), compromised: false, reconciling: false, predecessor,
      leaves: [], leafRecords: [], lastAnchor: null,
    };
    this.stores.set(storeId, st);
    return st;
  }

  /** A tár kezdő horgonya (provisioning utáni fej): a nulladik állapot a kibocsátó nyilvántartásában. */
  setInitialAnchor(storeId, { size, root, counter, chain, leaves = [], records = [] }) {
    const st = this.stores.get(storeId);
    st.lastAnchor = { size, root, counter, chain, time: this.now() };
    st.leaves = leaves; st.leafRecords = records;
  }

  openReattestation(bytes) {
    if (!(bytes instanceof Uint8Array)) return null;
    try {
      const p = decode(coseVerify(bytes, this.ownerKey, { expectedTyp: TYP['owner-reattestation'] }).payload);
      return p instanceof Map && p.get('counter_id') instanceof Uint8Array && p.get('chain_id') instanceof Uint8Array ? p : null;
    } catch {
      return null;
    }
  }

  /** Új epoch a tárra: visszavonás után kizárólag a tulajdonos aláírt újraattesztálásával (MIP-PROTO-9). */
  allowEpoch(storeId, epoch, { reattestation } = {}) {
    const st = this.stores.get(storeId);
    const afterRevocation = this.revokedWriterEpochs.some((e) => e.store_id === storeId);
    if (afterRevocation && !this.openReattestation(reattestation)) throw new IssuerError('E_REATTESTATION', 'visszavonás után új epoch csak tulajdonosi újraattesztálással (MIP-PROTO-9)');
    st.validEpochs.add(epoch);
  }

  revokeWriterEpoch(storeId, writerEpoch) {
    if (!this.isRevokedEpoch(storeId, writerEpoch)) this.revokedWriterEpochs.push({ store_id: storeId, writer_epoch: writerEpoch });
  }

  isRevokedEpoch(storeId, epoch) { return this.revokedWriterEpochs.some((e) => e.store_id === storeId && e.writer_epoch === epoch); }

  /** Kompromittálás (MIP-PROTO-44): a writer_epoch visszavonva, minden érintett Permitre riasztás, új Permit nincs. */
  compromise(st, reason) {
    st.compromised = true;
    for (const e of st.validEpochs) this.revokeWriterEpoch(st.storeId, e);
    for (const p of this.permits.values()) if (p.storeId === st.storeId) this.alert('store_compromised', { jti: p.jtiHex, reason });
    for (const r of st.leafRecords) if (r.get('jti')) Object.assign(bindingState(this, bindingKey(r.get('package_digest'), r.get('binding_index'))), { reconciling: true, reconcileReason: 'kompromittált tár' });
    return { accepted: false, compromised: true, reason };
  }

  checkDef17(storeId) {
    if (!this.def17Log) return null;
    const log = this.def17Log.latest(storeId);
    const own = this.registries.anchors.entries.filter((e) => e.get('store_id') === storeId).at(-1);
    if (!log || !own || log.size !== own.get('size') || !sameBytes(log.root, own.get('root'))) return 'a horgony-nyilvántartás legutolsó horgonya eltér a MIP-DEF-17 napló legutolsó horgonyától (MIP-PROTO-44)';
    return null;
  }

  /**
   * Az előd-import ellenőrzése (MIP-PROTO-43): az utód első levelei az előd utolsó horgonyzott gyökerét adják (konzisztens),
   * az előd minden aktivált jti-je az utódban áll (rekord nem dobható el), és az előd horgonya utáni jti-k RECONCILING-ok.
   */
  verifySuccessor({ predecessorId, successorRecords, predecessorRecords = null }) {
    const pred = this.stores.get(predecessorId);
    const a = pred.lastAnchor;
    const data = successorRecords.map((r) => encode(r));
    if (predecessorRecords) {
      // az előd teljes tartalma elérhető: minden rekordja változatlanul, sorrendben az utód elején (rekordot nem dob el)
      const pre = predecessorRecords.map((r) => encode(r));
      if (data.length < pre.length || pre.some((x, i) => !sameBytes(x, data[i]))) return { ok: false, reason: 'az import az előd rekordjait nem változatlanul és teljesen vette át (rekord eldobva vagy módosítva)' };
    }
    if (data.length < a.size || !sameBytes(merkleRoot(data.slice(0, a.size)), a.root)) return { ok: false, reason: 'az utód első gyökere nem konzisztens az előd utolsó horgonyzott gyökeréhez' };
    const present = new Set(successorRecords.filter((r) => r.get('jti')).map((r) => hex(r.get('jti'))));
    const activated = this.registries.activation.entries.filter((e) => e.get('store_id') === predecessorId).map((e) => e.get('jti'));
    const missing = activated.filter((j) => !present.has(j));
    if (missing.length) return { ok: false, reason: `az import rekordot dobott el (jti: ${missing.join(', ')})` };
    const anchoredJtis = new Set(pred.leafRecords.filter((r) => r.get('jti')).map((r) => hex(r.get('jti'))));
    for (const j of activated.filter((x) => !anchoredJtis.has(x))) {
      const last = successorRecords.filter((r) => r.get('jti') && hex(r.get('jti')) === j).at(-1);
      if (last.get('state') !== 'RECONCILING') return { ok: false, reason: `az előd horgonya utáni jti (${j}) nem RECONCILING (automatikus feloldás)` };
    }
    return { ok: true };
  }

  /** Elveszett tartalmú elődnél a nyitott tételek: aktivált, nem horgonyzott jti-k és élő Permittel bíró kötések (MIP-PROTO-43). */
  openItemsOf(storeId) {
    const out = [];
    for (const p of this.permits.values()) {
      const open = (p.activated && !p.anchored && p.storeId === storeId) || (!p.activated && !this.revokedJtis.has(p.jtiHex) && this.now() <= p.notAfter + this.policy.payload.get('anchor_grace'));
      if (open) out.push({ jti: new Uint8Array(Buffer.from(p.jtiHex, 'hex')), packageDigest: p.packageDigest, bindingIndex: p.bindingIndex });
    }
    return out;
  }

  // ---- Permitek, visszavonás, riasztás ----

  recordPermit({ jti, payload, bytes, packageDigest, bindingIndex, auto, solo = null }) {
    const jtiHex = hex(jti);
    const key = bindingKey(packageDigest, bindingIndex);
    this.permits.set(jtiHex, { jtiHex, payload, bytes, packageDigest, bindingIndex, issuedAt: payload.get(6), notAfter: payload.get(4), activated: false, anchored: false, closed: false, auto, storeId: null, solo });
    bindingState(this, key).permits.push(jtiHex);
    Object.assign(bindingState(this, key), { released: false });
  }

  /** MIP 1.2aq U-164 (MIP-SOLO-8): a szóló profilban kiadott Permit `solo`-leírója a receipthez (más profilban null). */
  soloDescriptor(jti) { return this.permits.get(hex(jti))?.solo ?? null; }

  markActivated(jtiHex, { storeId, writerEpoch }) {
    this.registries.activation.append(new Map([['jti', jtiHex], ['store_id', storeId], ['writer_epoch', writerEpoch], ['at', this.now()]]));
    const p = this.permits.get(jtiHex);
    if (!p) return;
    Object.assign(p, { activated: true, storeId });
    const st = this.packages.get(hex(p.packageDigest));
    if (st) this.leases.release(st.domain, hex(p.packageDigest), { terminal: true });
  }

  /** A jti visszavonása (MIP-OBJ-27): a pillanatkép bejegyzése okot nem hordoz. */
  revoke(jtiHex) { this.revokedJtis.add(jtiHex); }

  alert(kind, detail) { this.alerts.push({ kind, detail, at: this.now() }); }
  alertReceipt(detail) { this.alertReceipts.push({ ...detail, at: this.now() }); }
  storeOwnerObject(rec) { this.ownerStore.push(rec); }

  verifyEvidence(o) { return verifyEvidence(this, o); }

  /** A COMMITTED-bejegyzés forrás-levele horgonyzott fejben áll-e (a horgony-nyilvántartás szerint). */
  leafAnchored(entry) {
    return Number.isSafeInteger(entry.anchorIndex) && entry.anchorIndex < this.registries.anchors.size;
  }

  /** Az utód (nem kompromittált) tárakban a kötés-egyszeriségi rekord foglalt-e (MIP-OBJ-27, MIP-PROTO-13 (4)). */
  successorHolder(packageDigest, bindingIndex) {
    for (const st of this.stores.values()) {
      if (st.compromised) continue;
      const recs = st.leafRecords.filter((r) => r.get('jti') && sameBytes(r.get('package_digest'), packageDigest) && r.get('binding_index') === bindingIndex);
      const last = recs.at(-1);
      if (last && ['ATTEMPTED', 'COMMITTED', 'RECONCILING'].includes(last.get('state'))) return hex(last.get('jti'));
    }
    return null;
  }

  /** Kanári-lista frissítése: használt (aktivált vagy COMMITTED) csomag nem lehet kanári (MIP-CONF-158). */
  updateCanary(packageDigests) {
    for (const d of packageDigests) {
      for (const p of this.permits.values()) {
        if (sameBytes(p.packageDigest, d) && (p.activated || bindingState(this, bindingKey(d, p.bindingIndex)).committed)) {
          throw new IssuerError('E_CANARY_CONSUMED', 'kanári-blokklista már elfogyasztott jti-vel (MIP-CONF-158)');
        }
      }
    }
    return this.canary.update(packageDigests, this.signer, this.now());
  }

  // ---- végpontok ----

  requestPermit(body, ctx) { return requestPermit(this, body, ctx); }
  activate(body) { return activate(this, body); }
  ownerObject(body) { return ownerObject(this, body); }
  countersign(body, o) { return countersign(this, body, o); }

  anchorNonce(storeId) {
    const n = this.nonces.issue(`anchor:${storeId}`);
    this.anchorNonces.set(storeId, n);
    return n;
  }

  submitAnchor(sub) { return verifyAnchorSubmission(this, sub); }
  tpmChallenge(o) { return tpmChallenge(this, o); }
  registerTpmStore(o) { return registerTpmStore(this, o); }

  // ---- aláírt pillanatképek ----

  #sign(slug, payload) {
    return signWith({ alg: this.signer.alg, kid: this.signer.kid, typ: TYP[slug], payload: encode(payload) }, this.signer.signRaw);
  }

  revocationSnapshot() {
    return this.#sign('revocation-snapshot', new Map([
      [1, ISSUER_NAME], [6, this.now()], ['policy_epoch', this.policyEpoch], ['mandate_epoch', this.mandateEpoch],
      ['revoked_jtis', [...this.revokedJtis].map((h) => new Uint8Array(Buffer.from(h, 'hex')))],
      ['revoked_writer_epochs', this.revokedWriterEpochs.map((e) => new Map([['store_id', e.store_id], ['writer_epoch', e.writer_epoch]]))],
    ]));
  }

  keyRegisterObject() {
    return this.#sign('key-register', new Map([[1, ISSUER_NAME], [6, this.now()], ['keys', this.keyRegister.entries()]]));
  }

  /** A kulcsállapot-pillanatképek láncolt sorozata (MIP-VER-19): mindegyik az előző azonosítójára mutat. */
  keyStatusSnapshot() {
    const id = `kss-${this.kssChain.length + 1}`;
    const prev = this.kssChain.at(-1)?.id ?? null;
    const bytes = this.#sign('key-status-snapshot', new Map([[1, ISSUER_NAME], [6, this.now()], ['snapshot_id', id], ['previous_snapshot_id', prev], ['key_states', this.keyRegister.states()]]));
    this.kssChain.push({ id, bytes });
    return bytes;
  }

  latestKeyStatus() { return this.kssChain.at(-1)?.bytes ?? this.keyStatusSnapshot(); }

  snapshot(kind) {
    if (kind === 'key-status') return this.latestKeyStatus();
    if (kind === 'revocation') return this.revocationSnapshot();
    if (kind === 'register') return this.keyRegisterObject();
    return null;
  }

  mipVersion() { return MIP_VERSION; }
}
