// A P2a-tesztek közös világa: a conformance/keys tesztkulcsai, a fixture policy és mandátum (a tulajdonosi kulccsal
// aláírva), a kibocsátó, a szoftveres tár a vezérlővel, és a fogyasztási pont. Az idő a `clock.t` (egész másodperc).
import { randomBytes } from 'node:crypto';
import { encode } from '../../src/cbor.js';
import { signWith } from '../../src/cose.js';
import { loadKeys } from '../../src/fixtures/keys.js';
import { T0, M, policyPayload, mandatePayload, assertionRecord, RENDER, ORIGIN } from '../../src/fixtures/build.js';
import { Issuer } from '../../src/issuer/issuer.js';
import { TYP } from '../../src/issuer/constants.js';
import { Rejection, BadRequest } from '../../src/issuer/rejection.js';
import { SoftTpm } from '../../src/store/soft/soft-tpm.js';
import { SoftStore } from '../../src/store/soft/store.js';
import { Controller } from '../../src/store/soft/controller.js';
import { EMPTY_ROOT } from '../../src/store/soft/merkle.js';
import { ConsumptionPoint } from '../../src/executor/consumption-point.js';
import { sealPackage, httpBinding } from '../../src/executor/package.js';
import { permitRequest, consumeWithEvidence, displayDigestOf } from '../../src/executor/stub.js';
import { decode } from '../../src/cbor.js';
import { digest } from '../../src/digest.js';
import { verify as coseVerify } from '../../src/cose.js';

export const SPIFFE = 'spiffe://riftseal.test/workload/wl-test-1';
export const OTHER_SPIFFE = 'spiffe://riftseal.test/workload/wl-other';
export const TARGET_SCOPE = M([['provider', 'github'], ['host', 'api.github.com'], ['route_template', '/repos/{owner}/{repo}/git/refs/{ref}']]);
export const DB_SCOPE = M([['dsn_hash', new Uint8Array(32).fill(7)], ['tables', ['public.accounts']]]);
export const DISPLAY = displayDigestOf(RENDER);

let KEYS = null;
export const keys = () => (KEYS ??= loadKeys());

export function signer(k) {
  return { alg: k.doc.jwk.kty === 'EC' ? -9 : -19, kid: k.kid, signRaw: k.signRaw, publicKey: k.publicKey, coseKey: k.coseKey };
}

/** Aláírt objektum a 2.1 typ-jával (a tesztkulcsok determinisztikus aláírásával). */
export function signAs(k, slug, payload) {
  return signWith({ alg: k.doc.jwk.kty === 'EC' ? -9 : -19, kid: k.kid, typ: TYP[slug], payload: encode(payload) }, k.signRaw);
}

export function reattestation(k, { counterId, chainId, predecessorChainId = null, iat = T0 }) {
  return signAs(k, 'owner-reattestation', M([[6, iat], ['counter_id', counterId], ['chain_id', chainId], ['predecessor_chain_id', predecessorChainId]]));
}

/**
 * @param o { config, policy: (p) => p, mandate: (m) => m, storeId, leaseSeconds }
 */
/**
 * MIP 1.2ap U-115 (MIP-PROTO-46): a mandátum hatókörének (`scope.repo`, `scope.branch`, `scope.hosts`) felülírása a tesztvilágban;
 * a kibocsátó a Permit-kérés `target_scope`-ját ehhez méri. @returns a `makeWorld({ mandate })` transzformációja
 */
export function scopeMandate({ repo, branch, hosts } = {}, then = (m) => m) {
  return (m) => {
    const s = new Map(m.get('scope'));
    if (repo !== undefined) s.set('repo', repo);
    if (branch !== undefined) s.set('branch', branch);
    if (hosts !== undefined) s.set('hosts', hosts);
    return then(new Map([...m, ['scope', s]]));
  };
}

export function makeWorld(o = {}) {
  const K = keys();
  const clock = { t: o.t ?? T0 };
  const now = () => clock.t;
  // MIP 1.2aq-c (MIP-SOLO-9): szóló profilban az approval_origin kötelező; a tesztvilág alapértéke a fixture-assertionök originje
  const config = o.config?.profile === 'solo' && !('approvalOrigin' in o.config) ? { ...o.config, approvalOrigin: ORIGIN } : (o.config ?? {});
  const iss = new Issuer({ signer: signer(K.issuer), ownerKey: K.owner.publicKey, executorKeys: [K.executor.coseKey], now, config, canaryCheck: o.canaryCheck, def17Log: o.def17Log ?? null });
  const policy = (o.policy ?? ((p) => p))(policyPayload(K));
  // MIP 1.2an (MIP-PROTO-1–3): az időzítési paraméterek a tulajdonos által aláírt policy mezői
  for (const [k, f] of [['vetoWindow', 'veto_window'], ['leaseQueueMax', 'lease_queue_max'], ['margin', 'margin']]) {
    if (o.config?.[k] !== undefined) policy.set(f, o.config[k]);
  }
  const policyBytes = signAs(K.owner, 'policy', policy);
  iss.loadPolicy(policyBytes);
  const mandate = (o.mandate ?? ((m) => m))(mandatePayload(K, iss.policy.digest, { validFrom: T0 - 86400, exp: T0 + 30 * 86400 }));
  const mandateBytes = signAs(K.owner, 'mandate', mandate);
  iss.installMandate(mandateBytes);
  const w = { K, clock, now, iss, policyBytes, mandateBytes, controller: new Controller({ now, leaseSeconds: o.leaseSeconds ?? 3600, verifyReattestation: (b) => Boolean(iss.openReattestation(b)) }) };
  Object.assign(w, makeStore(w, o.storeId ?? 'exec-store-1', o.seed ?? 1));
  w.cp = consumptionPoint(w, w.store, () => w.lease);
  return w;
}

/** Új szoftveres tár a világban, provisionálva, regisztrálva és lease-szel. */
export function makeStore(w, storeId, seed, { holder = `writer-${storeId}`, register = true, faults = {} } = {}) {
  const tpm = new SoftTpm(new Uint8Array(32).fill(seed));
  const store = new SoftStore({
    storeId, tpm, signingKey: w.K.executor.privateKey, now: w.now, anchorInterval: 3600, faults,
    verifyReattestation: (b) => Boolean(w.iss.openReattestation(b)), evidenceVerifier: (x) => w.iss.verifyEvidence(x),
  });
  const ids = store.provision();
  const lease = w.controller.acquire(storeId, holder, { store });
  const reatt = reattestation(w.K.owner, { counterId: ids.counterId, chainId: ids.chainId });
  if (register) {
    w.iss.registerStore({ storeId, reattestation: reatt, epoch: lease.epoch });
    const h = store.lastHead;
    w.iss.setInitialAnchor(storeId, { size: 0, root: EMPTY_ROOT, counter: h.counter, chain: h.chain });
  }
  return { store, tpm, lease, reatt, ids };
}

export function consumptionPoint(w, store, lease, { id = 'cp-broker-1', targetScope = TARGET_SCOPE } = {}) {
  return new ConsumptionPoint({
    id, store, lease, now: w.now, timeErrorBound: 120, anchorGrace: w.iss.policy.payload.get('anchor_grace'),
    mandateDigest: w.iss.mandate.digest, mandate: w.iss.mandate.payload, targetScope,
    activate: async (m) => {
      try { return { status: 200, body: w.iss.activate(m) }; } catch (e) {
        if (e instanceof BadRequest) return { status: 400, body: null };
        if (e.status === 503) return { status: 503, body: null };
        throw e;
      }
    },
  });
}

export function seal(w, { bindings, domain = 'github:o/r', expiresAt, n = 1, workloadId = SPIFFE } = {}) {
  const b = bindings ?? Array.from({ length: n }, (_, i) => httpBinding({ host: 'api.github.com', method: 'PATCH', path: `/repos/o/r/git/refs/heads/b${i}`, body: `{"sha":"${i}"}`, domain }));
  return sealPackage({
    bindings: b, policyDigest: w.iss.policy.digest, mandateDigest: w.iss.mandate.digest, workloadId, executorId: 'exec-test-1',
    expiresAt: expiresAt ?? w.now() + 3600, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }],
  });
}

/**
 * Csak teszt: a lezáró ellenőrzését megkerülő csomag a kibocsátó saját elutasításainak méréséhez (MIP-CONF-405, MIP-CONF-129).
 * Egy érvényes, lezárt csomag kötéseit kézzel cseréli a megadottakra, és a 2.2 `package-hash`-t újraszámolja; a production
 * sealPackage-nek nincs ellenőrzés nélküli útja.
 */
export function __buildUncheckedPackageForTests(w, { bindings, ...o }) {
  const valid = seal(w, { ...o, n: bindings.length });
  const pkg = new Map([...valid.pkg, ['bindings', bindings]]);
  return { pkg, digest: digest('package-hash', encode(pkg)) };
}

export function approvals(w, d, { creds = ['approver1', 'approver2'], decision = 'approve', display = DISPLAY } = {}) {
  return creds.map((c) => assertionRecord(w.K[c], [decision, d, display], { nonce: w.iss.nonces.issue('approval'), iat: w.now() }));
}

export function request(w, sealed, o = {}) {
  return permitRequest({
    pkg: sealed.pkg, bindingIndex: o.bindingIndex ?? 0, aud: 'executor:exec-test-1', executorKid: w.K.executor.kid,
    targetScope: o.targetScope ?? TARGET_SCOPE, approvals: o.approvals ?? approvals(w, sealed.digest), displayDigest: o.displayDigest ?? DISPLAY,
    taskId: o.taskId ?? `task-${Buffer.from(randomBytes(4)).toString('hex')}`, interactive: o.interactive ?? null, breakGlass: o.breakGlass ?? null,
    mipVersion: o.mipVersion,
  });
}

/** A Permit kiadása közvetlenül (hálózat nélkül): { bytes, payload } vagy { rejection }. */
export function issue(w, sealed, o = {}) {
  try {
    const bytes = w.iss.requestPermit(request(w, sealed, o), { workloadId: 'workloadId' in o ? o.workloadId : SPIFFE });
    return { bytes, payload: decode(coseVerify(bytes, w.K.issuer.publicKey).payload) };
  } catch (e) {
    if (e instanceof Rejection) return { rejection: e };
    throw e;
  }
}

/** Fogyasztás a világ fogyasztási pontján, a hatás egy kimenettel. */
export function consume(w, permit, { outcome = 'REQUEST_DISPATCHED', cp = w.cp, effect, ...rest } = {}) {
  return consumeWithEvidence(cp, permit, { executorKey: w.K.executor.privateKey, now: w.now, effect: effect ?? (async () => ({ outcome })), ...rest });
}

/** Horgonyzás: friss kibocsátói nonce, benyújtás, és elfogadásnál a tár horgonyzott állapota (MIP-PROTO-44). */
export function anchor(w, store, { receipts = new Map(), evidence = [], mutate } = {}) {
  const nonce = w.iss.anchorNonce(store.storeId);
  const sub = { ...store.anchorSubmission(nonce), receipts, evidence };
  const r = w.iss.submitAnchor(mutate ? mutate(sub) : sub);
  if (r.accepted) store.markAnchored(w.now());
  return r;
}

export { T0, M, decode };
