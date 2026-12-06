// The shared world of the P2a tests: the test keys of conformance/keys, the fixture policy and mandate (signed with the owner
// key), the issuer, the software store with the controller, and the consumption point. Time is `clock.t` (whole seconds).
import { randomBytes } from 'node:crypto';
import { encode } from '../../src/cbor.js';
import { signWith } from '../../src/cose.js';
import { loadKeys } from '../../src/fixtures/keys.js';
import { T0, M, policyPayload, mandatePayload, assertionRecord, RENDER, ORIGIN } from '../../src/fixtures/build.js';
import { Issuer } from '../../src/issuer/issuer.js';
import { TYP } from '../../src/issuer/constants.js';
import { Rejection } from '../../src/issuer/rejection.js';
import { activateInProcess } from '../../src/issuer/activation.js';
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

/** A signed object with the 2.1 typ (with the deterministic signature of the test keys). */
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
 * MIP 1.2ap U-115 (MIP-PROTO-46): overriding the mandate scope (`scope.repo`, `scope.branch`, `scope.hosts`) in the test world;
 * the issuer measures the `target_scope` of the Permit request against it. @returns the `makeWorld({ mandate })` transform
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

/** The mandate with the whole-tree path scope (`scope.visible_paths: ['/']`, MIP-PROTO-48). */
export function wholeTree(m) {
  return new Map([...m, ['scope', new Map([...m.get('scope'), ['visible_paths', ['/']]])]]);
}

export function makeWorld(o = {}) {
  const K = keys();
  const clock = { t: o.t ?? T0 };
  const now = () => clock.t;
  // MIP 1.2aq-c (MIP-SOLO-9): in the solo profile approval_origin is required; the test world default is the origin of the fixture assertions
  // issuer-sweep-1 (3): the issuer has no default enforcement or inventory; the test world names observe and a clean inventory
  const given = { enforcement: 'observe', inventory: () => 'clean', ...(o.config ?? {}) };
  const config = given.profile === 'solo' && !('approvalOrigin' in given) ? { ...given, approvalOrigin: ORIGIN } : given;
  const iss = new Issuer({ signer: signer(K.issuer), ownerKey: K.owner.publicKey, executorKeys: [K.executor.coseKey], now, config, canaryCheck: o.canaryCheck, def17Log: o.def17Log ?? null });
  const policy = (o.policy ?? ((p) => p))(policyPayload(K));
  // MIP 1.2an (MIP-PROTO-1–3): the timing parameters are fields of the owner-signed policy
  for (const [k, f] of [['vetoWindow', 'veto_window'], ['leaseQueueMax', 'lease_queue_max'], ['margin', 'margin']]) {
    if (o.config?.[k] !== undefined) policy.set(f, o.config[k]);
  }
  const policyBytes = signAs(K.owner, 'policy', policy);
  iss.loadPolicy(policyBytes);
  // path-scope-1 (MIP-PROTO-48): the test world issues git targets without a tree read, so its mandate's path scope is the whole
  // tree `/` (the fixture mandate of the goldens, src/fixtures/build.js, keeps `src/`); a test narrows it with its own transform
  const mandate = (o.mandate ?? ((m) => m))(wholeTree(mandatePayload(K, iss.policy.digest, { validFrom: T0 - 86400, exp: T0 + 30 * 86400 })));
  const mandateBytes = signAs(K.owner, 'mandate', mandate);
  iss.installMandate(mandateBytes);
  const w = { K, clock, now, iss, policyBytes, mandateBytes, controller: new Controller({ now, leaseSeconds: o.leaseSeconds ?? 3600, verifyReattestation: (b) => Boolean(iss.openReattestation(b)) }) };
  Object.assign(w, makeStore(w, o.storeId ?? 'exec-store-1', o.seed ?? 1));
  w.cp = consumptionPoint(w, w.store, () => w.lease);
  return w;
}

/** A new software store in the world, provisioned, registered and with a lease. */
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
    // the issuer's reason stays on the issuer side (`w.issuerLog`), never in the consumer's answer (MIP-PROTO-17)
    activate: async (m) => { const { status, body, hint } = activateInProcess(w.iss, m); if (hint) (w.issuerLog ??= []).push(hint); return { status, body }; },
  });
}

export function seal(w, { bindings, domain = 'github:o/r', expiresAt, n = 1, workloadId = SPIFFE } = {}) {
  // audit-8 (3): the authority of the bindings, `host:port` in a world whose target listens on another port (the broker world)
  const b = bindings ?? Array.from({ length: n }, (_, i) => httpBinding({ host: w.httpAuthority ?? 'api.github.com', method: 'PATCH', path: `/repos/o/r/git/refs/heads/b${i}`, body: `{"sha":"${i}"}`, domain }));
  return sealPackage({
    bindings: b, policyDigest: w.iss.policy.digest, mandateDigest: w.iss.mandate.digest, workloadId, executorId: 'exec-test-1',
    expiresAt: expiresAt ?? w.now() + 3600, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }],
  });
}

/**
 * Test only: a package that bypasses the sealer checks, to measure the issuer's own rejections (MIP-CONF-405, MIP-CONF-129).
 * It replaces the bindings of a valid sealed package by hand with the given ones and recomputes the 2.2 `package-hash`; the production
 * sealPackage has no path without checks.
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

/** Issuing the Permit directly (without network): { bytes, payload } or { rejection }. */
export function issue(w, sealed, o = {}) {
  try {
    const bytes = w.iss.requestPermit(request(w, sealed, o), { workloadId: 'workloadId' in o ? o.workloadId : SPIFFE });
    return { bytes, payload: decode(coseVerify(bytes, w.K.issuer.publicKey).payload) };
  } catch (e) {
    if (e instanceof Rejection) return { rejection: e };
    throw e;
  }
}

/** Consumption at the consumption point of the world, the effect with one outcome. */
export function consume(w, permit, { outcome = 'REQUEST_DISPATCHED', cp = w.cp, effect, ...rest } = {}) {
  return consumeWithEvidence(cp, permit, { executorKey: w.K.executor.privateKey, now: w.now, effect: effect ?? (async () => ({ outcome })), ...rest });
}

/** Anchoring: fresh issuer nonce, submission, and on acceptance the anchored state of the store (MIP-PROTO-44). */
export function anchor(w, store, { receipts = new Map(), evidence = [], mutate } = {}) {
  const nonce = w.iss.anchorNonce(store.storeId);
  const sub = { ...store.anchorSubmission(nonce), receipts, evidence };
  const r = w.iss.submitAnchor(mutate ? mutate(sub) : sub);
  if (r.accepted) store.markAnchored(w.now());
  return r;
}

export { T0, M, decode };
