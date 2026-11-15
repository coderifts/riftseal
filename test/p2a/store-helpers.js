// Helpers for the software store tests: fixed jti and package bytes, ATTEMPTED at store level, and a head re-signed by the
// "attacker" (the software head is signed by the executor software key, so the store writer can sign it over any root;
// per the last sentence of MIP-PROTO-19 the software store may only run in observer mode).
import { makeHead } from '../../src/store/soft/head.js';

export const jti = (n) => new Uint8Array(16).fill(n);
export const pkg = (n) => new Uint8Array(32).fill(n);

export function attempt(w, o = {}) {
  const store = o.store ?? w.store;
  return store.attempt({
    jti: o.jti ?? jti(1), packageDigest: o.pkg ?? pkg(1), bindingIndex: o.idx ?? 0, attemptedAt: o.at ?? w.now(), timeErrorBound: 120,
    heldUntil: o.heldUntil ?? w.now() + 600, targetKind: o.kind ?? 'provider',
  }, o.lease ?? w.lease, { crashAt: o.crashAt });
}

/** Re-signs the last store head over the current root and the current "TPM" values (the attacker's software head forgery). */
export function forgeHead(store) {
  const last = store.disk.heads.at(-1);
  const t = store.tpm.read();
  store.disk.heads[store.disk.heads.length - 1] = makeHead({
    ids: store.disk.registered, counter: t.counter, chain: t.chain, prevChain: last.prevChain, storeRoot: store.root,
    size: store.records.length, writerEpoch: store.disk.epoch, inFlight: null, signingKey: store.signingKey,
  });
}

export const expectReconciling = (assert, fn) => assert.throws(fn, (e) => e.code === 'E_RECONCILING');
