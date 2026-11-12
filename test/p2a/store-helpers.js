// A szoftveres tár tesztjeinek segédjei: rögzített jti- és csomag-bájtok, ATTEMPTED a tár szintjén, és a „támadó” által
// újraaláírt fej (a szoftveres fejet a végrehajtói szoftverkulcs írja alá, ezért a tár írója bármely gyökérre aláírhatja;
// a MIP-PROTO-19 utolsó mondata szerint a szoftveres tár csak megfigyelő módban állhat).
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

/** A tár utolsó fejét a jelenlegi gyökérre és a „TPM” jelenlegi értékeire újraaláírja (a támadó szoftveres fej-hamisítása). */
export function forgeHead(store) {
  const last = store.disk.heads.at(-1);
  const t = store.tpm.read();
  store.disk.heads[store.disk.heads.length - 1] = makeHead({
    ids: store.disk.registered, counter: t.counter, chain: t.chain, prevChain: last.prevChain, storeRoot: store.root,
    size: store.records.length, writerEpoch: store.disk.epoch, inFlight: null, signingKey: store.signingKey,
  });
}

export const expectReconciling = (assert, fn) => assert.throws(fn, (e) => e.code === 'E_RECONCILING');
