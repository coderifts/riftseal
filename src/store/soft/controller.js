// A tár vezérlője (MIP-PROTO-9): az író epochját adja és váltáskor monoton növeli, lejáratot hordozó epoch-lease-t ad,
// a lease lejárta előtt új epochot nem ad ki, a visszavont epoch lease-ét nem újítja, és visszavonás után új epochot
// kizárólag a tulajdonos aláírt újraattesztálásával ad.

export class LeaseError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'LeaseError';
    this.code = code;
  }
}

export class Controller {
  /** @param o { now: () => s, leaseSeconds, verifyReattestation?: (obj, storeId) => boolean } */
  constructor({ now, leaseSeconds = 60, verifyReattestation = () => false }) {
    this.now = now;
    this.leaseSeconds = leaseSeconds;
    this.verifyReattestation = verifyReattestation;
    this.stores = new Map(); // storeId → { epoch, holder, expiresAt, revoked:Set, needsReattestation }
  }

  #state(storeId) {
    if (!this.stores.has(storeId)) this.stores.set(storeId, { epoch: 0, holder: null, expiresAt: 0, revoked: new Set(), needsReattestation: false });
    return this.stores.get(storeId);
  }

  #issue(st, storeId, holder, store) {
    st.epoch += 1;
    st.holder = holder;
    st.expiresAt = this.now() + this.leaseSeconds;
    store?.setEpoch(st.epoch);
    return { storeId, epoch: st.epoch, holder, expiresAt: st.expiresAt };
  }

  /**
   * Lease kérése. Ugyanannak az írónak az aktuális epochra megújít; más írónak új epochot csak az előző lease
   * lejárta után ad; visszavont epoch után csak újraattesztálással (`reattestation`).
   */
  acquire(storeId, holder, { store, reattestation } = {}) {
    const st = this.#state(storeId);
    if (st.needsReattestation) {
      if (!reattestation || !this.verifyReattestation(reattestation, storeId)) {
        throw new LeaseError('E_REATTESTATION_REQUIRED', 'visszavont epoch után új epoch csak a tulajdonos aláírt újraattesztálásával (MIP-PROTO-9)');
      }
      st.needsReattestation = false;
      return this.#issue(st, storeId, holder, store);
    }
    if (st.epoch === 0) return this.#issue(st, storeId, holder, store);
    if (st.holder === holder) {
      st.expiresAt = this.now() + this.leaseSeconds;
      return { storeId, epoch: st.epoch, holder, expiresAt: st.expiresAt };
    }
    if (this.now() < st.expiresAt) throw new LeaseError('E_LEASE_HELD', 'a lease lejárta előtt új epoch nem adható ki (MIP-PROTO-9)');
    return this.#issue(st, storeId, holder, store);
  }

  /** A visszavont epoch (MIP-PROTO-9, a kibocsátó aláírt listája): a lease nem újul, új epoch csak újraattesztálással. */
  revoke(storeId, epoch) {
    const st = this.#state(storeId);
    st.revoked.add(epoch);
    if (epoch === st.epoch) { st.needsReattestation = true; st.expiresAt = 0; }
  }

  isRevoked(storeId, epoch) { return this.#state(storeId).revoked.has(epoch); }
}
