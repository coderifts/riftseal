// The store controller (MIP-PROTO-9): issues the writer's epoch and increments it monotonically on a switch, issues an
// epoch lease with an expiry, issues no new epoch before the lease expires, does not renew the lease of a revoked epoch,
// and after a revocation issues a new epoch only with the owner's signed re-attestation.

/** Another holder holds the lease; issuer-sweep-1 (1): the store directory's write lock reuses it (src/store/soft/file-lock.js). */
export const E_LEASE_HELD = 'E_LEASE_HELD';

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
   * Lease request. For the same writer it renews the current epoch; to another writer it issues a new epoch only after the
   * previous lease expires; after a revoked epoch only with re-attestation (`reattestation`).
   */
  acquire(storeId, holder, { store, reattestation } = {}) {
    const st = this.#state(storeId);
    if (st.needsReattestation) {
      if (!reattestation || !this.verifyReattestation(reattestation, storeId)) {
        throw new LeaseError('E_REATTESTATION_REQUIRED', 'after a revoked epoch a new epoch requires signed re-attestation by the owner (MIP-PROTO-9)');
      }
      st.needsReattestation = false;
      return this.#issue(st, storeId, holder, store);
    }
    if (st.epoch === 0) return this.#issue(st, storeId, holder, store);
    if (st.holder === holder) {
      st.expiresAt = this.now() + this.leaseSeconds;
      return { storeId, epoch: st.epoch, holder, expiresAt: st.expiresAt };
    }
    if (this.now() < st.expiresAt) throw new LeaseError(E_LEASE_HELD, 'no new epoch can be issued before the lease expires (MIP-PROTO-9)');
    return this.#issue(st, storeId, holder, store);
  }

  /**
   * After a restart: the controller continues from the epoch the persisted store carries, so the next lease is epoch + 1 (the
   * epoch only increases, MIP-PROTO-9). Only on a controller that has issued nothing for the store yet.
   */
  resume(storeId, epoch) {
    const st = this.#state(storeId);
    if (st.epoch !== 0) throw new LeaseError('E_LEASE_STATE', 'the controller already issued an epoch for this store');
    if (!Number.isSafeInteger(epoch) || epoch < 0) throw new LeaseError('E_LEASE_STATE', 'the persisted epoch is not a non-negative integer');
    st.epoch = epoch;
  }

  /** Revoked epoch (MIP-PROTO-9, the issuer's signed list): the lease is not renewed, a new epoch only with re-attestation. */
  revoke(storeId, epoch) {
    const st = this.#state(storeId);
    st.revoked.add(epoch);
    if (epoch === st.epoch) { st.needsReattestation = true; st.expiresAt = 0; }
  }

  isRevoked(storeId, epoch) { return this.#state(storeId).revoked.has(epoch); }
}
