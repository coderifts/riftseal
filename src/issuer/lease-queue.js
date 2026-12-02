// The resource lease (MIP-PROTO-33): it lasts from APPROVAL_DECIDED until activation, in FIFO order per atomicity domain, also
// during the veto window; a FIFO violation and a release during the veto window are errors.
// audit-6 (M2, MIP 1.2at U-216): a lease whose Permit was issued ends with that Permit's window (`hold`: not_after + leeway, the
// window the activation holds to, U-205): a Permit that is never activated no longer blocks its domain's queue after it. Such a
// lease leaves the queue at the next look at the queue, and `onExpire` names it (the issuer's audit).
// audit-6 Folytatás 2 (MIP-PROTO-1, MIP-PROTO-33): `lease_queue_max` (seconds, a field of the policy) is the upper limit of a lease's
// wait in the queue after the veto window: a lease not served by then (`waitUntil`, set at the enqueue) leaves the queue the same
// way, `onExpire` names it with the reason 'lease_queue_max', and its package is refused from then on (overWaited).

export class LeaseQueueError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'LeaseQueueError';
    this.code = code;
  }
}

export class LeaseQueue {
  constructor({ now, onExpire = () => {} }) {
    this.now = now;
    this.onExpire = onExpire;
    this.queues = new Map(); // domain → [{ id, decisionAt, vetoUntil, waitUntil, until }]
    this.over = new Set(); // `${domain} ${id}` of the leases that waited past lease_queue_max
  }

  #q(domain) {
    if (!this.queues.has(domain)) this.queues.set(domain, []);
    // audit-6 (M2): the leases past the window of their Permit leave the queue
    const q = this.queues.get(domain);
    const t = this.now();
    // audit-6 Folytatás 2: a lease not served yet (no Permit window) leaves the queue past its waitUntil
    const why = (l) => {
      if (Number.isFinite(l.until)) return t > l.until ? 'permit_window' : null;
      return Number.isFinite(l.waitUntil) && t > l.waitUntil ? 'lease_queue_max' : null;
    };
    const live = q.filter((l) => why(l) === null);
    if (live.length !== q.length) {
      this.queues.set(domain, live);
      for (const l of q) {
        if (live.includes(l)) continue;
        if (why(l) === 'lease_queue_max') this.over.add(`${domain} ${l.id}`);
        this.onExpire(domain, l.id, why(l));
      }
    }
    return this.queues.get(domain);
  }

  /** audit-6 (M2): the lease ends at `until` (the issued Permit's not_after + leeway) unless the activation releases it before. */
  hold(domain, id, until) {
    const l = this.#q(domain).find((x) => x.id === id);
    if (l && Number.isFinite(until)) l.until = Math.max(l.until ?? until, until);
  }

  /**
   * Enqueues the lease at the moment of APPROVAL_DECIDED (at the end of the queue); `waitUntil` (audit-6 Folytatás 2): the instant
   * after which the lease, not served yet, leaves the queue (the end of the veto window plus lease_queue_max).
   */
  enqueue(domain, id, { decisionAt, vetoUntil, waitUntil }) {
    const q = this.#q(domain);
    if (q.some((l) => l.id === id)) return;
    q.push({ id, decisionAt, vetoUntil, waitUntil });
  }

  /** audit-6 Folytatás 2: true when the package's lease left the queue because it waited past lease_queue_max. */
  overWaited(domain, id) {
    this.#q(domain);
    return this.over.has(`${domain} ${id}`);
  }

  position(domain, id) { return this.#q(domain).findIndex((l) => l.id === id); }
  isHead(domain, id) { return this.position(domain, id) === 0; }

  /** Serves the lease at the head of the queue; one behind it cannot be served first (FIFO). */
  serve(domain, id) {
    const pos = this.position(domain, id);
    if (pos < 0) throw new LeaseQueueError('E_NO_LEASE', 'no lease for the package');
    if (pos > 0) throw new LeaseQueueError('E_FIFO', 'FIFO violation: a lease ahead in the queue has not been activated yet (MIP-PROTO-33)');
    return this.#q(domain)[0];
  }

  /** Releases the lease at activation or at the package's terminal state; forbidden during the veto window. */
  release(domain, id, { terminal = false } = {}) {
    const q = this.#q(domain);
    const pos = q.findIndex((l) => l.id === id);
    if (pos < 0) return;
    if (!terminal && this.now() < q[pos].vetoUntil) throw new LeaseQueueError('E_RELEASE_IN_VETO', 'the lease cannot be released during the veto window (MIP-PROTO-33)');
    q.splice(pos, 1);
  }
}
