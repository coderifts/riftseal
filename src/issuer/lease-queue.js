// The resource lease (MIP-PROTO-33): it lasts from APPROVAL_DECIDED until activation, in FIFO order per atomicity domain, also
// during the veto window; a FIFO violation and a release during the veto window are errors.

export class LeaseQueueError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'LeaseQueueError';
    this.code = code;
  }
}

export class LeaseQueue {
  constructor({ now }) {
    this.now = now;
    this.queues = new Map(); // domain → [{ id, decisionAt, vetoUntil }]
  }

  #q(domain) {
    if (!this.queues.has(domain)) this.queues.set(domain, []);
    return this.queues.get(domain);
  }

  /** Enqueues the lease at the moment of APPROVAL_DECIDED (at the end of the queue). */
  enqueue(domain, id, { decisionAt, vetoUntil }) {
    const q = this.#q(domain);
    if (q.some((l) => l.id === id)) return;
    q.push({ id, decisionAt, vetoUntil });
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
