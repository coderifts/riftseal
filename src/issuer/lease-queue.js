// Az erőforrás-lease (MIP-PROTO-33): az APPROVAL_DECIDED-tól az élesítésig tart, atomitási tartományonként FIFO sorrendben,
// a vétóablak alatt is; FIFO-sértés és a vétóablak alatti elengedés hiba.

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

  /** A lease felvétele az APPROVAL_DECIDED pillanatában (a sor végére). */
  enqueue(domain, id, { decisionAt, vetoUntil }) {
    const q = this.#q(domain);
    if (q.some((l) => l.id === id)) return;
    q.push({ id, decisionAt, vetoUntil });
  }

  position(domain, id) { return this.#q(domain).findIndex((l) => l.id === id); }
  isHead(domain, id) { return this.position(domain, id) === 0; }

  /** A sor elején álló lease kiszolgálása; a mögötte álló előbb nem szolgálható ki (FIFO). */
  serve(domain, id) {
    const pos = this.position(domain, id);
    if (pos < 0) throw new LeaseQueueError('E_NO_LEASE', 'nincs lease a csomagra');
    if (pos > 0) throw new LeaseQueueError('E_FIFO', 'FIFO-sértés: a sorban előrébb álló lease még nem élesedett (MIP-PROTO-33)');
    return this.#q(domain)[0];
  }

  /** A lease elengedése az élesítéskor vagy a csomag végállapotán; a vétóablak alatt tilos. */
  release(domain, id, { terminal = false } = {}) {
    const q = this.#q(domain);
    const pos = q.findIndex((l) => l.id === id);
    if (pos < 0) return;
    if (!terminal && this.now() < q[pos].vetoUntil) throw new LeaseQueueError('E_RELEASE_IN_VETO', 'a lease a vétóablak alatt nem engedhető el (MIP-PROTO-33)');
    q.splice(pos, 1);
  }
}
