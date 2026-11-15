// The anchoring obligation (MIP-PROTO-27, MIP-PROTO-30): every receipt is anchored at the latest in the next batch, within the policy
// `anchor_batch_max`; until then it is unanchored and its ceiling is `proves: request`. On an anchor outage, a documented
// suspension: receipts get the `unanchored` marking, and activations of L2-obligated and `anchor_required` resource types
// stop even at L1 (single outcome). The `anchor_required` and L2 markings of a resource type are not fields in 2.1 (U-60): the
// deployment description supplies them.
export class AnchorObligationError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'AnchorObligationError'; this.code = code; }
}

export class AnchorObligation {
  /** @param o { policy (Map), resourceTypes: { type: { anchor_required: bool, l2: bool } } } */
  constructor(o) {
    Object.assign(this, o);
    this.outage = null;
  }

  /** The documented suspension: start, reason (records the outage). */
  suspend({ at, reason }) { this.outage = { at, reason }; }
  resume() { this.outage = null; }

  /**
   * The activation decision: { allowed, marking: 'anchored_pending' | 'unanchored' } or AnchorObligationError.
   * @param resourceType the resource type; @param level 'L1' | 'L2'
   */
  activation(resourceType, level) {
    const t = this.resourceTypes[resourceType];
    if (!t) throw new AnchorObligationError('E_RESOURCE_TYPE', `unknown resource type: ${resourceType}`);
    if (!this.outage) return { allowed: true, marking: 'anchored_pending' };
    if (t.anchor_required || t.l2) throw new AnchorObligationError('E_ANCHOR_OUTAGE', `during an anchor outage there is no activation for a ${t.anchor_required ? 'anchor_required' : 'L2-obligated'} resource, not even at ${level} (MIP-PROTO-30)`);
    return { allowed: true, marking: 'unanchored' };
  }

  /** The anchoring deadline of the receipt (MIP-PROTO-27) and the ceiling before the anchor. */
  due(receiptIat) { return { anchorBy: receiptIat + this.policy.get('anchor_batch_max'), provesCeiling: 'request' }; }
}
