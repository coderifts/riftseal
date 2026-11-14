// A horgonyzási kötelezettség (MIP-PROTO-27, MIP-PROTO-30): minden receipt legkésőbb a következő kötegben, a policy
// `anchor_batch_max`-án belül horgonyt kap, addig horgonyozatlan, a plafonja `proves: request`; horgony-kiesésnél dokumentált
// felfüggesztés: a receiptek `unanchored` jelölést kapnak, és az L2-kötelezettségű és az `anchor_required` erőforrástípusú
// élesítések L1-en is állnak (egyetlen kimenet). Az erőforrástípus `anchor_required` és L2 jelölése a 2.1-ben nem mező (U-60): a
// telepítési leírás adja.
export class AnchorObligationError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'AnchorObligationError'; this.code = code; }
}

export class AnchorObligation {
  /** @param o { policy (Map), resourceTypes: { típus: { anchor_required: bool, l2: bool } } } */
  constructor(o) {
    Object.assign(this, o);
    this.outage = null;
  }

  /** A dokumentált felfüggesztés: kezdet, ok (a kiesés rögzítése). */
  suspend({ at, reason }) { this.outage = { at, reason }; }
  resume() { this.outage = null; }

  /**
   * Az élesítés döntése: { allowed, marking: 'anchored_pending' | 'unanchored' } vagy AnchorObligationError.
   * @param resourceType az erőforrástípus; @param level 'L1' | 'L2'
   */
  activation(resourceType, level) {
    const t = this.resourceTypes[resourceType];
    if (!t) throw new AnchorObligationError('E_RESOURCE_TYPE', `ismeretlen erőforrástípus: ${resourceType}`);
    if (!this.outage) return { allowed: true, marking: 'anchored_pending' };
    if (t.anchor_required || t.l2) throw new AnchorObligationError('E_ANCHOR_OUTAGE', `horgony-kiesés alatt ${t.anchor_required ? 'anchor_required' : 'L2-kötelezettségű'} erőforrásra nincs élesítés, ${level}-en sem (MIP-PROTO-30)`);
    return { allowed: true, marking: 'unanchored' };
  }

  /** A receipt horgonyzásának határideje (MIP-PROTO-27) és a horgony előtti plafon. */
  due(receiptIat) { return { anchorBy: receiptIat + this.policy.get('anchor_batch_max'), provesCeiling: 'request' }; }
}
