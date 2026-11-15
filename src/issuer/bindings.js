// Binding-level issuance conditions (MIP-PROTO-13): one live Permit per binding; never for a COMMITTED binding (the issuer's
// COMMITTED register, independent of the store); under RECONCILING only after human resolution; for the binding of an activated,
// unanchored jti not even expiry releases it; a REJECTED binding without evidence is held until the holding Permit expires (or
// until the owner's `release_binding`).

export const bindingKey = (pkg, idx) => `${Buffer.from(pkg).toString('hex')}:${idx}`;

export function bindingState(iss, key) {
  if (!iss.bindings.has(key)) iss.bindings.set(key, { permits: [], committed: null, reconciling: false, reconcileReason: null, hold: null, released: false });
  return iss.bindings.get(key);
}

/** A Permit is live if it has not expired (`not_after` + `anchor_grace`), is not revoked, and its binding is not closed (MIP-PROTO-13). */
export function isLive(iss, p) {
  return !iss.revokedJtis.has(p.jtiHex) && iss.now() <= p.notAfter + iss.policy.payload.get('anchor_grace') && !p.closed;
}

/**
 * P9 (MIP-GIT-17): the binding state after a failure report. For an activated jti (the ATTEMPTED leaf is a consumption) the jti is
 * RECONCILING and the binding is held until anchoring; for a non-activated jti the binding is held until the anchoring that follows
 * the report. The final outcome at anchoring is `failureReportAtAnchor` (anchor-check.js).
 */
export function noteFailureReport(iss, jtiHex) {
  const p = iss.permits.get(jtiHex);
  if (!p) return null;
  const b = bindingState(iss, bindingKey(p.packageDigest, p.bindingIndex));
  b.failureReport = { jti: jtiHex, at: iss.now(), activated: Boolean(p.activated) };
  if (p.activated) Object.assign(b, { reconciling: true, reconcileReason: 'failure report for an activated jti: RECONCILING until anchoring (MIP-GIT-17)' });
  return b;
}

/** Why no new Permit can be issued for the binding; null if it can. */
export function bindingBlocker(iss, packageDigest, bindingIndex) {
  const pkgHex = Buffer.from(packageDigest).toString('hex');
  for (const [k, x] of iss.bindings) {
    if (k.startsWith(`${pkgHex}:`) && x.reconciling) return `a binding of the package is RECONCILING: no new Permit for the same package (MIP-PROTO-12; ${x.reconcileReason ?? ''})`;
  }
  const b = bindingState(iss, bindingKey(packageDigest, bindingIndex));
  if (b.committed) return 'no new Permit for a COMMITTED binding (MIP-PROTO-13)';
  if (b.reconciling) return `the binding is RECONCILING, a new Permit only after human resolution (${b.reconcileReason ?? 'MIP-PROTO-13'})`;
  for (const jti of b.permits) {
    const p = iss.permits.get(jti);
    if (p.activated && !p.anchored && !iss.revokedJtis.has(jti)) return 'expiry does not release the binding of an activated but not yet anchored jti (MIP-PROTO-13)';
    if (isLive(iss, p)) return 'a live Permit holds the binding (MIP-PROTO-13)';
  }
  if (b.failureReport) return 'failure report: the binding is held until the anchoring that follows the report (MIP-GIT-17)';
  if (b.hold && !b.released && iss.now() <= b.hold.until) return 'REJECTED without evidence: the binding is held until the holding Permit expires (MIP-OBJ-26)';
  return null;
}
