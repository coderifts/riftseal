// A kötés-szintű kiadási feltételek (MIP-PROTO-13): kötésenként egy élő Permit; COMMITTED kötésre soha (a kibocsátó
// tártól független COMMITTED-nyilvántartása); RECONCILING mellett csak emberi feloldás után; az aktivált, nem horgonyzott
// jti kötésére a lejárat sem szabadít; a bizonyíték nélküli REJECTED kötés a tartó Permit lejáratáig (vagy a tulajdonosi
// `release_binding`-ig) foglalt.

export const bindingKey = (pkg, idx) => `${Buffer.from(pkg).toString('hex')}:${idx}`;

export function bindingState(iss, key) {
  if (!iss.bindings.has(key)) iss.bindings.set(key, { permits: [], committed: null, reconciling: false, reconcileReason: null, hold: null, released: false });
  return iss.bindings.get(key);
}

/** Élő a Permit, ha nem lejárt (`not_after` + `anchor_grace`), nem visszavont, és a kötése nem lezárt (MIP-PROTO-13). */
export function isLive(iss, p) {
  return !iss.revokedJtis.has(p.jtiHex) && iss.now() <= p.notAfter + iss.policy.payload.get('anchor_grace') && !p.closed;
}

/**
 * P9 (MIP-GIT-17): a bukás-jelentés kötés-állapota. Aktivált jti-re (az ATTEMPTED levél fogyasztás) a horgonyzásig a jti
 * RECONCILING és a kötés foglalt; nem aktivált jti-re a kötés a jelentést követő horgonyzásig foglalt. A horgonyzáskori végkimenet
 * a `failureReportAtAnchor` (anchor-check.js).
 */
export function noteFailureReport(iss, jtiHex) {
  const p = iss.permits.get(jtiHex);
  if (!p) return null;
  const b = bindingState(iss, bindingKey(p.packageDigest, p.bindingIndex));
  b.failureReport = { jti: jtiHex, at: iss.now(), activated: Boolean(p.activated) };
  if (p.activated) Object.assign(b, { reconciling: true, reconcileReason: 'bukás-jelentés aktivált jti-re: RECONCILING a horgonyzásig (MIP-GIT-17)' });
  return b;
}

/** Miért nem adható új Permit a kötésre; null, ha adható. */
export function bindingBlocker(iss, packageDigest, bindingIndex) {
  const pkgHex = Buffer.from(packageDigest).toString('hex');
  for (const [k, x] of iss.bindings) {
    if (k.startsWith(`${pkgHex}:`) && x.reconciling) return `a csomag egy kötése RECONCILING: ugyanarra a csomagra új Permit nem adható (MIP-PROTO-12; ${x.reconcileReason ?? ''})`;
  }
  const b = bindingState(iss, bindingKey(packageDigest, bindingIndex));
  if (b.committed) return 'COMMITTED kötésre új Permit nem adható (MIP-PROTO-13)';
  if (b.reconciling) return `a kötés RECONCILING, új Permit csak emberi feloldás után (${b.reconcileReason ?? 'MIP-PROTO-13'})`;
  for (const jti of b.permits) {
    const p = iss.permits.get(jti);
    if (p.activated && !p.anchored && !iss.revokedJtis.has(jti)) return 'aktivált, de még nem horgonyzott jti kötésére a lejárat sem szabadít (MIP-PROTO-13)';
    if (isLive(iss, p)) return 'a kötésen élő Permit áll (MIP-PROTO-13)';
  }
  if (b.failureReport) return 'bukás-jelentés: a kötés a jelentést követő horgonyzásig foglalt (MIP-GIT-17)';
  if (b.hold && !b.released && iss.now() <= b.hold.until) return 'bizonyíték nélküli REJECTED: a kötés a tartó Permit lejáratáig foglalt (MIP-OBJ-26)';
  return null;
}
