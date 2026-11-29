// Failover with predecessor import (MIP-PROTO-43): the new store that moves to another "TPM" (for the software store:
// another host seed) is registered by the owner's signed re-attestation, names a predecessor, takes over every record of
// the predecessor (drops no record), and the jti of records after the predecessor's last anchor is `state: RECONCILING`.
// For a predecessor with lost content it starts from the issuer's register: the open jtis and the bindings with a live
// Permit become RECONCILING leaves, the predecessor's last anchored root is closed history.
import { StoreError } from './store.js';
import { seqBytes } from './record.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** jtis of the records after the predecessor's last anchor (one entry per jti, with the binding of the source record). */
function postAnchorJtis(records, anchoredSize) {
  const out = new Map();
  for (const r of records.slice(anchoredSize)) {
    if (!r.get('jti')) continue;
    out.set(hex(r.get('jti')), { jti: r.get('jti'), packageDigest: r.get('package_digest'), bindingIndex: r.get('binding_index'), timeErrorBound: r.get('time_error_bound') });
  }
  return [...out.values()];
}

/**
 * @param store the new (empty, provisioned) store
 * @param o { predecessor: SoftStore, reattestation, lease, faults: { dropStates?: string[] } }
 * @returns { imported, reconciling: jti-hex[], predecessorAnchor }
 */
export function importPredecessor(store, { predecessor, reattestation, lease, faults = {} }) {
  if (!reattestation || !store.verifyReattestation(reattestation, store.storeId)) {
    throw new StoreError('E_REATTESTATION_REQUIRED', 'the new store is registered by signed re-attestation of the owner (MIP-PROTO-43)');
  }
  const drop = faults.dropStates ?? [];
  let records = predecessor.disk.records.filter((r) => !drop.includes(r.get('state')));
  // fault injection: an import that drops records renumbers the sequence numbers (otherwise importLeaves rejects with E_SEQ)
  if (faults.renumber) records = records.map((r, i) => new Map([...r, ['id', [r.get('id')[0], r.get('id')[1], seqBytes(i + 1)]]]));
  store.importLeaves(records, lease, { bindings: predecessor.disk.bindings, idemFirst: predecessor.disk.idemFirst });
  const anchor = predecessor.disk.lastAnchor;
  const open = postAnchorJtis(records, Math.min(anchor.size, records.length));
  for (const o of open) store.markReconciling(o, lease);
  store.disk.predecessor = { chainId: predecessor.disk.registered.chainId, anchor: { ...anchor } };
  return { imported: records.length, reconciling: open.map((o) => hex(o.jti)), predecessorAnchor: { ...anchor } };
}

/**
 * Predecessor with lost content (MIP-PROTO-43): the new store starts from the issuer's register.
 * @param o { predecessorChainId, predecessorAnchor: { size, root }, openItems: [{ jti, packageDigest, bindingIndex }], reattestation, lease }
 */
export function startFromLostPredecessor(store, { predecessorChainId, predecessorAnchor, openItems, reattestation, lease }) {
  if (!reattestation || !store.verifyReattestation(reattestation, store.storeId)) {
    throw new StoreError('E_REATTESTATION_REQUIRED', 'the new store is registered by signed re-attestation of the owner (MIP-PROTO-43)');
  }
  for (const o of openItems) store.markReconciling(o, lease);
  store.disk.predecessor = { chainId: predecessorChainId, anchor: { ...predecessorAnchor }, closedHistory: true };
  return { reconciling: openItems.map((o) => hex(o.jti)), emptyStart: openItems.length === 0 };
}
