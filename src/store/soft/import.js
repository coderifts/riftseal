// Failover előd-importtal (MIP-PROTO-43): a más „TPM”-re (szoftveres tárnál: más hoszt-seedre) váltó új tár a tulajdonos
// aláírt újraattesztálásával regisztrált, elődöt nevez, az előd minden rekordját átveszi (rekordot nem dob el), és az
// előd utolsó horgonya utáni rekordok jti-je `state: RECONCILING`. Elveszett tartalmú elődnél a kibocsátói
// nyilvántartásból indul: a nyitott jti-k és az élő Permittel bíró kötések RECONCILING-levelek, az előd utolsó
// horgonyzott gyökere lezárt előzmény.
import { StoreError } from './store.js';
import { seqBytes } from './record.js';

const hex = (b) => Buffer.from(b).toString('hex');

/** Az előd utolsó horgonya utáni rekordok jti-jei (egy-egy bejegyzés jti-nként, a forrás-rekord kötésével). */
function postAnchorJtis(records, anchoredSize) {
  const out = new Map();
  for (const r of records.slice(anchoredSize)) {
    if (!r.get('jti')) continue;
    out.set(hex(r.get('jti')), { jti: r.get('jti'), packageDigest: r.get('package_digest'), bindingIndex: r.get('binding_index'), timeErrorBound: r.get('time_error_bound') });
  }
  return [...out.values()];
}

/**
 * @param store az új (üres, provisionált) tár
 * @param o { predecessor: SoftStore, reattestation, lease, faults: { dropStates?: string[] } }
 * @returns { imported, reconciling: jti-hex[], predecessorAnchor }
 */
export function importPredecessor(store, { predecessor, reattestation, lease, faults = {} }) {
  if (!reattestation || !store.verifyReattestation(reattestation, store.storeId)) {
    throw new StoreError('E_REATTESTATION_REQUIRED', 'az új tárat a tulajdonos aláírt újraattesztálása regisztrálja (MIP-PROTO-43)');
  }
  const drop = faults.dropStates ?? [];
  let records = predecessor.disk.records.filter((r) => !drop.includes(r.get('state')));
  // hibainjektálás: a rekordot eldobó import a sorszámokat újraszámozza (különben az importLeaves E_SEQ-vel elutasít)
  if (faults.renumber) records = records.map((r, i) => new Map([...r, ['id', [r.get('id')[0], r.get('id')[1], seqBytes(i + 1)]]]));
  store.importLeaves(records, lease);
  const anchor = predecessor.disk.lastAnchor;
  const open = postAnchorJtis(records, Math.min(anchor.size, records.length));
  for (const o of open) store.markReconciling(o, lease);
  store.disk.predecessor = { chainId: predecessor.disk.registered.chainId, anchor: { ...anchor } };
  return { imported: records.length, reconciling: open.map((o) => hex(o.jti)), predecessorAnchor: { ...anchor } };
}

/**
 * Elveszett tartalmú előd (MIP-PROTO-43): az új tár a kibocsátói nyilvántartásból indul.
 * @param o { predecessorChainId, predecessorAnchor: { size, root }, openItems: [{ jti, packageDigest, bindingIndex }], reattestation, lease }
 */
export function startFromLostPredecessor(store, { predecessorChainId, predecessorAnchor, openItems, reattestation, lease }) {
  if (!reattestation || !store.verifyReattestation(reattestation, store.storeId)) {
    throw new StoreError('E_REATTESTATION_REQUIRED', 'az új tárat a tulajdonos aláírt újraattesztálása regisztrálja (MIP-PROTO-43)');
  }
  for (const o of openItems) store.markReconciling(o, lease);
  store.disk.predecessor = { chainId: predecessorChainId, anchor: { ...predecessorAnchor }, closedHistory: true };
  return { reconciling: openItems.map((o) => hex(o.jti)), emptyStart: openItems.length === 0 };
}
