// A bundle consume-leaf eleme (MIP-VER-30) a fixture-ökhöz: a receipt jti-jének rekordja egyelemű tár-fában (a gyökér a levél
// hashe), és a tár-gyökér napló-levele [store_id, tree_size, store_root] a bundle anchor-elemének négylevelű naplójában a 3-as
// indexen (MIP-PROTO-44). `logged: false` mellett a napló nem tartalmazza a levelet (MIP-CONF-849 negatív esete).
import { encode } from '../cbor.js';
import { jtiRecord, recordBytes } from '../store/soft/record.js';
import { leafHash } from '../verifier/merkle.js';
import { storeRootLogLeafData } from '../verifier/consume-leaf.js';
import { inclusionPath } from './merkle.js';
import { T0, M } from './build.js';

export const STORE_ROOT_LOG_INDEX = 3;

/**
 * @param receipt a receipt payloadja (Map)
 * @param o { state, reason, logged = true }
 * @returns { logLeafData (a naplóba kerülő levél, ha logged), element(leaves) → a consume-leaf.cbor bájtjai }
 */
export function consumeLeafParts(receipt, { state, reason = null, logged = true }) {
  const rec = jtiRecord({
    jti: receipt.get('permit_ref').get('jti'), type: state, seq: 2, packageDigest: receipt.get('package_digest'), bindingIndex: receipt.get('binding_index'),
    writerEpoch: receipt.get('writer_epoch'), attemptedAt: T0, timeErrorBound: 120, reason, outcome: state === 'COMMITTED' ? 'REQUEST_DISPATCHED' : 'APPROVED_REQUEST',
  });
  const bytes = recordBytes(rec);
  const storeRoot = leafHash(bytes);
  const storeId = receipt.get('store_id');
  const element = (leaves) => {
    const inclusion = leaves ? [leaves.length, STORE_ROOT_LOG_INDEX, inclusionPath(STORE_ROOT_LOG_INDEX, leaves)] : [1, 0, []];
    return encode(M([['record', bytes], ['store_id', storeId], ['leaf_index', 0], ['tree_size', 1], ['store_root', storeRoot], ['inclusion_path', []], ['anchor_inclusion', inclusion]]));
  };
  return { logLeafData: logged ? storeRootLogLeafData(storeId, 1, storeRoot) : null, element };
}
