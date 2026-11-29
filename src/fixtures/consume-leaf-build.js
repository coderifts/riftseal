// The bundle consume-leaf element (MIP-VER-30) for the fixtures: the record of the receipt jti in a one-element store tree (the root
// is the leaf hash), and the store root log leaf [store_id, tree_size, store_root] at index 3 in the four-leaf log of the bundle
// anchor element (MIP-PROTO-44). With `logged: false` the log does not contain the leaf (the negative case of MIP-CONF-849). With
// `recordEdit` the valid record is changed after the store writer built it (schema-2, MIP-CONF-868): the leaf, the store root and the
// log leaf are those of the changed bytes, so the proofs hold and only the record content is outside the 2.1 row.
import { encode } from '../cbor.js';
import { jtiRecord, recordBytes } from '../store/soft/record.js';
import { leafHash } from '../verifier/merkle.js';
import { storeRootLogLeafData } from '../verifier/consume-leaf.js';
import { inclusionPath } from './merkle.js';
import { T0, M } from './build.js';

export const STORE_ROOT_LOG_INDEX = 3;

/**
 * @param receipt the receipt payload (Map)
 * @param o { state, reason, logged = true, recordEdit (Map → Map), attemptedAt = T0 (mip-window-1, U-205: the record's consumption time) }
 * @returns { logLeafData (the leaf that goes into the log, if logged), element(leaves) → the consume-leaf.cbor bytes }
 */
export function consumeLeafParts(receipt, { state, reason = null, logged = true, recordEdit = (r) => r, attemptedAt = T0 }) {
  const rec = recordEdit(jtiRecord({
    jti: receipt.get('permit_ref').get('jti'), type: state, seq: 2, packageDigest: receipt.get('package_digest'), bindingIndex: receipt.get('binding_index'),
    writerEpoch: receipt.get('writer_epoch'), attemptedAt, timeErrorBound: 120, reason, outcome: state === 'COMMITTED' ? 'REQUEST_DISPATCHED' : 'APPROVED_REQUEST',
  }));
  const bytes = recordBytes(rec);
  const storeRoot = leafHash(bytes);
  const storeId = receipt.get('store_id');
  const element = (leaves) => {
    const inclusion = leaves ? [leaves.length, STORE_ROOT_LOG_INDEX, inclusionPath(STORE_ROOT_LOG_INDEX, leaves)] : [1, 0, []];
    return encode(M([['record', bytes], ['store_id', storeId], ['leaf_index', 0], ['tree_size', 1], ['store_root', storeRoot], ['inclusion_path', []], ['anchor_inclusion', inclusion]]));
  };
  return { logLeafData: logged ? storeRootLogLeafData(storeId, 1, storeRoot) : null, element };
}
