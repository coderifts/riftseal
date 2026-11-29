// The optional consume leaf of the bundle (MIP-VER-30, MIP 1.2ap U-116): the anchored consume leaf of the receipt jti, with an
// RFC 6962 inclusion proof into the store Merkle tree. With a REJECTED leaf the receipt `outcome` is at most `REQUEST_DISPATCHED`, and
// `TRANSITION_OBSERVED` or `proves: resource_transition` (or `complete_effect`) is a schema error. The leaf `store_root` must be the
// anchored root of the bundle: `anchor_inclusion` is the inclusion proof of the log leaf [store_id, tree_size, store_root] up to the
// verified log root of the bundle anchor element (MIP-OBJ-28) (MIP-PROTO-44); a mismatch or a leaf without an anchor is a schema error,
// and the leaf is not evidence (MIP 1.2ap fix, MIP-CONF-849). The receipt 2.1 field table carries no `store_root`. The `record` is the
// 2.1 consume record: the same field sets, closed enums and types as the store writer (src/consume-record.js), otherwise
// E_CONSUME_LEAF_SCHEMA with the store writer's text, before the proofs (schema-2, 1.2as U-197, MIP-CONF-868).
import { decode, encode, CborError } from '../cbor.js';
import { leafHash, rootFromInclusion } from './merkle.js';
import { sameBytes } from './keys.js';
import { recordInputTyp } from './inputs.js';
import { consumeRecordIssue } from '../consume-record.js';

export const CONSUME_LEAF_TYP = 'application/vnd.riftseal.consume-leaf.v1+cbor';
const uint = (v) => Number.isSafeInteger(v) && v >= 0;
const bstr = (v, n) => v instanceof Uint8Array && (n === undefined || v.length === n);
const issue = (code, message) => ({ object: 'consume-leaf', code, message });

/** The data of the store-root log leaf: the deterministic CBOR array [store_id, tree_size, store_root] (the 2.1 consume-leaf row). */
export const storeRootLogLeafData = (storeId, treeSize, storeRoot) => encode([storeId, treeSize, storeRoot]);

const proofOk = (p) => Array.isArray(p) && p.length === 3 && uint(p[0]) && uint(p[1]) && Array.isArray(p[2]) && p[2].every((x) => bstr(x, 32));

/**
 * @param logAnchor the verified log anchor of the bundle ({ root, treeSize }) or null
 * @returns the list of schema errors (empty: OK or no element).
 */
export function consumeLeafIssues(st, bytes, receipt, logAnchor) {
  recordInputTyp(st, CONSUME_LEAF_TYP, bytes);
  let e; let rec;
  try { e = decode(bytes); rec = e instanceof Map && bstr(e.get('record')) ? decode(e.get('record')) : null; } catch (x) {
    if (x instanceof CborError) return [issue('E_CONSUME_LEAF_FORMAT', 'the consume leaf is not deterministic CBOR (MIP-VER-30)')];
    throw x;
  }
  const keysOk = e instanceof Map && e.size === 7 && typeof e.get('store_id') === 'string' && uint(e.get('leaf_index')) && uint(e.get('tree_size'))
    && bstr(e.get('store_root'), 32) && Array.isArray(e.get('inclusion_path')) && e.get('inclusion_path').every((p) => bstr(p, 32))
    && proofOk(e.get('anchor_inclusion'));
  if (!keysOk || !(rec instanceof Map)) {
    return [issue('E_CONSUME_LEAF_FORMAT', 'the consume leaf must follow the 2.1 element row: {record, store_id, leaf_index, tree_size, store_root, inclusion_path, anchor_inclusion} (MIP-VER-30)')];
  }
  const recordIssue = consumeRecordIssue(rec);
  if (recordIssue) return [issue('E_CONSUME_LEAF_SCHEMA', `the consume leaf record is not the 2.1 consume record: ${recordIssue} (MIP-VER-30, MIP-OBJ-26)`)];
  if (!sameBytes(rec.get('jti'), receipt.get('permit_ref')?.get('jti'))) return [issue('E_CONSUME_LEAF_JTI', 'the consume leaf does not belong to the receipt jti (MIP-VER-30)')];
  if (e.get('store_id') !== receipt.get('store_id')) return [issue('E_CONSUME_LEAF_STORE', 'the consume leaf store is not the receipt `store_id` (MIP-VER-30)')];
  if (e.get('leaf_index') >= e.get('tree_size')) return [issue('E_CONSUME_LEAF_PROOF', 'the leaf index is outside the tree size (MIP-VER-30)')];
  const root = rootFromInclusion(leafHash(e.get('record')), e.get('leaf_index'), e.get('tree_size'), e.get('inclusion_path'));
  if (!root || !sameBytes(root, e.get('store_root'))) return [issue('E_CONSUME_LEAF_PROOF', 'the inclusion proof does not yield `store_root` (RFC 6962, MIP-VER-30)')];
  if (!logAnchor) return [issue('E_CONSUME_LEAF_ANCHOR', 'no verified log anchor accompanies the consume leaf; the leaf is not evidence (MIP-VER-30)')];
  const [logSize, logIndex, logPath] = e.get('anchor_inclusion');
  const logRoot = logIndex < logSize ? rootFromInclusion(leafHash(storeRootLogLeafData(e.get('store_id'), e.get('tree_size'), e.get('store_root'))), logIndex, logSize, logPath) : null;
  if (logSize !== logAnchor.treeSize || !logRoot || !sameBytes(logRoot, logAnchor.root)) {
    return [issue('E_CONSUME_LEAF_ANCHOR', 'the consume leaf `store_root` is not the anchored root of the bundle (MIP-VER-30, MIP-PROTO-44)')];
  }
  if (rec.get('state') === 'REJECTED' && (receipt.get('outcome') === 'TRANSITION_OBSERVED' || ['resource_transition', 'complete_effect'].includes(receipt.get('proves')))) {
    return [issue('E_CONSUME_LEAF_REJECTED', 'with a REJECTED consume leaf the receipt claims TRANSITION_OBSERVED or resource_transition (MIP-VER-30, MIP-PROTO-14)')];
  }
  return [];
}

/** mip-window-1 (MIP 1.2at U-205): the `attempted_at` of a consume leaf that passed consumeLeafIssues (the 2.1 consume record). */
export const consumeLeafAttemptedAt = (bytes) => decode(decode(bytes).get('record')).get('attempted_at');
