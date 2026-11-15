// A bundle opcionális consume-levele (MIP-VER-30, MIP 1.2ap U-116): a receipt jti-jének horgonyzott consume-levele a tár
// Merkle-fájának RFC 6962 inclusion proofjával. REJECTED levél mellett a receipt `outcome`-ja legfeljebb `REQUEST_DISPATCHED`, és
// `TRANSITION_OBSERVED` vagy `proves: resource_transition` (illetve `complete_effect`) séma-hiba. A levél `store_root`-ja a bundle
// horgonyzott gyökere kell legyen: az `anchor_inclusion` a napló-levél [store_id, tree_size, store_root] inclusion proofja a bundle
// anchor-elemének (MIP-OBJ-28) ellenőrzött napló-gyökeréig (MIP-PROTO-44); eltérés vagy horgony nélküli levél séma-hiba, a levél
// nem bizonyíték (MIP 1.2ap javítás, MIP-CONF-849). A receipt 2.1 mezőtáblája `store_root`-ot nem hordoz.
import { decode, encode, CborError } from '../cbor.js';
import { leafHash, rootFromInclusion } from './merkle.js';
import { sameBytes } from './keys.js';
import { recordInputTyp } from './inputs.js';

export const CONSUME_LEAF_TYP = 'application/vnd.riftseal.consume-leaf.v1+cbor';
const STATES = ['ATTEMPTED', 'COMMITTED', 'REJECTED', 'RECONCILING'];
const uint = (v) => Number.isSafeInteger(v) && v >= 0;
const bstr = (v, n) => v instanceof Uint8Array && (n === undefined || v.length === n);
const issue = (code, message) => ({ object: 'consume-leaf', code, message });

/** A tár-gyökér napló-levelének adata: a determinisztikus CBOR-tömb [store_id, tree_size, store_root] (a 2.1 consume-leaf sora). */
export const storeRootLogLeafData = (storeId, treeSize, storeRoot) => encode([storeId, treeSize, storeRoot]);

const proofOk = (p) => Array.isArray(p) && p.length === 3 && uint(p[0]) && uint(p[1]) && Array.isArray(p[2]) && p[2].every((x) => bstr(x, 32));

/**
 * @param logAnchor a bundle ellenőrzött napló-horgonya ({ root, treeSize }) vagy null
 * @returns a séma-hibák listája (üres: rendben vagy nincs elem).
 */
export function consumeLeafIssues(st, bytes, receipt, logAnchor) {
  recordInputTyp(st, CONSUME_LEAF_TYP, bytes);
  let e; let rec;
  try { e = decode(bytes); rec = e instanceof Map && bstr(e.get('record')) ? decode(e.get('record')) : null; } catch (x) {
    if (x instanceof CborError) return [issue('E_CONSUME_LEAF_FORMAT', 'a consume-levél nem determinisztikus CBOR (MIP-VER-30)')];
    throw x;
  }
  const keysOk = e instanceof Map && e.size === 7 && typeof e.get('store_id') === 'string' && uint(e.get('leaf_index')) && uint(e.get('tree_size'))
    && bstr(e.get('store_root'), 32) && Array.isArray(e.get('inclusion_path')) && e.get('inclusion_path').every((p) => bstr(p, 32))
    && proofOk(e.get('anchor_inclusion'));
  if (!keysOk || !(rec instanceof Map) || !bstr(rec.get('jti'), 16) || !STATES.includes(rec.get('state'))) {
    return [issue('E_CONSUME_LEAF_FORMAT', 'a consume-levél a 2.1 elem-sora: {record, store_id, leaf_index, tree_size, store_root, inclusion_path, anchor_inclusion} (MIP-VER-30)')];
  }
  if (!sameBytes(rec.get('jti'), receipt.get('permit_ref')?.get('jti'))) return [issue('E_CONSUME_LEAF_JTI', 'a consume-levél nem a receipt jti-jéé (MIP-VER-30)')];
  if (e.get('store_id') !== receipt.get('store_id')) return [issue('E_CONSUME_LEAF_STORE', 'a consume-levél tára nem a receipt `store_id`-je (MIP-VER-30)')];
  if (e.get('leaf_index') >= e.get('tree_size')) return [issue('E_CONSUME_LEAF_PROOF', 'a levél indexe a fa méretén kívül (MIP-VER-30)')];
  const root = rootFromInclusion(leafHash(e.get('record')), e.get('leaf_index'), e.get('tree_size'), e.get('inclusion_path'));
  if (!root || !sameBytes(root, e.get('store_root'))) return [issue('E_CONSUME_LEAF_PROOF', 'az inclusion proof nem a `store_root`-ot adja (RFC 6962, MIP-VER-30)')];
  if (!logAnchor) return [issue('E_CONSUME_LEAF_ANCHOR', 'a consume-levél mellett nincs ellenőrzött napló-horgony; a levél nem bizonyíték (MIP-VER-30)')];
  const [logSize, logIndex, logPath] = e.get('anchor_inclusion');
  const logRoot = logIndex < logSize ? rootFromInclusion(leafHash(storeRootLogLeafData(e.get('store_id'), e.get('tree_size'), e.get('store_root'))), logIndex, logSize, logPath) : null;
  if (logSize !== logAnchor.treeSize || !logRoot || !sameBytes(logRoot, logAnchor.root)) {
    return [issue('E_CONSUME_LEAF_ANCHOR', 'a consume-levél `store_root`-ja nem a bundle horgonyzott gyökere (MIP-VER-30, MIP-PROTO-44)')];
  }
  if (rec.get('state') === 'REJECTED' && (receipt.get('outcome') === 'TRANSITION_OBSERVED' || ['resource_transition', 'complete_effect'].includes(receipt.get('proves')))) {
    return [issue('E_CONSUME_LEAF_REJECTED', 'REJECTED consume-levél mellett a receipt TRANSITION_OBSERVED-ot vagy resource_transition-t állít (MIP-VER-30, MIP-PROTO-14)')];
  }
  return [];
}
