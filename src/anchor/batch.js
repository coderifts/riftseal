// A horgonyzási köteg (MIP-PROTO-27, MIP-PROTO-28, MIP-OBJ-28): a köteg levelei a receiptek signature mezőjének CBOR-kódolásán
// számolt SHA-256 (a MIP-OBJ-28 levele), a gyökér az RFC 9162 §2.1.1 MTH; a köteg-fejléc a gyökeret, a méretet és az időablakot
// hordozza, amelynek hossza legfeljebb a policy `anchor_batch_max`-a. Receiptenként RFC 9942 Receipt_For_Inclusion (a 2.1 `anchor`
// sora) a naplókulccsal, és a köteg-gyökérre RFC 3161 időbélyeg. A köteg-fejléc a kibocsátó nyilvántartásában áll (a 2.1-ben
// nincs wire-alakja, U-58); a köteg-szerkezet ellenőrzése (`checkBatchInclusion`) a kibocsátói oldalon fut.
import { encode } from '../cbor.js';
import { sigStructure } from '../cose.js';
import { leafHash, nodeHash } from '../verifier/merkle.js';
import { anchorLeafData, verifyAnchor, VDS, VDP, CWT_CLAIMS } from '../verifier/anchor.js';
import { verifyTsaToken } from '../anchor-tsa.js';
import { sameBytes } from '../verifier/keys.js';

export class BatchError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'BatchError'; this.code = code; }
}

const split = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };

/** RFC 9162 §2.1.1 MTH a levél-adatokon. */
export function batchRoot(data) {
  if (data.length === 1) return leafHash(data[0]);
  const k = split(data.length);
  return nodeHash(batchRoot(data.slice(0, k)), batchRoot(data.slice(k)));
}

/** RFC 9162 §2.1.3.1 inclusion path. */
export function inclusionPath(m, data) {
  if (data.length === 1) return [];
  const k = split(data.length);
  if (m < k) return [...inclusionPath(m, data.slice(0, k)), batchRoot(data.slice(k))];
  return [...inclusionPath(m - k, data.slice(k)), batchRoot(data.slice(0, k))];
}

/**
 * A köteg: a receiptek signature mezőiből. @param o { signatureFields: [bstr], windowStart, windowEnd, anchorBatchMax }
 * @returns { header: { root, tree_size, window_start, window_end }, leaves }
 */
export function buildBatch({ signatureFields, windowStart, windowEnd, anchorBatchMax }) {
  if (!signatureFields.length) throw new BatchError('E_BATCH_EMPTY', 'üres köteg');
  if (!(Number.isSafeInteger(windowStart) && Number.isSafeInteger(windowEnd) && windowEnd >= windowStart)) throw new BatchError('E_BATCH_WINDOW', 'a köteg időablaka [window_start, window_end]');
  if (windowEnd - windowStart > anchorBatchMax) throw new BatchError('E_BATCH_WINDOW', 'a köteg időablaka hosszabb az anchor_batch_max-nál (MIP-PROTO-28)');
  const leaves = signatureFields.map(anchorLeafData);
  return { header: { root: batchRoot(leaves), tree_size: leaves.length, window_start: windowStart, window_end: windowEnd }, leaves };
}

/** Receiptenkénti RFC 9942 horgony a köteg-gyökérre (a napló kulcsával; `log` { alg, kid, signRaw }). */
export function inclusionAnchor(batch, index, log, time) {
  const pb = encode(new Map([[1, log.alg], [4, log.kid], [CWT_CLAIMS, new Map([[6, time]])], [VDS, 1]]));
  const vdp = new Map([[-1, [encode([batch.header.tree_size, index, inclusionPath(index, batch.leaves)])]]]);
  const sig = log.signRaw(sigStructure(pb, batch.header.root));
  return new Uint8Array([0xd2, ...encode([pb, new Map([[VDP, vdp]]), null, sig])]);
}

/** RFC 3161 időbélyeg a köteg-gyökérre (a token imprintje a gyökér bstr CBOR-kódolásán számolt SHA-256, a MIP-OBJ-28 levél-alakja). */
export function timestampBatch(tsa, batch, genTime) {
  return tsa.timestamp(anchorLeafData(batch.header.root), genTime);
}

/**
 * A köteg-szerkezet ellenőrzése (MIP-PROTO-28): a receipt horgonyának inclusion proofja egy nyilvántartott köteg gyökerére mutat,
 * a köteg-fejléc hordozza az időablakot, és az ablak legfeljebb `anchor_batch_max`; az RFC 3161 token (ha van) a gyökérre szól.
 * @param registry [{ root, tree_size, window_start, window_end, tsaToken? }]
 */
export function checkBatchInclusion({ anchor, signatureField, registry, policy }) {
  const v = verifyAnchor(anchor, signatureField, policy.get('anchor_sources'));
  const h = registry.find((x) => sameBytes(x.root, v.root) && x.tree_size === v.treeSize);
  if (!h) throw new BatchError('E_BATCH_ROOT', 'az inclusion proof nem nyilvántartott köteg-gyökérre mutat (MIP-PROTO-28)');
  if (!Number.isSafeInteger(h.window_start) || !Number.isSafeInteger(h.window_end)) throw new BatchError('E_BATCH_WINDOW', 'a köteg-fejléc nem hordozza az időablakot (MIP-PROTO-28)');
  if (h.window_end - h.window_start > policy.get('anchor_batch_max')) throw new BatchError('E_BATCH_WINDOW', 'a köteg időablaka hosszabb az anchor_batch_max-nál (MIP-PROTO-28)');
  const tsa = h.tsaToken ? verifyTsaToken(h.tsaToken, h.root, policy.get('anchor_sources')) : null;
  return { log: v, batch: h, tsa };
}
