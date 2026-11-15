// The anchoring batch (MIP-PROTO-27, MIP-PROTO-28, MIP-OBJ-28): the batch leaves are SHA-256 over the CBOR encoding of the
// receipts' signature fields (the MIP-OBJ-28 leaf), the root is the RFC 9162 §2.1.1 MTH; the batch header carries the root, the
// size and the time window, whose length is at most the policy `anchor_batch_max`. Per receipt an RFC 9942 Receipt_For_Inclusion
// (the 2.1 `anchor` row) with the log key, and an RFC 3161 timestamp over the batch root. The batch header lives in the issuer's
// registry (it has no wire form in 2.1, U-58); the batch structure check (`checkBatchInclusion`) runs on the issuer side.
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

/** RFC 9162 §2.1.1 MTH over the leaf data. */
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
 * The batch, built from the receipts' signature fields. @param o { signatureFields: [bstr], windowStart, windowEnd, anchorBatchMax }
 * @returns { header: { root, tree_size, window_start, window_end }, leaves }
 */
export function buildBatch({ signatureFields, windowStart, windowEnd, anchorBatchMax }) {
  if (!signatureFields.length) throw new BatchError('E_BATCH_EMPTY', 'empty batch');
  if (!(Number.isSafeInteger(windowStart) && Number.isSafeInteger(windowEnd) && windowEnd >= windowStart)) throw new BatchError('E_BATCH_WINDOW', 'the batch time window is [window_start, window_end]');
  if (windowEnd - windowStart > anchorBatchMax) throw new BatchError('E_BATCH_WINDOW', 'the batch time window is longer than anchor_batch_max (MIP-PROTO-28)');
  const leaves = signatureFields.map(anchorLeafData);
  return { header: { root: batchRoot(leaves), tree_size: leaves.length, window_start: windowStart, window_end: windowEnd }, leaves };
}

/** Per-receipt RFC 9942 anchor over the batch root (with the log key; `log` { alg, kid, signRaw }). */
export function inclusionAnchor(batch, index, log, time) {
  const pb = encode(new Map([[1, log.alg], [4, log.kid], [CWT_CLAIMS, new Map([[6, time]])], [VDS, 1]]));
  const vdp = new Map([[-1, [encode([batch.header.tree_size, index, inclusionPath(index, batch.leaves)])]]]);
  const sig = log.signRaw(sigStructure(pb, batch.header.root));
  return new Uint8Array([0xd2, ...encode([pb, new Map([[VDP, vdp]]), null, sig])]);
}

/** RFC 3161 timestamp over the batch root (the token imprint is SHA-256 over the CBOR encoding of the root bstr, the MIP-OBJ-28 leaf form). */
export function timestampBatch(tsa, batch, genTime) {
  return tsa.timestamp(anchorLeafData(batch.header.root), genTime);
}

/**
 * Checks the batch structure (MIP-PROTO-28): the inclusion proof of the receipt anchor points to the root of a registered batch,
 * the batch header carries the time window, and the window is at most `anchor_batch_max`; the RFC 3161 token (if any) covers the root.
 * @param registry [{ root, tree_size, window_start, window_end, tsaToken? }]
 */
export function checkBatchInclusion({ anchor, signatureField, registry, policy }) {
  const v = verifyAnchor(anchor, signatureField, policy.get('anchor_sources'));
  const h = registry.find((x) => sameBytes(x.root, v.root) && x.tree_size === v.treeSize);
  if (!h) throw new BatchError('E_BATCH_ROOT', 'the inclusion proof does not point to a registered batch root (MIP-PROTO-28)');
  if (!Number.isSafeInteger(h.window_start) || !Number.isSafeInteger(h.window_end)) throw new BatchError('E_BATCH_WINDOW', 'the batch header does not carry the time window (MIP-PROTO-28)');
  if (h.window_end - h.window_start > policy.get('anchor_batch_max')) throw new BatchError('E_BATCH_WINDOW', 'the batch time window is longer than anchor_batch_max (MIP-PROTO-28)');
  const tsa = h.tsaToken ? verifyTsaToken(h.tsaToken, h.root, policy.get('anchor_sources')) : null;
  return { log: v, batch: h, tsa };
}
