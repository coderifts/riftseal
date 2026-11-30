// MIP-OBJ-28 RFC 9942 anchor: Receipt_For_Inclusion = #6.18(COSE_Sign1), with `vds` (395) = 1 (RFC9162_SHA256)
// in the protected header; the inclusion-proof (-1) element of the unprotected `vdp` (396) is a non-empty array
// [+ bstr .cbor [tree_size, leaf_index, inclusion_path]]; the payload is detached and the verifier computes the root.
// The leaf is the SHA-256 hash of the CBOR-encoded signature field of the receipt COSE_Sign1 (MIP-OBJ-28). The anchor
// time is the `iat` (6) element of the protected CWT claims (15); the log key comes from the policy `anchor_sources` list (MIP-OBJ-21).
// The RFC 3161 token is not handled in this phase (P1-4).
import { createHash, verify as cryptoVerify } from 'node:crypto';
import { decode, encode, CborError } from '../cbor.js';
import { sigStructure } from '../cose.js';
import { leafHash, rootFromInclusion } from './merkle.js';
import { keyEntry, sameBytes } from './keys.js';

export const VDS = 395;
export const VDP = 396;
export const CWT_CLAIMS = 15;
export const VDS_RFC9162_SHA256 = 1;

export class AnchorError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AnchorError';
    this.code = code;
  }
}

/** The anchor leaf of the receipt: SHA-256 over the CBOR encoding of the receipt signature field (MIP-OBJ-28). */
export function anchorLeafData(receiptSignatureField) {
  return new Uint8Array(createHash('sha256').update(encode(receiptSignatureField)).digest());
}

function parse(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes[0] !== 0xd2) throw new AnchorError('E_ANCHOR_FORMAT', 'Receipt_For_Inclusion is a COSE_Sign1 tagged #6.18');
  let msg;
  try { msg = decode(bytes.subarray(1)); } catch (e) {
    if (e instanceof CborError) throw new AnchorError('E_ANCHOR_FORMAT', e.message);
    throw e;
  }
  if (!Array.isArray(msg) || msg.length !== 4) throw new AnchorError('E_ANCHOR_FORMAT', 'not a COSE_Sign1');
  const [pb, u, payload, sig] = msg;
  if (payload !== null) throw new AnchorError('E_ANCHOR_FORMAT', 'the payload must be detached (MIP-OBJ-28)');
  let ph;
  try { ph = decode(pb); } catch (e) {
    if (e instanceof CborError) throw new AnchorError('E_ANCHOR_FORMAT', e.message);
    throw e;
  }
  if (!(ph instanceof Map) || !(u instanceof Map) || !(sig instanceof Uint8Array)) throw new AnchorError('E_ANCHOR_FORMAT', 'header structure');
  if (ph.get(VDS) !== VDS_RFC9162_SHA256) throw new AnchorError('E_ANCHOR_FORMAT', 'vds ≠ 1 (RFC9162_SHA256)');
  const claims = ph.get(CWT_CLAIMS);
  const time = claims instanceof Map ? claims.get(6) : undefined;
  if (!Number.isSafeInteger(time) || time < 0) throw new AnchorError('E_ANCHOR_FORMAT', 'the anchor time (15 → 6) is missing');
  const vdp = u.get(VDP);
  const proofs = vdp instanceof Map ? vdp.get(-1) : undefined;
  if (!Array.isArray(proofs) || proofs.length === 0) throw new AnchorError('E_ANCHOR_FORMAT', 'the inclusion-proof (-1) must be a non-empty array');
  return { pb, ph, sig, time, vdp, proofs };
}

/**
 * Verifies the anchor against the receipt signature field and the policy `anchor_sources` list.
 * @returns {{ kind: 'log', time: number, source: string, vdp: Map, root: Uint8Array, treeSize: number }}
 */
export function verifyAnchor(bytes, receiptSignatureField, anchorSources) {
  const a = parse(bytes);
  const leaf = leafHash(anchorLeafData(receiptSignatureField));
  let root = null;
  let treeSize = null;
  for (const p of a.proofs) {
    let arr;
    try { arr = p instanceof Uint8Array ? decode(p) : null; } catch { arr = null; }
    if (!Array.isArray(arr) || arr.length !== 3 || !Array.isArray(arr[2])) throw new AnchorError('E_ANCHOR_PROOF', 'inclusion proof: [tree_size, leaf_index, inclusion_path]');
    const r = rootFromInclusion(leaf, arr[1], arr[0], arr[2]);
    if (!r) throw new AnchorError('E_ANCHOR_PROOF', 'invalid inclusion proof');
    if (root && !sameBytes(root, r)) throw new AnchorError('E_ANCHOR_PROOF', 'the proofs yield different roots');
    root = r;
    treeSize ??= arr[0];
  }
  const kid = a.ph.get(4);
  const alg = a.ph.get(1);
  const src = (Array.isArray(anchorSources) ? anchorSources : []).map((s) => (s instanceof Map ? s : null)).filter(Boolean)
    .map((s) => ({ kind: s.get('kind'), name: s.get('name'), entry: keyEntry(s.get('public_key')) }))
    .find((s) => s.kind === 'log' && s.entry && sameBytes(s.entry.kid, kid));
  if (!src) throw new AnchorError('E_ANCHOR_SOURCE', 'the anchor was not issued by a log on the policy anchor_sources list');
  const tbs = sigStructure(a.pb, root);
  const t = src.entry.key.asymmetricKeyType;
  const ok = alg === -19 && t === 'ed25519' ? a.sig.length === 64 && cryptoVerify(null, tbs, src.entry.key, a.sig)
    : alg === -9 && t === 'ec' ? a.sig.length === 64 && cryptoVerify('sha256', tbs, { key: src.entry.key, dsaEncoding: 'ieee-p1363' }, a.sig)
      : false;
  if (!ok) throw new AnchorError('E_ANCHOR_SIGNATURE', 'the log signature over the computed root is invalid');
  return { kind: 'log', time: a.time, source: src.name, vdp: a.vdp, root, treeSize };
}
