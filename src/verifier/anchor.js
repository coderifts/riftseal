// MIP-OBJ-28 RFC 9942 horgony: Receipt_For_Inclusion = #6.18(COSE_Sign1), a protected fejlécben `vds` (395) = 1
// (RFC9162_SHA256), a védetlen `vdp` (396) inclusion-proof (-1) eleme legalább egyelemű tömb
// [+ bstr .cbor [tree_size, leaf_index, inclusion_path]], a payload leválasztott, a gyökeret a verifier számolja.
// A levél a receipt COSE_Sign1 CBOR-kódolt signature mezőjének SHA-256 hashe (MIP-OBJ-28). A horgony ideje a
// protected CWT-claims (15) `iat` (6) eleme; a napló kulcsa a policy `anchor_sources` listájából (MIP-OBJ-21).
// Az RFC 3161 token ebben a fázisban nem (P1-4).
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

/** A receipt horgony-levele: SHA-256 a receipt signature mezőjének CBOR-kódolásán (MIP-OBJ-28). */
export function anchorLeafData(receiptSignatureField) {
  return new Uint8Array(createHash('sha256').update(encode(receiptSignatureField)).digest());
}

function parse(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes[0] !== 0xd2) throw new AnchorError('E_ANCHOR_FORMAT', 'a Receipt_For_Inclusion #6.18 címkés COSE_Sign1');
  let msg;
  try { msg = decode(bytes.subarray(1)); } catch (e) {
    if (e instanceof CborError) throw new AnchorError('E_ANCHOR_FORMAT', e.message);
    throw e;
  }
  if (!Array.isArray(msg) || msg.length !== 4) throw new AnchorError('E_ANCHOR_FORMAT', 'nem COSE_Sign1');
  const [pb, u, payload, sig] = msg;
  if (payload !== null) throw new AnchorError('E_ANCHOR_FORMAT', 'a payload leválasztott (MIP-OBJ-28)');
  let ph;
  try { ph = decode(pb); } catch (e) {
    if (e instanceof CborError) throw new AnchorError('E_ANCHOR_FORMAT', e.message);
    throw e;
  }
  if (!(ph instanceof Map) || !(u instanceof Map) || !(sig instanceof Uint8Array)) throw new AnchorError('E_ANCHOR_FORMAT', 'fejléc-szerkezet');
  if (ph.get(VDS) !== VDS_RFC9162_SHA256) throw new AnchorError('E_ANCHOR_FORMAT', 'vds ≠ 1 (RFC9162_SHA256)');
  const claims = ph.get(CWT_CLAIMS);
  const time = claims instanceof Map ? claims.get(6) : undefined;
  if (!Number.isSafeInteger(time) || time < 0) throw new AnchorError('E_ANCHOR_FORMAT', 'a horgony ideje (15 → 6) hiányzik');
  const vdp = u.get(VDP);
  const proofs = vdp instanceof Map ? vdp.get(-1) : undefined;
  if (!Array.isArray(proofs) || proofs.length === 0) throw new AnchorError('E_ANCHOR_FORMAT', 'az inclusion-proof (-1) legalább egyelemű tömb');
  return { pb, ph, sig, time, vdp, proofs };
}

/**
 * A horgony ellenőrzése a receipt signature mezőjéhez és a policy `anchor_sources` listájához.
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
    if (!r) throw new AnchorError('E_ANCHOR_PROOF', 'érvénytelen inclusion proof');
    if (root && !sameBytes(root, r)) throw new AnchorError('E_ANCHOR_PROOF', 'a bizonyítékok gyökere eltér');
    root = r;
    treeSize ??= arr[0];
  }
  const kid = a.ph.get(4);
  const alg = a.ph.get(1);
  const src = (anchorSources || []).map((s) => (s instanceof Map ? s : null)).filter(Boolean)
    .map((s) => ({ kind: s.get('kind'), name: s.get('name'), entry: keyEntry(s.get('public_key')) }))
    .find((s) => s.kind === 'log' && s.entry && sameBytes(s.entry.kid, kid));
  if (!src) throw new AnchorError('E_ANCHOR_SOURCE', 'a horgonyt nem a policy anchor_sources listáján álló napló adta');
  const tbs = sigStructure(a.pb, root);
  const t = src.entry.key.asymmetricKeyType;
  const ok = alg === -19 && t === 'ed25519' ? a.sig.length === 64 && cryptoVerify(null, tbs, src.entry.key, a.sig)
    : alg === -9 && t === 'ec' ? a.sig.length === 64 && cryptoVerify('sha256', tbs, { key: src.entry.key, dsaEncoding: 'ieee-p1363' }, a.sig)
      : false;
  if (!ok) throw new AnchorError('E_ANCHOR_SIGNATURE', 'a napló aláírása a kiszámolt gyökéren érvénytelen');
  return { kind: 'log', time: a.time, source: src.name, vdp: a.vdp, root, treeSize };
}
