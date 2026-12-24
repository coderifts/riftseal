// Real anchor (MIP-OBJ-28, MIP-PROTO-44): an RFC 3161 timestamp over the receipt signature field (into the receipt's 270,
// 3161-ctt unprotected header, RFC 9921), and over the anchored head's `qualifying_data` (into the store's anchor register). Both
// are checked by the verifier's existing RFC 3161 reader (src/anchor-tsa.js) against the policy `anchor_sources` `kind: tsa` key pin.
import { encode, decode } from '../cbor.js';
import { anchorLeafData } from '../verifier/anchor.js';
import { verifyTsaToken } from '../anchor-tsa.js';

export const RFC3161_CTT = 270;

/** Anchors the receipt: the token covers the SHA-256 of the receipt signature field; the signature is unchanged. */
export function anchorReceipt(tsa, receiptBytes, genTime) {
  const sig = decode(receiptBytes)[3];
  const token = tsa.timestamp(anchorLeafData(sig), genTime);
  return { bytes: withToken(receiptBytes, token), token, signatureField: sig };
}

/** semakor-a-4 (T4b): the receipt with `token` in its 270 (3161-ctt) unprotected header; the protected header, payload and signature unchanged. */
export function withToken(receiptBytes, token) {
  const [pb, , payload, sig] = decode(receiptBytes);
  return encode([pb, new Map([[RFC3161_CTT, token]]), payload, sig]);
}

/** Anchors the head: the token covers the anchored head's qualifying_data; the issuer checks it with the policy TSA pin. */
export function anchorHead(iss, tsa, head, genTime) {
  const token = tsa.timestamp(anchorLeafData(head.qualifyingData), genTime);
  const v = verifyTsaToken(token, head.qualifyingData, iss.policy.payload.get('anchor_sources'));
  return { token, time: v.time };
}
