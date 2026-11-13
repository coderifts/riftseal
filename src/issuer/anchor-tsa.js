// Valódi horgony (MIP-OBJ-28, MIP-PROTO-44): RFC 3161 időbélyeg a receipt signature-mezőjére (a receipt 270-es, 3161-ctt
// védetlen fejlécébe, RFC 9921), és a horgonyzott fej `qualifying_data`-jára (a tár horgony-nyilvántartásába). Mindkettőt a
// verifier meglévő RFC 3161 olvasója (src/anchor-tsa.js) ellenőrzi a policy `anchor_sources` `kind: tsa` kulcs-pinjével.
import { encode, decode } from '../cbor.js';
import { anchorLeafData } from '../verifier/anchor.js';
import { verifyTsaToken } from '../anchor-tsa.js';

export const RFC3161_CTT = 270;

/** A receipt horgonyzása: a token a receipt signature-mezőjének SHA-256-jára; az aláírás változatlan. */
export function anchorReceipt(tsa, receiptBytes, genTime) {
  const [pb, , payload, sig] = decode(receiptBytes);
  const token = tsa.timestamp(anchorLeafData(sig), genTime);
  return { bytes: encode([pb, new Map([[RFC3161_CTT, token]]), payload, sig]), token, signatureField: sig };
}

/** A fej horgonyzása: a token a horgonyzott fej qualifying_data-jára; a kibocsátó a policy TSA-pinjével ellenőrzi. */
export function anchorHead(iss, tsa, head, genTime) {
  const token = tsa.timestamp(anchorLeafData(head.qualifyingData), genTime);
  const v = verifyTsaToken(token, head.qualifyingData, iss.policy.payload.get('anchor_sources'));
  return { token, time: v.time };
}
