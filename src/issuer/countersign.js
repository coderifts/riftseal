// The countersignature (MIP-OBJ-21, MIP-OBJ-22): the issuer binds the hash of the receipt core signed by the executor, with its
// own time; for an unanchored receipt `countersign_time: self_asserted`, for an RFC 3161 anchored receipt `anchored` with the token (P2b).
import { verify as coseVerify, signWith } from '../cose.js';
import { decode, encode } from '../cbor.js';
import { digest } from '../digest.js';
import { checkBody, COUNTERSIGN_REQUEST } from './wire.js';
import { BadRequest } from './rejection.js';
import { TYP, ISSUER_NAME } from './constants.js';
import { verifyTsaToken } from '../anchor-tsa.js';
import { RFC3161_CTT } from './anchor-tsa.js';

/** @param o { issuerVerified: [field path] } receipt fields confirmed by the issuer's own fetch (MIP-GIT-25, MIP-VER-23); empty by default */
export function countersign(iss, body, { issuerVerified = [] } = {}) {
  const req = checkBody(body, COUNTERSIGN_REQUEST, 'countersignature request');
  let opened = null;
  for (const e of iss.executors) {
    try { opened = coseVerify(req.get('receipt'), e.key, { expectedTyp: TYP.receipt }); break; } catch { opened = null; }
  }
  if (!opened) throw new BadRequest('the receipt is not signed with a registered executor key');
  // fix-083 (U-242): the receipt's own Permit bounds the age of the snapshot, as at the receipt's writer
  const jti = decode(opened.payload).get('permit_ref')?.get?.('jti');
  const ttl = jti instanceof Uint8Array ? iss.permitTtlOf(Buffer.from(jti).toString('hex')) : Infinity;
  const kss = decode(coseVerify(iss.latestKeyStatus(ttl), iss.signer.publicKey).payload).get('snapshot_id');
  // for an anchored receipt (RFC 3161 token in header 270) the countersignature is `anchored` and carries the token (MIP-OBJ-21)
  const token = opened.unprotected.get(RFC3161_CTT) ?? null;
  if (token) {
    try { verifyTsaToken(token, decode(req.get('receipt'))[3], iss.policy.payload.get('anchor_sources')); } catch {
      throw new BadRequest('the receipt anchor is invalid');
    }
  }
  const payload = new Map([
    [1, ISSUER_NAME], [6, iss.now()], ['countersign_time', token ? 'anchored' : 'self_asserted'],
    ['receipt_core_digest', digest('receipt-core', opened.payload)], ['key_status_snapshot_id', kss], ['issuer_verified', issuerVerified],
  ]);
  const unprotected = token ? new Map([[RFC3161_CTT, token]]) : new Map();
  return signWith({ alg: iss.signer.alg, kid: iss.signer.kid, typ: TYP.countersignature, payload: encode(payload), unprotected }, iss.signer.signRaw);
}
