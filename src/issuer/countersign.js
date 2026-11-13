// Az ellenjegyzés (MIP-OBJ-21, MIP-OBJ-22): a kibocsátó a végrehajtó által aláírt receipt-mag hashét köti, a saját idejével;
// horgonyozatlan receiptre `countersign_time: self_asserted`, RFC 3161 horgonyú receiptre `anchored` a tokennel (P2b).
import { verify as coseVerify, signWith } from '../cose.js';
import { decode, encode } from '../cbor.js';
import { digest } from '../digest.js';
import { checkBody, COUNTERSIGN_REQUEST } from './wire.js';
import { BadRequest } from './rejection.js';
import { TYP, ISSUER_NAME } from './constants.js';
import { verifyTsaToken } from '../anchor-tsa.js';
import { RFC3161_CTT } from './anchor-tsa.js';

/** @param o { issuerVerified: [mezőút] } a kibocsátó saját lekérésével igazolt receipt-mezők (MIP-GIT-25, MIP-VER-23); alapból üres */
export function countersign(iss, body, { issuerVerified = [] } = {}) {
  const req = checkBody(body, COUNTERSIGN_REQUEST, 'ellenjegyzési kérés');
  let opened = null;
  for (const e of iss.executors) {
    try { opened = coseVerify(req.get('receipt'), e.key, { expectedTyp: TYP.receipt }); break; } catch { opened = null; }
  }
  if (!opened) throw new BadRequest('a receipt nem a végrehajtó regisztrált kulcsával aláírt');
  const kss = decode(coseVerify(iss.latestKeyStatus(), iss.signer.publicKey).payload).get('snapshot_id');
  // horgonyzott receiptnél (RFC 3161 token a 270-es fejlécben) az ellenjegyzés `anchored`, és a tokent hordozza (MIP-OBJ-21)
  const token = opened.unprotected.get(RFC3161_CTT) ?? null;
  if (token) {
    try { verifyTsaToken(token, decode(req.get('receipt'))[3], iss.policy.payload.get('anchor_sources')); } catch {
      throw new BadRequest('a receipt horgonya érvénytelen');
    }
  }
  const payload = new Map([
    [1, ISSUER_NAME], [6, iss.now()], ['countersign_time', token ? 'anchored' : 'self_asserted'],
    ['receipt_core_digest', digest('receipt-core', opened.payload)], ['key_status_snapshot_id', kss], ['issuer_verified', issuerVerified],
  ]);
  const unprotected = token ? new Map([[RFC3161_CTT, token]]) : new Map();
  return signWith({ alg: iss.signer.alg, kid: iss.signer.kid, typ: TYP.countersignature, payload: encode(payload), unprotected }, iss.signer.signRaw);
}
