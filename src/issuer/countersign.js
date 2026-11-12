// Az ellenjegyzés (MIP-OBJ-21, MIP-OBJ-22): a kibocsátó a végrehajtó által aláírt receipt-mag hashét köti, a saját idejével;
// horgonyozatlan receiptre `countersign_time: self_asserted` (a P2a horgonyt nem ad, a horgony a tár írójáé, MIP-PROTO-44).
import { verify as coseVerify, signWith } from '../cose.js';
import { decode, encode } from '../cbor.js';
import { digest } from '../digest.js';
import { checkBody, COUNTERSIGN_REQUEST } from './wire.js';
import { BadRequest } from './rejection.js';
import { TYP, ISSUER_NAME } from './constants.js';

export function countersign(iss, body) {
  const req = checkBody(body, COUNTERSIGN_REQUEST, 'ellenjegyzési kérés');
  let opened = null;
  for (const e of iss.executors) {
    try { opened = coseVerify(req.get('receipt'), e.key, { expectedTyp: TYP.receipt }); break; } catch { opened = null; }
  }
  if (!opened) throw new BadRequest('a receipt nem a végrehajtó regisztrált kulcsával aláírt');
  const kss = decode(coseVerify(iss.latestKeyStatus(), iss.signer.publicKey).payload).get('snapshot_id');
  const payload = new Map([
    [1, ISSUER_NAME], [6, iss.now()], ['countersign_time', 'self_asserted'],
    ['receipt_core_digest', digest('receipt-core', opened.payload)], ['key_status_snapshot_id', kss],
  ]);
  return signWith({ alg: iss.signer.alg, kid: iss.signer.kid, typ: TYP.countersignature, payload: encode(payload) }, iss.signer.signRaw);
}
