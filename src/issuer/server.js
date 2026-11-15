// A kibocsátói végpontok hálózati alakja (MIP-WIRE-18, MIP 1.2ao 2.3): HTTPS, mTLS (`requestCert`, `rejectUnauthorized`),
// a workload-identitás a kliens-tanúsítvány SPIFFE URI SAN-ja (MIP-PROTO-7), a kérés- és a válasz-törzs determinisztikus
// CBOR, `Content-Type: application/cbor`. A COSE-objektumot hordozó válasz {objektum-név: bstr, mip_version} map (a P2a
// döntése: minden válasz hordozza a `mip_version`-t). Hibás vagy nem-CBOR törzs: HTTP 400, törzs nélkül. MIP 1.2aq U-164
// (MIP-SOLO-8): szóló profilban a Permit-válasz az aláírt Permiten kívül az informatív `solo` leírót is hordozza.
import { createServer } from 'node:https';
import { encode, decode } from '../cbor.js';
import { CONTENT_TYPE, MIP_VERSION } from './constants.js';
import { Rejection, BadRequest, NotFound } from './rejection.js';
import { checkBody, ANCHOR_REQUEST } from './wire.js';
import { submissionFromWire } from '../store/soft/codec.js';

export const MAX_BODY = 1 << 20;
export const REJECTION_STATUS = 422;
const SNAPSHOTS = ['key-status', 'revocation', 'register'];

/** A kliens-tanúsítvány SPIFFE URI SAN-ja; pontosan egy `spiffe://` URI, különben null. */
export function workloadIdOf(socket) {
  const cert = socket.getPeerCertificate?.();
  const san = cert?.subjectaltname ?? '';
  const uris = san.split(', ').filter((s) => s.startsWith('URI:spiffe://')).map((s) => s.slice(4));
  return uris.length === 1 ? uris[0] : null;
}

const wrap = (name, bytes) => encode(new Map([[name, bytes], ['mip_version', MIP_VERSION]]));

/** A Permit-válasz (MIP-WIRE-18, 2.3): {permit, mip_version [, solo]}; a `solo` nem része az aláírt Permitnek, és nem verdikt-alap. */
function permitResponse(iss, bytes) {
  const out = new Map([['permit', bytes], ['mip_version', MIP_VERSION]]);
  const solo = iss.soloDescriptor(decode(decode(bytes)[2]).get(7));
  if (solo) out.set('solo', solo);
  return encode(out);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    req.on('data', (c) => {
      n += c.length;
      if (n > MAX_BODY) { reject(new BadRequest('túl nagy törzs')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(new Uint8Array(Buffer.concat(chunks))));
    req.on('error', reject);
  });
}

async function cborBody(req) {
  if ((req.headers['content-type'] ?? '').split(';')[0].trim() !== CONTENT_TYPE) throw new BadRequest('a Content-Type application/cbor');
  const bytes = await readBody(req);
  try { return decode(bytes); } catch { throw new BadRequest('nem determinisztikus CBOR törzs'); }
}

function anchor(iss, body) {
  const req = checkBody(body, ANCHOR_REQUEST, 'fej-benyújtás');
  if (req.get('kind') === 'nonce') return encode(new Map([['nonce', iss.anchorNonce(req.get('store_id'))], ['mip_version', MIP_VERSION]]));
  if (req.get('kind') !== 'submit' || !(req.get('submission') instanceof Map)) throw new BadRequest('kind: nonce | submit');
  let sub;
  try { sub = submissionFromWire(req.get('submission')); } catch { throw new BadRequest('a benyújtás alakja'); }
  const r = iss.submitAnchor(sub);
  const out = new Map([['accepted', r.accepted], ['compromised', Boolean(r.compromised)], ['reconciling', r.reconciling ?? false], ['mip_version', MIP_VERSION]]);
  if (r.reason) out.set('reason', r.reason);
  return encode(out);
}

async function route(iss, req) {
  const url = new URL(req.url, 'https://issuer');
  const p = url.pathname;
  if (req.method === 'GET' && p.startsWith('/v1/snapshots/')) {
    const kind = p.slice('/v1/snapshots/'.length);
    if (!SNAPSHOTS.includes(kind)) throw new NotFound('ismeretlen pillanatkép');
    return wrap('object', iss.snapshot(kind));
  }
  if (req.method !== 'POST') throw new NotFound('ismeretlen végpont');
  const handlers = {
    '/v1/permit': async () => permitResponse(iss, iss.requestPermit(await cborBody(req), { workloadId: workloadIdOf(req.socket) })),
    '/v1/activate': async () => encode(iss.activate(await cborBody(req))),
    '/v1/countersign': async () => wrap('countersignature', iss.countersign(await cborBody(req))),
    '/v1/anchor': async () => anchor(iss, await cborBody(req)),
    '/v1/owner': async () => encode(iss.ownerObject(await cborBody(req))),
  };
  if (!handlers[p]) throw new NotFound('ismeretlen végpont');
  return handlers[p]();
}

function send(res, status, body) {
  if (body) res.writeHead(status, { 'content-type': CONTENT_TYPE, 'content-length': body.length });
  else res.writeHead(status, { 'content-length': 0 });
  res.end(body ? Buffer.from(body) : undefined);
}

/**
 * @param tls { key, cert, ca } PEM; a kliens-tanúsítvány kötelező (TLS-szintű elutasítás nélküle, MIP-PROTO-7)
 */
export function createIssuerServer(iss, tls) {
  return createServer({ key: tls.key, cert: tls.cert, ca: tls.ca, requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.3' }, (req, res) => {
    route(iss, req).then((body) => send(res, 200, body)).catch((e) => {
      if (e instanceof Rejection) return send(res, REJECTION_STATUS, encode(e.toMap()));
      return send(res, e.status ?? 500, null);
    });
  });
}
