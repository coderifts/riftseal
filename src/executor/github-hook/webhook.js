// A webhook-fogadó (GitHub „Validating webhook deliveries”): a törzs nyers bájtjain HMAC-SHA256 a megosztott titokkal, a
// fejléc `X-Hub-Signature-256: sha256=<64 hex>`, az összevetés állandó idejű (timingSafeEqual). Rossz vagy hiányzó aláírás:
// HTTP 401, a törzs feldolgozása nélkül. Az esemény neve az `X-GitHub-Event`, a kézbesítés azonosítója az `X-GitHub-Delivery`.
import { createServer } from 'node:https';
import { createHmac, timingSafeEqual } from 'node:crypto';

export const MAX_WEBHOOK_BODY = 25 * 1024 * 1024; // a GitHub legfeljebb 25 MB-os payloadot küld

export function signatureOf(secret, body) {
  return `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;
}

export function verifySignature(secret, body, header) {
  if (typeof header !== 'string' || !/^sha256=[0-9a-f]{64}$/.test(header)) return false;
  const want = Buffer.from(signatureOf(secret, body));
  const got = Buffer.from(header);
  return want.length === got.length && timingSafeEqual(want, got);
}

/** @param o { key, cert, secret, onEvent: async (event, payload, deliveryId) => result } */
export function createWebhookServer({ key, cert, secret, onEvent }) {
  return createServer({ key, cert }, (req, res) => {
    const reply = (status, body) => { const b = Buffer.from(JSON.stringify(body)); res.writeHead(status, { 'content-type': 'application/json', 'content-length': b.length }); res.end(b); };
    if (req.method !== 'POST') { reply(405, { error: 'POST' }); return; }
    const chunks = []; let n = 0;
    req.on('data', (c) => { n += c.length; if (n <= MAX_WEBHOOK_BODY) chunks.push(c); });
    req.on('end', async () => {
      const body = Buffer.concat(chunks);
      if (n > MAX_WEBHOOK_BODY) { reply(413, { error: 'túl nagy törzs' }); return; }
      if (!verifySignature(secret, body, req.headers['x-hub-signature-256'])) { reply(401, { error: 'érvénytelen X-Hub-Signature-256' }); return; }
      let payload;
      try { payload = JSON.parse(body.toString('utf8')); } catch { reply(400, { error: 'nem JSON' }); return; }
      try {
        const result = await onEvent(req.headers['x-github-event'], payload, req.headers['x-github-delivery']);
        reply(200, { ok: true, result: result ?? null });
      } catch (e) {
        reply(500, { ok: false, error: e.message });
      }
    });
  });
}
