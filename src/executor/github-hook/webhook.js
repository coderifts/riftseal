// The webhook receiver (GitHub "Validating webhook deliveries"): HMAC-SHA256 over the raw body bytes with the shared secret, the
// header is `X-Hub-Signature-256: sha256=<64 hex>`, the comparison is constant-time (timingSafeEqual). Wrong or missing signature:
// HTTP 401, without processing the body. The event name is `X-GitHub-Event`, the delivery id is `X-GitHub-Delivery`. live-7: a
// request with a probe token (X-RiftSeal-Probe, probe.js) gets the probe echo header on its answer; the 401 is unchanged.
import { createServer } from 'node:https';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { PROBE_ECHO, PROBE_HEADER, probeEcho } from './probe.js';

export const MAX_WEBHOOK_BODY = 25 * 1024 * 1024; // GitHub sends payloads of at most 25 MB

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
    const echo = probeEcho(secret, req.headers[PROBE_HEADER]);
    const reply = (status, body) => { const b = Buffer.from(JSON.stringify(body)); res.writeHead(status, { 'content-type': 'application/json', 'content-length': b.length, ...(echo ? { [PROBE_ECHO]: echo } : {}) }); res.end(b); };
    if (req.method !== 'POST') { reply(405, { error: 'POST' }); return; }
    const chunks = []; let n = 0;
    req.on('data', (c) => { n += c.length; if (n <= MAX_WEBHOOK_BODY) chunks.push(c); });
    req.on('end', async () => {
      const body = Buffer.concat(chunks);
      if (n > MAX_WEBHOOK_BODY) { reply(413, { error: 'body too large' }); return; }
      if (!verifySignature(secret, body, req.headers['x-hub-signature-256'])) { reply(401, { error: 'invalid X-Hub-Signature-256' }); return; }
      let payload;
      try { payload = JSON.parse(body.toString('utf8')); } catch { reply(400, { error: 'not JSON' }); return; }
      try {
        const result = await onEvent(req.headers['x-github-event'], payload, req.headers['x-github-delivery']);
        reply(200, { ok: true, result: result ?? null });
      } catch (e) {
        reply(500, { ok: false, error: e.message });
      }
    });
  });
}
