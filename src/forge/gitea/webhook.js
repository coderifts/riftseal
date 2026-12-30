// gitea-gate-1 (MIP 1.2bd, MIP-FORGE-3, MIP-FORGE-8): the webhook of the Gitea gate. A delivery is taken only when its signature is
// the HMAC-SHA256 of the raw body with the configured secret, in lowercase hex without a prefix (X-Gitea-Signature; grok-forge-gates-
// get-1, docs.gitea.com/usage/repository/webhooks, measured 2026-12-29); a Forgejo delivery also carries X-Forgejo-Signature (and
// X-Forgejo-Event beside X-Gitea-Event): when both names are there their values must be the same, else the delivery is refused. tool-gate-1
// (MIP 1.2be, review-070 forgejo-only-alairas): X-Gitea-Signature is needed; a delivery with X-Forgejo-Signature alone is refused. The
// comparison is constant-time. The gate's listener is plain HTTP on the address the configuration names (the signature is the
// delivery's authentication); one request is at most MAX_BODY bytes.
import http from 'node:http';
import { createHmac, timingSafeEqual } from 'node:crypto';

export const MAX_BODY = 4 << 20;
export const WEBHOOK_PATH = '/riftseal/gitea';

/** The value of a header (one value; a repeated header is not taken). */
const one = (headers, name) => { const v = headers[name]; return typeof v === 'string' ? v : null; };

/**
 * @returns { ok: true, event } or { ok: false, why } for the headers and the raw body of a delivery.
 */
export function checkDelivery(headers, raw, secret) {
  const sigs = ['x-gitea-signature', 'x-forgejo-signature'].map((n) => one(headers, n));
  const events = ['x-gitea-event', 'x-forgejo-event'].map((n) => one(headers, n));
  if (sigs[0] !== null && sigs[1] !== null && sigs[0] !== sigs[1]) return { ok: false, why: 'X-Gitea-Signature and X-Forgejo-Signature differ' };
  if (events[0] !== null && events[1] !== null && events[0] !== events[1]) return { ok: false, why: 'X-Gitea-Event and X-Forgejo-Event differ' };
  const sig = sigs[0];
  const event = events[0] ?? events[1];
  if (!sig || !/^[0-9a-f]{64}$/.test(sig)) return { ok: false, why: `no X-Gitea-Signature of 64 lowercase hex characters${sig === null && sigs[1] !== null ? ' (X-Forgejo-Signature alone is not taken)' : ''}` };
  if (!event) return { ok: false, why: 'no X-Gitea-Event' };
  const want = createHmac('sha256', secret).update(raw).digest();
  if (!timingSafeEqual(want, Buffer.from(sig, 'hex'))) return { ok: false, why: 'the signature is not the HMAC-SHA256 of the body with the configured secret' };
  return { ok: true, event };
}

/** The signature a sender computes (the mock's and the tests'). */
export const signBody = (raw, secret) => createHmac('sha256', secret).update(raw).digest('hex');

/**
 * The listener: POST WEBHOOK_PATH with a signed body → gate.webhook({ event, payload }) → 200 { state }; a refused delivery is 401, a
 * body that is not JSON 400, another path or method 404. @returns Promise<http.Server>
 */
export function serveWebhook(gate, { host, port, secret }) {
  const server = http.createServer((req, res) => {
    const reply = (status, obj) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(`${JSON.stringify(obj)}\n`); };
    if (req.method !== 'POST' || req.url !== WEBHOOK_PATH) { reply(404, { error: 'not the gate\'s webhook path' }); req.resume(); return; }
    const chunks = [];
    let size = 0;
    req.on('data', (d) => { size += d.length; if (size <= MAX_BODY) chunks.push(d); });
    req.on('end', async () => {
      if (size > MAX_BODY) { reply(413, { error: `the body is longer than ${MAX_BODY} bytes` }); return; }
      const raw = Buffer.concat(chunks);
      const c = checkDelivery(req.headers, raw, secret);
      if (!c.ok) { gate.refusedDelivery?.(c.why); reply(401, { error: c.why }); return; }
      let payload;
      try { payload = JSON.parse(raw.toString('utf8')); } catch { reply(400, { error: 'the body is not JSON' }); return; }
      try { reply(200, await gate.webhook({ event: c.event, payload })); } catch (e) { reply(500, { error: e.message }); }
    });
  });
  return new Promise((ok, fail) => { server.once('error', fail); server.listen(port, host, () => ok(server)); });
}
