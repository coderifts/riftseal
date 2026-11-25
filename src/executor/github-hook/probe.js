// live-7 (MIP 1.2as U-189): the probe of the public webhook URL, independent of what forwards it (a tunnel, a reverse proxy).
// Measured 2026-11-21: the tunnel process had stopped, GitHub got 530 for every delivery for hours, the runtime answered on its own
// listen address, and nobody saw it, because the runtime did not measure its public reachability.
// The probe is an unsigned POST to the public URL with a fresh 16-byte token in X-RiftSeal-Probe. The webhook receiver answers an
// unsigned request with 401, and for a probe token it adds X-RiftSeal-Probe-Echo: HMAC-SHA256 over the token with a key derived from
// the webhook secret. A 401 with the right echo is this deployment's runtime (a process that holds the secret), whoever probes:
// the runtime itself, or the preflight next to a running runtime. The echo key is derived (HMAC of a fixed label), so the receiver
// is never an oracle for an HMAC with the webhook secret itself, the key of GitHub's X-Hub-Signature-256.
import { request } from 'node:https';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { wholeDeadline } from '../../issuer/github/rest.js';

export const PROBE_HEADER = 'x-riftseal-probe';
export const PROBE_ECHO = 'x-riftseal-probe-echo';
export const PROBE_TIMEOUT_MS = 10000;
const TOKEN = /^[0-9a-f]{32}$/;

const probeKey = (secret) => createHmac('sha256', secret).update('riftseal webhook probe key v1').digest();

/** The receiver's echo of a probe token; null for anything that is not a probe token. */
export function probeEcho(secret, token) {
  if (typeof token !== 'string' || !TOKEN.test(token)) return null;
  return createHmac('sha256', probeKey(secret)).update(token).digest('hex');
}

function echoMatches(secret, token, got) {
  const want = Buffer.from(probeEcho(secret, token));
  const have = Buffer.from(typeof got === 'string' ? got : '');
  return want.length === have.length && timingSafeEqual(want, have);
}

/** One unsigned POST with the probe token; the response body is drained, never read into the result. */
function post(url, token, { ca, timeoutMs }) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(url); } catch { resolve({ error: 'not a URL' }); return; }
    const body = Buffer.from('{}');
    const req = request({
      host: u.hostname, port: u.port || 443, path: `${u.pathname}${u.search}`, method: 'POST', ca,
      servername: u.hostname === '127.0.0.1' ? 'localhost' : u.hostname,
      headers: { 'content-type': 'application/json', 'content-length': body.length, 'user-agent': 'riftseal-webhook-probe', [PROBE_HEADER]: token },
    }, (res) => { res.resume(); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers })); });
    // sweep-1: the whole deadline of the probe (the connection to the end of the answer), as on every GitHub call
    wholeDeadline(req, timeoutMs, `the webhook probe of ${url}`);
    // sweep-1b: the whole message (connect ECONNREFUSED 127.0.0.1:1), as rest.js gives it, not only the code; a code the message
    // does not name (a TLS verification error) leads it
    req.on('error', (e) => resolve({ error: e.code && !e.message.includes(e.code) ? `${e.code}: ${e.message}` : e.message }));
    req.end(body);
  });
}

/**
 * One probe of the public webhook URL. @param o { url, secret (null: the status only, without the echo check: the self-test, which
 * does not hold the webhook secret), ca (tests only: the CA of a local listener), timeoutMs }
 * @returns { ok, status (the HTTP status, or null without an answer), code (null, E_WEBHOOK_UNREACHABLE or E_WEBHOOK_FOREIGN), detail }
 */
export async function probeWebhook({ url, secret = null, ca = undefined, timeoutMs = PROBE_TIMEOUT_MS }) {
  const token = randomBytes(16).toString('hex');
  const res = await post(url, token, { ca, timeoutMs });
  if (res.error) return { ok: false, status: null, code: 'E_WEBHOOK_UNREACHABLE', detail: `no answer from ${url} (${res.error})` };
  if (res.status !== 401) return { ok: false, status: res.status, code: 'E_WEBHOOK_UNREACHABLE', detail: `${url} answered ${res.status} (expected 401 from this runtime to an unsigned probe)` };
  if (secret === null) return { ok: true, status: 401, code: null, detail: `${url} answered 401 to an unsigned probe` };
  if (!echoMatches(secret, token, res.headers[PROBE_ECHO])) {
    return { ok: false, status: 401, code: 'E_WEBHOOK_FOREIGN', detail: `${url} answered 401, but without this deployment's probe echo (another service answers the public URL)` };
  }
  return { ok: true, status: 401, code: null, detail: `${url} reached this runtime (401 to an unsigned probe)` };
}
