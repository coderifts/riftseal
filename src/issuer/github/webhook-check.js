// live-7 (MIP 1.2as U-189): the preflight's webhook line. The check App's webhook URL (GET /app/hook/config with the App JWT) is the
// configured public URL (RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL), and the probe of that URL (probe.js) reaches this deployment's
// runtime. The preflight runs before serve or next to it: when the webhook listen address is free it answers its own probe with a
// short-lived listener (the same TLS key and certificate and the same secret as serve); when the address is in use the running
// process answers. Either way only a process that holds the webhook secret gives the probe echo, so a 401 from another service on
// the public URL is not a pass. A pass also says how many open pull requests on the protected branch have no riftseal check run
// yet (live-7d): the same list the poll's first tick reads, plus one check-run read per head. A count that cannot be read stays
// a pass and says so.
import { createWebhookServer } from '../../executor/github-hook/webhook.js';
import { probeWebhook } from '../../executor/github-hook/probe.js';
import { forecastDetail, openPullsMissingCheck } from '../../executor/github-hook/fallback.js';
import { readWebhookSecret, readWebhookTls } from './live.js';

const pass = (detail) => ({ check: 'webhook', ok: true, detail });
const fail = (detail) => ({ check: 'webhook', ok: false, detail });

/** The webhook listener of the preflight on the listen address; null when the address is in use (the running serve answers). */
async function ownListener({ host, port }, tls, secret) {
  const server = createWebhookServer({ key: tls.key, cert: tls.cert, secret, onEvent: async () => ({ ignored: true }) });
  try {
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, resolve); });
  } catch (e) {
    if (e.code === 'EADDRINUSE') return null;
    throw e;
  }
  return { close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }) };
}

/** The forecast sentence. A throw stays a pass: the preflight does not catch one from this check. */
async function forecastOf(app, scope) {
  const branch = String(scope?.ref ?? '').replace(/^refs\/heads\//, '');
  try {
    return forecastDetail(await openPullsMissingCheck({ app, scope }));
  } catch (e) {
    return `the open pull requests on ${branch} could not be counted (got no answer (${e?.message ?? e})); the first poll retries`;
  }
}

/** The slug of the check App (for the settings path of its Recent Deliveries). */
async function slugOf(app) {
  const inst = await app.appCall('GET', `/app/installations/${app.installationId}`);
  return inst.status === 200 && typeof inst.body?.app_slug === 'string' ? inst.body.app_slug : app.slug;
}

/**
 * 8 webhook. @param o { baseDir, ca (tests only: the CA of the local public URL), probe (tests only: replaces probeWebhook) }
 * @returns { check: 'webhook', ok, detail }
 */
export async function webhookCheck(clients, config, { baseDir, ca = undefined, probe = probeWebhook }) {
  const url = config.webhook.publicUrl;
  const { host, port } = config.webhook.listen;
  const hook = await clients.check.appCall('GET', '/app/hook/config');
  if (hook.status !== 200 || typeof hook.body?.url !== 'string') return fail(`the check App's webhook configuration cannot be read (GET /app/hook/config answered ${hook.status || 'no answer'})`);
  if (hook.body.url !== url) return fail(`the check App delivers to ${hook.body.url}, not to RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL ${url}; make them the same (riftseal-provision env reads the URL from the App)`);
  let secret; let tls;
  try { secret = readWebhookSecret(config, baseDir); tls = readWebhookTls(config, baseDir); } catch (e) { return fail(e.message); }
  const own = await ownListener({ host, port }, tls, secret);
  let r;
  try { r = await probe({ url, secret, ca }); } finally { await own?.close(); }
  const by = own ? `the preflight's own listener on ${host}:${port} (serve is not running)` : `the process listening on ${host}:${port} (the running serve)`;
  if (r.ok) return pass(`the public URL reached this runtime (401 to an unsigned probe); ${url}, answered by ${by}; ${await forecastOf(clients.check, config.scope)}`);
  const slug = await slugOf(clients.check);
  return fail(`${r.code}: ${r.detail}: GitHub's deliveries do not reach the runtime. Check that the tunnel or reverse proxy process that forwards ${url} to ${host}:${port} is running, then redeliver the missed deliveries from the check App's Recent Deliveries (https://github.com/organizations/${config.scope.org}/settings/apps/${slug}/advanced)`);
}
