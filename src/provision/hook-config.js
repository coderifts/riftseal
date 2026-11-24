// installer-1: the webhook configuration of the Apps that receive events (the check App: merge_group, pull_request, push; the
// inventory App: the ruleset events), written with the App JWT (PATCH /app/hook/config, docs.github.com/en/rest/apps/webhooks):
// url = the public URL GitHub delivers to (the tunnel's), content_type json (the receiver parses JSON; GitHub's default is form),
// insecure_ssl 0, and the deployment's webhook secret (the one file the receiver checks X-Hub-Signature-256 with). GET answers the
// secret masked, so the journal keeps the sha256 of the secret last written per App (never the secret): a different URL, content
// type or TLS setting, or a secret whose digest is not the recorded one, is written again; otherwise nothing is written.
import { sha256Hex } from './material.js';

/** The Apps whose webhook carries events (REQUIRED_EVENTS non-empty). */
export const HOOK_APPS = Object.freeze(['check', 'inventory']);
const secretKey = (name) => `hook_secret_sha256_${name}`;

/**
 * @param app a GithubApp (its appCall signs the App JWT) @param o { name, url, secret, journal }
 * @returns { written: boolean, changed: [field names] } or { error } (the GET or the PATCH did not answer 200)
 */
export async function syncHookConfig(app, { name, url, secret, journal }) {
  const cur = await app.appCall('GET', '/app/hook/config');
  // 404: the App has no webhook yet (a manifest without hook_attributes); the PATCH creates its configuration
  if (![200, 404].includes(cur.status)) return { error: `GET /app/hook/config answered ${cur.status || `no answer (${cur.error ?? 'error'})`}` };
  const have = cur.status === 200 ? cur.body ?? {} : {};
  const digest = sha256Hex(secret);
  const changed = [
    ...(have.url !== url ? ['url'] : []),
    ...(have.content_type !== 'json' ? ['content_type'] : []),
    ...(String(have.insecure_ssl ?? '0') !== '0' ? ['insecure_ssl'] : []),
    ...(journal.answer(secretKey(name)) !== digest ? ['secret'] : []),
  ];
  if (!changed.length) return { written: false, changed };
  const r = await app.appCall('PATCH', '/app/hook/config', { body: { url, content_type: 'json', insecure_ssl: '0', secret } });
  if (r.status !== 200 || r.body?.url !== url || r.body?.content_type !== 'json') return { error: `PATCH /app/hook/config answered ${r.status || `no answer (${r.error ?? 'error'})`}${r.status === 200 ? ' with another configuration' : ''}` };
  journal.remember({ [secretKey(name)]: digest });
  return { written: true, changed };
}
