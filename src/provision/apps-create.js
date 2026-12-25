// installer-1: `riftseal-provision apps create`: the five GitHub Apps from the GitHub App Manifest flow
// (docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest), each with exactly the permissions and the
// events the deployment requires (REQUIRED_PERMISSIONS, REQUIRED_EVENTS: the same tables the apps step and the preflight measure),
// and, t6a-collect, the optional ones (OPTIONAL_PERMISSIONS: the check App's statuses: read).
// A one-shot local page on 127.0.0.1 (a random port) posts the manifest to github.com/organizations/<org>/settings/apps/new with a
// random `state`; GitHub redirects the operator's browser back to the page's callback with a one-time `code`, which is exchanged with
// POST /app-manifests/{code}/conversions (no authentication). The private key goes straight into .coderifts/keys/github-app-<name>.pem
// (0600, a file this step does not overwrite), never to the terminal; the App ID and the slug go to the journal as answers, so the
// apps step adopts them. GitHub's own webhook secret and the OAuth client secret of the answer are not kept: the webhook secret is
// the deployment's (the secret file), written to the App with PATCH /app/hook/config (hook-config.js). GitHub has no endpoint that
// installs an App: the step prints the install address with the repositories to select, waits for the operator's Enter, and measures
// the installation (GET /app/installations, App JWT) and its repositories (GET /installation/repositories) against requiredRepos.
// An App whose ID is already given (the environment or the journal) keeps the adopt path: nothing is created for it.
import { createServer } from 'node:http';
import { createPrivateKey, randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { APP_NAMES, LIVE_BASE_URL, LIVE_KEY_DIR, OPTIONAL_PERMISSIONS, REQUIRED_EVENTS, REQUIRED_PERMISSIONS, publicUrlIssue, requiredRepos } from '../issuer/github/config.js';
import { restClient } from '../issuer/github/rest.js';
import { GithubApp } from '../issuer/github/app.js';
import { permissionDiff } from '../issuer/github/preflight.js';
import { ProvisionError } from './journal.js';
import { HOOK_APPS, syncHookConfig } from './hook-config.js';
import { PUBLIC_URL, given, measure, put, value } from './steps.js';

/** The GitHub web address of the manifest form and the install page. */
export const GITHUB_WEB = 'https://github.com';
/** GitHub's limit of an App name. */
export const APP_NAME_MAX = 34;
export const appKeyPath = (name) => `${LIVE_KEY_DIR}/github-app-${name}.pem`;
const upper = (name) => name.toUpperCase();
export const appIdKey = (name) => `RIFTSEAL_GITHUB_${upper(name)}_APP_ID`;
export const installationIdKey = (name) => `RIFTSEAL_GITHUB_${upper(name)}_INSTALLATION_ID`;
const slugKey = (name) => `app_slug_${name}`;
const fail = (message) => new ProvisionError('E_APPS_CREATE', message);
const fullNameOf = (v) => { const m = /^([^/]+)\/([^/]+)$/.exec(v ?? ''); return m ? { owner: m[1], repo: m[2] } : null; };
const repoInput = (v) => (fullNameOf(v) ? null : '"owner/repo"');
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

/** The manifest of one App: its name, the homepage, the local callback, the permissions and events; a webhook for the event Apps. */
export function appManifest(name, { appName, org, redirectUrl, hookUrl }) {
  return {
    name: appName, url: `${GITHUB_WEB}/${org}`, redirect_url: redirectUrl, public: false,
    // t6a-collect: the optional permissions too (the check App's statuses: read, for the evidence beside each receipt)
    default_permissions: { ...REQUIRED_PERMISSIONS[name], ...OPTIONAL_PERMISSIONS[name] }, default_events: [...REQUIRED_EVENTS[name]],
    ...(HOOK_APPS.includes(name) ? { hook_attributes: { url: hookUrl, active: true } } : {}),
  };
}

/** The page of one App: the form that posts the manifest to GitHub (auto-submitted, with a button when scripts are off). */
export function manifestPage({ org, state, manifest }) {
  const action = `${GITHUB_WEB}/organizations/${encodeURIComponent(org)}/settings/apps/new?state=${state}`;
  return ['<!doctype html>', '<html><head><meta charset="utf-8"><title>riftseal: create the GitHub App</title></head><body>',
    `<p>Creates the GitHub App <b>${escapeHtml(manifest.name)}</b> in the organization <b>${escapeHtml(org)}</b>; GitHub asks for the confirmation.</p>`,
    `<form method="post" action="${escapeHtml(action)}"><input type="hidden" name="manifest" value="${escapeHtml(JSON.stringify(manifest))}"><button type="submit">Create on GitHub</button></form>`,
    '<script>document.forms[0].submit();</script>', '</body></html>', ''].join('\n');
}

/**
 * The one-shot local page: GET /<state> serves the form of the App offered under that state; GET /callback?code&state takes the
 * code of that state once. Anything else is 404. Listens on 127.0.0.1 only, on a port the system picks. installer-1b: the port
 * stays open until the step closes it (after the operator's Enter, no timer); a SIGINT closes it first, then the signal is raised
 * again with its default action (`reraise`, tests only: what happens after the close).
 */
export async function manifestServer({ reraise = () => process.kill(process.pid, 'SIGINT') } = {}) {
  const offers = new Map(); // state → { name, html, code }
  const server = createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const send = (status, html) => { res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }); res.end(html); };
    if (req.method !== 'GET') return send(405, 'method not allowed\n');
    if (u.pathname === '/callback') {
      const offer = offers.get(u.searchParams.get('state') ?? '');
      const code = u.searchParams.get('code') ?? '';
      if (!offer || offer.code || !/^[A-Za-z0-9_-]{1,200}$/.test(code)) return send(400, 'not a code this page is waiting for\n');
      offers.set(u.searchParams.get('state'), { ...offer, code });
      return send(200, `<!doctype html><p>GitHub created the App ${escapeHtml(offer.name)}. Return to the terminal and press Enter.</p>\n`);
    }
    const offer = offers.get(u.pathname.slice(1));
    return offer ? send(200, offer.html) : send(404, 'not found\n');
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const base = `http://127.0.0.1:${server.address().port}`;
  let closing = null;
  const close = () => {
    if (!closing) {
      process.removeListener('SIGINT', onSigint);
      closing = new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); });
    }
    return closing;
  };
  // the handler is removed before the signal is raised again, so the default action (the process ends) follows the close
  const onSigint = () => { close().then(() => reraise()); };
  process.on('SIGINT', onSigint);
  return {
    callback: `${base}/callback`, port: server.address().port,
    offer(name, html, state) { offers.set(state, { name, html, code: null }); return `${base}/${state}`; },
    codeOf: (state) => offers.get(state)?.code ?? null,
    close,
  };
}

/** The scope inputs of the step: the organization, the work and the Permit repository. */
async function scopeInputs(ctx) {
  const org = await value(ctx, 'RIFTSEAL_GITHUB_ORG', 'GitHub organization login');
  const work = fullNameOf(await value(ctx, 'RIFTSEAL_GITHUB_REPOSITORY', 'work repository (owner/repo)', repoInput));
  const chain = fullNameOf(await value(ctx, 'RIFTSEAL_GITHUB_CHAIN_REPOSITORY', 'Permit chain repository (owner/repo)', repoInput));
  if (work.owner !== org || chain.owner !== org) throw fail('the work repo and the Permit repo belong to RIFTSEAL_GITHUB_ORG');
  return { org, owner: work.owner, repo: work.repo, chain };
}

/** The deployment's webhook secret: the secret file's text (written now, 32 random bytes as hex, 0600, when the file is missing). */
async function webhookSecret(ctx) {
  const rel = await value(ctx, 'RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE', 'webhook secret file (relative to the base directory)');
  const path = join(ctx.baseDir, rel);
  if (!existsSync(path)) {
    put(path, `${randomBytes(32).toString('hex')}\n`, 0o600);
    ctx.out(`apps create: the webhook secret is new in ${rel} (0600); it is written to the check and the inventory App\n`);
  }
  const issues = measure(ctx, { secrets: [rel] });
  if (issues.length) throw fail(`the webhook secret file: ${issues.join('; ')}`);
  const secret = readFileSync(path, 'utf8').replace(/\n$/, '');
  if (!secret) throw fail(`the webhook secret file ${rel} is empty`);
  return secret;
}

/** The App name prefix (GitHub App names are unique on github.com; the longest name, <prefix>-inventory, fits 34 characters). */
async function namePrefix(ctx, org) {
  const room = APP_NAME_MAX - '-inventory'.length;
  const dflt = `riftseal-${org}`.slice(0, room).replace(/-+$/, '');
  return value(ctx, 'app_name_prefix', 'prefix of the GitHub App names (the Apps are <prefix>-check, -issuer, -inventory, -executor, -pr)',
    (v) => (/^[A-Za-z0-9][A-Za-z0-9-]*$/.test(v ?? '') && v.length <= room ? null : `letters, digits and hyphens, at most ${room} characters`), dflt);
}

/** The conversion of the code: the App { id, slug, pem, permissions, events }; the answer's secrets stay in this function. */
async function convert(rest, code) {
  const r = await rest.call('POST', `/app-manifests/${encodeURIComponent(code)}/conversions`);
  if (r.status !== 201 || !Number.isInteger(r.body?.id) || typeof r.body?.pem !== 'string' || typeof r.body?.slug !== 'string') {
    throw fail(`POST /app-manifests/{code}/conversions answered ${r.status || `no answer (${r.error ?? 'error'})`}; the code is valid for one hour and once: run apps create again for a new one`);
  }
  return { id: r.body.id, slug: r.body.slug, pem: r.body.pem, permissions: r.body.permissions ?? {}, events: r.body.events ?? [] };
}

/** One App created from its manifest (the operator confirms it on GitHub), its key written, its ID and slug journaled. */
async function createApp(ctx, { name, scope, prefix, hookUrl, page, rest }) {
  const keyRel = appKeyPath(name);
  if (existsSync(join(ctx.baseDir, keyRel))) throw fail(`${keyRel} exists, but ${appIdKey(name)} is not given; this step does not overwrite a key it did not write (give the App's ID to adopt it)`);
  const state = randomBytes(16).toString('hex');
  const manifest = appManifest(name, { appName: `${prefix}-${name}`, org: scope.org, redirectUrl: page.callback, hookUrl });
  const url = page.offer(manifest.name, manifestPage({ org: scope.org, state, manifest }), state);
  ctx.out(`apps create: ${name}: open ${url} in the browser of a GitHub account that owns ${scope.org}; it posts the manifest (${Object.entries(manifest.default_permissions).map(([k, v]) => `${k}: ${v}`).join(', ')}; events: ${manifest.default_events.join(', ') || 'none'}) to GitHub, where you confirm "Create GitHub App"; the page's port stays open until you press Enter (no timer), and Ctrl-C closes it\n`);
  await ctx.ask(`Press Enter when the page says GitHub created ${manifest.name}: `);
  const code = page.codeOf(state);
  if (!code) throw fail(`no code arrived at ${page.callback} for ${manifest.name} (the App may be created on GitHub without its key here: delete it in the organization's settings, then run apps create again)`);
  const app = await convert(rest, code);
  put(join(ctx.baseDir, keyRel), app.pem, 0o600);
  ctx.journal.remember({ [appIdKey(name)]: String(app.id), [slugKey(name)]: app.slug });
  const issues = measure(ctx, { secrets: [keyRel], keyFiles: [keyRel] });
  if (issues.length) throw fail(`${keyRel}: ${issues.join('; ')}`);
  ctx.out(`apps create: ${name}: App ${app.id} (${app.slug}) created; its private key is in ${keyRel} (0600)\n`);
  // the manifest's tables as GitHub registered them (the operator may have edited the form)
  // t6a-collect: an optional permission removed on the form is no refusal (the preflight's WARN line names it)
  const { missing, extra } = permissionDiff(app.permissions, REQUIRED_PERMISSIONS[name], OPTIONAL_PERMISSIONS[name]);
  const diff = [...missing.map((x) => `missing ${x}`), ...extra.map((x) => `extra ${x}`)];
  const events = [...app.events].sort().join(',') === [...REQUIRED_EVENTS[name]].sort().join(',');
  if (diff.length || !events) throw fail(`${app.slug} was registered with other ${diff.length ? `permissions (${diff.join('; ')})` : ''}${diff.length && !events ? ' and ' : ''}${events ? '' : `events (${app.events.join(', ') || 'none'}, not ${REQUIRED_EVENTS[name].join(', ') || 'none'})`}; set them in ${GITHUB_WEB}/organizations/${scope.org}/settings/apps/${app.slug}/permissions, then run apps create again`);
  return app;
}

/** The App's client (its key from the file); `installationId` null before the installation. */
function clientOf(ctx, rest, name, appId, installationId = null) {
  let privateKey;
  try { privateKey = createPrivateKey(readFileSync(join(ctx.baseDir, appKeyPath(name)))); } catch { throw fail(`the private key of the ${name} App cannot be read (${appKeyPath(name)})`); }
  return new GithubApp({ name, slug: name, appId: Number(appId), installationId, privateKey, rest, now: ctx.now });
}

/** The App's installation on the organization, from GET /app/installations (App JWT); null when there is none. */
async function installationOf(app, org) {
  const r = await app.appCall('GET', '/app/installations', { query: { per_page: 100 } });
  if (r.status !== 200 || !Array.isArray(r.body)) throw fail(`GET /app/installations answered ${r.status || `no answer (${r.error ?? 'error'})`}`);
  return r.body.find((i) => i?.account?.login === org) ?? null;
}

/** The installation measured: one on the organization, exactly the required repositories (the operator installs it on GitHub). */
async function install(ctx, { name, scope, app, slug, rest }) {
  const want = requiredRepos(scope)[name];
  let inst = await installationOf(app, scope.org);
  if (!inst) {
    ctx.out(`apps create: ${name}: install the App on ${GITHUB_WEB}/apps/${slug}/installations/new: the organization ${scope.org}, "Only select repositories": ${want.join(', ')}\n`);
    await ctx.ask(`Press Enter when ${slug} is installed: `);
    inst = await installationOf(app, scope.org);
    if (!inst) throw fail(`${slug} has no installation on ${scope.org} (GET /app/installations); install it, then run apps create again`);
  }
  const client = clientOf(ctx, rest, name, app.appId, inst.id);
  const repos = await client.paginate('/installation/repositories', { key: 'repositories' });
  if (!repos.ok) throw fail(`GET /installation/repositories of ${slug} answered ${repos.status ?? 'an error'}`);
  const have = repos.items.map((x) => x.full_name).sort();
  if (have.join(',') !== [...want].sort().join(',')) throw fail(`${slug} reaches ${have.join(', ') || 'no repository'}, not exactly ${want.join(', ')}; fix the repository selection in ${GITHUB_WEB}/organizations/${scope.org}/settings/installations/${inst.id}, then run apps create again`);
  ctx.journal.remember({ [installationIdKey(name)]: String(inst.id) });
  ctx.out(`apps create: ${name}: installation ${inst.id} on ${want.join(', ')} measured\n`);
  return inst.id;
}

export async function appsCreate(ctx) {
  ctx.journal.requireBefore('apps');
  const scope = await scopeInputs(ctx);
  const hookUrl = await value(ctx, PUBLIC_URL, `public https:// URL GitHub delivers the check and the inventory App's webhooks to, the tunnel's hostname (${PUBLIC_URL})`, publicUrlIssue);
  const secret = await webhookSecret(ctx);
  const rest = restClient({ baseUrl: ctx.transport?.baseUrl ?? LIVE_BASE_URL, ca: ctx.transport?.ca });
  const missing = APP_NAMES.filter((n) => !given(ctx, appIdKey(n)));
  const prefix = missing.length ? await namePrefix(ctx, scope.org) : null;
  const page = missing.length ? await manifestServer() : null;
  const done = {};
  try {
    for (const name of APP_NAMES) {
      let appId = given(ctx, appIdKey(name));
      let slug = ctx.journal.answer(slugKey(name)) ?? name;
      if (appId) {
        if (!existsSync(join(ctx.baseDir, appKeyPath(name)))) throw fail(`${appIdKey(name)} ${appId} is given, but its private key ${appKeyPath(name)} is not in place`);
        ctx.out(`apps create: ${name}: App ${appId} given, adopted\n`);
      } else {
        const created = await createApp(ctx, { name, scope, prefix, hookUrl, page, rest });
        appId = String(created.id); slug = created.slug;
      }
      const app = clientOf(ctx, rest, name, appId);
      const installationId = given(ctx, installationIdKey(name)) ?? await install(ctx, { name, scope, app, slug, rest });
      if (HOOK_APPS.includes(name)) {
        const h = await syncHookConfig(app, { name, url: hookUrl, secret, journal: ctx.journal });
        if (h.error) throw fail(`the ${name} App's webhook configuration: ${h.error}`);
        ctx.out(`apps create: ${name}: webhook ${hookUrl} (json, the deployment's secret)${h.written ? ` written (${h.changed.join(', ')})` : ' as configured'}\n`);
      }
      done[name] = { app_id: String(appId), installation_id: String(installationId) };
    }
  } finally { await page?.close(); }
  ctx.out(`apps create: the ${APP_NAMES.length} Apps are in place (${APP_NAMES.join(', ')}); riftseal-provision apps measures them\n`);
  return done;
}
