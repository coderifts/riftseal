// The files of the live GitHub configuration (src/issuer/github/config.js): the four App private keys, the webhook secret and the
// TLS key and certificate of the webhook server. Only the running process (bin/riftseal-github.js) reads them; paths are relative to
// its base directory. A secret file (App key, TLS key, webhook secret) must be a regular file with mode 0600, owned by the user of the
// running process, and outside every working directory of the agent and the executor (MIP-GIT-19 in the solo profile: the inventory
// App key in a file is measured, not assumed; the same rule is applied to every secret file of the hosted path).
import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { createPrivateKey } from 'node:crypto';
import { GithubConfigError, appNamesOf } from './config.js';
import { GithubApp } from './app.js';
import { restClient } from './rest.js';

export const SECRET_FILE_MODE = 0o600;

/** The working directories of the agent and the executor (RIFTSEAL_GITHUB_AGENT_WORKDIRS, colon-separated absolute paths). */
export function agentWorkdirs(env) {
  const list = (env.RIFTSEAL_GITHUB_AGENT_WORKDIRS ?? '').split(':').filter((x) => x.length > 0);
  if (list.length === 0 || !list.every(isAbsolute)) throw new GithubConfigError('RIFTSEAL_GITHUB_AGENT_WORKDIRS must list the absolute working directories of the agent and the executor (colon-separated)');
  return list;
}

const inside = (path, dir) => {
  const r = relative(dir, path);
  return r === '' || (!r.startsWith(`..${sep}`) && r !== '..' && !isAbsolute(r));
};
const real = (p) => { try { return realpathSync(p); } catch { return resolve(p); } };
/** hygiene-1 (5): a path by the real path of its nearest existing ancestor (a directory not created yet under a symlink too). */
const realThrough = (p) => { try { return realpathSync(p); } catch { const up = dirname(p); return up === p ? p : join(realThrough(up), basename(p)); } };
/**
 * hygiene-1 (5): where a runtime directory stands to a working directory, both by their real paths (symlinks followed): 'same',
 * 'inside' or null.
 */
export function workdirPlacement(dir, workdir) {
  const d = realThrough(resolve(dir)); const w = realThrough(resolve(workdir));
  return d === w ? 'same' : inside(d, w) ? 'inside' : null;
}

/**
 * The placement and permissions of one secret file. @param o { baseDir, uid, workdirs, secret (true: mode and owner are checked) }
 * @returns [string] the issues (empty: the file is fine)
 */
export function secretFileIssues(path, { baseDir, uid, workdirs, secret = true }) {
  const abs = resolve(baseDir, path);
  let st;
  try { st = lstatSync(abs); } catch { return [`${path}: missing`]; }
  if (!st.isFile()) return [`${path}: not a regular file`];
  const out = [];
  if (secret && (st.mode & 0o777) !== SECRET_FILE_MODE) out.push(`${path}: mode ${(st.mode & 0o777).toString(8).padStart(4, '0')}, not 0600`);
  if (secret && st.uid !== uid) out.push(`${path}: owner uid ${st.uid}, not the uid of this process (${uid})`);
  const where = real(abs);
  for (const d of workdirs) if (inside(where, real(d))) out.push(`${path}: inside the agent or executor working directory ${d}`);
  return out;
}

/** Every file the live configuration names: [{ path, secret }]. */
export function configFiles(config) {
  return [
    ...appNamesOf(config).map((n) => ({ path: config.apps[n].keyPath, secret: true })),
    { path: config.webhook.tlsKeyPath, secret: true },
    { path: config.webhook.tlsCertPath, secret: false },
    { path: config.webhook.secretPath, secret: true },
  ];
}

/** The webhook secret: the file content without one trailing newline; missing, unreadable or empty is a GithubConfigError. */
export function readWebhookSecret(config, baseDir) {
  let text;
  try { text = readFileSync(resolve(baseDir, config.webhook.secretPath), 'utf8'); } catch { throw new GithubConfigError(`the webhook secret file ${config.webhook.secretPath} cannot be read (RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE)`); }
  const secret = text.replace(/\r?\n$/, '');
  if (secret.length === 0) throw new GithubConfigError(`the webhook secret file ${config.webhook.secretPath} is empty`);
  return secret;
}

/** The TLS key and certificate of the webhook server. */
export function readWebhookTls(config, baseDir) {
  try {
    return { key: readFileSync(resolve(baseDir, config.webhook.tlsKeyPath)), cert: readFileSync(resolve(baseDir, config.webhook.tlsCertPath)) };
  } catch {
    throw new GithubConfigError(`the webhook TLS key or certificate cannot be read (${config.webhook.tlsKeyPath}, ${config.webhook.tlsCertPath})`);
  }
}

/**
 * The installation clients of the four Apps. @param o { baseDir, now, transport { baseUrl, ca } (tests only: the mock; the bin
 * always uses the configured base URL) } @returns { check, issuer, inventory, executor: GithubApp }
 */
export function appClients(config, { baseDir, now, transport = null }) {
  const rest = restClient({ baseUrl: transport?.baseUrl ?? config.baseUrl, ca: transport?.ca ?? config.ca });
  const out = {};
  for (const name of appNamesOf(config)) {
    const a = config.apps[name];
    let privateKey;
    try { privateKey = createPrivateKey(readFileSync(resolve(baseDir, a.keyPath))); } catch { throw new GithubConfigError(`the private key of the ${name} App cannot be read (${a.keyPath})`); }
    out[name] = new GithubApp({ name, slug: name, appId: a.appId, installationId: a.installationId, privateKey, rest, now });
  }
  return out;
}
