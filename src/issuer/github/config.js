// GitHub client configuration. By default there is no real GitHub: the tests supply the local mock (base URL, test CA, test App
// keys). Behind the RIFTSEAL_GITHUB_LIVE=1 switch the base URL is https://api.github.com and every value comes from the environment:
// the four Apps (check, issuer, inventory, executor: App ID and installation ID), the scope (organization, work repo, chain repo,
// protected ref, owner login), the webhook listen address and the path of the webhook secret file. The private keys and the TLS key
// and certificate of the webhook server live under .coderifts/keys with fixed names: the configuration only records the paths, the
// running process (bin/riftseal-github.js) reads them at use time (the agent and the tests do not). Every value is required and a
// missing or malformed one is a GithubConfigError (fail closed); there is no switch that skips a value.
export const LIVE_BASE_URL = 'https://api.github.com';
export const LIVE_KEY_DIR = '.coderifts/keys';

/**
 * The Apps in a fixed order, with the prefix of their environment variables. agent-auth-2a (D4): `pr`, the executor's PR App, opens
 * the PR in the work repo with its own identity (MIP-GIT-15, MIP-GIT-8); agent-auth-3: the executor issues its installation tokens to
 * the enrolled agent, which has no other GitHub credential. Optional in the configuration (with neither of its two variables it is not
 * configured), but without it no agent PR can be opened.
 */
export const APP_NAMES = Object.freeze(['check', 'issuer', 'inventory', 'executor', 'pr']);
export const OPTIONAL_APPS = Object.freeze(['pr']);
const PREFIX = Object.freeze({ check: 'CHECK', issuer: 'ISSUER', inventory: 'INVENTORY', executor: 'EXECUTOR', pr: 'PR' });

/** The names of the Apps a live configuration has (the optional PR App only when configured), in APP_NAMES order. */
export const appNamesOf = (config) => APP_NAMES.filter((n) => config?.apps?.[n]);

/**
 * The installation permissions of the Apps, exactly (MIP-GIT-8, MIP-GIT-19, MIP-GIT-28; the endpoint → permission map of the mock,
 * test/p3/github-mock.js). The preflight requires the token's `permissions` to equal these: a missing and an extra one both fail.
 */
export const REQUIRED_PERMISSIONS = Object.freeze({
  // merge_queues: read (live-5, 2026-11-20): GitHub delivers the merge_group event only to an App with read access to Merge queues.
  // deploy-gate-1 (MIP 1.2az): actions: read and deployments: write for the custom deployment protection rule (the
  // deployment_protection_rule event, the callback POST /repos/{o}/{r}/actions/runs/{run_id}/deployment_protection_rule, the
  // deployments and their statuses for the translator's base; hook-apis-get-1, docs.github.com, measured 2026-12-27)
  check: Object.freeze({ metadata: 'read', contents: 'read', checks: 'write', pull_requests: 'read', merge_queues: 'read', actions: 'read', deployments: 'write' }),
  issuer: Object.freeze({ metadata: 'read', contents: 'read', administration: 'write', organization_administration: 'write', pull_requests: 'read' }),
  inventory: Object.freeze({ metadata: 'read', contents: 'read', administration: 'write', organization_administration: 'write' }),
  executor: Object.freeze({ metadata: 'read', contents: 'write' }),
  // agent-auth-2a: the executor's PR App writes the work repo (the PR branch, the PR) and nothing else; it reads the check runs and
  // the commit statuses of its PR (the self-test's waits), which on a private repo need these two reads
  pr: Object.freeze({ metadata: 'read', contents: 'write', pull_requests: 'write', checks: 'read', statuses: 'read' }),
});

/**
 * t6a-collect: the permissions an App may carry beside REQUIRED_PERMISSIONS, at exactly this level. The check App's `statuses: read`
 * reads the commit statuses of the other checks on the merge group head and the PR head (GET …/commits/{sha}/status) for the
 * evidence beside each receipt; without it that part of the evidence is null with its reason and an evidence_degraded alert. The
 * preflight measures it with a WARN line (the permissions line stays PASS); the provisioning's App manifest asks for it. T6c (the
 * signed and published evidence) makes it required.
 */
export const OPTIONAL_PERMISSIONS = Object.freeze({
  check: Object.freeze({ statuses: 'read' }),
  issuer: Object.freeze({}),
  inventory: Object.freeze({}),
  executor: Object.freeze({}),
  pr: Object.freeze({}),
});

/**
 * The webhook events each App must be subscribed to (live-6, measured 2026-11-20: the check App had merge_queue_entry instead of
 * merge_group, so GitHub delivered no merge_group event); the preflight measures them from GET /app/installations/{id} `events`.
 */
export const REQUIRED_EVENTS = Object.freeze({
  check: Object.freeze(['merge_group', 'pull_request', 'push', 'deployment_protection_rule']),
  issuer: Object.freeze([]),
  inventory: Object.freeze(['branch_protection_rule', 'repository_ruleset']),
  executor: Object.freeze([]),
  pr: Object.freeze([]),
});

/**
 * The repositories each installation reaches, exactly: the executor only the chain repo (MIP-GIT-8), the executor's PR App only the
 * work repo (it never reaches the Permit repo, MIP-GIT-8), the others both repos.
 */
export function requiredRepos(scope) {
  const work = `${scope.owner}/${scope.repo}`;
  const chain = `${scope.chain.owner}/${scope.chain.repo}`;
  return { check: [work, chain].sort(), issuer: [work, chain].sort(), inventory: [work, chain].sort(), executor: [chain], pr: [work] };
}

export class GithubConfigError extends Error {
  constructor(message) { super(message); this.name = 'GithubConfigError'; }
}

const posInt = (s) => (/^[1-9][0-9]*$/.test(s ?? '') ? Number(s) : null);
const NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})$/;

function required(env, key, test, what) {
  const v = env[key];
  const out = test(v);
  if (out === null || out === undefined || out === false) throw new GithubConfigError(`${key} must be ${what}`);
  return out;
}

const fullName = (v) => {
  const m = /^([^/]+)\/([^/]+)$/.exec(v ?? '');
  return m && NAME.test(m[1]) && NAME.test(m[2]) ? { owner: m[1], repo: m[2] } : null;
};

/** The scope of the hosted target: the work repo, its protected ref, the separate Permit chain repo (MIP-GIT-8), the owner login. */
function scopeOf(env) {
  const org = required(env, 'RIFTSEAL_GITHUB_ORG', (v) => (NAME.test(v ?? '') ? v : null), 'an organization login');
  const work = required(env, 'RIFTSEAL_GITHUB_REPOSITORY', fullName, '"owner/repo"');
  const chain = required(env, 'RIFTSEAL_GITHUB_CHAIN_REPOSITORY', fullName, '"owner/repo"');
  if (work.owner !== org || chain.owner !== org) throw new GithubConfigError('the work repo and the chain repo must belong to RIFTSEAL_GITHUB_ORG');
  if (work.repo === chain.repo) throw new GithubConfigError('the chain repo must be a separate repo (MIP-GIT-8)');
  const repositoryId = required(env, 'RIFTSEAL_GITHUB_REPOSITORY_ID', posInt, 'a positive integer (decimal)');
  const chainId = required(env, 'RIFTSEAL_GITHUB_CHAIN_REPOSITORY_ID', posInt, 'a positive integer (decimal)');
  const ref = required(env, 'RIFTSEAL_GITHUB_REF', (v) => (/^refs\/heads\/[A-Za-z0-9._/-]+$/.test(v ?? '') ? v : null), 'a branch ref (refs/heads/...)');
  const ownerLogin = required(env, 'RIFTSEAL_GITHUB_OWNER_LOGIN', (v) => (NAME.test(v ?? '') ? v : null), 'a GitHub login');
  return { org, owner: work.owner, repo: work.repo, ref, repositoryId, chain: { owner: chain.owner, repo: chain.repo, repositoryId: chainId }, ownerLogin };
}

/** A listen address "host:port" (port 1–65535; an IPv6 host in brackets), or null. */
export function parseListen(v) {
  const m = /^([A-Za-z0-9.:-]+|\[[0-9a-fA-F:]+\]):([0-9]{1,5})$/.exec(v ?? '');
  const port = m ? Number(m[2]) : 0;
  return m && port >= 1 && port <= 65535 ? { host: m[1].replace(/^\[|\]$/g, ''), port } : null;
}

/**
 * live-7: the public URL GitHub delivers the check App's webhooks to (a tunnel or a reverse proxy in front of the listen address):
 * https://, no user info, no fragment. The provisioning takes it from the check App's webhook configuration (GET /app/hook/config).
 */
export function publicUrlIssue(v) {
  let u;
  try { u = new URL(v ?? ''); } catch { return 'an https:// URL'; }
  if (u.protocol !== 'https:') return 'an https:// URL';
  if (u.username || u.password || u.hash) return 'an https:// URL without user info and fragment';
  return null;
}

function webhookOf(env, { provisioning }) {
  const secretPath = required(env, 'RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE', (v) => (typeof v === 'string' && v.length > 0 ? v : null), 'the path of the webhook secret file');
  const listen = required(env, 'RIFTSEAL_GITHUB_WEBHOOK_LISTEN', parseListen, '"host:port"');
  // the provisioning steps before env do not have it yet (the env step reads it from the App); everyone else requires it
  const publicUrl = provisioning && env.RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL === undefined ? null
    : required(env, 'RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL', (v) => (publicUrlIssue(v) ? null : v), 'the public https:// URL GitHub delivers the check App\'s webhooks to (riftseal-provision env reads it from the App)');
  return { secretPath, listen, publicUrl, tlsKeyPath: `${LIVE_KEY_DIR}/github-webhook.key.pem`, tlsCertPath: `${LIVE_KEY_DIR}/github-webhook.cert.pem` };
}

/**
 * live-7 (MIP 1.2as U-189): the webhook is the primary event source, the poll the fallback: RIFTSEAL_GITHUB_POLL_S (default 300,
 * at least 60) for the open PR heads and the merge queue's group heads, RIFTSEAL_GITHUB_PROBE_S (default 300, at least 60) for the
 * probe of the public webhook URL. There is no setting that turns either off.
 */
export const FALLBACK_DEFAULTS = Object.freeze({ pollS: 300, probeS: 300, minS: 60 });

export function fallbackOf(env) {
  const secs = (key, dflt) => {
    if (env[key] === undefined || env[key] === '') return dflt;
    return required(env, key, (v) => (/^[1-9][0-9]*$/.test(v) && Number(v) >= FALLBACK_DEFAULTS.minS ? Number(v) : null), `a whole number of seconds, at least ${FALLBACK_DEFAULTS.minS}`);
  };
  return { pollS: secs('RIFTSEAL_GITHUB_POLL_S', FALLBACK_DEFAULTS.pollS), probeS: secs('RIFTSEAL_GITHUB_PROBE_S', FALLBACK_DEFAULTS.probeS) };
}

/** The transition observation defaults (MIP 1.2as U-190): the poll interval and the observation window, in seconds. */
export const OBSERVE_DEFAULTS = Object.freeze({ pollS: 15, windowS: 1800 });

/**
 * The transition observer (U-190): RIFTSEAL_GITHUB_OBSERVE_POLL_S (default 15) and RIFTSEAL_GITHUB_OBSERVE_WINDOW_S (default 1800),
 * positive numbers of seconds (a decimal fraction is allowed); the window is not shorter than the poll interval.
 */
export function observeOf(env) {
  const num = (key, dflt) => {
    if (env[key] === undefined || env[key] === '') return dflt;
    return required(env, key, (v) => (/^(?:[1-9][0-9]*|0)(?:\.[0-9]+)?$/.test(v) && Number(v) > 0 ? Number(v) : null), 'a positive number of seconds');
  };
  const pollS = num('RIFTSEAL_GITHUB_OBSERVE_POLL_S', OBSERVE_DEFAULTS.pollS);
  const windowS = num('RIFTSEAL_GITHUB_OBSERVE_WINDOW_S', OBSERVE_DEFAULTS.windowS);
  if (windowS < pollS) throw new GithubConfigError('RIFTSEAL_GITHUB_OBSERVE_WINDOW_S must not be shorter than RIFTSEAL_GITHUB_OBSERVE_POLL_S');
  return { pollS, windowS };
}

/**
 * @param env an object shaped like process.env; @param mock { baseUrl, ca } the test mock (mandatory without LIVE); @param o
 *   { provisioning } (only riftseal-provision, before its env step: the public webhook URL may be absent)
 * @returns { live, baseUrl, ca, apps: { check | issuer | inventory | executor: { appId, installationId, keyPath } } | null, scope, webhook,
 *   observe, fallback }
 */
export function githubConfig(env, mock = null, { provisioning = false } = {}) {
  if (env.RIFTSEAL_GITHUB_LIVE !== '1') {
    if (!mock) throw new GithubConfigError('without RIFTSEAL_GITHUB_LIVE only the local mock can be used (no base URL)');
    return { live: false, baseUrl: mock.baseUrl, ca: mock.ca, apps: null };
  }
  const apps = {};
  for (const name of APP_NAMES) {
    const prefix = PREFIX[name];
    const [idKey, instKey] = [`RIFTSEAL_GITHUB_${prefix}_APP_ID`, `RIFTSEAL_GITHUB_${prefix}_INSTALLATION_ID`];
    if (OPTIONAL_APPS.includes(name) && (env[idKey] ?? '') === '' && (env[instKey] ?? '') === '') continue; // not configured
    const appId = posInt(env[idKey]);
    const installationId = posInt(env[instKey]);
    if (!appId || !installationId) throw new GithubConfigError(`${idKey} and _INSTALLATION_ID must be positive integers (decimal)${OPTIONAL_APPS.includes(name) ? ', both or neither' : ''}`);
    apps[name] = { appId, installationId, keyPath: `${LIVE_KEY_DIR}/github-app-${name}.pem` };
  }
  return { live: true, baseUrl: LIVE_BASE_URL, ca: undefined, apps, scope: scopeOf(env), webhook: webhookOf(env, { provisioning }), observe: observeOf(env), fallback: fallbackOf(env) };
}
