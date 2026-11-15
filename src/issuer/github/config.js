// GitHub client configuration. By default there is no real GitHub: the tests supply the local mock (base URL, test CA, test App
// keys). Behind the RIFTSEAL_GITHUB_LIVE=1 switch the base URL is https://api.github.com, the App ID and installation ID come from
// the environment, the private key path is under .coderifts/keys: the configuration only records the path, the issuer process
// reads the key at use time (the agent and the tests do not). P3 does not run this branch.
export const LIVE_BASE_URL = 'https://api.github.com';
export const LIVE_KEY_DIR = '.coderifts/keys';

export class GithubConfigError extends Error {
  constructor(message) { super(message); this.name = 'GithubConfigError'; }
}

const posInt = (s) => (/^[1-9][0-9]*$/.test(s ?? '') ? Number(s) : null);

/**
 * @param env an object shaped like process.env; @param mock { baseUrl, ca } the test mock (mandatory without LIVE)
 * @returns { live, baseUrl, ca, apps: { check | issuer | inventory: { appId, installationId, keyPath } } | null }
 */
export function githubConfig(env, mock = null) {
  if (env.RIFTSEAL_GITHUB_LIVE !== '1') {
    if (!mock) throw new GithubConfigError('without RIFTSEAL_GITHUB_LIVE only the local mock can be used (no base URL)');
    return { live: false, baseUrl: mock.baseUrl, ca: mock.ca, apps: null };
  }
  const apps = {};
  for (const [name, prefix] of [['check', 'CHECK'], ['issuer', 'ISSUER'], ['inventory', 'INVENTORY']]) {
    const appId = posInt(env[`RIFTSEAL_GITHUB_${prefix}_APP_ID`]);
    const installationId = posInt(env[`RIFTSEAL_GITHUB_${prefix}_INSTALLATION_ID`]);
    if (!appId || !installationId) throw new GithubConfigError(`RIFTSEAL_GITHUB_${prefix}_APP_ID and _INSTALLATION_ID must be positive integers (decimal)`);
    apps[name] = { appId, installationId, keyPath: `${LIVE_KEY_DIR}/github-app-${name}.pem` };
  }
  return { live: true, baseUrl: LIVE_BASE_URL, ca: undefined, apps };
}
