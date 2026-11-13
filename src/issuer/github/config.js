// A GitHub-kliens konfigurációja. Alapértelmezésben nincs valódi GitHub: a tesztek a helyi mockot adják (bázis-URL, teszt-CA,
// teszt-App kulcsok). A RIFTSEAL_GITHUB_LIVE=1 kapcsoló mögött a bázis-URL a https://api.github.com, az App ID és az
// installation ID a környezetből, a privát kulcs útja a .coderifts/keys alatt: a konfiguráció csak az utat rögzíti, a
// kulcsot a kibocsátó folyamata olvassa a használatkor (az ügynök és a tesztek nem). Ezt az ágat a P3 nem futtatja.
export const LIVE_BASE_URL = 'https://api.github.com';
export const LIVE_KEY_DIR = '.coderifts/keys';

export class GithubConfigError extends Error {
  constructor(message) { super(message); this.name = 'GithubConfigError'; }
}

const posInt = (s) => (/^[1-9][0-9]*$/.test(s ?? '') ? Number(s) : null);

/**
 * @param env process.env alakú objektum; @param mock { baseUrl, ca } a tesztek mockja (LIVE nélkül kötelező)
 * @returns { live, baseUrl, ca, apps: { check | issuer | inventory: { appId, installationId, keyPath } } | null }
 */
export function githubConfig(env, mock = null) {
  if (env.RIFTSEAL_GITHUB_LIVE !== '1') {
    if (!mock) throw new GithubConfigError('RIFTSEAL_GITHUB_LIVE nélkül csak a helyi mock használható (nincs bázis-URL)');
    return { live: false, baseUrl: mock.baseUrl, ca: mock.ca, apps: null };
  }
  const apps = {};
  for (const [name, prefix] of [['check', 'CHECK'], ['issuer', 'ISSUER'], ['inventory', 'INVENTORY']]) {
    const appId = posInt(env[`RIFTSEAL_GITHUB_${prefix}_APP_ID`]);
    const installationId = posInt(env[`RIFTSEAL_GITHUB_${prefix}_INSTALLATION_ID`]);
    if (!appId || !installationId) throw new GithubConfigError(`RIFTSEAL_GITHUB_${prefix}_APP_ID és _INSTALLATION_ID pozitív egész (decimális)`);
    apps[name] = { appId, installationId, keyPath: `${LIVE_KEY_DIR}/github-app-${name}.pem` };
  }
  return { live: true, baseUrl: LIVE_BASE_URL, ca: undefined, apps };
}
