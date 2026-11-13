// A teszt-GitHub-Appok RS256 kulcsai (TEST ONLY, P3): a hosztolt check App-ja (a fogyasztó, `aud` = „app_id:installation_id”),
// a kibocsátó-App (MIP-GIT-28, külön kulccsal), a leltár-App (MIP-GIT-19) és (P3b) a végrehajtó publikáló Appja. A kulcs a címkéből determinisztikus
// (src/fixtures/rsa-keygen.js); `node src/fixtures/github-keys.js` a conformance/keys/ alá írja, a tesztek a fájlt olvassák,
// és a fixtures-teszt a generátorhoz méri.
import { readFileSync, writeFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { rsaJwkFromLabel } from './rsa-keygen.js';

const DIR = new URL('../../conformance/keys/', import.meta.url);
const WARNING = 'TEST ONLY — teszt-GitHub-App kulcs (P3 mock); éles rendszerben nem használható, a privát rész nyilvános és a címkéből származik.';

/** A négy teszt-App: azonosítók a mockban (app_id, installation_id), a kulcs címkéje és a szerep. */
export const GITHUB_APPS = Object.freeze({
  check: { file: 'github-app-check.rs256.json', label: 'github-app-check', appId: 910001, installationId: 920001, slug: 'riftseal-check', role: 'a hosztolt check App-ja (a fogyasztó, MIP-GIT-15, MIP-PROTO-24)' },
  issuer: { file: 'github-app-issuer.rs256.json', label: 'github-app-issuer', appId: 910002, installationId: 920002, slug: 'riftseal-issuer', role: 'a kibocsátó-App (MIP-GIT-28: Administration write, csak olvasásra, külön kulccsal)' },
  inventory: { file: 'github-app-inventory.rs256.json', label: 'github-app-inventory', appId: 910003, installationId: 920003, slug: 'riftseal-inventory', role: 'a leltár-App (MIP-GIT-19)' },
  // P3b: a végrehajtó publikáló Appja — Contents write kizárólag a Permit-lánc külön repóján (MIP-GIT-7, MIP-GIT-8)
  executor: { file: 'github-app-executor.rs256.json', label: 'github-app-executor', appId: 910004, installationId: 920004, slug: 'riftseal-executor', role: 'a végrehajtó publikáló Appja (MIP-GIT-7/8: a Permit-lánc repóján Contents write, máshol semmi)' },
});

export function githubKeyDoc(name) {
  const a = GITHUB_APPS[name];
  return { warning: WARNING, role: a.role, alg: 'RS256', app_id: a.appId, installation_id: a.installationId, label: a.label, jwk: rsaJwkFromLabel(a.label) };
}

export const githubKeyText = (name) => JSON.stringify(githubKeyDoc(name), null, 2) + '\n';

/** A kulcsfájl betöltése: { appId, installationId, slug, privateKey, publicKey }. */
export function loadGithubApp(name) {
  const a = GITHUB_APPS[name];
  const doc = JSON.parse(readFileSync(new URL(a.file, DIR), 'utf8'));
  const privateKey = createPrivateKey({ key: doc.jwk, format: 'jwk' });
  return { name, appId: doc.app_id, installationId: doc.installation_id, slug: a.slug, privateKey, publicKey: createPublicKey(privateKey) };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  for (const n of Object.keys(GITHUB_APPS)) writeFileSync(new URL(GITHUB_APPS[n].file, DIR), githubKeyText(n));
  console.log(`${Object.keys(GITHUB_APPS).length} teszt-GitHub-App kulcs írva a conformance/keys/ alá`);
}
