// RS256 keys of the test GitHub Apps (TEST ONLY, P3): the hosted check App (the consumer, `aud` = "app_id:installation_id"),
// the issuer App (MIP-GIT-28, with a separate key), the inventory App (MIP-GIT-19) and (P3b) the executor publishing App. The key is
// deterministic from the label (src/fixtures/rsa-keygen.js); `node src/fixtures/github-keys.js` writes it under conformance/keys/,
// the tests read the file, and the fixtures test measures it against the generator.
import { readFileSync, writeFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { rsaJwkFromLabel } from './rsa-keygen.js';

const DIR = new URL('../../conformance/keys/', import.meta.url);
const WARNING = 'TEST ONLY: test GitHub App key (P3 mock); not for production use, the private part is public and derived from the label.';

/** The four test Apps: ids in the mock (app_id, installation_id), the key label and the role. */
export const GITHUB_APPS = Object.freeze({
  check: { file: 'github-app-check.rs256.json', label: 'github-app-check', appId: 910001, installationId: 920001, slug: 'riftseal-check', role: 'the hosted check App (the consumer, MIP-GIT-15, MIP-PROTO-24)' },
  issuer: { file: 'github-app-issuer.rs256.json', label: 'github-app-issuer', appId: 910002, installationId: 920002, slug: 'riftseal-issuer', role: 'the issuer App (MIP-GIT-28: Administration write, used for reading only, with a separate key)' },
  inventory: { file: 'github-app-inventory.rs256.json', label: 'github-app-inventory', appId: 910003, installationId: 920003, slug: 'riftseal-inventory', role: 'the inventory App (MIP-GIT-19)' },
  // P3b: the executor publishing App: Contents write only on the separate Permit chain repo (MIP-GIT-7, MIP-GIT-8)
  executor: { file: 'github-app-executor.rs256.json', label: 'github-app-executor', appId: 910004, installationId: 920004, slug: 'riftseal-executor', role: 'the executor publishing App (MIP-GIT-7/8: Contents write on the Permit chain repo, nothing elsewhere)' },
});

export function githubKeyDoc(name) {
  const a = GITHUB_APPS[name];
  return { warning: WARNING, role: a.role, alg: 'RS256', app_id: a.appId, installation_id: a.installationId, label: a.label, jwk: rsaJwkFromLabel(a.label) };
}

export const githubKeyText = (name) => JSON.stringify(githubKeyDoc(name), null, 2) + '\n';

/** Loads the key file: { appId, installationId, slug, privateKey, publicKey }. */
export function loadGithubApp(name) {
  const a = GITHUB_APPS[name];
  const doc = JSON.parse(readFileSync(new URL(a.file, DIR), 'utf8'));
  const privateKey = createPrivateKey({ key: doc.jwk, format: 'jwk' });
  return { name, appId: doc.app_id, installationId: doc.installation_id, slug: a.slug, privateKey, publicKey: createPublicKey(privateKey) };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  for (const n of Object.keys(GITHUB_APPS)) writeFileSync(new URL(GITHUB_APPS[n].file, DIR), githubKeyText(n));
  console.log(`${Object.keys(GITHUB_APPS).length} test GitHub App keys written under conformance/keys/`);
}
