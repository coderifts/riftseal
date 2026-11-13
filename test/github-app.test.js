// P3, GitHub App-út: a teszt-App kulcsai (determinisztikus RSA), az App-JWT (RS256) bájtsora, az installation token lease-e
// a tartalékkal, a mock hívásnaplója, a webhook HMAC-SHA256 aláírása, az installációs mandátum és a RIFTSEAL_GITHUB_LIVE
// konfig-alakja (a valódi api.github.com-ot a teszt nem éri el).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { request } from 'node:https';
import { createHmac } from 'node:crypto';
import { GITHUB_APPS, githubKeyText, loadGithubApp } from '../src/fixtures/github-keys.js';
import { appJwt, verifyAppJwt, JWT_BACKDATE, JWT_LIFETIME } from '../src/issuer/github/jwt.js';
import { githubConfig, GithubConfigError, LIVE_BASE_URL } from '../src/issuer/github/config.js';
import { installationMandate } from '../src/issuer/github/integration.js';
import { signatureOf, verifySignature } from '../src/executor/github-hook/webhook.js';
import { githubWorld, openPr, deliverPr, SCOPE, HOOK_SPIFFE, WEBHOOK_SECRET, hostedScope } from './p3/github-world.js';
import { SPIFFE } from './p2a/world.js';
import { pem } from './p3/github-mock.js';

async function withGw(o, fn) {
  const gw = await githubWorld(o);
  try { await fn(gw); } finally { await gw.close(); }
}

test('P3 teszt-App kulcsok: a conformance/keys/github-app-*.rs256.json a címkéből determinisztikus generátor kimenete (RSA-2048, e = 65537)', () => {
  for (const [name, a] of Object.entries(GITHUB_APPS)) {
    assert.equal(readFileSync(new URL(`../conformance/keys/${a.file}`, import.meta.url), 'utf8'), githubKeyText(name), a.file);
    const k = loadGithubApp(name);
    assert.equal(k.privateKey.asymmetricKeyDetails.modulusLength, 2048);
    assert.equal(k.privateKey.asymmetricKeyDetails.publicExponent, 65537n);
  }
});

test('MIP-CONF-820: App-JWT: RS256, fejléc {alg, typ}, törzs {iat: most − 60, exp: most + 540, iss: app_id}; azonos bemenetre bájtra azonos; a mock más kulccsal vagy lejárt JWT-re 401', async () => {
  const k = loadGithubApp('check');
  const now = 1794355200;
  const a = appJwt({ appId: k.appId, privateKey: k.privateKey, now });
  assert.equal(a.jwt, appJwt({ appId: k.appId, privateKey: k.privateKey, now }).jwt);
  const [h, c] = a.jwt.split('.').slice(0, 2).map((x) => Buffer.from(x, 'base64url').toString('utf8'));
  assert.equal(h, '{"alg":"RS256","typ":"JWT"}');
  assert.equal(c, `{"iat":${now - JWT_BACKDATE},"exp":${now + JWT_LIFETIME},"iss":"${k.appId}"}`);
  assert.equal(verifyAppJwt(a.jwt, { publicKey: k.publicKey, appId: k.appId, now }).ok, true);
  assert.equal(verifyAppJwt(a.jwt, { publicKey: loadGithubApp('issuer').publicKey, appId: k.appId, now }).reason, 'rossz aláírás');
  assert.equal(verifyAppJwt(a.jwt, { publicKey: k.publicKey, appId: k.appId, now: now + JWT_LIFETIME + 1 }).ok, false);
  await withGw({}, async (gw) => {
    const forged = appJwt({ appId: gw.apps.check.appId, privateKey: gw.apps.issuer.privateKey, now: gw.now() }).jwt;
    const r = await gw.gh.check.rest.call('POST', `/app/installations/${gw.apps.check.installationId}/access_tokens`, { auth: `Bearer ${forged}` });
    assert.equal(r.status, 401);
    const stale = appJwt({ appId: gw.apps.check.appId, privateKey: gw.apps.check.privateKey, now: gw.now() - 3600 }).jwt;
    assert.equal((await gw.gh.check.rest.call('POST', `/app/installations/${gw.apps.check.installationId}/access_tokens`, { auth: `Bearer ${stale}` })).status, 401);
    assert.equal(gw.mock.calls('POST', /access_tokens$/).filter((e) => e.status === 401).length, 2);
  });
});

test('MIP-CONF-820: installation token lease: a lejárat előtti 300 s tartalékon kívül újrahasznált, azon belül új token; a mock naplója a tokenkéréseket és a token-hívásokat méri', async () => {
  await withGw({}, async (gw) => {
    const app = gw.gh.check;
    const before = gw.mock.calls('POST', new RegExp(`/app/installations/${app.installationId}/access_tokens$`)).length;
    const t1 = await app.token();
    assert.equal((await app.token()).token, t1.token);
    gw.clock.t += 3600 - 300 - 1;
    assert.equal((await app.token()).token, t1.token); // még a tartalékon kívül
    gw.clock.t += 1;
    const t2 = await app.token();
    assert.notEqual(t2.token, t1.token); // a tartalékon belül: új token, a régit nem küldi
    const posts = gw.mock.calls('POST', new RegExp(`/app/installations/${app.installationId}/access_tokens$`)).length - before;
    assert.equal(posts, 2);
    const r = await app.call('GET', `/repos/${SCOPE.owner}/${SCOPE.repo}`);
    assert.equal(r.body.id, SCOPE.repositoryId);
    const last = gw.mock.log.at(-1);
    assert.deepEqual([last.method, last.path, last.status, last.auth, last.installationId], ['GET', '/repos/o/r', 200, 'token', app.installationId]);
  });
});

test('MIP-CONF-819: webhook: X-Hub-Signature-256 = „sha256=” ‖ hex(HMAC-SHA256(titok, törzs)); rossz titokkal vagy aláírás nélkül HTTP 401, a check nem fut', async () => {
  const body = Buffer.from('{"zen":"Keep it logically awesome."}');
  assert.equal(signatureOf('s', body), `sha256=${createHmac('sha256', 's').update(body).digest('hex')}`);
  assert.equal(verifySignature('s', body, signatureOf('s', body)), true);
  assert.equal(verifySignature('s', body, signatureOf('t', body)), false);
  assert.equal(verifySignature('s', body, 'sha1=00'), false);
  await withGw({}, async (gw) => {
    const pr = openPr(gw);
    const bad = await gw.mock.deliver('pull_request', { action: 'opened', number: 1, pull_request: { number: 1, head: { sha: pr.prHead }, base: { sha: pr.parent } } }, { signWith: 'nem-a-titok' });
    assert.equal(bad.status, 401);
    assert.equal(gw.results.length, 0);
    const u = new URL(gw.mock.webhook.url);
    const unsigned = await new Promise((resolve) => {
      const req = request({ host: u.hostname, port: u.port, path: u.pathname, method: 'POST', ca: pem('ca.cert.pem'), servername: 'localhost', headers: { 'x-github-event': 'ping' } }, (r) => { r.resume(); r.on('end', () => resolve(r.statusCode)); });
      req.end('{}');
    });
    assert.equal(unsigned, 401);
    assert.equal((await deliverPr(gw, pr)).status, 200);
    assert.equal(gw.results.length, 1);
    assert.equal(WEBHOOK_SECRET.length > 0, true);
  });
});

test('MIP-CONF-818: installációs mandátum: a tulajdonos a repó adminja (nem-admin elutasítva), a scope.workloads a végrehajtó és a hosztolt check SPIFFE ID-ja; a Permit aud-ja „app_id:installation_id”, a target_scope {repository_id, installation_id, ref}', async () => {
  await withGw({}, async (gw) => {
    gw.mock.repo.collaborators.push({ login: 'dev', role_name: 'write', permissions: { push: true, pull: true } });
    await assert.rejects(installationMandate(gw.gh.issuer, { scope: SCOPE, adminLogin: 'dev', workloads: [SPIFFE, HOOK_SPIFFE], base: gw.iss.mandate.payload }), (e) => e.code === 'E_NOT_ADMIN');
    const s = gw.iss.mandate.payload.get('scope');
    assert.deepEqual(s.get('workloads'), [SPIFFE, HOOK_SPIFFE]);
    await assert.rejects(installationMandate(gw.gh.issuer, { scope: SCOPE, adminLogin: 'owner-admin', workloads: [], base: gw.iss.mandate.payload }), (e) => e.code === 'E_WORKLOADS');
    assert.equal(s.get('repo'), 'o/r');
    const pr = openPr(gw);
    assert.equal(pr.permit.payload.get(3), `${gw.apps.check.appId}:${gw.apps.check.installationId}`);
    assert.deepEqual([...pr.permit.payload.get('target_scope').keys()].sort(), [...hostedScope(gw.apps.check).keys()].sort());
    assert.equal(pr.permit.payload.get('target_scope').get('installation_id'), gw.apps.check.installationId);
    assert.equal(pr.permit.payload.get('mip_version'), 'riftseal-mip/1.0');
    assert.ok(openPr(gw, { workloadId: 'spiffe://riftseal.test/workload/wl-other' }).rejection); // a hatókörön kívüli workload
  });
});

test('P3 RIFTSEAL_GITHUB_LIVE konfig-alak: a kapcsoló nélkül csak a mock; a kapcsolóval api.github.com, App ID és installation ID a környezetből, a kulcs útja a .coderifts/keys alatt (a kulcsot a konfig nem olvassa)', () => {
  assert.throws(() => githubConfig({}), GithubConfigError);
  assert.deepEqual(githubConfig({}, { baseUrl: 'https://127.0.0.1:1/', ca: 'x' }), { live: false, baseUrl: 'https://127.0.0.1:1/', ca: 'x', apps: null });
  const env = { RIFTSEAL_GITHUB_LIVE: '1' };
  for (const p of ['CHECK', 'ISSUER', 'INVENTORY']) Object.assign(env, { [`RIFTSEAL_GITHUB_${p}_APP_ID`]: '123', [`RIFTSEAL_GITHUB_${p}_INSTALLATION_ID`]: '456' });
  const c = githubConfig(env);
  assert.equal(c.baseUrl, LIVE_BASE_URL);
  assert.deepEqual(c.apps.check, { appId: 123, installationId: 456, keyPath: '.coderifts/keys/github-app-check.pem' });
  assert.throws(() => githubConfig({ ...env, RIFTSEAL_GITHUB_ISSUER_APP_ID: '0x1' }), GithubConfigError);
});
