// tsa-basic-auth: HTTP Basic authentication of the hosted runtime's RFC 3161 client (src/issuer/github/tsa-client.js). The deployment's
// RIFTSEAL_RUNTIME_TSA_AUTH (`user:password`, riftseal.env) is sent as `Authorization: Basic` only to an https:// TSA URL; with an http://
// URL the start stops (GithubConfigError); a 401 or 403 is E_TSA_UNAVAILABLE with its status, one anchor_unavailable alert, and the
// receipt is written without a token. The env step keeps the line, status and `anchor-sources show` say "TSA auth: set" or "unset",
// and the value is in no output, log, alert, journal or runtime file (measured by search). The credentials below are test data only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { appendFileSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { githubWorld, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup, addPrApp } from './p3/github-world.js';
import { pem } from './p3/github-mock.js';
import { fakeTsa } from './p3/fake-tsa.js';
import { issuerClient } from '../src/executor/client.js';
import { approverRequest } from '../src/approver/approval.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { BUILTINS, descriptorOf } from '../src/xlt/registry.js';
import { decode } from '../src/cbor.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { ALERTS_FILE, readJsonl } from '../src/issuer/event-journal.js';
import { loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { runtimeConfig, TSA_AUTH_VAR } from '../src/issuer/github/runtime.js';
import { GithubConfigError } from '../src/issuer/github/config.js';
import { basicAuthorization, hasUserinfo, requestToken, withoutUserinfo, E_TSA_UNAVAILABLE } from '../src/issuer/github/tsa-client.js';
import { readEnvPath } from '../src/provision/env-file.js';
import { JOURNAL_FILE } from '../src/provision/journal.js';
import { ENV_FILE } from '../src/provision/steps.js';
import { machine, provision } from './p5/provisioned.js';
import { RUNTIME_MODULE, deployment, cli, reattest, TSA_POLICY } from './p3/hosted-runtime-world.js';

// test data only: never a deployment's
const USER = 'tsa-test-user';
const PASSWORD = 'Pw-only-in-this-test.7c41e9';
const WRONG = 'Pw-wrong-in-this-test.0d2f88';
const GIT = descriptorOf(BUILTINS.find((t) => t.kind === 'git'));
const TLS = { key: pem('server.key.pem'), cert: pem('server.cert.pem') };

/** Every form of the value a leak could take: the password, the user:password pair and its base64 (the header's own text). */
const forms = (password) => [password, `${USER}:${password}`, Buffer.from(`${USER}:${password}`).toString('base64')];

/** The files under `dir`, recursively (the runtime directory, the store, the receipts, the journal). */
function filesUnder(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? filesUnder(p) : [p];
  });
}

/** The places that carry a form of the value: the given texts and every file under `dir` but the allowed ones (riftseal.env). */
function leaks(password, texts, dir, { allowed = [] } = {}) {
  const hits = [];
  for (const [name, t] of Object.entries(texts)) for (const f of forms(password)) if (t.includes(f)) hits.push(`${name}: ${f === password ? 'the password' : f.includes(':') ? 'user:password' : 'base64'}`);
  for (const p of filesUnder(dir)) {
    if (allowed.includes(p)) continue;
    const t = readFileSync(p).toString('latin1');
    for (const f of forms(password)) if (t.includes(f)) hits.push(p);
  }
  return hits;
}

const agent = (d) => issuerClient({ port: Number(d.env.RIFTSEAL_ISSUER_LISTEN.split(':')[1]), tls: { key: pem('client-in-scope.key.pem'), cert: pem('client-in-scope.cert.pem'), ca: pem('ca.cert.pem') } });

/** One approved Permit from the runtime's issuer, its PR and merge group to COMMITTED (as github-runtime.test.js prToCommit). */
async function prToCommit(gw, d, svc, number) {
  const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer };
  const prep = preparePr(shim, { number, translators: [GIT] });
  const client = agent(d);
  const recs = []; let shown = null;
  for (const who of ['approver1', 'approver2']) {
    const r = await client.call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
    const a = approverRequest({ pkg: prep.sealed.pkg, bindingIndex: 0, material: prep.material, policy: shim.iss.policy.payload, mandate: shim.iss.mandate.payload, nonce: r.body.get('nonce') });
    shown = a.displayDigest;
    recs.push(assertionRecord(gw.K[who], a.request.get('content'), { nonce: r.body.get('nonce'), iat: gw.now() }));
  }
  prep.req.set('approvals', recs);
  prep.req.set('display_digest', shown);
  const res = await client.call('POST', '/v1/permit', prep.req);
  assert.equal(res.status, 200);
  const pr = finishPr(shim, prep, res.body.get('permit'));
  assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
  const head = mergeGroup(gw, pr);
  return JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result;
}

/** A deployment with the TSA policy, re-attested; `fn({ gw, d })`. */
async function hosted(fn) {
  const gw = await githubWorld({ policy: TSA_POLICY });
  let d = null;
  try {
    d = await deployment(gw);
    assert.equal((await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE])).code, 2);
    reattest(gw, d);
    await fn({ gw, d });
  } finally { d?.cleanup(); await gw.close(); }
}

const receiptHeader = (d) => {
  const [name] = readdirSync(d.receiptDir).filter((n) => /^[0-9]{8}-[0-9a-f]{64}$/.test(n));
  return decode(readFileSync(join(d.receiptDir, name, 'receipt.cose')))[1];
};
const anchorAlerts = (d) => readJsonl(join(d.storeDir, ALERTS_FILE)).filter((a) => a.kind === 'anchor_unavailable');

test('tsa-basic-auth hosted: with the right credentials over https the request carries Authorization Basic and the receipt is anchored (header 270, bundle exit 0); the value is in no output, alert, log or runtime file', async () => {
  await hosted(async ({ gw, d }) => {
    const tsa = await fakeTsa(gw.K, { now: gw.now, tls: TLS, requireBasic: `${USER}:${PASSWORD}` });
    try {
      Object.assign(d.env, { RIFTSEAL_RUNTIME_TSA_URL: tsa.url, [TSA_AUTH_VAR]: `${USER}:${PASSWORD}` });
      d.tsaCa = pem('ca.cert.pem');
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { assert.equal((await prToCommit(gw, d, svc, 71)).state, 'COMMITTED'); });
      assert.equal(run.code, 0, run.err);
      assert.match(tsa.url, /^https:\/\/127\.0\.0\.1:\d+\/tsa$/);
      assert.deepEqual([tsa.requests.length, tsa.requests[0].authorization, tsa.refused.length], [1, true, 0]);
      assert.ok(receiptHeader(d).get(270) instanceof Uint8Array, 'the token in the receipt header 270');
      const [name] = readdirSync(d.receiptDir).filter((n) => /^[0-9]{8}-[0-9a-f]{64}$/.test(n));
      const v = verifyBundle(loadBundleFile(join(d.receiptDir, name, 'bundle.cbor')));
      assert.deepEqual([v.exitCode, v.detail.anchor_kind, v.output.countersign], [0, 'tsa', 'valid'], JSON.stringify(v.detail.reasons));
      assert.deepEqual(anchorAlerts(d), []);
      assert.deepEqual(leaks(PASSWORD, { out: run.out, err: run.err }, d.baseDir), []);
    } finally { await tsa.close(); }
  });
});

test('tsa-basic-auth hosted: a wrong password is HTTP 401: E_TSA_UNAVAILABLE with the status in its reason, one anchor_unavailable alert, the receipt written without a token; neither password is in any output, alert or file', async () => {
  await hosted(async ({ gw, d }) => {
    const tsa = await fakeTsa(gw.K, { now: gw.now, tls: TLS, requireBasic: `${USER}:${PASSWORD}` });
    try {
      Object.assign(d.env, { RIFTSEAL_RUNTIME_TSA_URL: tsa.url, [TSA_AUTH_VAR]: `${USER}:${WRONG}` });
      d.tsaCa = pem('ca.cert.pem');
      const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => { assert.equal((await prToCommit(gw, d, svc, 72)).state, 'COMMITTED'); });
      assert.equal(run.code, 0, run.err);
      assert.deepEqual([tsa.requests.length, tsa.refused.length, tsa.refused[0].authorization], [0, 1, true]);
      assert.equal(receiptHeader(d).size, 0, 'no token');
      const alerts = anchorAlerts(d);
      assert.equal(alerts.length, 1);
      assert.equal(alerts[0].detail.code, E_TSA_UNAVAILABLE);
      assert.match(alerts[0].detail.message, /the TSA answered HTTP 401: it refused the credentials of RIFTSEAL_RUNTIME_TSA_AUTH/);
      assert.match(run.err, /receipt anchor: no RFC 3161 token \(E_TSA_UNAVAILABLE: the TSA answered HTTP 401/);
      for (const p of [PASSWORD, WRONG]) assert.deepEqual(leaks(p, { out: run.out, err: run.err }, d.baseDir), [], p === WRONG ? 'the configured value' : 'the TSA\'s');
    } finally { await tsa.close(); }
  });
});

test('tsa-basic-auth hosted: credentials beside an http:// TSA URL stop the start (exit 2, GithubConfigError, nothing listens); the message does not carry the value', async () => {
  await hosted(async ({ gw, d }) => {
    Object.assign(d.env, { RIFTSEAL_RUNTIME_TSA_URL: 'http://127.0.0.1:9/tsa', [TSA_AUTH_VAR]: `${USER}:${PASSWORD}` });
    let listened = false;
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async () => { listened = true; });
    assert.equal(run.code, 2);
    assert.equal(listened, false);
    assert.match(run.err, /^configuration: RIFTSEAL_RUNTIME_TSA_AUTH is set, but RIFTSEAL_RUNTIME_TSA_URL http:\/\/127\.0\.0\.1:9\/tsa is not https:\/\/: the TSA password is not sent in cleartext/m);
    assert.deepEqual(leaks(PASSWORD, { out: run.out, err: run.err }, d.baseDir), []);
  });
});

test('tsa-basic-auth configuration: empty or absent is no header; a value that is not user:password is refused without the value; the credentials are not an enumerable field of the configuration; the client sends them only over https', async () => {
  const gw = await githubWorld();
  const d = await deployment(gw);
  try {
    const base = { ...d.env, RIFTSEAL_RUNTIME_TSA_URL: 'https://tsa.example.test/tsr' };
    for (const v of [undefined, '']) {
      const rc = runtimeConfig({ ...base, [TSA_AUTH_VAR]: v }, d.baseDir);
      assert.deepEqual([rc.tsaAuth, rc.tsaAuthSet], [null, false]);
    }
    const rc = runtimeConfig({ ...base, [TSA_AUTH_VAR]: `${USER}:${PASSWORD}` }, d.baseDir);
    assert.deepEqual([rc.tsaAuth, rc.tsaAuthSet], [`${USER}:${PASSWORD}`, true]);
    assert.equal(Object.keys(rc).includes('tsaAuth'), false);
    assert.equal(JSON.stringify(rc).includes(PASSWORD), false);
    for (const bad of [PASSWORD, `:${PASSWORD}`, `${USER}:`, `${USER} x:${PASSWORD}`]) {
      assert.throws(() => runtimeConfig({ ...base, [TSA_AUTH_VAR]: bad }, d.baseDir), (e) => e instanceof GithubConfigError && /must be user:password .*the value is not shown$/.test(e.message) && !e.message.includes(PASSWORD));
    }
    assert.equal(basicAuthorization('a:b'), 'Basic YTpi');
    // the client itself: an http:// URL with credentials is refused before any connection (port 9: nothing is asked)
    await assert.rejects(requestToken({ url: 'http://127.0.0.1:9/tsa', auth: `${USER}:${PASSWORD}`, signatureField: new Uint8Array(64), anchorSources: [] }),
      (e) => e.code === E_TSA_UNAVAILABLE && /the TSA credentials are not sent to http:\/\/127\.0\.0\.1:9\/tsa: it is not https:\/\//.test(e.message) && !e.message.includes(PASSWORD));
  } finally { d.cleanup(); await gw.close(); }
});

test('tsa-basic-auth provision: the env step keeps a RIFTSEAL_RUNTIME_TSA_AUTH line added by hand; status and anchor-sources show say "TSA auth: set" (before the line "unset"); the value is in no output and the journal holds neither it nor its digest; beside an http:// TSA URL the env step refuses (E_ENV) without the value', async () => {
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw);
  const YES = { answers: { 'Type "yes"': 'yes' } };
  try {
    for (const args of [['keys', '--owner-key', m.ownerKey], ['apps'], ['writers']]) assert.equal((await provision(gw, m, args)).code, 0, args[0]);
    assert.equal((await provision(gw, m, ['run', '--credentials', 'credentials.json'], YES)).code, 0);
    writeFileSync(join(m.baseDir, 'tsa.pem'), loadKeys().anchorTsa.publicKey.export({ type: 'spki', format: 'pem' }));
    gw.clock.t += 60;
    const set = await provision(gw, m, ['anchor-sources', 'set-tsa', 'https://tsa.example.test/tsr', 'tsa.pem'], YES);
    assert.equal(set.code, 0, set.err);
    const envPath = join(m.runtimeDir, ENV_FILE);
    const lineOf = (out, re) => out.split('\n').filter((l) => re.test(l));
    assert.deepEqual(lineOf((await provision(gw, m, ['status'])).out, /^TSA auth: /), ['TSA auth: unset']);
    assert.deepEqual(lineOf((await provision(gw, m, ['anchor-sources', 'show'])).out, /^TSA auth: /), ['TSA auth: unset']);
    // the operator adds the line by hand; the env step written again keeps it as it is
    appendFileSync(envPath, `${TSA_AUTH_VAR}=${USER}:${PASSWORD}\n`);
    const env = await provision(gw, m, ['env']);
    assert.equal(env.code, 0, env.err);
    assert.ok(env.out.includes(`env: ${TSA_AUTH_VAR} is kept from runtime/riftseal.env (the TSA's Basic credentials; the value is not shown)\n`), env.out);
    assert.match(readFileSync(envPath, 'utf8'), new RegExp(`^${TSA_AUTH_VAR}=${USER}:${PASSWORD.replace(/\./g, '\\.')}$`, 'm'));
    assert.match(readFileSync(envPath, 'utf8'), /^RIFTSEAL_RUNTIME_TSA_URL=https:\/\/tsa\.example\.test\/tsr$/m);
    const status = await provision(gw, m, ['status']);
    const show = await provision(gw, m, ['anchor-sources', 'show']);
    assert.deepEqual([lineOf(status.out, /^TSA auth: /), lineOf(show.out, /^TSA auth: /)], [['TSA auth: set'], ['TSA auth: set']]);
    const journal = readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8');
    const digestOf = createHash('sha256').update(`${USER}:${PASSWORD}`).digest('hex');
    assert.equal(journal.includes(digestOf), false, 'no digest of the value in the journal');
    assert.equal(JSON.parse(journal).steps.env.result.inputs[TSA_AUTH_VAR], 'set');
    const texts = { env: env.out + env.err, status: status.out + status.err, show: show.out + show.err };
    assert.deepEqual(leaks(PASSWORD, texts, m.baseDir, { allowed: [envPath] }), []);
    // beside an http:// URL the env step refuses before anything is written, and says why without the value
    const text = readFileSync(envPath, 'utf8');
    writeFileSync(envPath, text.replace('https://tsa.example.test/tsr', 'http://tsa.example.test/tsr'));
    const refused = await provision(gw, m, ['env']);
    assert.equal(refused.code, 1);
    assert.match(refused.err, /^E_ENV: RIFTSEAL_RUNTIME_TSA_AUTH is set, but RIFTSEAL_RUNTIME_TSA_URL http:\/\/tsa\.example\.test\/tsr is not https:\/\//m);
    assert.deepEqual(leaks(PASSWORD, { refused: refused.out + refused.err }, m.baseDir, { allowed: [envPath] }), []);
  } finally { m.cleanup(); await gw.close(); }
});

test('fix-041 provision: a password outside the plain value grammar is written in the quoted form (RIFTSEAL_RUNTIME_TSA_AUTH=\'…\'); the env step keeps it byte for byte, the runtime reads it back as it was, /bin/sh sourcing the file gives the same value; a TSA URL with userinfo is refused by the env step without printing it', async () => {
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw);
  const YES = { answers: { 'Type "yes"': 'yes' } };
  // printable ASCII characters outside the plain grammar, in a password (a space, a double quote, $, a backtick, a backslash, …)
  const odd = `Pw only ${String.fromCharCode(0x22, 0x24, 0x60, 0x5c, 0x3b, 0x7c, 0x26, 0x3c, 0x3e, 0x28, 0x29, 0x7b, 0x7d, 0x5b, 0x5d, 0x2a, 0x3f, 0x21, 0x7e, 0x5e, 0x23, 0x3d, 0x25)} end`;
  try {
    for (const args of [['keys', '--owner-key', m.ownerKey], ['apps'], ['writers']]) assert.equal((await provision(gw, m, args)).code, 0, args[0]);
    assert.equal((await provision(gw, m, ['run', '--credentials', 'credentials.json'], YES)).code, 0);
    writeFileSync(join(m.baseDir, 'tsa.pem'), loadKeys().anchorTsa.publicKey.export({ type: 'spki', format: 'pem' }));
    gw.clock.t += 60;
    assert.equal((await provision(gw, m, ['anchor-sources', 'set-tsa', 'https://tsa.example.test/tsr', 'tsa.pem'], YES)).code, 0);
    const envPath = join(m.runtimeDir, ENV_FILE);
    const line = `${TSA_AUTH_VAR}='${USER}:${odd}'`;
    appendFileSync(envPath, `${line}\n`);
    const env = await provision(gw, m, ['env']);
    assert.equal(env.code, 0, env.err);
    assert.ok(readFileSync(envPath, 'utf8').split('\n').includes(line), 'kept in its quoted form');
    assert.equal(`${env.out}${env.err}`.includes(odd), false, 'the value is not printed');
    const rc = runtimeConfig(readEnvPath(envPath), m.baseDir);
    assert.equal(rc.tsaAuth, `${USER}:${odd}`, 'read back as written');
    const sh = spawnSync('/bin/sh', ['-c', `. "${envPath}"; printf %s "$${TSA_AUTH_VAR}"`], { encoding: 'utf8' });
    if (sh.error) assert.equal(sh.error.code, 'ENOENT'); else assert.equal(sh.stdout, `${USER}:${odd}`, 'a shell that sources the file gets the same value');
    // a URL with userinfo written by hand: the env step refuses it before anything is written, naming it without the userinfo
    const text = readFileSync(envPath, 'utf8');
    writeFileSync(envPath, text.replace('https://tsa.example.test/tsr', `https://${USER}:${PASSWORD}@tsa.example.test/tsr`));
    const refused = await provision(gw, m, ['env']);
    assert.equal(refused.code, 1);
    assert.match(refused.err, /RIFTSEAL_RUNTIME_TSA_URL of runtime\/riftseal\.env is not an http:\/\/ or https:\/\/ URL the environment file keeps: https:\/\/tsa\.example\.test\/tsr carries a user name or password/);
    assert.equal(`${refused.out}${refused.err}`.includes(PASSWORD) || `${refused.out}${refused.err}`.includes(odd), false);
    // the runtime refuses the same URL by name, without the userinfo
    assert.throws(() => runtimeConfig({ ...readEnvPath(envPath) }, m.baseDir), (e) => e instanceof GithubConfigError
      && e.message === 'RIFTSEAL_RUNTIME_TSA_URL https://tsa.example.test/tsr carries a user name or password: the TSA credentials belong in RIFTSEAL_RUNTIME_TSA_AUTH, sent only to an https:// URL');
  } finally { m.cleanup(); await gw.close(); }
});

test('fix-041 the TSA client refuses a URL with userinfo before any connection (port 9: nothing is asked), naming it without them', async () => {
  for (const url of [`https://${USER}:${PASSWORD}@127.0.0.1:9/tsa`, `https://${USER}@127.0.0.1:9/tsa`]) {
    await assert.rejects(requestToken({ url, signatureField: new Uint8Array(64), anchorSources: [] }),
      (e) => e.code === E_TSA_UNAVAILABLE && e.message === 'E_TSA_UNAVAILABLE: the TSA URL https://127.0.0.1:9/tsa carries a user name or password: the TSA credentials belong in RIFTSEAL_RUNTIME_TSA_AUTH; nothing was sent' && !e.message.includes(USER));
  }
  assert.deepEqual([hasUserinfo('https://h/p@x'), hasUserinfo('https://u@h/p'), withoutUserinfo('https://u:p@q@h:1/a?b@c')], [false, true, 'https://h:1/a?b@c']);
});
