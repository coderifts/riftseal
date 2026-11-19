// Covers: MIP-CONF-768 (the owner signing key in the runtime directory, MIP-DIV-21); `riftseal provision` (src/provision/,
// bin/riftseal-provision.js, bin/riftseal-agent.js) for the hosted solo profile, against the P3 mock GitHub, with its own generated
// keys (none of the conformance key material is used for the owner, the issuer, the executor, the TLS endpoint or the CA): the
// provisioned runtime starts the first time (the store is provisioned and re-attested by the provisioning, no E_REATTESTATION_REQUIRED),
// the preflight passes, and an agent enrolled with a pairing code requests a Permit over mTLS that is consumed PR → merge group →
// COMMITTED with the receipt; a wrong pairing code is rejected; the journal adopts a done step and finishes a started one; the
// environment file is never partial.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { runProvisionCli } from '../src/provision/cli.js';
import { runAgentCli } from '../src/provision/agent-cli.js';
import { JOURNAL_FILE } from '../src/provision/journal.js';
import { ENV_FILE } from '../src/provision/steps.js';
import { runCli } from '../src/issuer/github/cli.js';
import { APP_NAMES } from '../src/issuer/github/config.js';
import { RUNTIME_FILES, RUNTIME_KEYS } from '../src/issuer/github/runtime.js';
import { issuerClient } from '../src/executor/client.js';
import { approverRequest } from '../src/approver/approval.js';
import { assertionRecord, RP_ID, ORIGIN } from '../src/fixtures/build.js';
import { signP256, scalarFromJwk } from '../src/fixtures/ecdsa-p256.js';
import { thumbprint, coseKeyFromKeyObject } from '../src/thumbprint.js';
import { BUILTINS, descriptorOf } from '../src/xlt/registry.js';
import { githubWorld, SCOPE, WEBHOOK_SECRET, HOOK_SPIFFE, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup } from './p3/github-world.js';
import { SPIFFE } from './p2a/world.js';
import { pem } from './p3/github-mock.js';

const RUNTIME_MODULE = new URL('../src/issuer/github/runtime.js', import.meta.url).pathname;
const UID = process.getuid();
const GIT = descriptorOf(BUILTINS.find((t) => t.kind === 'git'));
const freePort = () => new Promise((resolve) => { const s = createServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }); });

/** A software WebAuthn credential in the form of the conformance test authenticator (P-256, RFC 6979 signatures). */
function credential(role) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const d = scalarFromJwk(privateKey.export({ format: 'jwk' }));
  const id = randomBytes(16).toString('hex');
  return {
    role, signRaw: (m) => signP256(d, m), webauthn: { credential_id_hex: id },
    entry: { role, credential_id_hex: id, aaguid_hex: randomBytes(16).toString('hex'), public_key_pem: createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }) },
  };
}

/**
 * The machine before provisioning: the existing P4a files (the four App keys, the webhook TLS pair and secret: "adopt existing"),
 * an agent working directory, a place for the owner key outside the base, the approvers' credentials file, the P4a environment.
 */
async function machine(gw) {
  const baseDir = mkdtempSync(join(tmpdir(), 'rs-provision-'));
  const ownerDir = mkdtempSync(join(tmpdir(), 'rs-owner-'));
  const agentWork = mkdtempSync(join(tmpdir(), 'rs-agentwork-'));
  const agentHome = mkdtempSync(join(tmpdir(), 'rs-agenthome-'));
  const keys = join(baseDir, '.coderifts', 'keys');
  mkdirSync(keys, { recursive: true, mode: 0o700 }); mkdirSync(join(baseDir, 'secrets'));
  const put = (path, data, mode) => { writeFileSync(path, data); chmodSync(path, mode); };
  for (const n of APP_NAMES) put(join(keys, `github-app-${n}.pem`), gw.apps[n].privateKey.export({ type: 'pkcs8', format: 'pem' }), 0o600);
  put(join(keys, 'github-webhook.key.pem'), pem('server.key.pem'), 0o600);
  put(join(keys, 'github-webhook.cert.pem'), pem('server.cert.pem'), 0o644);
  put(join(baseDir, 'secrets/webhook-secret'), `${WEBHOOK_SECRET}\n`, 0o600);
  const creds = { approver1: credential('approver'), approver2: credential('approver'), owner: credential('owner') };
  writeFileSync(join(baseDir, 'credentials.json'), JSON.stringify(Object.values(creds).map((c) => c.entry)));
  const env = {
    RIFTSEAL_GITHUB_ORG: SCOPE.org, RIFTSEAL_GITHUB_REPOSITORY: `${SCOPE.owner}/${SCOPE.repo}`, RIFTSEAL_GITHUB_REPOSITORY_ID: String(SCOPE.repositoryId),
    RIFTSEAL_GITHUB_REF: SCOPE.ref, RIFTSEAL_GITHUB_CHAIN_REPOSITORY: `${SCOPE.chain.owner}/${SCOPE.chain.repo}`, RIFTSEAL_GITHUB_CHAIN_REPOSITORY_ID: String(SCOPE.chain.repositoryId),
    RIFTSEAL_GITHUB_OWNER_LOGIN: 'owner-admin', RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE: 'secrets/webhook-secret', RIFTSEAL_GITHUB_WEBHOOK_LISTEN: `127.0.0.1:${await freePort()}`,
    RIFTSEAL_GITHUB_AGENT_WORKDIRS: agentWork, RIFTSEAL_RUNTIME_WORKLOAD_ID: HOOK_SPIFFE, RIFTSEAL_ISSUER_LISTEN: `127.0.0.1:${await freePort()}`,
    RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: ORIGIN, RIFTSEAL_RUNTIME_RP_ID: RP_ID,
  };
  for (const n of APP_NAMES) Object.assign(env, { [`RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`]: String(gw.apps[n].appId), [`RIFTSEAL_GITHUB_${n.toUpperCase()}_INSTALLATION_ID`]: String(gw.apps[n].installationId) });
  const m = {
    baseDir, ownerKey: join(ownerDir, 'owner-signing.pem'), agentHome, env, creds, runtimeDir: join(baseDir, 'runtime'),
    cleanup: () => { for (const d of [baseDir, ownerDir, agentWork, agentHome]) rmSync(d, { recursive: true, force: true }); },
  };
  return m;
}

class Interrupted extends Error {}

/** One run of the provisioning command code; the answers are given by question, an unexpected question fails the test. */
async function provision(gw, m, args, { answers = {}, faults = null } = {}) {
  let out = ''; let err = ''; const asked = [];
  const ask = async (q) => {
    asked.push(q);
    const hit = Object.entries(answers).find(([re]) => new RegExp(re).test(q));
    if (!hit) throw new Error(`unexpected question: ${q}`);
    return hit[1];
  };
  // an interrupted run: the injected fault throws out of the step at the named point, as a killed process would stop there
  const injected = faults ? { at: (point) => { if (point === faults.crashAt) throw new Interrupted(point); } } : null;
  let code;
  try {
    code = await runProvisionCli(args, { baseDir: m.baseDir, env: m.env, now: gw.now, uid: UID, out: (t) => { out += t; }, err: (t) => { err += t; }, ask, transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca }, faults: injected });
  } catch (e) {
    if (!(e instanceof Interrupted)) throw e;
    code = 'interrupted';
  }
  return { code, out, err, asked };
}

async function enroll(m, spiffe = SPIFFE) {
  let out = ''; let err = '';
  const code = await runAgentCli(['enroll', '--dir', m.agentHome, '--spiffe', spiffe], { baseDir: m.baseDir, out: (t) => { out += t; }, err: (t) => { err += t; } });
  assert.equal(code, 0, err);
  return { pairing: /pairing code: ([0-9]{6})/.exec(out)[1], request: join(m.agentHome, 'enroll-request.json') };
}

/** The environment file as the operator sources it. */
const envFile = (m) => Object.fromEntries(readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8').split('\n').filter((l) => l && !l.startsWith('#')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));

async function runner(gw, m, args, env, session = async () => {}) {
  let out = ''; let err = '';
  let release; const stop = new Promise((r) => { release = r; });
  let sessionError = null;
  const code = await runCli(args, {
    env, baseDir: m.baseDir, now: gw.now, uid: UID, out: (t) => { out += t; }, err: (t) => { err += t; }, stop,
    transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca },
    onListening: (svc) => {
      gw.mock.webhook = { url: `https://127.0.0.1:${svc.address.port}/webhook`, secret: WEBHOOK_SECRET, ca: pem('ca.cert.pem') };
      session(svc).catch((e) => { sessionError = e; }).finally(() => release());
    },
  });
  if (sessionError) throw sessionError;
  return { code, out, err };
}

/** keys → apps → agent approve → run (adopts keys and apps; sign, store, env). */
async function provisionAll(gw, m) {
  assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
  assert.equal((await provision(gw, m, ['apps'])).code, 0);
  const e = await enroll(m);
  const ok = await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome]);
  assert.equal(ok.code, 0, ok.err);
  const run = await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
  assert.equal(run.code, 0, run.err);
  return run;
}

test('provision: own keys, a first serve without E_REATTESTATION_REQUIRED, six preflight PASS, and the enrolled agent\'s Permit consumed PR → merge group → COMMITTED with the receipt; a wrong pairing code is rejected', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    const keys = await provision(gw, m, ['keys', '--owner-key', m.ownerKey]);
    assert.equal(keys.code, 0, keys.err);
    const seed = /written nowhere[^\n]*\n {2}([0-9a-f]{64})\n/.exec(keys.out)[1];
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    // the agent enrolls; a wrong code is rejected, the right one issues the certificate
    const e = await enroll(m);
    const wrong = String((Number(e.pairing) + 1) % 1_000_000).padStart(6, '0');
    const bad = await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', wrong, '--out', m.agentHome]);
    assert.equal(bad.code, 1);
    assert.match(bad.err, /^E_PAIRING_CODE: the pairing code does not match this request/);
    assert.equal(existsSync(join(m.agentHome, 'agent.cert.pem')), false);
    // a request swapped for another agent's (with that agent's own code) does not match the code shown for the first
    const other = mkdtempSync(join(tmpdir(), 'rs-other-'));
    try {
      let o2 = '';
      await runAgentCli(['enroll', '--dir', other, '--spiffe', 'spiffe://riftseal.test/workload/wl-other'], { baseDir: m.baseDir, out: (t) => { o2 += t; }, err: () => {} });
      const swapped = await provision(gw, m, ['agent', 'approve', '--request', join(other, 'enroll-request.json'), '--code', e.pairing, '--out', m.agentHome]);
      assert.equal(swapped.code, 1);
      assert.match(swapped.err, /E_PAIRING_CODE/);
      assert.ok(/pairing code: [0-9]{6}/.test(o2));
    } finally { rmSync(other, { recursive: true, force: true }); }
    const ok = await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome]);
    assert.equal(ok.code, 0, ok.err);
    // sign shows the objects in full and signs only after "yes"; a "no" signs nothing
    const no = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'no' } });
    assert.equal(no.code, 1);
    assert.match(no.err, /E_NOT_CONFIRMED/);
    assert.equal(existsSync(join(m.runtimeDir, RUNTIME_FILES.policy)), false);
    const run = await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    assert.match(run.out, /keys: done .*adopting/);
    assert.match(run.out, /POLICY\n[\s\S]*translator_digests:[\s\S]*\(translator git\/1\)[\s\S]*MANDATE\n[\s\S]*workloads:\n {6}\[0\]: "spiffe:\/\/riftseal\.test\/github-hook\/[\s\S]*MANDATE HISTORY/);
    assert.doesNotMatch(run.out, /[0-9a-f]{129,}/, 'the objects are shown as text, not as CBOR hex');
    assert.match(run.out, /all steps done/);
    // the owner key is the provisioning's own, outside the runtime directory; the runtime keys are not the conformance keys
    const ownerPub = createPublicKey(createPrivateKey(readFileSync(m.ownerKey)));
    assert.deepEqual(ownerPub.export({ format: 'jwk' }), createPublicKey(readFileSync(join(m.runtimeDir, RUNTIME_FILES.ownerKey))).export({ format: 'jwk' }));
    assert.notDeepEqual(ownerPub.export({ format: 'jwk' }), gw.K.owner.publicKey.export({ format: 'jwk' }));
    const issuerPriv = createPrivateKey(readFileSync(join(m.baseDir, RUNTIME_KEYS.issuer)));
    const executorPriv = createPrivateKey(readFileSync(join(m.baseDir, RUNTIME_KEYS.executor)));
    assert.notDeepEqual(createPublicKey(issuerPriv).export({ format: 'jwk' }), gw.K.issuer.publicKey.export({ format: 'jwk' }));
    // the recovery private key was printed once: it is in no file of the base directory (journal and environment file included),
    // and the rerun did not print it again
    const files = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((x) => (x.isDirectory() ? files(join(dir, x.name)) : [join(dir, x.name)]));
    for (const f of files(m.baseDir)) assert.equal(readFileSync(f).toString('latin1').includes(seed), false, f);
    assert.equal(run.out.includes(seed), false);
    const env = { ...envFile(m) };
    assert.equal(env.RIFTSEAL_RUNTIME_DIR, 'runtime');
    // the preflight: six PASS
    const pf = await runner(gw, m, ['preflight'], env);
    assert.equal(pf.code, 0, pf.out);
    assert.equal(pf.out.trim().split('\n').filter((l) => l.startsWith('PASS ')).length, 6);
    // the first serve runs: the store is provisioned and re-attested already
    const issuerPub = createPublicKey(issuerPriv);
    const executorKid = thumbprint(coseKeyFromKeyObject(createPublicKey(executorPriv)));
    const [host, port] = env.RIFTSEAL_ISSUER_LISTEN.split(':');
    const agent = issuerClient({ host, port: Number(port), tls: { key: readFileSync(join(m.agentHome, 'agent.key.pem')), cert: readFileSync(join(m.agentHome, 'agent.cert.pem')), ca: readFileSync(join(m.agentHome, 'issuer-ca.pem')) } });
    let merged = null;
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env, async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, K: { ...gw.K, issuer: { publicKey: issuerPub }, executor: { kid: executorKid, privateKey: executorPriv } } };
      const prep = preparePr(shim, { number: 51, translators: [GIT] });
      const recs = []; let shown = null;
      for (const who of ['approver1', 'approver2']) {
        const r = await agent.call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
        assert.equal(r.status, 200);
        const nonce = r.body.get('nonce');
        const a = approverRequest({ pkg: prep.sealed.pkg, bindingIndex: 0, material: prep.material, policy: shim.iss.policy.payload, mandate: shim.iss.mandate.payload, nonce });
        shown = a.displayDigest;
        recs.push(assertionRecord(m.creds[who], a.request.get('content'), { nonce, iat: gw.now() }));
      }
      prep.req.set('approvals', recs);
      prep.req.set('display_digest', shown);
      const res = await agent.call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200, `Permit: ${res.body?.get?.('code')} ${res.body?.get?.('hint')}`);
      const pr = finishPr(shim, prep, res.body.get('permit'));
      const read = JSON.parse((await deliverPr(shim, pr)).body);
      assert.equal(read.result.ok, true, 'the reading check');
      const head = mergeGroup(gw, pr);
      merged = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body).result;
    });
    assert.equal(serve.code, 0, serve.err);
    assert.doesNotMatch(serve.err, /E_REATTESTATION_REQUIRED/);
    assert.match(serve.err, /store hosted-store-1: loaded/);
    assert.equal(merged.state, 'COMMITTED');
    assert.equal(readdirSync(join(m.runtimeDir, 'receipts')).length, 1);
  } finally {
    m.cleanup();
    await gw.close();
  }
});

test('provision journal: a done step is adopted, an interrupted step is run again and finished; the environment file is never partial and needs every earlier step', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    // keys interrupted after the owner key: the journal says started; the rerun runs the step again and finishes it
    const k1 = await provision(gw, m, ['keys', '--owner-key', m.ownerKey], { faults: { crashAt: 'keys:after-owner' } });
    assert.equal(k1.code, 'interrupted');
    assert.equal(JSON.parse(readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8')).steps.keys.state, 'started');
    assert.equal(existsSync(join(m.baseDir, RUNTIME_KEYS.issuer)), false);
    // env before the earlier steps: refused, nothing written
    const early = await provision(gw, m, ['env']);
    assert.equal(early.code, 1);
    assert.match(early.err, /E_STEP_ORDER: env needs keys, apps, sign, store done first/);
    assert.equal(existsSync(join(m.runtimeDir, ENV_FILE)), false);
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    const ownerBytes = readFileSync(m.ownerKey);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    // sign interrupted after the policy: the rerun (run) adopts keys and apps unchanged and finishes sign
    const s1 = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' }, faults: { crashAt: 'sign:after-policy' } });
    assert.equal(s1.code, 'interrupted');
    assert.equal(existsSync(join(m.runtimeDir, RUNTIME_FILES.policy)), true);
    assert.equal(existsSync(join(m.runtimeDir, RUNTIME_FILES.mandate)), false);
    // env interrupted before the rename (after sign and store are done): the environment file does not exist, no temporary file is left
    const s2 = await provision(gw, m, ['sign'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(s2.code, 0, s2.err);
    assert.equal((await provision(gw, m, ['store'])).code, 0);
    const e1 = await provision(gw, m, ['env'], { faults: { crashAt: 'env:before-rename' } });
    assert.equal(e1.code, 'interrupted');
    assert.equal(existsSync(join(m.runtimeDir, ENV_FILE)), false);
    assert.deepEqual(readdirSync(m.runtimeDir).filter((n) => n.includes('.tmp-')), []);
    const run = await provision(gw, m, ['run']);
    assert.equal(run.code, 0, run.err);
    for (const s of ['keys', 'apps', 'sign', 'store']) assert.match(run.out, new RegExp(`${s}: done .*adopting the existing result`));
    assert.deepEqual(readFileSync(m.ownerKey), ownerBytes, 'the done keys step is not repeated');
    assert.equal(existsSync(join(m.runtimeDir, RUNTIME_FILES.mandate)), true);
    assert.equal(envFile(m).RIFTSEAL_RUNTIME_PROFILE, 'solo');
    const st = JSON.parse(readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8'));
    assert.deepEqual(Object.values(st.steps).map((x) => x.state), ['done', 'done', 'done', 'done', 'done']);
    // a new agent after the mandate is signed needs a new mandate version: refused
    const late = await enroll({ ...m, agentHome: mkdtempSync(join(tmpdir(), 'rs-late-')) }, 'spiffe://riftseal.test/workload/wl-late');
    const r = await provision(gw, m, ['agent', 'approve', '--request', late.request, '--code', late.pairing, '--out', m.agentHome]);
    assert.equal(r.code, 1);
    assert.match(r.err, /E_MANDATE_SIGNED/);
  } finally {
    m.cleanup();
    await gw.close();
  }
});

test('MIP-CONF-768: the owner signing key in the runtime directory: the provisioning does not put it there, and a copy placed there stops the serve with a configuration error', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    const inRuntime = await provision(gw, m, ['keys', '--owner-key', join(m.runtimeDir, 'owner.pem')]);
    assert.equal(inRuntime.code, 1);
    assert.match(inRuntime.err, /E_OPERATOR_INPUT: owner_key_path: the owner signing key is not kept in the runtime directory/);
    // the journal keeps only answers that passed; a fresh machine for the full provisioning
    rmSync(m.runtimeDir, { recursive: true, force: true });
    await provisionAll(gw, m);
    const env = envFile(m);
    copyFileSync(m.ownerKey, join(m.runtimeDir, 'owner.pem'));
    const r = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env);
    assert.equal(r.code, 2, r.err);
    assert.match(r.err, /^configuration: owner signing key \(MIP-DIV-21\): .*runtime\/owner\.pem holds a private key: the runtime directory holds no private key/);
    rmSync(join(m.runtimeDir, 'owner.pem'));
    // control: without the copy the provisioned runtime starts
    const ok = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env);
    assert.equal(ok.code, 0, ok.err);
  } finally {
    m.cleanup();
    await gw.close();
  }
});
