// Covers: MIP-CONF-768 (the owner signing key in the runtime directory, MIP-DIV-21); `riftseal provision` (src/provision/,
// bin/riftseal-provision.js, bin/riftseal-agent.js) for the hosted solo profile, against the P3 mock GitHub, with its own generated
// keys (none of the conformance key material is used for the owner, the issuer, the executor, the TLS endpoint or the CA): the
// provisioned runtime starts the first time (the store is provisioned and re-attested by the provisioning, no E_REATTESTATION_REQUIRED),
// the preflight passes, and an agent enrolled with a pairing code requests a Permit over mTLS that is consumed PR → merge group →
// COMMITTED with the receipt; a wrong pairing code is rejected; the journal adopts a done step and finishes a started one; the
// environment file is never partial.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runAgentCli } from '../src/provision/agent-cli.js';
import { JOURNAL_FILE } from '../src/provision/journal.js';
import { decode } from '../src/cbor.js';
import { ENV_FILE } from '../src/provision/steps.js';
import { RUNTIME_FILES, RUNTIME_KEYS } from '../src/issuer/github/runtime.js';
import { issuerClient } from '../src/executor/client.js';
import { approverRequest } from '../src/approver/approval.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { thumbprint, coseKeyFromKeyObject } from '../src/thumbprint.js';
import { BUILTINS, descriptorOf } from '../src/xlt/registry.js';
import { githubWorld, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup } from './p3/github-world.js';
import { machine, provision, enroll, envFile, runner } from './p5/provisioned.js';
import { pem } from './p3/github-mock.js';

const RUNTIME_MODULE = new URL('../src/issuer/github/runtime.js', import.meta.url).pathname;
const UID = process.getuid();
const GIT = descriptorOf(BUILTINS.find((t) => t.kind === 'git'));

test('live-5 provision apps: the installation permissions are measured as the preflight does; a check App without Merge queues read is refused with the slug and the owner\'s fix', async () => {
  const gw = await githubWorld({ permissions: { check: { merge_queues: undefined } } });
  const m = await machine(gw);
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    const r = await provision(gw, m, ['apps']);
    assert.equal(r.code, 1);
    assert.match(r.err, /^E_APPS: App installation permissions: check missing merge_queues: read \(has none\); fix: in the settings of the App riftseal-check \(https:\/\/github\.com\/organizations\/o\/settings\/apps\/riftseal-check\/permissions\) set Repository permissions, Merge queues: Read-only, then accept the new permissions on the installation \(https:\/\/github\.com\/organizations\/o\/settings\/installations\/920001\)/);
  } finally { m.cleanup(); await gw.close(); }
});

test('live-6 provision apps: a check App not subscribed to merge_group is refused with the slug and the Subscribe to events path', async () => {
  const gw = await githubWorld({ events: { check: ['merge_queue_entry', 'pull_request', 'push'] } });
  const m = await machine(gw);
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    const r = await provision(gw, m, ['apps']);
    assert.equal(r.code, 1);
    assert.match(r.err, /^E_APPS: App installation permissions: check missing events merge_group; fix: in the settings of the App riftseal-check \(https:\/\/github\.com\/organizations\/o\/settings\/apps\/riftseal-check\/permissions\) under Subscribe to events select Merge group, then save the changes/);
  } finally { m.cleanup(); await gw.close(); }
});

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

test('provision: own keys, a first serve without E_REATTESTATION_REQUIRED, seven preflight PASS, and the enrolled agent\'s Permit consumed PR → merge group → COMMITTED with the receipt; a wrong pairing code is rejected', async () => {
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
    // the preflight: seven PASS (the approver line with the trust measured through the seam)
    const pf = await runner(gw, m, ['preflight'], env);
    assert.equal(pf.code, 0, pf.out);
    assert.equal(pf.out.trim().split('\n').filter((l) => l.startsWith('PASS ')).length, 7);
    // the first serve runs: the store is provisioned and re-attested already
    const issuerPub = createPublicKey(issuerPriv);
    const executorKid = thumbprint(coseKeyFromKeyObject(createPublicKey(executorPriv)));
    const [host, port] = env.RIFTSEAL_ISSUER_LISTEN.split(':');
    const agent = issuerClient({ host, port: Number(port), tls: { key: readFileSync(join(m.agentHome, 'agent.key.pem')), cert: readFileSync(join(m.agentHome, 'agent.cert.pem')), ca: readFileSync(join(m.agentHome, 'issuer-ca.pem')) } });
    let merged = null;
    const serve = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env, async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss, observer: svc.hook.observer, K: { ...gw.K, issuer: { publicKey: issuerPub }, executor: { kid: executorKid, privateKey: executorPriv } } };
      const prep = preparePr(shim, { number: 51, translators: [GIT] });
      const recs = []; let shown = null;
      for (const who of ['approver1', 'approver2']) {
        const r = await agent.call('POST', '/v1/approval', new Map([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
        assert.equal(r.status, 200);
        const nonce = r.body.get('nonce');
        const a = approverRequest({ pkg: prep.sealed.pkg, bindingIndex: 0, material: prep.material, policy: shim.iss.policy.payload, mandate: shim.iss.mandate.payload, nonce });
        shown = a.displayDigest;
        recs.push(assertionRecord(m.creds[who], a.request.get('content'), { nonce, iat: gw.now(), origin: m.env.RIFTSEAL_RUNTIME_APPROVAL_ORIGIN, rpId: m.env.RIFTSEAL_RUNTIME_RP_ID }));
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
    // key_class A approvers (the credentials file default): the receipt claims the second hardware key (MIP-SOLO-8)
    const [rdir] = readdirSync(join(m.runtimeDir, 'receipts'));
    const rp = decode(decode(new Uint8Array(readFileSync(join(m.runtimeDir, 'receipts', rdir, 'receipt.cose'))))[2]);
    assert.deepEqual(rp.get('solo').get('substitutes'), ['second_hardware_key', 'sampling']);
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
    assert.match(early.err, /E_STEP_ORDER: env needs keys, apps, sign, store, approver done first/);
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
    assert.equal((await provision(gw, m, ['approver'])).code, 0); // approver-3: the approver step comes before env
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
    assert.deepEqual(Object.fromEntries(Object.entries(st.steps).map(([k, x]) => [k, x.state])), { keys: 'done', apps: 'done', writers: 'done', sign: 'done', store: 'done', approver: 'done', env: 'done' });
    // U-188: writers is not adopted, it measures again on every run (after the owner narrows an installation)
    assert.doesNotMatch(run.out, /writers: done .*adopting/);
    assert.match(run.out, /writer baseline \(the owner signs it\): 0 other App installation\(s\)/);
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
    // control: without the copy the provisioned runtime starts; U-188: an App writer found by the inventory is in the start log,
    // by slug and repository selection, with the owner's fix
    gw.mock.otherInstallations.push({ id: 7301, app_id: 730001, app_slug: 'saas-everywhere', permissions: { contents: 'write' }, repository_selection: 'all', updated_at: '2026-11-19T09:00:00Z' });
    const ok = await runner(gw, m, ['serve', '--runtime', RUNTIME_MODULE], env);
    assert.equal(ok.code, 0, ok.err);
    assert.match(ok.err, /runtime: inventory: App writers: saas-everywhere \(repository_selection all: repository_selection all\)\. Narrow each installation to "Only select repositories" without the work repository at https:\/\/github\.com\/organizations\/o\/settings\/installations, then run riftseal-provision writers again\./);
  } finally {
    m.cleanup();
    await gw.close();
  }
});
