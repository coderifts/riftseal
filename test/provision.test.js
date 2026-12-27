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
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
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
import { descriptorOf, newestBuiltin } from '../src/xlt/registry.js';
import { githubWorld, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup, addPrApp } from './p3/github-world.js';
import { machine, provision, enroll, envFile, runner, freePort } from './p5/provisioned.js';
import { runProvisionCli } from '../src/provision/cli.js';
import { RECOVERY_PIN } from '../src/issuer/github/owner-chain.js';
import { pem } from './p3/github-mock.js';
import { boundedAfter } from './bounded-after.js';

const RUNTIME_MODULE = new URL('../src/issuer/github/runtime.js', import.meta.url).pathname;
const UID = process.getuid();
const GIT = descriptorOf(newestBuiltin('git'));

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
  const gw = await githubWorld({ events: { check: ['merge_queue_entry', 'pull_request', 'push', 'deployment_protection_rule'] } });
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

test('provision: own keys, a first serve without E_REATTESTATION_REQUIRED, twelve preflight PASS (the owner key moved off the machine and recorded), and the enrolled agent\'s Permit consumed PR → merge group → COMMITTED with the receipt; a wrong pairing code is rejected', async () => {
  const gw = await githubWorld();
  addPrApp(gw); // agent-auth-3: the preflight's pr-app line fails without it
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
    // a request swapped for another agent's (with that agent's own code) does not match the code shown for the first; audit-3
    // (H10): the other key enrolls from the same invitation file (it is not secret), its sealed code is its own
    const other = mkdtempSync(join(tmpdir(), 'rs-other-'));
    try {
      let o2 = '';
      await runAgentCli(['enroll', '--dir', other, '--invite', e.invite], { baseDir: m.baseDir, out: (t) => { o2 += t; }, err: () => {} });
      const swapped = await provision(gw, m, ['agent', 'approve', '--request', join(other, 'enroll-request.json'), '--code', e.pairing, '--out', m.agentHome]);
      assert.equal(swapped.code, 1);
      assert.match(swapped.err, /E_PAIRING_CODE/);
      assert.ok(/pairing code: [0-9]{6}/.test(o2));
    } finally { rmSync(other, { recursive: true, force: true }); }
    const ok = await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome]);
    assert.equal(ok.code, 0, ok.err);
    // hygiene-1: sign needs the signed writer baseline first
    const early = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(early.code, 1);
    assert.match(early.err, /^E_STEP_ORDER: sign needs writers done first \(riftseal-provision status\)$/m);
    assert.equal((await provision(gw, m, ['writers'])).code, 0);
    // sign shows the objects in full and signs only after "yes"; a "no" signs nothing
    const no = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'no' } });
    assert.equal(no.code, 1);
    assert.match(no.err, /E_NOT_CONFIRMED/);
    assert.equal(existsSync(join(m.runtimeDir, RUNTIME_FILES.policy)), false);
    const run = await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    assert.match(run.out, /keys: done .*adopting/);
    assert.match(run.out, /POLICY\n[\s\S]*translator_digests:[\s\S]*\(translator git\/2\)[\s\S]*MANDATE\n[\s\S]*workloads:\n {6}\[0\]: "spiffe:\/\/riftseal\.test\/github-hook\/[\s\S]*MANDATE HISTORY/);
    assert.doesNotMatch(run.out, /[0-9a-f]{129,}/, 'the objects are shown as text, not as CBOR hex');
    // installer-1: run leaves the rulesets and the tunnel; the world's rulesets are the required ones (adopted, nothing written),
    // and the public URL is the listen address (the tunnel step's probe is answered by its own listener)
    assert.match(run.out, /^steps left, in order: rulesets, tunnel\nnext step: rulesets$/m);
    const rs = await provision(gw, m, ['rulesets']);
    assert.equal(rs.code, 0, rs.err);
    assert.match(rs.out, /^rulesets: o\/r: the ruleset protect-main-1 \(id 1\) is the one required, adopted, nothing written$/m);
    assert.equal(gw.mock.calls('POST', /\/rulesets$/).length + gw.mock.calls('PUT', /\/rulesets\/\d+$/).length, 0);
    // provision-fix-1: the tunnel's credentials file in the operator's home; the UUID given (cloudflared is not on this PATH)
    const tunnelUuid = '6f9619ff-8b86-4d01-b42d-00c04fc964ff';
    mkdirSync(join(m.baseDir, 'operator-home', '.cloudflared'), { recursive: true });
    writeFileSync(join(m.baseDir, 'operator-home', '.cloudflared', `${tunnelUuid}.json`), '{}\n', { mode: 0o600 });
    m.env.HOME = join(m.baseDir, 'operator-home');
    const tn = await provision(gw, m, ['tunnel'], { answers: { 'Cloudflare Tunnel name': tunnelUuid } });
    assert.equal(tn.code, 0, tn.err);
    assert.match((await provision(gw, m, ['status'])).out, /^steps left: none\nall steps done$/m);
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
    // hygiene-1 (MIP-DIV-21): while the owner signing key is on this machine the tenth line fails, and owner-key removed refuses
    let pf = await runner(gw, m, ['preflight'], env);
    assert.equal(pf.code, 1, pf.out);
    assert.deepEqual(pf.out.trim().split('\n').filter((l) => l.startsWith('FAIL ')), [`FAIL owner-key: the owner signing key is still on this machine at ${m.ownerKey}: move it to an external medium (MIP-DIV-21) and record it with riftseal-provision owner-key removed`]);
    let removed = await provision(gw, m, ['owner-key', 'removed']);
    assert.equal(removed.code, 1);
    assert.match(removed.err, /^E_OWNER_KEY_PRESENT: the owner signing key is still on this machine at /m);
    assert.match((await provision(gw, m, ['status'])).out, /^owner signing key: the owner signing key is still on this machine at /m);
    // the key moved to an external medium: measured and recorded (path, fingerprint, time; no key material in the journal)
    const external = join(mkdtempSync(join(tmpdir(), 'rs-external-')), 'owner-signing.pem');
    copyFileSync(m.ownerKey, external); rmSync(m.ownerKey);
    removed = await provision(gw, m, ['owner-key', 'removed']);
    assert.equal(removed.code, 0, removed.err);
    assert.match(removed.out, /^owner signing key: not on this machine \(.* is gone\), fingerprint \S+; recorded \(MIP-DIV-21\)$/m);
    const recorded = JSON.parse(readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8')).owner_key_removed;
    assert.deepEqual(Object.keys(recorded).sort(), ['fingerprint', 'path', 'removed_at']);
    assert.equal(readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8').includes('PRIVATE KEY'), false);
    assert.match((await provision(gw, m, ['status'])).out, /^owner signing key: removed from this machine \(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ, fingerprint \S+\)$/m);
    // the preflight: twelve PASS (installer-2: the issuer-endpoint line; ci-hang-1: the mandate-history line) (the approver line with the trust measured through the seam; live-7: the webhook line)
    pf = await runner(gw, m, ['preflight'], env);
    assert.equal(pf.code, 0, pf.out);
    assert.equal(pf.out.trim().split('\n').filter((l) => l.startsWith('PASS ')).length, 12);
    assert.match(pf.out, /^PASS owner-key: the owner signing key is not on this machine \(removed \S+, fingerprint \S+; MIP-DIV-21\)$/m);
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
        recs.push(assertionRecord(m.creds[who], a.request.get('content'), { nonce, iat: gw.now(), origin: m.env.RIFTSEAL_APPROVAL_ORIGIN, rpId: m.env.RIFTSEAL_RP_ID }));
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
    // keys interrupted after the owner key: the journal says started; audit-6 (M12, U-216): the rerun does not overwrite the owner
    // key it finds (E_OWNER_KEY_EXISTS, the bytes kept); with the file moved away it runs the step again and finishes it
    const k1 = await provision(gw, m, ['keys', '--owner-key', m.ownerKey], { faults: { crashAt: 'keys:after-owner' } });
    assert.equal(k1.code, 'interrupted');
    assert.equal(JSON.parse(readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8')).steps.keys.state, 'started');
    assert.equal(existsSync(join(m.baseDir, RUNTIME_KEYS.issuer)), false);
    // env before the earlier steps: refused, nothing written
    const early = await provision(gw, m, ['env']);
    assert.equal(early.code, 1);
    assert.match(early.err, /E_STEP_ORDER: env needs keys, apps, writers, sign, store, approver done first/);
    assert.equal(existsSync(join(m.runtimeDir, ENV_FILE)), false);
    const interrupted = readFileSync(m.ownerKey);
    const again = await provision(gw, m, ['keys', '--owner-key', m.ownerKey]);
    assert.equal(again.code, 1);
    assert.match(again.err, /^E_OWNER_KEY_EXISTS: .* exists; the interrupted keys step is not run over it/);
    assert.deepEqual(readFileSync(m.ownerKey), interrupted);
    rmSync(m.ownerKey);
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    const ownerBytes = readFileSync(m.ownerKey);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    const e = await enroll(m);
    assert.equal((await provision(gw, m, ['agent', 'approve', '--request', e.request, '--code', e.pairing, '--out', m.agentHome])).code, 0);
    assert.equal((await provision(gw, m, ['writers'])).code, 0); // hygiene-1: before sign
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
    // live-pr-app-2: with the installations unchanged the done writers step adopts its signed baseline (no new signature)
    assert.match(run.out, /^writers: done \(\d+\), the 0 other App installation\(s\) unchanged \(updated_at unchanged\), adopting the signed writer baseline/m);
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

/** keys, apps and run with the fixture credentials (the p5 machine answers the rest). */
async function provisionedRun(gw, m) {
  assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
  assert.equal((await provision(gw, m, ['apps'])).code, 0);
  const run = await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
  assert.equal(run.code, 0, run.err);
  return run;
}
const editJournal = (m, edit) => {
  const path = join(m.runtimeDir, JOURNAL_FILE);
  writeFileSync(path, JSON.stringify(edit(JSON.parse(readFileSync(path, 'utf8'))), null, 2));
};

test('provision-fix-1 (4) run: every RIFTSEAL_RUNTIME_ name in the operator\'s environment (a sourced runtime environment file) is E_OPERATOR_INPUT before the keys step, nothing written and nothing asked; one of the four operator inputs gets the sentence of the other steps; the other commands keep their own check (keys runs); run without such a name goes on', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  const runArgs = ['run', '--credentials', 'credentials.json'];
  const yes = { answers: { 'Type "yes"': 'yes' } };
  try {
    const cases = [
      [{ RIFTSEAL_RUNTIME_DIR: 'runtime' }, 'RIFTSEAL_RUNTIME_DIR is the name in the runtime environment file; the provisioning does not read it (if the environment file is sourced in this shell, unset RIFTSEAL_RUNTIME_DIR)'],
      [{ RIFTSEAL_RUNTIME_WORKLOAD_ID: m.env.RIFTSEAL_WORKLOAD_ID }, 'RIFTSEAL_RUNTIME_WORKLOAD_ID is the name in the runtime environment file; the provisioning reads RIFTSEAL_WORKLOAD_ID (export RIFTSEAL_WORKLOAD_ID instead; if the environment file is sourced in this shell, unset RIFTSEAL_RUNTIME_WORKLOAD_ID)'],
      [{ RIFTSEAL_RUNTIME_RP_ID: m.env.RIFTSEAL_RP_ID, RIFTSEAL_RUNTIME_PROFILE: 'solo', RIFTSEAL_RUNTIME_DIR: 'runtime' }, 'RIFTSEAL_RUNTIME_DIR, RIFTSEAL_RUNTIME_PROFILE, RIFTSEAL_RUNTIME_RP_ID are names in the runtime environment file; the provisioning reads RIFTSEAL_RP_ID and none of the other 2 (export RIFTSEAL_RP_ID instead; if the environment file is sourced in this shell, unset RIFTSEAL_RUNTIME_DIR RIFTSEAL_RUNTIME_PROFILE RIFTSEAL_RUNTIME_RP_ID)'],
    ];
    for (const [extra, sentence] of cases) {
      const r = await provision(gw, { ...m, env: { ...m.env, ...extra } }, runArgs, yes);
      assert.deepEqual([r.code, r.err, r.asked], [1, `E_OPERATOR_INPUT: ${sentence}\n`, []], Object.keys(extra).join(' '));
      assert.deepEqual([existsSync(m.ownerKey), existsSync(join(m.runtimeDir, JOURNAL_FILE))], [false, false], 'nothing written');
    }
    // keys keeps its own check (it reads none of the four): it runs with the name set
    assert.equal((await provision(gw, { ...m, env: { ...m.env, RIFTSEAL_RUNTIME_DIR: 'runtime' } }, ['keys', '--owner-key', m.ownerKey])).code, 0);
    // after keys, run still refuses before it adopts the keys step
    const late = await provision(gw, { ...m, env: { ...m.env, RIFTSEAL_RUNTIME_WORKLOAD_ID: m.env.RIFTSEAL_WORKLOAD_ID } }, runArgs, yes);
    assert.deepEqual([late.code, late.out], [1, '']);
    const r = await provision(gw, m, runArgs, yes);
    assert.equal(r.code, 0, r.err);
  } finally { m.cleanup(); await gw.close(); }
});

test('provision-fix-1 (5) keys: the owner key file\'s mode and owner are measured before the recovery key: a mode that is not 0600 (as on exFAT, 0700 after the write) or another owner uid is E_KEY_PLACEMENT naming the file; no recovery key file and no recovery-pin.json in the runtime directory, the seed not shown; the restart meets the existing key (E_OWNER_KEY_EXISTS)', async () => {
  const keys = async (gw, m, { uid = UID, at = null } = {}) => {
    let out = ''; let err = '';
    const code = await runProvisionCli(['keys', '--owner-key', m.ownerKey], {
      baseDir: m.baseDir, env: m.env, now: gw.now, uid, out: (x) => { out += x; }, err: (x) => { err += x; }, ask: async (q) => { throw new Error(`unexpected question: ${q}`); },
      transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca, webhookCa: pem('ca.cert.pem') }, faults: at ? { at } : null, ...m.seams,
    });
    return { code, out, err };
  };
  const gw = await githubWorld();
  for (const [name, o, issue] of [
    ['mode', (m) => ({ at: (point) => { if (point === 'keys:after-owner') chmodSync(m.ownerKey, 0o700); } }), (m) => `${m.ownerKey}: mode 0700, not 0600`],
    ['uid', () => ({ uid: UID + 1 }), (m) => `${m.ownerKey}: owner uid ${UID}, not the uid of this process (${UID + 1})`],
  ]) {
    const m = await machine(gw);
    try {
      const r = await keys(gw, m, o(m));
      assert.deepEqual([r.code, r.err], [1, `E_KEY_PLACEMENT: ${issue(m)}\n`], name);
      assert.deepEqual(readdirSync(m.runtimeDir).filter((f) => /recovery/.test(f)), [], `${name}: no recovery key, no ${RECOVERY_PIN}`);
      assert.doesNotMatch(r.out, /recovery key fingerprint|[0-9a-f]{64}/, `${name}: no seed shown`);
      assert.equal(JSON.parse(readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8')).steps.keys.state, 'started');
      const again = await keys(gw, m);
      assert.equal(again.code, 1);
      assert.match(again.err, /^E_OWNER_KEY_EXISTS: .* exists; the interrupted keys step is not run over it/);
    } finally { m.cleanup(); }
  }
  await gw.close();
});

test('approver-3b one namespace: the operator gives RIFTSEAL_<NAME>; the runtime file name RIFTSEAL_RUNTIME_<NAME> in the operator\'s environment is E_OPERATOR_INPUT naming the operator\'s name, in every step that reads it (sign, approver, env)', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    assert.equal((await provision(gw, m, ['writers'])).code, 0); // hygiene-1: sign needs it
    const refused = async (step, runtimeName, operatorName, args = []) => {
      const r = await provision(gw, { ...m, env: { ...m.env, [runtimeName]: m.env[operatorName] } }, [step, ...args], { answers: { 'Type "yes"': 'yes' } });
      assert.equal(r.code, 1, `${step} ${runtimeName}`);
      assert.equal(r.err, `E_OPERATOR_INPUT: ${runtimeName} is the name in the runtime environment file; the provisioning reads ${operatorName} (export ${operatorName} instead; if the environment file is sourced in this shell, unset ${runtimeName})\n`);
    };
    await refused('sign', 'RIFTSEAL_RUNTIME_WORKLOAD_ID', 'RIFTSEAL_WORKLOAD_ID', ['--credentials', 'credentials.json']);
    assert.equal((await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } })).code, 0);
    assert.equal((await provision(gw, m, ['store'])).code, 0);
    await refused('approver', 'RIFTSEAL_RUNTIME_APPROVAL_ORIGIN', 'RIFTSEAL_APPROVAL_ORIGIN');
    await refused('approver', 'RIFTSEAL_RUNTIME_RP_ID', 'RIFTSEAL_RP_ID');
    assert.equal((await provision(gw, m, ['approver'])).code, 0);
    await refused('env', 'RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT', 'RIFTSEAL_APPROVER_AGENT_PORT');
    assert.equal((await provision(gw, m, ['env'])).code, 0);
    // the environment file carries the runtime names, with the operator's values
    const text = readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8');
    for (const [op, rt] of [['RIFTSEAL_APPROVAL_ORIGIN', 'RIFTSEAL_RUNTIME_APPROVAL_ORIGIN'], ['RIFTSEAL_RP_ID', 'RIFTSEAL_RUNTIME_RP_ID'], ['RIFTSEAL_WORKLOAD_ID', 'RIFTSEAL_RUNTIME_WORKLOAD_ID'], ['RIFTSEAL_APPROVER_AGENT_PORT', 'RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT']]) {
      assert.ok(text.includes(`\n${rt}=${m.env[op]}\n`), rt);
      assert.equal(text.includes(`\n${op}=`), false, op);
    }
  } finally { m.cleanup(); await gw.close(); }
});

test('approver-3b m1 (measured 2026-11-21): a journal answer an earlier version kept under the runtime name is read as the same input, and the operator\'s RIFTSEAL_APPROVAL_ORIGIN export overrides it', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  try {
    await provisionedRun(gw, m);
    const { RIFTSEAL_APPROVAL_ORIGIN: _o, ...noExport } = m.env;
    // the journal as an earlier version wrote it: the origin without a port under the runtime name
    editJournal(m, (j) => {
      const { RIFTSEAL_APPROVAL_ORIGIN: _a, ...answers } = j.answers;
      return { ...j, answers: { ...answers, RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: 'https://approve.riftseal.com' } };
    });
    const old = await provision(gw, { ...m, env: noExport }, ['approver']);
    assert.equal(old.code, 1);
    assert.match(old.err, /^E_APPROVER: the approver origin https:\/\/approve\.riftseal\.com carries no port/);
    // the operator's export (the operator's name) is read before the journal
    const fixed = await provision(gw, m, ['approver']);
    assert.equal(fixed.code, 0, fixed.err);
    assert.equal(JSON.parse(readFileSync(join(m.runtimeDir, JOURNAL_FILE), 'utf8')).answers.RIFTSEAL_APPROVAL_ORIGIN, m.env.RIFTSEAL_APPROVAL_ORIGIN);
  } finally { m.cleanup(); await gw.close(); }
});

test('approver-3b env: adopted when its inputs are unchanged (also while the approver ports are in use); written again with the names of the changed inputs (never their values) when a value or a referenced file changed, the file is missing, or an earlier version recorded no inputs (m2)', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  const busy = createServer();
  try {
    await provisionedRun(gw, m);
    const envPath = join(m.runtimeDir, ENV_FILE);
    // unchanged: adopted, and no port measurement (the approver service may be running)
    await new Promise((r) => busy.listen(Number(m.env.RIFTSEAL_APPROVER_AGENT_PORT), '127.0.0.1', r));
    const same = await provision(gw, m, ['env']);
    assert.equal(same.code, 0, same.err);
    assert.match(same.out, /^env: done \(\d+\), inputs unchanged, adopting the existing result$/m);
    await new Promise((r) => busy.close(r));
    // the origin on another port: the two variables named, not their values; the file holds the new origin
    const port = await freePort({ ipv6: true });
    const moved = { ...m, env: { ...m.env, RIFTSEAL_APPROVAL_ORIGIN: `https://approve.riftseal.invalid:${port}` } };
    assert.equal((await provision(gw, moved, ['approver'])).code, 0);
    const changed = await provision(gw, moved, ['env']);
    assert.equal(changed.code, 0, changed.err);
    const line = changed.out.split('\n').find((l) => l.startsWith('env: inputs changed'));
    assert.equal(line, 'env: inputs changed (RIFTSEAL_RUNTIME_APPROVAL_ORIGIN, RIFTSEAL_RUNTIME_APPROVER_PORT); the environment file is written again');
    assert.equal(changed.out.includes(String(port)), false, 'no value printed');
    assert.ok(readFileSync(envPath, 'utf8').includes(`\nRIFTSEAL_RUNTIME_APPROVAL_ORIGIN=https://approve.riftseal.invalid:${port}\n`));
    // a referenced file changed: the page certificate replaced by the approver step
    rmSync(join(m.baseDir, '.coderifts', 'keys', 'approver-tls.cert.pem'));
    assert.equal((await provision(gw, moved, ['approver'])).code, 0);
    assert.match((await provision(gw, moved, ['env'])).out, /^env: inputs changed \(file \.coderifts\/keys\/approver-tls\.cert\.pem, file \.coderifts\/keys\/approver-tls\.key\.pem\); the environment file is written again$/m);
    // the file missing
    rmSync(envPath);
    assert.match((await provision(gw, moved, ['env'])).out, /^env: inputs changed \(runtime\/riftseal\.env is missing\); the environment file is written again$/m);
    assert.ok(existsSync(envPath));
    // m2: a done env step of an earlier version, no inputs recorded
    editJournal(m, (j) => ({ ...j, steps: { ...j.steps, env: { ...j.steps.env, result: { file: j.steps.env.result.file, variables: j.steps.env.result.variables } } } }));
    assert.match((await provision(gw, moved, ['env'])).out, /^env: inputs changed \(not recorded by the earlier run\); the environment file is written again$/m);
    assert.match((await provision(gw, moved, ['env'])).out, /inputs unchanged, adopting the existing result/);
  } finally { if (busy.listening) await new Promise((r) => busy.close(r)); m.cleanup(); await gw.close(); }
});

test('live-7 env: the public webhook URL comes from the check App (GET /app/hook/config) into the environment file and the status; an operator export must be the App\'s; an unreadable App takes the earlier answer, else the question; a changed App URL rewrites the environment', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  const fresh = await machine(gw);
  try {
    await provisionedRun(gw, m);
    const url = gw.mock.hookUrls.get(gw.apps.check.appId);
    const envPath = join(m.runtimeDir, ENV_FILE);
    assert.ok(readFileSync(envPath, 'utf8').includes(`\nRIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL=${url}\n`));
    assert.ok((await provision(gw, m, ['status'])).out.includes(`webhook public URL: ${url} (from the check App; serve probes it every RIFTSEAL_GITHUB_PROBE_S seconds, default 300, and polls the PR and group heads every RIFTSEAL_GITHUB_POLL_S seconds, default 300; the preflight's webhook line probes it once)`));
    // the operator's export: the App's own URL is fine; another one, or not https, is refused
    assert.match((await provision(gw, { ...m, env: { ...m.env, RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: url } }, ['env'])).out, /inputs unchanged, adopting the existing result/);
    const other = await provision(gw, { ...m, env: { ...m.env, RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: 'https://hooks.example/other' } }, ['env']);
    assert.equal(other.err, `E_ENV: the check App delivers its webhooks to ${url}, not to RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL https://hooks.example/other; make them the same\n`);
    const plain = await provision(gw, { ...m, env: { ...m.env, RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: 'http://hooks.example/x' } }, ['env']);
    assert.equal(plain.err, 'E_OPERATOR_INPUT: RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: an https:// URL\n');
    // the App URL changed (the tunnel got a new hostname): the environment is written again, the key named, not the value
    gw.mock.hookUrls.set(gw.apps.check.appId, 'https://hooks.example/new');
    const moved = await provision(gw, m, ['env']);
    assert.match(moved.out, /^env: inputs changed \(RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL\); the environment file is written again$/m);
    assert.ok(readFileSync(envPath, 'utf8').includes('\nRIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL=https://hooks.example/new\n'));
    // the App cannot be read: the earlier answer stands (the preflight compares it with the App)
    const saved = gw.mock.hookUrls;
    gw.mock.hookUrls = new Map(); gw.mock.webhook = null;
    const unread = await provision(gw, m, ['env']);
    assert.match(unread.out, /^env: the check App's webhook URL cannot be read \(GET \/app\/hook\/config answered 404\)$/m);
    assert.match(unread.out, /inputs unchanged, adopting the existing result/);
    // a fresh provisioning without an earlier answer asks for it
    gw.mock.hookUrls = saved;
    assert.equal((await provision(gw, fresh, ['keys', '--owner-key', fresh.ownerKey])).code, 0);
    assert.equal((await provision(gw, fresh, ['apps'])).code, 0);
    gw.mock.hookUrls = new Map();
    const asked = await provision(gw, fresh, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes', 'public https:// URL GitHub delivers': 'https://hooks.example/asked' } });
    assert.equal(asked.code, 0, asked.err);
    assert.ok(readFileSync(join(fresh.runtimeDir, ENV_FILE), 'utf8').includes('\nRIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL=https://hooks.example/asked\n'));
  } finally { m.cleanup(); fresh.cleanup(); await gw.close(); }
});

test('agent-auth-2a provision: without the executor PR App the apps step says what to create and where to install it, and status says the agent cannot open a PR and the preflight fails; with its two IDs it is adopted and measured, the env file carries them, and status names it', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  /** keys, apps (its output), and run */
  const steps = async (g, mm) => {
    assert.equal((await provision(g, mm, ['keys', '--owner-key', mm.ownerKey])).code, 0);
    const apps = await provision(g, mm, ['apps']);
    assert.equal(apps.code, 0, apps.err);
    const run = await provision(g, mm, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    return apps;
  };
  try {
    const run = await steps(gw, m);
    assert.match(run.out, /^apps: the four existing App installations adopted \(check, issuer, inventory, executor\); /m);
    assert.ok(run.out.includes('apps: no executor PR App (RIFTSEAL_GITHUB_PR_APP_ID, RIFTSEAL_GITHUB_PR_INSTALLATION_ID not given); the agent cannot open a PR without it (riftseal-agent request takes its GitHub token only from the executor PR App), and the preflight\'s pr-app line fails until it is configured. Create and install it: create a GitHub App for the executor\'s PR (no webhook, no events) with exactly Contents: read and write, Pull requests: read and write, Checks: read-only, Commit statuses: read-only, Metadata: read-only; install it on o/r only ("Only select repositories"), not on the Permit repository o/r-permits; never add it to a ruleset\'s bypass list; put its private key at .coderifts/keys/github-app-pr.pem (mode 0600); then export RIFTSEAL_GITHUB_PR_APP_ID and RIFTSEAL_GITHUB_PR_INSTALLATION_ID and run riftseal-provision run (the env step writes them; the preflight\'s pr-app line measures the App)\n'));
    assert.match((await provision(gw, m, ['status'])).out, /^executor PR App: not configured: the agent cannot open a PR \(riftseal-agent request takes its GitHub token only from it\) and the preflight's pr-app line fails; riftseal-provision apps prints what to create$/m);
    assert.equal(readFileSync(join(m.runtimeDir, ENV_FILE), 'utf8').includes('RIFTSEAL_GITHUB_PR_'), false);
  } finally { m.cleanup(); await gw.close(); }
  const gw2 = await githubWorld();
  addPrApp(gw2);
  const m2 = await machine(gw2);
  try {
    const run = await steps(gw2, m2);
    assert.match(run.out, /^apps: the five existing App installations adopted \(check, issuer, inventory, executor, pr\); key files, webhook files and installation permissions measured$/m);
    assert.match(run.out, /^apps: the executor PR App \(app id 990101, installation 990111\) opens the PR with its own identity; the preflight's pr-app line measures that it is no bypass actor$/m);
    const env = readFileSync(join(m2.runtimeDir, ENV_FILE), 'utf8');
    assert.ok(env.includes('\nRIFTSEAL_GITHUB_PR_APP_ID=990101\n') && env.includes('\nRIFTSEAL_GITHUB_PR_INSTALLATION_ID=990111\n'));
    assert.match((await provision(gw2, m2, ['status'])).out, /^executor PR App: app id 990101, installation 990111 \(the agent's own GitHub identity; its private key \.coderifts\/keys\/github-app-pr\.pem stays on this machine\)$/m);
  } finally { m2.cleanup(); await gw2.close(); }
});

test('live-pr-app-1 provision (l10): a done apps step is adopted only with the same inputs; the executor PR App\'s two IDs given later measure the App installations again (the five adopted, the PR App\'s permissions measured), not "adopting the existing result"; an unchanged run adopts again; a later PR App without checks: read fails the apps step by name', async () => {
  const gw = await githubWorld();
  const m = await machine(gw);
  const runArgs = ['run', '--credentials', 'credentials.json'];
  const yes = { answers: { 'Type "yes"': 'yes' } };
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    let r = await provision(gw, m, runArgs, yes);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /^apps: the four existing App installations adopted /m);
    // the same inputs: adopted
    r = await provision(gw, m, runArgs, yes);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /^apps: done \(\d+\), adopting the existing result$/m);
    // the PR App created afterwards: its key in place and its two IDs given
    const pr = addPrApp(gw);
    writeFileSync(join(m.baseDir, '.coderifts', 'keys', 'github-app-pr.pem'), pr.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    Object.assign(m.env, { RIFTSEAL_GITHUB_PR_APP_ID: String(pr.appId), RIFTSEAL_GITHUB_PR_INSTALLATION_ID: String(pr.installationId) });
    r = await provision(gw, m, runArgs, yes);
    assert.equal(r.code, 0, r.err);
    assert.doesNotMatch(r.out, /^apps: done \(\d+\), adopting the existing result$/m);
    assert.match(r.out, /^apps: inputs changed \(RIFTSEAL_GITHUB_PR_APP_ID, RIFTSEAL_GITHUB_PR_INSTALLATION_ID\); the App installations are measured again$/m);
    assert.match(r.out, /^apps: the five existing App installations adopted \(check, issuer, inventory, executor, pr\); key files, webhook files and installation permissions measured$/m);
    assert.match(r.out, /^env: inputs changed \(RIFTSEAL_GITHUB_PR_APP_ID, RIFTSEAL_GITHUB_PR_INSTALLATION_ID\)/m);
    r = await provision(gw, m, runArgs, yes);
    assert.match(r.out, /^apps: done \(\d+\), adopting the existing result$/m);
    // the PR App's installation loses checks: read and its IDs change (another installation): measured, and refused by name
    gw.mock.installations.get(pr.installationId).permissions = { metadata: 'read', contents: 'write', pull_requests: 'write', statuses: 'read' };
    gw.mock.installations.set(990112, { ...gw.mock.installations.get(pr.installationId), id: 990112 });
    m.env.RIFTSEAL_GITHUB_PR_INSTALLATION_ID = '990112';
    r = await provision(gw, m, ['apps']);
    assert.notEqual(r.code, 0);
    assert.match(r.out, /^apps: inputs changed \(RIFTSEAL_GITHUB_PR_INSTALLATION_ID\); the App installations are measured again$/m);
    assert.match(r.err, /E_APPS: App installation permissions: .*pr missing checks: read \(has none\)/);
  } finally { m.cleanup(); await gw.close(); }
});

test('hygiene-1 provision: the writers step is in the step order (keys, apps, writers, sign, store, approver, env): a journal of an earlier version with every other step done shows writers pending and not "all steps done"; run measures and signs it, the rest adopted (fail closed); installer-1: the rulesets and the tunnel stay in the steps left', async () => {
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw);
  try {
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    const run = await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(run.code, 0, run.err);
    assert.match((await provision(gw, m, ['status'])).out, /^keys: done\napps: done\nwriters: done\nsign: done\nstore: done\napprover: done\nenv: done$/m);
    // an earlier journal: no writers step at all (the baseline file absent too)
    const path = join(m.runtimeDir, JOURNAL_FILE);
    const j = JSON.parse(readFileSync(path, 'utf8'));
    delete j.steps.writers;
    writeFileSync(path, JSON.stringify(j));
    rmSync(join(m.runtimeDir, 'writer-baseline.cose'));
    const st = (await provision(gw, m, ['status'])).out;
    assert.match(st, /^writers: pending$/m);
    assert.match(st, /^next step: writers/m);
    assert.doesNotMatch(st, /all steps done/);
    const again = await provision(gw, m, ['run', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(again.code, 0, again.err);
    assert.match(again.out, /^writer baseline \(the owner signs it\): /m);
    assert.match(again.out, /^steps left, in order: rulesets, tunnel$/m);
    assert.equal(JSON.parse(readFileSync(path, 'utf8')).steps.writers.state, 'done');
  } finally { m.cleanup(); await gw.close(); }
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
