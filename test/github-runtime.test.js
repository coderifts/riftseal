// Covers: no CONF row; the hosted path runtime from files (P4b, src/issuer/github/runtime.js) through the command code of
// bin/riftseal-github.js (src/issuer/github/cli.js) against the P3 mock world: the first start provisions the store and stops for
// the owner's re-attestation; then PR → merge group → COMMITTED with the receipt written to the receipt directory and the store on
// disk; a restart keeps the store and takes a new writer epoch; a store file put back is refused (E_STORE_ROLLBACK); a missing file
// is a configuration error; the preflight stays green. P4c: the agent requests the Permit over the issuer endpoint the runtime opens
// (mTLS, the SPIFFE URI SAN of the client certificate in the mandate scope, MIP-PROTO-7). Every key is the test key material, exported here into a temporary
// .coderifts/ directory; nothing calls the real GitHub.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, writeFileSync, chmodSync, rmSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { runCli } from '../src/issuer/github/cli.js';
import { decodeState, encodeState, openFileStore, STORE_FILES } from '../src/store/soft/file-store.js';
import { Controller } from '../src/store/soft/controller.js';
import { generateKeyPairSync } from 'node:crypto';
import { SoftTpm } from '../src/store/soft/soft-tpm.js';
import { APP_NAMES } from '../src/issuer/github/config.js';
import { RUNTIME_FILES, RUNTIME_KEYS, ISSUER_TLS_PUBLIC } from '../src/issuer/github/runtime.js';
import { githubWorld, SCOPE, WEBHOOK_SECRET, HOOK_SPIFFE, openPr, preparePr, finishPr, deliverPr, mergeGroup, deliverMergeGroup } from './p3/github-world.js';
import { issuerClient } from '../src/executor/client.js';
import { pem } from './p3/github-mock.js';
import { reattestation, M } from './p2a/world.js';
import { signObject } from '../src/fixtures/bundle-build.js';
import { RP_ID, ORIGIN } from '../src/fixtures/build.js';

const RUNTIME_MODULE = new URL('../src/issuer/github/runtime.js', import.meta.url).pathname;
const UID = process.getuid();

/** A free local port for the webhook listen address (the configuration requires a real port, 1–65535). */
const freePort = () => new Promise((resolve) => { const s = createServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }); });

/** The deployment files: the P4a files plus the runtime directory and the two runtime keys. */
async function deployment(gw) {
  const baseDir = mkdtempSync(join(tmpdir(), 'rs-runtime-'));
  const agentDir = mkdtempSync(join(tmpdir(), 'rs-agent-'));
  const keys = join(baseDir, '.coderifts', 'keys');
  const dir = join(baseDir, 'runtime');
  mkdirSync(keys, { recursive: true }); mkdirSync(join(baseDir, 'secrets')); mkdirSync(dir);
  const put = (path, data, mode) => { writeFileSync(path, data); chmodSync(path, mode); };
  const pkcs8 = (k) => k.export({ type: 'pkcs8', format: 'pem' });
  for (const n of APP_NAMES) put(join(keys, `github-app-${n}.pem`), pkcs8(gw.apps[n].privateKey), 0o600);
  put(join(keys, 'github-webhook.key.pem'), pem('server.key.pem'), 0o600);
  put(join(keys, 'github-webhook.cert.pem'), pem('server.cert.pem'), 0o644);
  put(join(baseDir, 'secrets/webhook-secret'), `${WEBHOOK_SECRET}\n`, 0o600);
  put(join(baseDir, RUNTIME_KEYS.issuer), pkcs8(gw.K.issuer.privateKey), 0o600);
  put(join(baseDir, RUNTIME_KEYS.executor), pkcs8(gw.K.executor.privateKey), 0o600);
  // the issuer endpoint: the test CA's server pair, and the test CA as the CA of the agent's client certificate
  put(join(baseDir, RUNTIME_KEYS.issuerTlsKey), pem('server.key.pem'), 0o600);
  put(join(baseDir, ISSUER_TLS_PUBLIC.cert), pem('server.cert.pem'), 0o644);
  put(join(baseDir, ISSUER_TLS_PUBLIC.clientCa), pem('ca.cert.pem'), 0o644);
  // the owner-signed objects of the deployment: the policy, the installation mandate and its history element
  const m = gw.iss.mandate.payload;
  const history = signObject(gw.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', gw.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  put(join(dir, RUNTIME_FILES.policy), gw.policyBytes, 0o644);
  put(join(dir, RUNTIME_FILES.mandate), gw.mandateBytes, 0o644);
  put(join(dir, RUNTIME_FILES.mandateHistory), history, 0o644);
  put(join(dir, RUNTIME_FILES.ownerKey), gw.K.owner.publicKey.export({ type: 'spki', format: 'pem' }), 0o644);
  const env = {
    RIFTSEAL_GITHUB_LIVE: '1', RIFTSEAL_GITHUB_ORG: SCOPE.org, RIFTSEAL_GITHUB_REPOSITORY: `${SCOPE.owner}/${SCOPE.repo}`, RIFTSEAL_GITHUB_REPOSITORY_ID: String(SCOPE.repositoryId),
    RIFTSEAL_GITHUB_REF: SCOPE.ref, RIFTSEAL_GITHUB_CHAIN_REPOSITORY: `${SCOPE.chain.owner}/${SCOPE.chain.repo}`, RIFTSEAL_GITHUB_CHAIN_REPOSITORY_ID: String(SCOPE.chain.repositoryId),
    RIFTSEAL_GITHUB_OWNER_LOGIN: 'owner-admin', RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE: 'secrets/webhook-secret', RIFTSEAL_GITHUB_WEBHOOK_LISTEN: `127.0.0.1:${await freePort()}`,
    RIFTSEAL_GITHUB_AGENT_WORKDIRS: agentDir,
    RIFTSEAL_RUNTIME_DIR: 'runtime', RIFTSEAL_RUNTIME_STORE_BACKEND: 'soft', RIFTSEAL_RUNTIME_PROFILE: 'solo', RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: ORIGIN,
    RIFTSEAL_RUNTIME_RP_ID: RP_ID, RIFTSEAL_RUNTIME_WORKLOAD_ID: HOOK_SPIFFE, RIFTSEAL_ISSUER_LISTEN: `127.0.0.1:${await freePort()}`,
  };
  for (const n of APP_NAMES) Object.assign(env, { [`RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`]: String(gw.apps[n].appId), [`RIFTSEAL_GITHUB_${n.toUpperCase()}_INSTALLATION_ID`]: String(gw.apps[n].installationId) });
  return { baseDir, dir, env, storeDir: join(dir, 'store'), receiptDir: join(dir, 'receipts'), cleanup: () => { rmSync(baseDir, { recursive: true, force: true }); rmSync(agentDir, { recursive: true, force: true }); } };
}

/** One run of the command code; `serve` stops when `session(svc)` returns. @returns { code, out, err } */
async function cli(gw, d, args, session = async () => {}) {
  let out = ''; let err = '';
  let release; const stop = new Promise((r) => { release = r; });
  let sessionError = null;
  const code = await runCli(args, {
    env: d.env, baseDir: d.baseDir, now: gw.now, uid: UID, out: (t) => { out += t; }, err: (t) => { err += t; }, stop,
    transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca },
    onListening: (svc) => {
      gw.mock.webhook = { url: `https://127.0.0.1:${svc.address.port}/webhook`, secret: WEBHOOK_SECRET, ca: pem('ca.cert.pem') };
      session(svc).catch((e) => { sessionError = e; }).finally(() => release());
    },
  });
  if (sessionError) throw sessionError;
  return { code, out, err };
}

/** The owner signs the re-attestation of the store indexes the first start provisioned. */
function reattest(gw, d) {
  const t = decodeState(readFileSync(join(d.storeDir, STORE_FILES.counter), 'utf8'));
  const tpm = Object.assign(new SoftTpm(t.hostSeed), { counter: t.counter, chain: t.chain, written: t.written });
  writeFileSync(join(d.dir, RUNTIME_FILES.reattestation), reattestation(gw.K.owner, { counterId: tpm.counterId, chainId: tpm.chainId }));
}

/** PR → merge group through the service; the Permit comes from the runtime's issuer (svc.integ.iss). */
async function prToCommit(gw, svc, number) {
  const shim = { ...gw, iss: svc.integ.iss };
  const pr = openPr(shim, { number });
  assert.ok(pr.permit, `Permit from the runtime issuer: ${pr.rejection?.message}`);
  const read = JSON.parse((await deliverPr(shim, pr)).body);
  assert.equal(read.result.ok, true, 'the reading check');
  const head = mergeGroup(gw, pr);
  const merged = JSON.parse((await deliverMergeGroup(shim, head, pr.parent)).body);
  return merged.result;
}

test('P4b runtime: first start provisions the store and stops for the owner re-attestation; then PR → merge group → COMMITTED, the receipt in the receipt directory, the store on disk; a restart keeps the store with a new writer epoch', async () => {
  const gw = await githubWorld();
  let d = null;
  try {
    d = await deployment(gw);
    const first = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(first.code, 2);
    assert.match(first.err, /E_REATTESTATION_REQUIRED: the store was provisioned now: the owner signs a re-attestation of counter_id [0-9a-f]{64} and chain_id [0-9a-f]{64}/);
    assert.ok(existsSync(join(d.storeDir, STORE_FILES.counter)) && existsSync(join(d.storeDir, STORE_FILES.disk)), 'the provisioned store is on disk');
    reattest(gw, d);

    let before = null;
    const run1 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      before = readFileSync(join(d.storeDir, STORE_FILES.disk), 'utf8');
      const r = await prToCommit(gw, svc, 1);
      assert.equal(r.state, 'COMMITTED');
    });
    assert.equal(run1.code, 0, run1.err);
    const steps = run1.out.trim().split('\n').map((l) => JSON.parse(l).step);
    assert.deepEqual(steps, ['issuer.listening', 'service.inventory_clean', 'service.enforcement_observe_only', 'service.listening', 'pull_request.ok', 'merge_group.committed', 'service.stopped']);
    assert.match(run1.err, /runtime: store hosted-store-1: loaded, 0 records, writer epoch 1, backend soft, enforcement observe/);
    // the receipt: seq 0, written with the verifier output; the store: the records of the consumption on disk
    const receipts = readdirSync(d.receiptDir);
    assert.equal(receipts.length, 1);
    assert.match(receipts[0], /^00000000-[0-9a-f]{64}$/);
    const out = JSON.parse(readFileSync(join(d.receiptDir, receipts[0], 'verifier-output.json'), 'utf8'));
    assert.equal(out.proves, 'decision', 'observe receipt from the software store');
    assert.ok(existsSync(join(d.receiptDir, receipts[0], 'receipt.cose')) && existsSync(join(d.receiptDir, receipts[0], 'permit.cose')));
    const disk = decodeState(readFileSync(join(d.storeDir, STORE_FILES.disk), 'utf8'));
    const committed = disk.records.length;
    assert.ok(committed >= 2, `ATTEMPTED and COMMITTED records on disk (${committed})`);

    // restart: the store is loaded with its records, the writer epoch goes up, a second consumption chains the receipts
    const run2 = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      assert.equal(svc.integ.iss.permits.size, 0, 'the issuer state is per process');
      const r = await prToCommit(gw, svc, 2);
      assert.equal(r.state, 'COMMITTED');
    });
    assert.equal(run2.code, 0, run2.err);
    assert.match(run2.err, new RegExp(`runtime: store hosted-store-1: loaded, ${committed} records, writer epoch 2`));
    const r2 = readdirSync(d.receiptDir).sort();
    assert.equal(r2.length, 2);
    assert.match(r2[1], /^00000001-/);

    // anti-rollback: the disk file put back from before the first consumption, the counter file current → refused
    writeFileSync(join(d.storeDir, STORE_FILES.disk), before);
    const rolled = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(rolled.code, 2);
    assert.match(rolled.err, /runtime: E_STORE_ROLLBACK: the counter \(\d+\) or the head chain is not that of the last head \(\d+\): a store file was put back/);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('P4b runtime: a missing or misplaced runtime file is a configuration error (fail closed); TPM is refused by name; the preflight stays green', async () => {
  const gw = await githubWorld();
  let d = null;
  try {
    d = await deployment(gw);
    const pf = await cli(gw, d, ['preflight']);
    assert.equal(pf.code, 0, pf.out);
    assert.equal(pf.out.trim().split('\n').filter((l) => l.startsWith('PASS ')).length, 6);
    unlinkSync(join(d.dir, RUNTIME_FILES.mandateHistory));
    let r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2);
    assert.match(r.err, /^configuration: runtime files: .*runtime\/mandate-history\.cose: missing/);
    writeFileSync(join(d.dir, RUNTIME_FILES.mandateHistory), 'x');
    chmodSync(join(d.baseDir, RUNTIME_KEYS.executor), 0o644);
    r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.match(r.err, /^configuration: runtime files: \.coderifts\/keys\/executor-signing\.pem: mode 0644, not 0600/);
    chmodSync(join(d.baseDir, RUNTIME_KEYS.executor), 0o600);
    for (const [k, v, re] of [
      ['RIFTSEAL_RUNTIME_STORE_BACKEND', 'tpm', /RIFTSEAL_RUNTIME_STORE_BACKEND=tpm: this runtime has no TPM store yet/],
      ['RIFTSEAL_RUNTIME_STORE_BACKEND', undefined, /RIFTSEAL_RUNTIME_STORE_BACKEND must be "soft" or "tpm"/],
      ['RIFTSEAL_RUNTIME_WORKLOAD_ID', 'spiffe://riftseal.test/not-in-the-mandate', /is not in the mandate's scope\.workloads/],
      ['RIFTSEAL_RUNTIME_PROFILE', 'shared', /RIFTSEAL_RUNTIME_PROFILE must be "team" or "solo"/],
    ]) {
      const env = { ...d.env, [k]: v };
      if (v === undefined) delete env[k];
      r = await cli(gw, { ...d, env }, ['serve', '--runtime', RUNTIME_MODULE]);
      assert.equal(r.code, 2, k);
      assert.match(r.err, re, k);
    }
    // a store directory with only one of its two files is refused
    mkdirSync(d.storeDir, { recursive: true });
    writeFileSync(join(d.storeDir, STORE_FILES.counter), encodeState({ hostSeed: new Uint8Array(32), counter: 1, chain: new Uint8Array(32), written: { counter: true, chain: true } }));
    r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.match(r.err, /runtime: E_STORE_FILES: the store directory has counter\.json without disk\.json/);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('P4b file store: the state codec round-trips bytes, maps and nested records; the counter file of another store is refused; the controller resumes from the persisted epoch', () => {
  const v = { a: new Uint8Array([1, 2, 255]), m: new Map([[1, 'x'], ['k', new Uint8Array([7])]]), list: [new Map([[6, 1]]), null, 3] };
  assert.deepEqual(decodeState(encodeState(v)), v);
  assert.throws(() => encodeState({ n: 1n }), /cannot be persisted/);
  const root = mkdtempSync(join(tmpdir(), 'rs-fs-'));
  try {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const open = (dir) => openFileStore({ dir: join(root, dir), storeId: 's', signingKey: privateKey, now: () => 1000 });
    assert.equal(open('a').fresh, true);
    assert.equal(open('b').fresh, true);
    assert.equal(open('a').fresh, false, 'reopened from its files');
    copyFileSync(join(root, 'b', STORE_FILES.counter), join(root, 'a', STORE_FILES.counter));
    assert.throws(() => open('a'), /E_STORE_ROLLBACK: the counter file does not belong to this store/);
    const c = new Controller({ now: () => 1000 });
    c.resume('s', 4);
    assert.throws(() => c.resume('s', 5), /E_LEASE_STATE/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

/** An agent-side client of the issuer endpoint with one of the test CA's client certificates (or none). */
const agent = (d, who) => {
  const port = Number(d.env.RIFTSEAL_ISSUER_LISTEN.split(':')[1]);
  const tls = who ? { key: pem(`${who}.key.pem`), cert: pem(`${who}.cert.pem`), ca: pem('ca.cert.pem') } : { ca: pem('ca.cert.pem') };
  return issuerClient({ port, tls });
};

test('P4c issuer endpoint: the agent requests the Permit over mTLS with a SPIFFE ID from the mandate; it is consumed PR → merge group → COMMITTED with the receipt; without a client certificate TLS rejects, a foreign or missing SPIFFE ID is E_MANDATE_SCOPE; only the Permit and snapshot routes are open', async () => {
  const gw = await githubWorld();
  let d = null;
  try {
    d = await deployment(gw);
    await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]); // provisions the store, stops for the re-attestation
    reattest(gw, d);
    const run = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE], async (svc) => {
      const shim = { ...gw, iss: svc.integ.iss };
      const prep = preparePr(shim, { number: 7 });
      // the in-scope client: its certificate's SPIFFE URI SAN is the package workload_id and is in scope.workloads
      const res = await agent(d, 'client-in-scope').call('POST', '/v1/permit', prep.req);
      assert.equal(res.status, 200);
      const pr = finishPr(shim, prep, res.body.get('permit'));
      assert.equal(JSON.parse((await deliverPr(shim, pr)).body).result.ok, true);
      const merged = JSON.parse((await deliverMergeGroup(shim, mergeGroup(gw, pr), pr.parent)).body);
      assert.equal(merged.result.state, 'COMMITTED', 'the Permit from the endpoint is consumed on the hosted path');
      // a client certificate with a SPIFFE ID outside the mandate, and one without a SPIFFE URI SAN: E_MANDATE_SCOPE (MIP-PROTO-8)
      for (const who of ['client-out-of-scope', 'client-no-san']) {
        const r = await agent(d, who).call('POST', '/v1/permit', preparePr(shim, { number: 8 }).req);
        assert.equal(r.status, 422, who);
        assert.equal(r.body.get('code'), 'E_MANDATE_SCOPE', who);
      }
      // no client certificate: the TLS handshake is refused, no HTTP response at all
      await assert.rejects(() => agent(d, null).call('POST', '/v1/permit', preparePr(shim, { number: 9 }).req));
      // only the Permit route and the read-only snapshots are open; activation stays in the process
      assert.equal((await agent(d, 'client-in-scope').call('POST', '/v1/activate', new Map())).status, 404);
      assert.equal((await agent(d, 'client-in-scope').call('GET', '/v1/snapshots/register')).status, 200);
    });
    assert.equal(run.code, 0, run.err);
    const steps = run.out.trim().split('\n').map((l) => JSON.parse(l));
    assert.deepEqual(steps.map((x) => x.step), ['issuer.listening', 'service.inventory_clean', 'service.enforcement_observe_only', 'service.listening',
      'permit.issued', 'pull_request.ok', 'merge_group.committed', 'permit.rejected.E_MANDATE_SCOPE', 'permit.rejected.E_MANDATE_SCOPE', 'service.stopped']);
    for (const x of steps) assert.deepEqual(Object.keys(x).sort(), ['at', 'kind', 'step'], 'no body, no secret, only the harness fields');
    assert.equal(readdirSync(d.receiptDir).length, 1, 'the receipt of the consumed Permit');
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

test('P4c issuer endpoint: a missing issuer TLS file, a 0644 issuer TLS key and a missing RIFTSEAL_ISSUER_LISTEN are configuration errors (exit 2); the preflight stays green', async () => {
  const gw = await githubWorld();
  let d = null;
  try {
    d = await deployment(gw);
    const pf = await cli(gw, d, ['preflight']);
    assert.equal(pf.code, 0, pf.out);
    unlinkSync(join(d.baseDir, ISSUER_TLS_PUBLIC.clientCa));
    let r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2);
    assert.match(r.err, /^configuration: runtime files: .*\.coderifts\/keys\/issuer-client-ca\.pem: missing/);
    writeFileSync(join(d.baseDir, ISSUER_TLS_PUBLIC.clientCa), pem('ca.cert.pem'));
    chmodSync(join(d.baseDir, RUNTIME_KEYS.issuerTlsKey), 0o644);
    r = await cli(gw, d, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2);
    assert.match(r.err, /^configuration: runtime files: \.coderifts\/keys\/issuer-tls\.key\.pem: mode 0644, not 0600/);
    chmodSync(join(d.baseDir, RUNTIME_KEYS.issuerTlsKey), 0o600);
    const { RIFTSEAL_ISSUER_LISTEN: _dropped, ...env } = d.env;
    r = await cli(gw, { ...d, env }, ['serve', '--runtime', RUNTIME_MODULE]);
    assert.equal(r.code, 2);
    assert.match(r.err, /RIFTSEAL_ISSUER_LISTEN must be "host:port" \(the issuer endpoint\)/);
  } finally {
    d?.cleanup();
    await gw.close();
  }
});

