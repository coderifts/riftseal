// The hosted runtime's deployment in a test (audit-7: shared by test/github-runtime.test.js and test/audit-7.test.js, moved unchanged
// from the first): the deployment files of a githubWorld, one run of the `riftseal-github` command code, the owner's re-attestation
// of the store a first start provisioned, and the owner policy with the real translator digests.
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { freePort } from '../free-port.js';
import { runCli } from '../../src/issuer/github/cli.js';
import { decodeState, STORE_FILES } from '../../src/store/soft/file-store.js';
import { SoftTpm } from '../../src/store/soft/soft-tpm.js';
import { APP_NAMES } from '../../src/issuer/github/config.js';
import { RUNTIME_FILES, RUNTIME_KEYS, ISSUER_TLS_PUBLIC } from '../../src/issuer/github/runtime.js';
import { ownerKeyRemovedJournal } from '../p5/provisioned.js';
import { SCOPE, WEBHOOK_SECRET, HOOK_SPIFFE } from './github-world.js';
import { pem } from './github-mock.js';
import { reattestation, M } from '../p2a/world.js';
import { signObject } from '../../src/fixtures/bundle-build.js';
import { RP_ID, ORIGIN } from '../../src/fixtures/build.js';
import { translatorDigests } from '../../src/fixtures/render-cases.js';

export const RUNTIME_MODULE = new URL('../../src/issuer/github/runtime.js', import.meta.url).pathname;
export const UID = process.getuid();

// the free local ports of the webhook and the issuer listen address (the configuration requires a real port): m23-ports, the common
// helper (test/free-port.js)

/**
 * The deployment files: the P4a files plus the runtime directory and the two runtime keys. audit-7: `ports` { hook, issuer } gives
 * the webhook and the issuer listen ports (a withFreshPorts start, test/free-port.js); without it each comes from freePort.
 */
export async function deployment(gw, ports = {}) {
  const baseDir = mkdtempSync(join(tmpdir(), 'rs-runtime-'));
  const agentDir = mkdtempSync(join(tmpdir(), 'rs-agent-'));
  const keys = join(baseDir, '.coderifts', 'keys');
  const dir = join(baseDir, 'runtime');
  mkdirSync(keys, { recursive: true }); mkdirSync(join(baseDir, 'secrets')); mkdirSync(dir);
  const put = (path, data, mode) => { writeFileSync(path, data); chmodSync(path, mode); };
  const pkcs8 = (k) => k.export({ type: 'pkcs8', format: 'pem' });
  for (const n of APP_NAMES.filter((x) => gw.apps[x])) put(join(keys, `github-app-${n}.pem`), pkcs8(gw.apps[n].privateKey), 0o600);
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
  // live-7: the public webhook URL is the listen address itself (no tunnel in a test), as the check App has it
  const hookPort = ports.hook ?? await freePort();
  gw.mock.hookUrls = new Map([[gw.apps.check.appId, `https://127.0.0.1:${hookPort}/webhook`]]);
  const env = {
    RIFTSEAL_GITHUB_LIVE: '1', RIFTSEAL_GITHUB_ORG: SCOPE.org, RIFTSEAL_GITHUB_REPOSITORY: `${SCOPE.owner}/${SCOPE.repo}`, RIFTSEAL_GITHUB_REPOSITORY_ID: String(SCOPE.repositoryId),
    RIFTSEAL_GITHUB_REF: SCOPE.ref, RIFTSEAL_GITHUB_CHAIN_REPOSITORY: `${SCOPE.chain.owner}/${SCOPE.chain.repo}`, RIFTSEAL_GITHUB_CHAIN_REPOSITORY_ID: String(SCOPE.chain.repositoryId),
    RIFTSEAL_GITHUB_OWNER_LOGIN: 'owner-admin', RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE: 'secrets/webhook-secret', RIFTSEAL_GITHUB_WEBHOOK_LISTEN: `127.0.0.1:${hookPort}`,
    RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL: `https://127.0.0.1:${hookPort}/webhook`, RIFTSEAL_GITHUB_AGENT_WORKDIRS: agentDir,
    RIFTSEAL_RUNTIME_DIR: 'runtime', RIFTSEAL_RUNTIME_STORE_BACKEND: 'soft', RIFTSEAL_RUNTIME_PROFILE: 'solo', RIFTSEAL_RUNTIME_APPROVAL_ORIGIN: ORIGIN,
    RIFTSEAL_RUNTIME_RP_ID: RP_ID, RIFTSEAL_RUNTIME_WORKLOAD_ID: HOOK_SPIFFE, RIFTSEAL_ISSUER_LISTEN: `127.0.0.1:${ports.issuer ?? await freePort()}`,
  };
  // hygiene-1: the preflight's owner-key line; installer-2: its issuer-endpoint line (the journal's record of the listen address)
  ownerKeyRemovedJournal(dir, undefined, { issuerListen: env.RIFTSEAL_ISSUER_LISTEN });
  for (const n of APP_NAMES.filter((x) => gw.apps[x])) Object.assign(env, { [`RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`]: String(gw.apps[n].appId), [`RIFTSEAL_GITHUB_${n.toUpperCase()}_INSTALLATION_ID`]: String(gw.apps[n].installationId) });
  return { baseDir, dir, env, storeDir: join(dir, 'store'), receiptDir: join(dir, 'receipts'), cleanup: () => { rmSync(baseDir, { recursive: true, force: true }); rmSync(agentDir, { recursive: true, force: true }); } };
}

/**
 * hotfix-011: the trusted clock of the mock world's runtime: the world's time with the bound the hosted path wrote before (120 ms),
 * so the runs keep their receipts; a deployment's own `clock` (`d.clock`, null: none) replaces it.
 */
export const stubClock = (gw, timeErrorBound = 120) => ({ read: () => ({ now: gw.now(), timeErrorBound }) });

/** One run of the command code; `serve` stops when `session(svc)` returns. @returns { code, out, err } */
export async function cli(gw, d, args, session = async () => {}, faults = null) {
  let out = ''; let err = '';
  let release; const stop = new Promise((r) => { release = r; });
  let sessionError = null;
  const code = await runCli(args, {
    env: d.env, baseDir: d.baseDir, now: gw.now, uid: UID, out: (t) => { out += t; }, err: (t) => { err += t; }, stop,
    // tsa-basic-auth: `d.tsaCa`, the CA of a loopback https TSA (test/p3/fake-tsa.js `tls`)
    transport: { baseUrl: gw.mock.baseUrl, ca: gw.mock.ca, webhookCa: pem('ca.cert.pem'), ...(d.tsaCa ? { tsaCa: d.tsaCa } : {}) }, faults, clock: d.clock !== undefined ? d.clock : stubClock(gw),
    onListening: (svc) => {
      gw.mock.webhook = { url: `https://127.0.0.1:${svc.address.port}/webhook`, secret: WEBHOOK_SECRET, ca: pem('ca.cert.pem') };
      session(svc).catch((e) => { sessionError = e; }).finally(() => release());
    },
  });
  if (sessionError) throw sessionError;
  return { code, out, err };
}

/** The owner signs the re-attestation of the store indexes the first start provisioned. */
export function reattest(gw, d) {
  const t = decodeState(readFileSync(join(d.storeDir, STORE_FILES.counter), 'utf8'));
  const tpm = Object.assign(new SoftTpm(t.hostSeed), { counter: t.counter, chain: t.chain, written: t.written });
  writeFileSync(join(d.dir, RUNTIME_FILES.reattestation), reattestation(gw.K.owner, { counterId: tpm.counterId, chainId: tpm.chainId }));
}

/**
 * The owner policy of the hosted runtime tests: the real translator hashes (MIP-XLT-9), so the issuer can render (MIP-XLT-10).
 * release-021-1 f1: without the fixture policy's tsa element (src/fixtures/build.js), so a receipt asks no TSA and raises no
 * anchor_unavailable alert; TSA_POLICY keeps the element, for the tests of the RFC 3161 anchor (MIP-PROTO-50).
 */
export const TSA_POLICY = (p) => { p.set('translator_digests', translatorDigests()); return p; };
export const PINNED_POLICY = (p) => { TSA_POLICY(p); p.set('anchor_sources', p.get('anchor_sources').filter((x) => !(x instanceof Map && x.get('kind') === 'tsa'))); return p; };
