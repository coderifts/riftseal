// gitea-gate-1 (MIP 1.2bd, MIP-FORGE-1…MIP-FORGE-7): the local runner of the Gitea gate, without GitHub, on the hook gate runner's
// pattern (src/hook/runner.js): `riftseal-gitea serve --gitea-dir <dir>` starts, in one process, the issuer (the owner-signed policy
// and mandate of the gate directory), the persisted software store with its controller (observe only, MIP-PROTO-19), the
// consumption point cp-gitea-1, the gate (src/forge/gitea/service.js), its webhook listener, the approver connection (the gate's own
// approver instance, its agent API over mTLS) and, when named, the issuer's /v1/approval endpoint on loopback.
// Before it serves it reads Gitea with the bot token over the pinned TLS key: the bot user (GET /user), the repository (its
// Repository.id and clone_url, which is the configured repository URL), and the protected branch's protection: without a protection,
// without enable_status_check, or without the context "riftseal" in status_check_contexts, the merge would not wait on the gate (the
// fail-closed path does not hold) and serve stops by name. One serve per gate directory (gitea-serve.pid, src/store-lock.js).
// The gate directory:
//   gitea-config.json { format: riftseal-gitea-config/1, workload_id, aud, server (https URL), owner, repo, branch, token_file (the
//                       path of the bot token's file; the token is never in this file), listen 127.0.0.1:<port>, approver { port, rp_id,
//                       origin? }, issuer_listen?, profile? team | solo, receipt_url? }
//   gitea-server.pem (the server's pinned public key or certificate), owner-public.pem, policy.cose, mandate.cose,
//   mandate-history.cose, store-reattestation.cose, .coderifts/keys/ (the hook directory's layout, plus gitea-webhook.secret),
//   approver.env, store/ (the consumption store, gitea-pending.json), receipts/
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join, isAbsolute } from 'node:path';
import { Issuer } from '../../issuer/issuer.js';
import { activateInProcess } from '../../issuer/activation.js';
import { createIssuerServer } from '../../issuer/server.js';
import { PERMIT_MAX_TTL } from '../../issuer/constants.js';
import { signerOf } from '../../issuer/github/runtime.js';
import { LIVE_KEY_DIR } from '../../issuer/github/config.js';
import { originIssue } from '../../approver/config.js';
import { openFileStore } from '../../store/soft/file-store.js';
import { Controller } from '../../store/soft/controller.js';
import { ConsumptionPoint } from '../../executor/consumption-point.js';
import { approverAgentClient } from '../../approver/client.js';
import { closeServer } from '../../server-close.js';
import { coseKeyFromKeyObject, thumbprint } from '../../thumbprint.js';
import { holdPidFile, releasePidFile } from '../../store-lock.js';
import { canonicalRepoUrl, selfHostedScope } from '../../git-hook/scope.js';
import { HOOK_FILES } from '../../hook/runner.js';
import { ForgeStateError } from '../core.js';
import { GiteaClient, spkiOf } from './client.js';
import { GiteaGate, GITEA_CONTEXT, GITEA_OBSERVE_VAR, GITEA_PENDING_FILE, GITEA_POINT_ID, GITEA_WAIT_VAR, giteaObserveOf, giteaWaitOf } from './service.js';
import { serveWebhook } from './webhook.js';

export const GITEA_CONFIG_FILE = 'gitea-config.json';
export const GITEA_CONFIG_FORMAT = 'riftseal-gitea-config/1';
export const GITEA_STORE_ID = 'gitea-store-1';
export const GITEA_SERVE_PID = 'gitea-serve.pid';
export const GITEA_FILES = Object.freeze({ ...HOOK_FILES, serverKey: 'gitea-server.pem', webhookSecret: `${LIVE_KEY_DIR}/gitea-webhook.secret`, agentKey: `${LIVE_KEY_DIR}/gitea-agent.key.pem`, agentCert: `${LIVE_KEY_DIR}/gitea-agent.cert.pem` });
const LEASE_SECONDS = 3600;
const hex = (b) => Buffer.from(b).toString('hex');

export class GiteaRunnerError extends Error {
  constructor(message) { super(message); this.name = 'GiteaRunnerError'; }
}

const LISTEN = /^127\.0\.0\.1:\d{1,5}$/;
const NAME = /^[A-Za-z0-9._-]{1,100}$/;

/** The gate directory's configuration, checked. */
export function readGiteaConfig(dir) {
  let c;
  try { c = JSON.parse(readFileSync(join(dir, GITEA_CONFIG_FILE), 'utf8')); } catch { throw new GiteaRunnerError(`${join(dir, GITEA_CONFIG_FILE)} cannot be read as JSON`); }
  let server = null;
  try { server = new URL(c?.server); } catch { server = null; }
  const ok = c?.format === GITEA_CONFIG_FORMAT && typeof c.workload_id === 'string' && typeof c.aud === 'string' && server?.protocol === 'https:'
    && !server.username && !server.password && NAME.test(c.owner ?? '') && NAME.test(c.repo ?? '') && typeof c.branch === 'string' && /^[^\s~^:?*[\\]{1,200}$/.test(c.branch)
    && typeof c.token_file === 'string' && isAbsolute(c.token_file) && LISTEN.test(c.listen ?? '') && Number.isSafeInteger(c.approver?.port) && typeof c.approver?.rp_id === 'string'
    && (c.approver.origin === undefined || typeof c.approver.origin === 'string') && (c.issuer_listen === undefined || LISTEN.test(c.issuer_listen))
    && (c.profile === undefined || ['team', 'solo'].includes(c.profile)) && (c.receipt_url === undefined || typeof c.receipt_url === 'string');
  if (!ok) throw new GiteaRunnerError(`${GITEA_CONFIG_FILE} is not a ${GITEA_CONFIG_FORMAT} object with workload_id, aud, server (an https URL), owner, repo, branch, token_file (an absolute path), listen 127.0.0.1:<port>, approver { port, rp_id, origin? }, an optional issuer_listen, profile and receipt_url`);
  if (c.approver.origin !== undefined) {
    let port = null;
    try { port = Number(new URL(c.approver.origin).port || 443); } catch { port = null; }
    const why = originIssue(c.approver.origin, c.approver.rp_id, port);
    if (why) throw new GiteaRunnerError(`${GITEA_CONFIG_FILE}: approver.origin: ${why}`);
  }
  return c;
}

/** The repository URL of the configuration (the canonical form is the mandate's scope.repo, MIP-FORGE-1). */
export const repoUrlOf = (c) => canonicalRepoUrl(`${c.server.replace(/\/+$/, '')}/${c.owner}/${c.repo}`);

/** MIP-FORGE-5: why the protection does not make the merge wait on the gate's context, or null. */
export function protectionIssue(p, branch) {
  if (!p || typeof p !== 'object') return `the branch ${branch} has no branch protection`;
  if (p.enable_status_check !== true) return `the branch protection of ${branch} has enable_status_check ${JSON.stringify(p.enable_status_check)}, not true`;
  if (!Array.isArray(p.status_check_contexts) || !p.status_check_contexts.includes(GITEA_CONTEXT)) return `the branch protection of ${branch} does not name the context "${GITEA_CONTEXT}" in status_check_contexts`;
  return null;
}

/**
 * @param o { giteaDir, env (RIFTSEAL_GITEA_WAIT_S, RIFTSEAL_GITEA_OBSERVE_WINDOW_S), now, log, approver (a test's agent API), transport (a test's Gitea transport),
 *   sleep, listen (a test's listener override "127.0.0.1:0") } @returns { gate, server, issuerServer, address, close }
 */
export async function startGiteaRunner(o) {
  const config = readGiteaConfig(o.giteaDir);
  const lock = holdPidFile(o.giteaDir, {
    name: GITEA_SERVE_PID,
    held: (pid, file) => new GiteaRunnerError(`another riftseal-gitea serve runs on ${o.giteaDir} (process ${pid}, ${file}): a second serve does not start on the same gate directory; nothing was started`),
  });
  let r;
  try { r = await startHeld(o, config); } catch (e) { releasePidFile(lock.file); throw e; }
  return { ...r, close: async () => { try { await r.close(); } finally { releasePidFile(lock.file); } } };
}

async function startHeld(o, config) {
  const dir = o.giteaDir;
  const log = o.log ?? (() => {});
  const now = o.now ?? (() => Math.floor(Date.now() / 1000));
  let waitS; let observeWindowS;
  try { waitS = giteaWaitOf(o.env?.[GITEA_WAIT_VAR]); observeWindowS = giteaObserveOf(o.env?.[GITEA_OBSERVE_VAR]); } catch (e) { throw new GiteaRunnerError(e.message); }
  const read = (f) => { try { return new Uint8Array(readFileSync(isAbsolute(f) ? f : join(dir, f))); } catch { throw new GiteaRunnerError(`${isAbsolute(f) ? f : join(dir, f)} cannot be read`); } };
  const key = (f) => { try { return createPrivateKey(readFileSync(join(dir, f))); } catch { throw new GiteaRunnerError(`the key ${f} cannot be read`); } };
  let ownerKey;
  try { ownerKey = createPublicKey(readFileSync(join(dir, GITEA_FILES.ownerKey))); } catch { throw new GiteaRunnerError(`${GITEA_FILES.ownerKey} is not a public key`); }
  let spki;
  try { spki = spkiOf(readFileSync(join(dir, GITEA_FILES.serverKey), 'utf8')); } catch { throw new GiteaRunnerError(`${GITEA_FILES.serverKey} is not the server's public key or certificate (PEM)`); }
  const token = Buffer.from(read(config.token_file)).toString('utf8').trim();
  if (!/^[\x21-\x7e]{8,512}$/.test(token)) throw new GiteaRunnerError(`the token file ${config.token_file} does not hold one token`);
  const secret = Buffer.from(read(GITEA_FILES.webhookSecret)).toString('utf8').trim();
  if (secret.length < 16) throw new GiteaRunnerError(`the webhook secret ${GITEA_FILES.webhookSecret} is shorter than 16 characters`);
  const issuerSigner = signerOf(key(GITEA_FILES.issuerKey));
  const executorKey = key(GITEA_FILES.executorKey);
  if (executorKey.asymmetricKeyType !== 'ec') throw new GiteaRunnerError('the executor signing key is P-256 (the receipt is ESP256)');
  const executorSigner = signerOf(executorKey);
  const iss = new Issuer({
    signer: issuerSigner, ownerKey, executorKeys: [executorSigner.coseKey], now,
    config: {
      aud: config.aud, permitTtl: PERMIT_MAX_TTL, enforcement: 'observe', inventory: () => 'unknown', consumptionPoints: { [GITEA_POINT_ID]: { kind: 'gitea_gate', storeId: GITEA_STORE_ID } },
      rpId: config.approver.rp_id, profile: config.profile ?? 'team', ...(config.approver.origin ? { approvalOrigin: config.approver.origin } : {}),
    },
  });
  const policyBytes = read(GITEA_FILES.policy);
  const mandateBytes = read(GITEA_FILES.mandate);
  iss.loadPolicy(policyBytes);
  iss.installMandate(mandateBytes);
  if (!iss.mandate.payload.get('scope')?.get('workloads')?.includes(config.workload_id)) throw new GiteaRunnerError(`the gate's workload ${config.workload_id} is not in the mandate's scope.workloads (MIP-PROTO-46)`);
  const client = new GiteaClient({ base: config.server, token, spki, owner: config.owner, repo: config.repo, transport: o.transport });
  const host = new URL(config.server).host;
  const repoUrl = repoUrlOf(config);
  let botLogin; let repositoryId;
  try {
    botLogin = (await client.user())?.login;
    const repo = await client.repository();
    repositoryId = repo?.id;
    if (!Number.isSafeInteger(repositoryId)) throw new Error('the repository has no integer id');
    if (canonicalRepoUrl(repo.clone_url ?? '') !== repoUrl) throw new Error(`the repository's clone_url ${repo.clone_url} is not ${repoUrl}`);
    const why = protectionIssue(await client.protectionOrNull(config.branch), config.branch);
    if (why) throw new Error(`${why}: without it a merge does not wait on the gate (MIP-FORGE-5); serve does not start`);
  } catch (e) { throw new GiteaRunnerError(`Gitea ${config.server}: ${e.message}`); }
  if (typeof botLogin !== 'string') throw new GiteaRunnerError('the token\'s user has no login');
  const targetScope = selfHostedScope({ repoUrl, identity: { tlsKey: spki }, ref: `refs/heads/${config.branch}` });
  const storeDir = join(dir, 'store');
  const { store, fresh } = openFileStore({ dir: storeDir, storeId: GITEA_STORE_ID, signingKey: executorKey, now, anchorInterval: LEASE_SECONDS, verifyReattestation: (b) => Boolean(iss.openReattestation(b)), evidenceVerifier: (x) => iss.verifyEvidence(x) });
  const ids = store.disk.registered;
  const reattestation = existsSync(join(dir, GITEA_FILES.reattestation)) ? read(GITEA_FILES.reattestation) : null;
  const ra = reattestation ? iss.openReattestation(reattestation) : null;
  if (!ra || hex(ra.get('counter_id')) !== hex(ids.counterId) || hex(ra.get('chain_id')) !== hex(ids.chainId)) {
    throw new GiteaRunnerError(`E_REATTESTATION_REQUIRED: ${fresh ? 'the store was provisioned now' : 'the store'}: the owner signs a re-attestation of counter_id ${hex(ids.counterId)} and chain_id ${hex(ids.chainId)} into ${join(dir, GITEA_FILES.reattestation)} (MIP-PROTO-43)`);
  }
  const controller = new Controller({ now, leaseSeconds: LEASE_SECONDS, verifyReattestation: (b) => Boolean(iss.openReattestation(b)) });
  controller.resume(GITEA_STORE_ID, store.disk.epoch);
  let lease = controller.acquire(GITEA_STORE_ID, `gitea-writer-${process.pid}`, { store });
  iss.registerStore({ storeId: GITEA_STORE_ID, reattestation, epoch: lease.epoch });
  const h = store.lastHead;
  iss.setInitialAnchor(GITEA_STORE_ID, { size: h.size, root: h.storeRoot, counter: h.counter, chain: h.chain });
  const cp = new ConsumptionPoint({
    id: GITEA_POINT_ID, store, now, timeErrorBound: 120, anchorGrace: iss.policy.payload.get('anchor_grace'), aud: config.aud,
    mandateDigest: iss.mandate.digest, mandate: iss.mandate.payload, targetScope,
    lease: () => { if (now() >= lease.expiresAt - 120) lease = controller.acquire(GITEA_STORE_ID, lease.holder, { store }); return lease; },
    activate: async (m) => { const { status, body, hint } = activateInProcess(iss, m); if (hint) log(`activation rejected (issuer): ${hint}`); return { status, body }; },
  });
  const approver = o.approver ?? approverAgentClient({ port: config.approver.port, rpId: config.approver.rp_id, ca: read(GITEA_FILES.approverTlsCert), key: read(GITEA_FILES.agentKey), cert: read(GITEA_FILES.agentCert) });
  const ownerCose = coseKeyFromKeyObject(ownerKey);
  let gate;
  try {
    gate = new GiteaGate({
      client, host, owner: config.owner, repo: config.repo, branch: config.branch, repositoryId, botLogin, targetScope, iss, cp, executorKey,
      executorKid: executorSigner.kid, workloadId: config.workload_id, approver, file: join(storeDir, GITEA_PENDING_FILE), receiptDir: join(dir, 'receipts'),
      waitS, observeWindowS, now, sleep: o.sleep, ownerPin: { coseKey: ownerCose, kid: thumbprint(ownerCose) }, issuerKey: issuerSigner, policyBytes, mandateBytes,
      mandateHistory: existsSync(join(dir, GITEA_FILES.mandateHistory)) ? [read(GITEA_FILES.mandateHistory)] : [], htmlBase: repoUrl, receiptUrl: config.receipt_url ?? null, log,
    });
  } catch (e) {
    if (e instanceof ForgeStateError) throw new GiteaRunnerError(e.message);
    throw e;
  }
  let issuerServer = null;
  if (config.issuer_listen) {
    const [ih, ip] = config.issuer_listen.split(':');
    issuerServer = createIssuerServer(iss, { key: read(GITEA_FILES.issuerTlsKey), cert: read(GITEA_FILES.issuerTlsCert), ca: read(GITEA_FILES.issuerClientCa) }, { routes: ['/v1/approval'], log });
    await new Promise((ok, fail) => { issuerServer.once('error', fail); issuerServer.listen(Number(ip), ih, ok); });
  }
  const [lh, lp] = (o.listen ?? config.listen).split(':');
  const server = await serveWebhook(gate, { host: lh, port: Number(lp), secret });
  const address = `${lh}:${server.address().port}`;
  gate.start();
  log(`gitea: serving ${config.owner}/${config.repo} ${config.branch} on ${config.server} (bot ${botLogin}, Repository.id ${repositoryId}); webhook on http://${address}; window ${waitS} s, receipt window ${observeWindowS} s; store ${GITEA_STORE_ID}, writer epoch ${lease.epoch}, enforcement observe`);
  return {
    gate, server, issuerServer, address, client, config,
    close: async () => {
      gate.stop();
      await closeServer(server, { what: 'the gitea webhook listener' });
      if (issuerServer) await closeServer(issuerServer, { what: 'the gitea issuer endpoint' });
    },
  };
}
