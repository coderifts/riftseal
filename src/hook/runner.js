// hook-gate-1 (MIP 1.2bb): the local runner of the hook gate, without GitHub. `riftseal-hook serve --hook-dir <dir>` starts, in one
// process: the issuer (src/issuer/issuer.js, the owner-signed policy and mandate of the hook directory), the persisted software
// store with its controller (src/store/soft/file-store.js, observe only: MIP-PROTO-19), the consumption point cp-hook-1, the hook
// service and its unix socket, and the approver connection (the approver service's agent API over mTLS, src/approver/client.js; the
// service takes its approval nonces from this issuer's /v1/approval route, opened on loopback when the hook directory names it).
// Rebuilt from those building blocks, not lifted out of src/issuer/github/runtime.js: that start is bound to the GitHub
// configuration (the Apps, the check App's aud, the material source over the GitHub API, the receipt ref); only its signerOf and
// helper is reused.
// The hook directory (hook-gate-2: the key files in the runtime's layout, .coderifts/keys/, so that the approver service of the hook
// gate runs with the hook directory as its base and runtime directory, src/approver/service-cli.js, and reads the issuer endpoint's CA
// where it reads the hosted runtime's; `riftseal-hook init` writes all of it except the owner's objects):
//   hook-config.json  { format: riftseal-hook-config/1, workload_id, aud, workspace, same_machine, approver: { port (the agent API),
//                       rp_id, origin? (the approver page's origin) }, issuer_listen?: "127.0.0.1:<port>", profile?: team | solo }
//   owner-public.pem, policy.cose, mandate.cose, mandate-history.cose, store-reattestation.cose (after the first start)
//   .coderifts/keys/issuer-signing.pem, executor-signing.pem, hook-agent.key.pem, hook-agent.cert.pem (the service's client
//   certificate for the approver's agent API), approver-tls.cert.pem (the approver's certificate, which the service checks)
//   .coderifts/keys/issuer-tls.key.pem, issuer-tls.cert.pem, issuer-client-ca.pem (the /v1/approval endpoint, with issuer_listen)
//   store-ids.json and pin.json (gate-provision-1, src/gate-dir.js: unsigned, for the owner's side and the verifier)
//   approver.env (the approver service's environment file), store/ (the consumption store, hook-pending.json), receipts/, hook.sock
import { createPublicKey, createPrivateKey } from 'node:crypto';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { Issuer } from '../issuer/issuer.js';
import { activateInProcess } from '../issuer/activation.js';
import { createIssuerServer } from '../issuer/server.js';
import { ISSUER_TLS_PUBLIC, RUNTIME_FILES, RUNTIME_KEYS, signerOf } from '../issuer/github/runtime.js';
import { LIVE_KEY_DIR } from '../issuer/github/config.js';
import { APPROVER_FILES, originIssue } from '../approver/config.js';
import { openFileStore } from '../store/soft/file-store.js';
import { Controller } from '../store/soft/controller.js';
import { ConsumptionPoint } from '../executor/consumption-point.js';
import { approverAgentClient } from '../approver/client.js';
import { closeServer } from '../server-close.js';
import { coseKeyFromKeyObject, thumbprint } from '../thumbprint.js';
import { HookService, HookStateError, HOOK_PENDING_FILE, HOOK_POINT_ID, HOOK_WAIT_VAR, hookWaitOf } from './service.js';
import { hookTargetScope } from './input.js';
import { serveHookGate } from './ipc.js';
import { holdPidFile, releasePidFile } from '../store-lock.js';
import { STORE_IDS_FILE, writeIssuerPin, writeStoreIds } from '../gate-dir.js';

export const HOOK_CONFIG_FILE = 'hook-config.json';
export const HOOK_CONFIG_FORMAT = 'riftseal-hook-config/1';
export const HOOK_SOCKET = 'hook.sock';
export const HOOK_STORE_ID = 'hook-store-1';
/** gitea-gate-1 (review-061 Note a): the serve's pid file in the hook directory, held for the serve's whole run (src/store-lock.js). */
export const HOOK_SERVE_PID = 'hook-serve.pid';
export const HOOK_FILES = Object.freeze({
  policy: RUNTIME_FILES.policy, mandate: RUNTIME_FILES.mandate, mandateHistory: RUNTIME_FILES.mandateHistory, reattestation: RUNTIME_FILES.reattestation, ownerKey: RUNTIME_FILES.ownerKey,
  issuerKey: RUNTIME_KEYS.issuer, executorKey: RUNTIME_KEYS.executor, agentKey: `${LIVE_KEY_DIR}/hook-agent.key.pem`, agentCert: `${LIVE_KEY_DIR}/hook-agent.cert.pem`,
  approverTlsCert: APPROVER_FILES.tlsCert, approverTlsKey: APPROVER_FILES.tlsKey, approverClientCert: APPROVER_FILES.clientCert, approverClientKey: APPROVER_FILES.clientKey,
  issuerTlsKey: RUNTIME_KEYS.issuerTlsKey, issuerTlsCert: ISSUER_TLS_PUBLIC.cert, issuerClientCa: ISSUER_TLS_PUBLIC.clientCa, approverEnv: 'approver.env',
});
export const HOOK_PROFILES = Object.freeze(['team', 'solo']);
const LEASE_SECONDS = 3600;

export class HookRunnerError extends Error {
  constructor(message) { super(message); this.name = 'HookRunnerError'; }
}

const hex = (b) => Buffer.from(b).toString('hex');

/** The hook directory's configuration file, checked. */
export function readHookConfig(dir) {
  let c;
  try { c = JSON.parse(readFileSync(join(dir, HOOK_CONFIG_FILE), 'utf8')); } catch { throw new HookRunnerError(`${join(dir, HOOK_CONFIG_FILE)} cannot be read as JSON`); }
  const ok = c?.format === HOOK_CONFIG_FORMAT && typeof c.workload_id === 'string' && typeof c.aud === 'string' && typeof c.workspace === 'string'
    && typeof c.same_machine === 'boolean' && Number.isSafeInteger(c.approver?.port) && typeof c.approver?.rp_id === 'string'
    && (c.issuer_listen === undefined || /^127\.0\.0\.1:\d{1,5}$/.test(c.issuer_listen))
    && (c.approver.origin === undefined || typeof c.approver.origin === 'string') && (c.profile === undefined || HOOK_PROFILES.includes(c.profile));
  if (!ok) throw new HookRunnerError(`${HOOK_CONFIG_FILE} is not a ${HOOK_CONFIG_FORMAT} object with workload_id, aud, workspace, same_machine, approver { port, rp_id, origin? }, an optional issuer_listen 127.0.0.1:<port> and an optional profile team or solo`);
  // hook-gate-2: the approver page's origin is https://<rp_id>:<page port> (the approver service's own rule, D2)
  if (c.approver.origin !== undefined) {
    let port = null;
    try { port = Number(new URL(c.approver.origin).port || 443); } catch { port = null; }
    const why = originIssue(c.approver.origin, c.approver.rp_id, port);
    if (why) throw new HookRunnerError(`${HOOK_CONFIG_FILE}: approver.origin: ${why}`);
  }
  return c;
}

/**
 * @param o { hookDir, env (RIFTSEAL_HOOK_WAIT_S), now (seconds), log, approver (a test's { submit, take } instead of the mTLS client),
 *   alert (kind, detail: gate-provision-1, one call for each alert of the service), sleep, faults } @returns { service, server, issuerServer, socketPath, close }
 */
export async function startHookRunner(o) {
  const config = readHookConfig(o.hookDir);
  // gitea-gate-1 (MIP 1.2bd, review-061 Note a): one serve per hook directory. The pid file is created exclusively before the store is
  // opened (the pattern of the hosted runtime's serve.pid); a second serve on the same directory stops by name and writes nothing
  const lock = holdPidFile(o.hookDir, {
    name: HOOK_SERVE_PID,
    held: (pid, file) => new HookRunnerError(`another riftseal-hook serve runs on ${o.hookDir} (process ${pid}, ${file}): a second serve does not start on the same hook directory; nothing was started`),
  });
  let r;
  try { r = await startHeld(o, config); } catch (e) { releasePidFile(lock.file); throw e; }
  return { ...r, close: async () => { try { await r.close(); } finally { releasePidFile(lock.file); } } };
}

async function startHeld(o, config) {
  const dir = o.hookDir;
  const log = o.log ?? (() => {});
  const now = o.now ?? (() => Math.floor(Date.now() / 1000));
  let waitS;
  try { waitS = hookWaitOf(o.env?.[HOOK_WAIT_VAR]); } catch (e) { throw new HookRunnerError(e.message); }
  const read = (f) => { try { return new Uint8Array(readFileSync(join(dir, f))); } catch { throw new HookRunnerError(`${join(dir, f)} cannot be read`); } };
  const key = (f) => { try { return createPrivateKey(readFileSync(join(dir, f))); } catch { throw new HookRunnerError(`the key ${f} cannot be read`); } };
  const issuerSigner = signerOf(key(HOOK_FILES.issuerKey));
  writeIssuerPin(dir, HOOK_FILES.issuerKey); // a directory made before gate-provision-1 has no pin.json
  let ownerKey;
  try { ownerKey = createPublicKey(readFileSync(join(dir, HOOK_FILES.ownerKey))); } catch { throw new HookRunnerError(`${HOOK_FILES.ownerKey} is not a public key`); }
  const executorKey = key(HOOK_FILES.executorKey);
  if (executorKey.asymmetricKeyType !== 'ec') throw new HookRunnerError('the executor signing key is P-256 (the receipt is ESP256)');
  const executorSigner = signerOf(executorKey);
  const storeDir = join(dir, 'store');
  const iss = new Issuer({
    signer: issuerSigner, ownerKey, executorKeys: [executorSigner.coseKey], now,
    // MIP-HOOK-6: the soft store is observe only, and the inventory of the developer's machine is not read (never clean)
    // hook-gate-2: the approvals are measured against the approver's RP ID and page origin (MIP-SOLO-9), the profile the operator names
    config: {
      aud: config.aud, gateWindowS: waitS, enforcement: 'observe', inventory: () => 'unknown', consumptionPoints: { [HOOK_POINT_ID]: { kind: 'hook_gate', storeId: HOOK_STORE_ID } },
      rpId: config.approver.rp_id, profile: config.profile ?? 'team', ...(config.approver.origin ? { approvalOrigin: config.approver.origin } : {}),
    },
  });
  const policyBytes = read(HOOK_FILES.policy);
  const mandateBytes = read(HOOK_FILES.mandate);
  iss.loadPolicy(policyBytes);
  iss.installMandate(mandateBytes);
  if (!iss.mandate.payload.get('scope')?.get('workloads')?.includes(config.workload_id)) throw new HookRunnerError(`the hook service's workload ${config.workload_id} is not in the mandate's scope.workloads (MIP-PROTO-46 hook branch)`);
  const { store, fresh } = openFileStore({ dir: storeDir, storeId: HOOK_STORE_ID, signingKey: executorKey, now, anchorInterval: LEASE_SECONDS, verifyReattestation: (b) => Boolean(iss.openReattestation(b)), evidenceVerifier: (x) => iss.verifyEvidence(x) });
  const ids = store.disk.registered;
  writeStoreIds(dir, ids, now());
  const reattestation = existsSync(join(dir, HOOK_FILES.reattestation)) ? read(HOOK_FILES.reattestation) : null;
  const r = reattestation ? iss.openReattestation(reattestation) : null;
  if (!r || hex(r.get('counter_id')) !== hex(ids.counterId) || hex(r.get('chain_id')) !== hex(ids.chainId)) {
    throw new HookRunnerError(`E_REATTESTATION_REQUIRED: ${fresh ? 'the store was provisioned now' : 'the store'}: the owner signs a re-attestation of counter_id ${hex(ids.counterId)} and chain_id ${hex(ids.chainId)} into ${join(dir, HOOK_FILES.reattestation)} (MIP-PROTO-43): riftseal-provision store-attest --dir ${dir}, over the ids in ${STORE_IDS_FILE}`);
  }
  const controller = new Controller({ now, leaseSeconds: LEASE_SECONDS, verifyReattestation: (b) => Boolean(iss.openReattestation(b)) });
  controller.resume(HOOK_STORE_ID, store.disk.epoch);
  let lease = controller.acquire(HOOK_STORE_ID, `hook-writer-${process.pid}`, { store });
  iss.registerStore({ storeId: HOOK_STORE_ID, reattestation, epoch: lease.epoch });
  const h = store.lastHead;
  iss.setInitialAnchor(HOOK_STORE_ID, { size: h.size, root: h.storeRoot, counter: h.counter, chain: h.chain });
  const workspace = config.workspace;
  const cp = new ConsumptionPoint({
    id: HOOK_POINT_ID, store, now, timeErrorBound: 120, anchorGrace: iss.policy.payload.get('anchor_grace'), aud: config.aud,
    mandateDigest: iss.mandate.digest, mandate: iss.mandate.payload, targetScope: hookTargetScope({ workspace, toolName: '' }),
    lease: () => { if (now() >= lease.expiresAt - 120) lease = controller.acquire(HOOK_STORE_ID, lease.holder, { store }); return lease; },
    activate: async (m) => { const { status, body, hint } = activateInProcess(iss, m); if (hint) log(`activation rejected (issuer): ${hint}`); return { status, body }; },
  });
  const approver = o.approver ?? approverAgentClient({ port: config.approver.port, rpId: config.approver.rp_id, ca: read(HOOK_FILES.approverTlsCert), key: read(HOOK_FILES.agentKey), cert: read(HOOK_FILES.agentCert) });
  let service;
  try {
    service = new HookService({
      iss, cp, executorKey, executorKid: executorSigner.kid, workloadId: config.workload_id, workspace, file: join(storeDir, HOOK_PENDING_FILE), receiptDir: join(dir, 'receipts'),
      waitS, now, sleep: o.sleep, approver, sameMachine: config.same_machine, owner: ownerPin(ownerKey), issuerKey: issuerSigner,
      policyBytes, mandateBytes, mandateHistory: existsSync(join(dir, HOOK_FILES.mandateHistory)) ? [read(HOOK_FILES.mandateHistory)] : [], inventory: () => 'unknown', log, alert: o.alert,
    });
  } catch (e) {
    // fix-060 (review-060 Note 5): an unreadable hook-pending.json stops serve by name (E_STORE_FILE)
    if (e instanceof HookStateError) throw new HookRunnerError(e.message);
    throw e;
  }
  let issuerServer = null;
  if (config.issuer_listen) {
    const [host, port] = config.issuer_listen.split(':');
    issuerServer = createIssuerServer(iss, { key: read(HOOK_FILES.issuerTlsKey), cert: read(HOOK_FILES.issuerTlsCert), ca: read(HOOK_FILES.issuerClientCa) }, { routes: ['/v1/approval'], log });
    await new Promise((ok, fail) => { issuerServer.once('error', fail); issuerServer.listen(Number(port), host, ok); });
  }
  const socketPath = join(dir, HOOK_SOCKET);
  rmSync(socketPath, { force: true });
  const server = await serveHookGate(service, socketPath);
  service.start();
  log(`hook: serving ${workspace} on ${socketPath}; window ${waitS} s; store ${HOOK_STORE_ID}, writer epoch ${lease.epoch}, enforcement observe`);
  return {
    service, server, issuerServer, socketPath,
    close: async () => {
      service.stop();
      await new Promise((done) => server.close(done));
      if (issuerServer) await closeServer(issuerServer, { what: 'the hook issuer endpoint' });
      rmSync(socketPath, { force: true });
    },
  };
}

/** The owner's COSE key and kid (the bundle's pin) from its public key. */
function ownerPin(publicKey) {
  const coseKey = coseKeyFromKeyObject(publicKey);
  return { coseKey, kid: thumbprint(coseKey) };
}
