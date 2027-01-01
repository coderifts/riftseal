// tool-gate-1 (MIP 1.2be): the local runner of the MCP tool gate. `riftseal-tool serve --tool-dir <dir>` starts, in one process, the
// issuer (the owner-signed policy and mandate of the tool directory), the persisted software store (observe only: MIP-PROTO-19), the
// consumption point cp-tool-1, the gate (src/tool/service.js) and its unix socket, and the approver connection; the pattern of
// src/forge/gitea/runner.js. The tool directory (riftseal-tool init writes all of it but the owner's objects):
//   tool-config.json  { format: riftseal-tool-config/1, workload_id, aud, gate_id, same_machine, project_dir, upstream { command, args,
//                       cwd, env_file? }, approver { port, rp_id, origin? }, issuer_listen?, profile? }
//   owner-public.pem, policy.cose, mandate.cose, mandate-history.cose, store-reattestation.cose (after the first start)
//   store-ids.json, pin.json (gate-provision-1, src/gate-dir.js: unsigned, for the owner's side and the verifier)
//   .coderifts/keys/, approver.env, store/ (the consumption store, tool-pending.json), receipts/, tool.sock, tool-serve.pid
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { chmodSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { Issuer } from '../issuer/issuer.js';
import { activateInProcess } from '../issuer/activation.js';
import { createIssuerServer } from '../issuer/server.js';
import { signerOf } from '../issuer/github/runtime.js';
import { LIVE_KEY_DIR } from '../issuer/github/config.js';
import { originIssue } from '../approver/config.js';
import { openFileStore } from '../store/soft/file-store.js';
import { Controller } from '../store/soft/controller.js';
import { ConsumptionPoint } from '../executor/consumption-point.js';
import { approverAgentClient } from '../approver/client.js';
import { closeServer } from '../server-close.js';
import { coseKeyFromKeyObject, thumbprint } from '../thumbprint.js';
import { holdPidFile, releasePidFile } from '../store-lock.js';
import { HOOK_FILES } from '../hook/runner.js';
import { STORE_IDS_FILE, writeIssuerPin, writeStoreIds } from '../gate-dir.js';
import { ForgeStateError } from '../forge/core.js';
import { EnvFileError } from '../provision/env-file.js';
import { serveToolGate } from './channel.js';
import { ToolGate, TOOL_PENDING_FILE, TOOL_POINT_ID, TOOL_RESPONSE_WAIT_DEFAULT_S, TOOL_RESPONSE_WAIT_VAR, TOOL_WAIT_VAR, toolResponseWaitOf, toolTargetScope, toolWaitOf } from './service.js';
import { resolveServer, startUpstream, UpstreamError, upstreamEnv } from './upstream.js';

export const TOOL_CONFIG_FILE = 'tool-config.json';
export const TOOL_CONFIG_FORMAT = 'riftseal-tool-config/1';
export const TOOL_SOCKET = 'tool.sock';
export const TOOL_STORE_ID = 'tool-store-1';
export const TOOL_SERVE_PID = 'tool-serve.pid';
export const TOOL_FILES = Object.freeze({ ...HOOK_FILES, agentKey: `${LIVE_KEY_DIR}/tool-agent.key.pem`, agentCert: `${LIVE_KEY_DIR}/tool-agent.cert.pem` });
const LEASE_SECONDS = 3600;
const LISTEN = /^127\.0\.0\.1:\d{1,5}$/;
const hex = (b) => Buffer.from(b).toString('hex');

export class ToolRunnerError extends Error {
  constructor(message) { super(message); this.name = 'ToolRunnerError'; }
}

const absolute = (p) => typeof p === 'string' && isAbsolute(p);
const upstreamOk = (u) => u && absolute(u.command) && Array.isArray(u.args) && u.args.every((a) => typeof a === 'string') && absolute(u.cwd) && (u.env_file === undefined || absolute(u.env_file));

/** The tool directory's configuration, checked. */
export function readToolConfig(dir) {
  let c;
  try { c = JSON.parse(readFileSync(join(dir, TOOL_CONFIG_FILE), 'utf8')); } catch { throw new ToolRunnerError(`${join(dir, TOOL_CONFIG_FILE)} cannot be read as JSON`); }
  const ok = c?.format === TOOL_CONFIG_FORMAT && typeof c.workload_id === 'string' && typeof c.aud === 'string' && /^[0-9a-f]{16}$/.test(c.gate_id ?? '')
    && typeof c.same_machine === 'boolean' && absolute(c.project_dir) && upstreamOk(c.upstream) && Number.isSafeInteger(c.approver?.port) && typeof c.approver?.rp_id === 'string'
    && (c.approver.origin === undefined || typeof c.approver.origin === 'string') && (c.issuer_listen === undefined || LISTEN.test(c.issuer_listen)) && (c.profile === undefined || ['team', 'solo'].includes(c.profile));
  if (!ok) throw new ToolRunnerError(`${TOOL_CONFIG_FILE} is not a ${TOOL_CONFIG_FORMAT} object with workload_id, aud, gate_id (16 hex characters), same_machine, project_dir, upstream { command, args, cwd, env_file? } with absolute paths, approver { port, rp_id, origin? }, an optional issuer_listen 127.0.0.1:<port> and an optional profile team or solo`);
  if (c.approver.origin !== undefined) {
    let port = null;
    try { port = Number(new URL(c.approver.origin).port || 443); } catch { port = null; }
    const why = originIssue(c.approver.origin, c.approver.rp_id, port);
    if (why) throw new ToolRunnerError(`${TOOL_CONFIG_FILE}: approver.origin: ${why}`);
  }
  return c;
}

/**
 * @param o { toolDir, env (the two windows; PATH, HOME, LANG and TMPDIR for the upstream), now (seconds), log, approver (a test's
 *   { submit, take }), sleep } @returns { gate, server, issuerServer, socketPath, config, close }
 */
export async function startToolRunner(o) {
  const config = readToolConfig(o.toolDir);
  const lock = holdPidFile(o.toolDir, {
    name: TOOL_SERVE_PID,
    held: (pid, file) => new ToolRunnerError(`another riftseal-tool serve runs on ${o.toolDir} (process ${pid}, ${file}): a second serve does not start on the same tool directory; nothing was started`),
  });
  let r;
  try { r = await startHeld(o, config); } catch (e) { releasePidFile(lock.file); throw e; }
  return { ...r, close: async () => { try { await r.close(); } finally { releasePidFile(lock.file); } } };
}

/** The windows, the upstream as it is on this machine and its environment. */
function upstreamOf(o, config) {
  const env = o.env ?? {};
  try {
    const { command, args, cwd, env_file: envFile = null } = config.upstream;
    return { waitS: toolWaitOf(env[TOOL_WAIT_VAR]), responseWaitS: toolResponseWaitOf(env[TOOL_RESPONSE_WAIT_VAR]), server: resolveServer({ command, args, cwd }), childEnv: upstreamEnv({ envFile, env }) };
  } catch (e) {
    if (e instanceof RangeError || e instanceof UpstreamError || e instanceof EnvFileError) throw new ToolRunnerError(e.message);
    throw e;
  }
}

/** The store of the tool directory under its owner's re-attestation, with its lease. */
function openStore({ dir, iss, executorKey, now, read }) {
  const verifyReattestation = (b) => Boolean(iss.openReattestation(b));
  const { store, fresh } = openFileStore({ dir: join(dir, 'store'), storeId: TOOL_STORE_ID, signingKey: executorKey, now, anchorInterval: LEASE_SECONDS, verifyReattestation, evidenceVerifier: (x) => iss.verifyEvidence(x) });
  const ids = store.disk.registered;
  writeStoreIds(dir, ids, now());
  const reattestation = existsSync(join(dir, TOOL_FILES.reattestation)) ? read(TOOL_FILES.reattestation) : null;
  const ra = reattestation ? iss.openReattestation(reattestation) : null;
  if (!ra || hex(ra.get('counter_id')) !== hex(ids.counterId) || hex(ra.get('chain_id')) !== hex(ids.chainId)) {
    throw new ToolRunnerError(`E_REATTESTATION_REQUIRED: ${fresh ? 'the store was provisioned now' : 'the store'}: the owner signs a re-attestation of counter_id ${hex(ids.counterId)} and chain_id ${hex(ids.chainId)} into ${join(dir, TOOL_FILES.reattestation)} (MIP-PROTO-43): riftseal-provision store-attest --dir ${dir}, over the ids in ${STORE_IDS_FILE}`);
  }
  const controller = new Controller({ now, leaseSeconds: LEASE_SECONDS, verifyReattestation });
  controller.resume(TOOL_STORE_ID, store.disk.epoch);
  let lease = controller.acquire(TOOL_STORE_ID, `tool-writer-${process.pid}`, { store });
  iss.registerStore({ storeId: TOOL_STORE_ID, reattestation, epoch: lease.epoch });
  const h = store.lastHead;
  iss.setInitialAnchor(TOOL_STORE_ID, { size: h.size, root: h.storeRoot, counter: h.counter, chain: h.chain });
  return { store, epoch: lease.epoch, lease: () => { if (now() >= lease.expiresAt - 120) lease = controller.acquire(TOOL_STORE_ID, lease.holder, { store }); return lease; } };
}

/** The gate's own keys and the owner's public key, each read and of its type. */
export function readToolKeys(dir) {
  const key = (f) => { try { return createPrivateKey(readFileSync(join(dir, f))); } catch { throw new ToolRunnerError(`the key ${f} cannot be read`); } };
  const issuerSigner = signerOf(key(TOOL_FILES.issuerKey));
  const executorKey = key(TOOL_FILES.executorKey);
  if (executorKey.asymmetricKeyType !== 'ec') throw new ToolRunnerError('the executor signing key is P-256 (the receipt is ESP256)');
  return { issuerSigner, executorKey, executorSigner: signerOf(executorKey) };
}

/** The issuer of the tool directory with the owner's policy and mandate loaded; the serve and the check read them the same way. */
export function toolIssuer({ dir, config, now, read, keys, responseWaitS = TOOL_RESPONSE_WAIT_DEFAULT_S }) {
  let ownerKey;
  try { ownerKey = createPublicKey(readFileSync(join(dir, TOOL_FILES.ownerKey))); } catch { throw new ToolRunnerError(`${TOOL_FILES.ownerKey} is not a public key`); }
  const iss = new Issuer({
    signer: keys.issuerSigner, ownerKey, executorKeys: [keys.executorSigner.coseKey], now,
    config: {
      aud: config.aud, gateWindowS: responseWaitS, enforcement: 'observe', inventory: () => 'unknown', consumptionPoints: { [TOOL_POINT_ID]: { kind: 'tool_gate', storeId: TOOL_STORE_ID } },
      rpId: config.approver.rp_id, profile: config.profile ?? 'team', ...(config.approver.origin ? { approvalOrigin: config.approver.origin } : {}),
    },
  });
  const policyBytes = read(TOOL_FILES.policy);
  const mandateBytes = read(TOOL_FILES.mandate);
  iss.loadPolicy(policyBytes);
  iss.installMandate(mandateBytes);
  if (!iss.mandate.payload.get('scope')?.get('workloads')?.includes(config.workload_id)) throw new ToolRunnerError(`the tool gate's workload ${config.workload_id} is not in the mandate's scope.workloads (MIP-PROTO-46 tool branch)`);
  return { iss, ownerKey, policyBytes, mandateBytes };
}

/** A file of the tool directory as bytes. */
export const readerOf = (dir) => (f) => { try { return new Uint8Array(readFileSync(join(dir, f))); } catch { throw new ToolRunnerError(`${join(dir, f)} cannot be read`); } };

async function startHeld(o, config) {
  const dir = o.toolDir;
  const log = o.log ?? (() => {});
  const now = o.now ?? (() => Math.floor(Date.now() / 1000));
  const { waitS, responseWaitS, server, childEnv } = upstreamOf(o, config);
  const read = readerOf(dir);
  const keys = readToolKeys(dir);
  const { issuerSigner, executorKey, executorSigner } = keys;
  writeIssuerPin(dir, TOOL_FILES.issuerKey); // a directory made before gate-provision-1 has no pin.json
  const { iss, ownerKey, policyBytes, mandateBytes } = toolIssuer({ dir, config, now, read, keys, responseWaitS });
  const { store, epoch, lease } = openStore({ dir, iss, executorKey, now, read });
  const cp = new ConsumptionPoint({
    id: TOOL_POINT_ID, store, now, timeErrorBound: 120, anchorGrace: iss.policy.payload.get('anchor_grace'), aud: config.aud, mandateDigest: iss.mandate.digest, mandate: iss.mandate.payload,
    targetScope: toolTargetScope({ identityHash: server.identityHash, toolName: '' }), lease,
    activate: async (m) => { const { status, body, hint } = activateInProcess(iss, m); if (hint) log(`activation rejected (issuer): ${hint}`); return { status, body }; },
  });
  const approver = o.approver ?? approverAgentClient({ port: config.approver.port, rpId: config.approver.rp_id, ca: read(TOOL_FILES.approverTlsCert), key: read(TOOL_FILES.agentKey), cert: read(TOOL_FILES.agentCert) });
  const ownerCose = coseKeyFromKeyObject(ownerKey);
  let gate;
  try {
    gate = new ToolGate({
      iss, cp, executorKey, executorKid: executorSigner.kid, workloadId: config.workload_id, approver, file: join(dir, 'store', TOOL_PENDING_FILE), receiptDir: join(dir, 'receipts'),
      server, startUpstream: (on) => startUpstream({ server, env: childEnv, ...on }), gateId: config.gate_id, sameMachine: config.same_machine, waitS, responseWaitS, now, sleep: o.sleep,
      uid: process.getuid?.() ?? null, ownerPin: { coseKey: ownerCose, kid: thumbprint(ownerCose) }, issuerKey: issuerSigner, policyBytes, mandateBytes,
      mandateHistory: existsSync(join(dir, TOOL_FILES.mandateHistory)) ? [read(TOOL_FILES.mandateHistory)] : [], log, alert: o.alert,
    });
  } catch (e) {
    if (e instanceof ForgeStateError) throw new ToolRunnerError(e.message);
    throw e;
  }
  await gate.tick(); // the records a stop left behind, before a client connects
  let issuerServer = null;
  if (config.issuer_listen) {
    const [host, port] = config.issuer_listen.split(':');
    issuerServer = createIssuerServer(iss, { key: read(TOOL_FILES.issuerTlsKey), cert: read(TOOL_FILES.issuerTlsCert), ca: read(TOOL_FILES.issuerClientCa) }, { routes: ['/v1/approval'], log });
    await new Promise((ok, fail) => { issuerServer.once('error', fail); issuerServer.listen(Number(port), host, ok); });
  }
  const socketPath = join(dir, TOOL_SOCKET);
  rmSync(socketPath, { force: true });
  const socket = await serveToolGate(gate, socketPath);
  chmodSync(socketPath, 0o600);
  gate.start();
  log(`tool: serving ${JSON.stringify([server.command, ...server.args])} in ${server.cwd} on ${socketPath}; server_identity_hash ${hex(server.identityHash)}; environment names: ${Object.keys(childEnv).sort().join(', ')}; window ${waitS} s, response window ${responseWaitS} s; store ${TOOL_STORE_ID}, writer epoch ${epoch}, enforcement observe`);
  return {
    gate, server: socket, issuerServer, socketPath, config,
    close: async () => {
      // the socket stops taking connections first; one that is there and says hello from now on is ended (gate.stopping)
      const closed = new Promise((done) => socket.close(done));
      await gate.stop();
      for (const s of socket.sockets) s.destroy();
      await closed;
      if (issuerServer) await closeServer(issuerServer, { what: 'the tool gate issuer endpoint' });
      rmSync(socketPath, { force: true });
    },
  };
}
