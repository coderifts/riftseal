// tool-gate-1 (MIP 1.2be, MIP-TOOL-1, MIP-TOOL-7): `riftseal-tool init --tool-dir <dir> --upstream-cmd <command> [--upstream-arg <arg>]...
// [--upstream-cwd <dir>] [--env-file <path>] --project-dir <dir> [--same-machine]`: a new tool directory (0700) with tool-config.json,
// the key and certificate material of the hook gate's layout (src/hook/init.js) and approver.env. The environment file is named, not
// copied, and only the names in it are printed. Not written: the owner's objects (MIP-DIV-21), and any file of the MCP client: init
// prints the command that adds the shim (--scope project: the project's .mcp.json, the project the gate is for). `check` is src/tool/check.js.
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, realpathSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { writeSynced } from '../durable-file.js';
import { approverPageCertificate, caCertificate, clientCertificate, ed25519, p256, privatePem, serverCertificate } from '../provision/material.js';
import { APPROVER_RP_ID, APPROVER_SPIFFE, PAGE_VALIDITY } from '../provision/approver-step.js';
import { EnvFileError, readEnvPath } from '../provision/env-file.js';
import { approverEnv, ownerCommands, shellWord } from '../hook/init.js';
import { GATE_PIN_FILE, provisionGateStore, STORE_IDS_FILE, writeIssuerPin } from '../gate-dir.js';
import { newestBuiltin, translatorDigest } from '../xlt/registry.js';
import { readToolConfig, TOOL_CONFIG_FILE, TOOL_CONFIG_FORMAT, TOOL_FILES, TOOL_STORE_ID } from './runner.js';
import { findCommand, resolveServer, UpstreamError } from './upstream.js';

/** The default ports of the gate's own approver instance and issuer endpoint (beside the hook gate's and the Gitea gate's). */
export const TOOL_INIT_PORTS = Object.freeze({ page: 8453, agent: 8454, issuer: 8455 });
export const TOOL_WORKLOAD = 'spiffe://riftseal.com/workload/tool-gate';
export const TOOL_AUD = 'riftseal:cp-tool-1';
const hex = (b) => Buffer.from(b).toString('hex');

export class ToolInitError extends Error {
  constructor(message) { super(message); this.name = 'ToolInitError'; }
}

/** The directories and the upstream of the options, resolved. */
function readOptions(o) {
  const dir = resolve(o.toolDir);
  if (existsSync(dir)) throw new ToolInitError(`${dir} exists: init does not write over a tool directory`);
  if (!existsSync(dirname(dir))) throw new ToolInitError(`${dirname(dir)} does not exist`);
  if (!existsSync(o.projectDir)) throw new ToolInitError(`the project directory ${o.projectDir} does not exist`);
  const project = realpathSync(o.projectDir);
  const real = join(realpathSync(dirname(dir)), dir.split(sep).at(-1));
  if (real === project || real.startsWith(`${project}${sep}`)) throw new ToolInitError(`the tool directory ${real} is inside the project directory ${project}: the keys would be in the tree the agent works in`);
  try {
    const command = findCommand(o.upstreamCmd);
    const envFile = o.envFile ? resolve(o.envFile) : null;
    const names = envFile ? Object.keys(readEnvPath(envFile)).sort() : [];
    const upstream = { command, args: [...(o.upstreamArgs ?? [])], cwd: resolve(o.upstreamCwd ?? project), ...(envFile ? { env_file: envFile } : {}) };
    return { real, project, upstream, names, server: resolveServer(upstream) };
  } catch (e) {
    if (e instanceof UpstreamError || e instanceof EnvFileError) throw new ToolInitError(e.message);
    throw e;
  }
}

/** The key and certificate files (the hook gate's layout). */
function writeMaterial(put, { now, rpId, ports, profile }) {
  const ca = p256(); const tls = p256(); const approverClient = p256(); const agent = p256(); const page = p256();
  put(TOOL_FILES.issuerKey, privatePem(ed25519().privateKey));
  put(TOOL_FILES.executorKey, privatePem(p256().privateKey));
  put(TOOL_FILES.issuerClientCa, caCertificate(ca.material, now), 0o644);
  put(TOOL_FILES.issuerTlsKey, privatePem(tls.privateKey));
  put(TOOL_FILES.issuerTlsCert, serverCertificate(ca.material, tls.material, [{ ip: '127.0.0.1' }, { dns: 'localhost' }], now), 0o644);
  put(TOOL_FILES.approverClientKey, privatePem(approverClient.privateKey));
  put(TOOL_FILES.approverClientCert, clientCertificate(ca.material, approverClient.material, APPROVER_SPIFFE, now), 0o644);
  put(TOOL_FILES.agentKey, privatePem(agent.privateKey));
  put(TOOL_FILES.agentCert, clientCertificate(ca.material, agent.material, TOOL_WORKLOAD, now), 0o644);
  put(TOOL_FILES.approverTlsKey, privatePem(page.privateKey));
  put(TOOL_FILES.approverTlsCert, approverPageCertificate(page.material, rpId, now, PAGE_VALIDITY), 0o644);
  put(TOOL_FILES.approverEnv, approverEnv({ rpId, ports, profile }).replace('the hook gate', 'the tool gate').replace('the hook directory', 'the tool directory'));
}

/**
 * @param o { toolDir, upstreamCmd, upstreamArgs [], upstreamCwd (default: the project directory), envFile, projectDir, sameMachine, ports,
 *   rpId, profile, nodePath, binPath, now (seconds), out (text) } @returns { toolDir, config, written, addCommand }
 */
export function initToolDir(o) {
  const { real, project, upstream, names, server } = readOptions(o);
  const ports = { ...TOOL_INIT_PORTS, ...(o.ports ?? {}) };
  const rpId = o.rpId ?? APPROVER_RP_ID;
  const profile = o.profile ?? 'team';
  const config = {
    format: TOOL_CONFIG_FORMAT, workload_id: TOOL_WORKLOAD, aud: TOOL_AUD, gate_id: randomBytes(8).toString('hex'), same_machine: o.sameMachine === true, project_dir: project, upstream,
    approver: { port: ports.agent, rp_id: rpId, origin: `https://${rpId}:${ports.page}` }, issuer_listen: `127.0.0.1:${ports.issuer}`, profile,
  };
  mkdirSync(real, { mode: 0o700 });
  mkdirSync(join(real, dirname(TOOL_FILES.issuerKey)), { recursive: true, mode: 0o700 });
  const written = [];
  const put = (rel, data, mode = 0o600) => { writeSynced(join(real, rel), data, mode); written.push(rel); };
  put(TOOL_CONFIG_FILE, `${JSON.stringify(config, null, 2)}\n`);
  readToolConfig(real);
  writeMaterial(put, { now: o.now(), rpId, ports, profile });
  // gate-provision-1 (MIP 1.2bj, U-245): the store with its two ids for the owner's store-attest, and the pin with the issuer key
  provisionGateStore({ dir: real, storeId: TOOL_STORE_ID, executorKeyFile: TOOL_FILES.executorKey, now: o.now });
  writeIssuerPin(real, TOOL_FILES.issuerKey);
  written.push('store/', STORE_IDS_FILE, GATE_PIN_FILE);
  const addCommand = `claude mcp add --scope project <name> -- ${[o.nodePath, o.binPath, 'shim', '--tool-dir', real].map(shellWord).join(' ')}`;
  o.out([
    `tool directory: ${real} (0700): workload ${TOOL_WORKLOAD}, aud ${TOOL_AUD}, same_machine ${config.same_machine}`,
    `upstream: ${JSON.stringify([server.command, ...server.args])} in ${server.cwd}, server_identity_hash ${hex(server.identityHash)}; the file's sha256 ${server.commandDigest} is information (U-234)`,
    `  the approvers and tool.json see these arguments: a secret belongs in the environment file. Environment file: ${upstream.env_file ? `${upstream.env_file} (not copied; names: ${names.join(', ') || 'none'})` : 'none'}`,
    `written: ${written.join(', ')} (the local CA's key is not kept)`,
    'not written: the owner\'s objects; the owner key is not on this machine (MIP-DIV-21). The owner signs, into the tool directory:',
    `  policy.cose and mandate.cose: the mandate's scope.workloads holds ${TOOL_WORKLOAD}, and the translator_digests hold mcp/1 ${hex(translatorDigest(newestBuiltin('mcp')))};`,
    '  mandate-history.cose and owner-public.pem beside them.',
    ...ownerCommands({ workload: TOOL_WORKLOAD, dir: real }),
    `then: from ${real}: riftseal-approver serve --env approver.env; ${[o.nodePath, o.binPath, 'serve', '--tool-dir', real].map(shellWord).join(' ')}`,
    'the client: remove its entry of the real server, and add the shim (init writes no file of the client):',
    `  ${addCommand}`, '',
  ].join('\n'));
  return { toolDir: real, config, written, addCommand };
}
