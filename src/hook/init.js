// hook-gate-2 (MIP 1.2bb, MIP-HOOK-4, MIP-HOOK-5): `riftseal-hook init --hook-dir <dir> --project-dir <dir> [--same-machine]`. It
// makes a new hook directory and prints the hooks entries the operator puts into a Claude Code settings file; it never writes a settings
// file and nothing under ~/.claude. In the directory:
//   hook-config.json (riftseal-hook-config/1), approver.env (the environment file of the gate's own approver service instance), and the
//   key and certificate material in the runtime's layout (.coderifts/keys/): the issuer's Ed25519 signing key, the executor's P-256 key,
//   a local CA (its key is not kept) and, from it, the issuer endpoint's certificate for 127.0.0.1 and localhost, the approver
//   service's client certificate (SPIFFE spiffe://riftseal.com/workload/approver) and the hook service's client certificate (its
//   workload's SPIFFE ID); the approver page's self-signed certificate for its RP ID. The material follows src/provision/material.js.
//   gate-provision-1 (MIP 1.2bj, U-245): store/ (the gate's store, provisioned), store-ids.json (its two ids for the owner's
//   store-attest) and pin.json (the verifier's pin with the gate's issuer key; sign --dir completes it), src/gate-dir.js.
// Not written: the owner's objects (policy.cose, mandate.cose, mandate-history.cose, owner-public.pem). The owner key is not on this
// machine (MIP-DIV-21); the output names what the owner signs and the riftseal-provision steps that put the hook workload into
// scope.workloads, and store-reattestation.cose is store-attest's.
import { existsSync, mkdirSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { writeSynced } from '../durable-file.js';
import { approverPageCertificate, caCertificate, clientCertificate, ed25519, p256, privatePem, serverCertificate } from '../provision/material.js';
import { APPROVER_RP_ID, APPROVER_SPIFFE, PAGE_VALIDITY } from '../provision/approver-step.js';
import { newestBuiltin, translatorDigest } from '../xlt/registry.js';
import { canonicalPath, HookInputError } from './input.js';
import { HOOK_CONFIG_FILE, HOOK_CONFIG_FORMAT, HOOK_FILES, HOOK_STORE_ID } from './runner.js';
import { GATE_PIN_FILE, provisionGateStore, STORE_IDS_FILE, writeIssuerPin } from '../gate-dir.js';
import { HOOK_TIMEOUT_MARGIN_S, HOOK_WAIT_DEFAULT_S } from './service.js';

/** The default ports of the gate's own approver instance and issuer endpoint (beside the hosted approver's 8444 and 8445). */
export const HOOK_INIT_PORTS = Object.freeze({ page: 8446, agent: 8447, issuer: 8448 });
export const HOOK_WORKLOAD = 'spiffe://riftseal.com/workload/hook-gate';
export const HOOK_AUD = 'riftseal:cp-hook-1';
/** The tools the gate's entries match: exact names in one group, the MCP tools in a second (a matcher with regex characters is not anchored). */
export const HOOK_MATCHERS = Object.freeze(['Bash|Edit|Write|REPL', 'mcp__.*']);
export const HOOK_EVENTS = Object.freeze(['PreToolUse', 'PostToolUse', 'PostToolUseFailure']);
const hex = (b) => Buffer.from(b).toString('hex');

export class HookInitError extends Error {
  constructor(message) { super(message); this.name = 'HookInitError'; }
}

/** A shell word in single quotes (a path with a space or a quote stays one word). */
export const shellWord = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;

/** The command of one entry: node, the bin's absolute path, the subcommand and the hook directory. */
export const hookCommand = ({ nodePath, binPath, hookDir, sub }) => `${shellWord(nodePath)} ${shellWord(binPath)} ${sub} --hook-dir ${shellWord(hookDir)}`;

/**
 * The hooks object of a settings file (MIP-HOOK-5): for each event two matcher groups, each with one command handler, onFailure
 * "block" and the timeout of the window + 30 s.
 */
export function hookSettings({ nodePath, binPath, hookDir, waitS = HOOK_WAIT_DEFAULT_S }) {
  const handler = (sub) => ({ type: 'command', command: hookCommand({ nodePath, binPath, hookDir, sub }), timeout: waitS + HOOK_TIMEOUT_MARGIN_S, onFailure: 'block' });
  return { hooks: Object.fromEntries(HOOK_EVENTS.map((e) => [e, HOOK_MATCHERS.map((matcher) => ({ matcher, hooks: [handler(e === 'PreToolUse' ? 'pre' : 'post')] }))])) };
}

/** The approver service's environment file of the gate (src/approver/config.js names), relative to the hook directory. */
export function approverEnv({ rpId, ports, profile }) {
  return [
    '# the approver service of the hook gate: riftseal-approver serve --env approver.env, run from the hook directory',
    `RIFTSEAL_RUNTIME_DIR=.`,
    `RIFTSEAL_RUNTIME_PROFILE=${profile}`,
    `RIFTSEAL_RUNTIME_RP_ID=${rpId}`,
    `RIFTSEAL_RUNTIME_APPROVAL_ORIGIN=https://${rpId}:${ports.page}`,
    `RIFTSEAL_RUNTIME_APPROVER_PORT=${ports.page}`,
    `RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT=${ports.agent}`,
    `RIFTSEAL_RUNTIME_APPROVER_TLS_CERT=${HOOK_FILES.approverTlsCert}`,
    `RIFTSEAL_RUNTIME_APPROVER_TLS_KEY=${HOOK_FILES.approverTlsKey}`,
    `RIFTSEAL_RUNTIME_APPROVER_ISSUER=127.0.0.1:${ports.issuer}`,
    `RIFTSEAL_RUNTIME_APPROVER_CLIENT_CERT=${HOOK_FILES.approverClientCert}`,
    `RIFTSEAL_RUNTIME_APPROVER_CLIENT_KEY=${HOOK_FILES.approverClientKey}`,
    `RIFTSEAL_RUNTIME_APPROVER_MANDATE=${HOOK_FILES.mandate}`,
    '# riftseal-approver enroll reads these two, serve does not: the FIDO MDS3 entries you provide, and the credentials file it writes',
    'RIFTSEAL_RUNTIME_APPROVER_MDS=approver-mds.json',
    'RIFTSEAL_RUNTIME_APPROVER_CREDENTIALS=approver-credentials.json',
    '',
  ].join('\n');
}

/** gate-provision-1: the commands of the owner's side for a gate directory, as both gates' init prints them. */
export const ownerCommands = ({ workload, dir }) => [
  `  With riftseal-provision, in a base of the owner's (keys done; no GitHub App is needed): agent invite --spiffe ${workload} --out <file>,`,
  '  the enrollment (riftseal-agent enroll --dir <dir> --invite <file>), agent approve --request <file> --out <dir> (for two gates, both',
  '  workloads before sign), then:',
  `    riftseal-provision sign --gates --credentials <file> --dir ${shellWord(dir)}   (the four files copied here, ${GATE_PIN_FILE} completed)`,
  `    riftseal-provision store-attest --dir ${shellWord(dir)}   (store-reattestation.cose over the ids in ${STORE_IDS_FILE}, MIP-PROTO-43)`,
];

/**
 * @param o { hookDir, projectDir, sameMachine, ports, rpId, profile, waitS, nodePath, binPath, now (seconds), out (text) }
 * @returns { config, settings, written }
 */
export function initHookDir(o) {
  const hookDir = resolve(o.hookDir);
  if (existsSync(hookDir)) throw new HookInitError(`${hookDir} exists: init does not write over a hook directory`);
  if (!existsSync(dirname(hookDir))) throw new HookInitError(`${dirname(hookDir)} does not exist`);
  let workspace;
  try { workspace = canonicalPath(resolve(o.projectDir), 'the project directory'); } catch (e) { throw new HookInitError(e instanceof HookInputError ? e.message.replace(/^E_INPUT: /, '') : e.message); }
  const parent = canonicalPath(dirname(hookDir), 'the hook directory\'s parent');
  const real = join(parent, hookDir.split(sep).at(-1));
  if (real === workspace || real.startsWith(`${workspace}${sep}`)) throw new HookInitError(`the hook directory ${real} is inside the project directory ${workspace}: the keys would be in the tree the agent works in`);
  const ports = { ...HOOK_INIT_PORTS, ...(o.ports ?? {}) };
  const rpId = o.rpId ?? APPROVER_RP_ID;
  const profile = o.profile ?? 'team';
  const waitS = o.waitS ?? HOOK_WAIT_DEFAULT_S;
  const now = o.now();
  mkdirSync(real, { mode: 0o700 });
  mkdirSync(join(real, dirname(HOOK_FILES.issuerKey)), { recursive: true, mode: 0o700 });
  const written = [];
  const put = (rel, data, mode = 0o600) => { writeSynced(join(real, rel), data, mode); written.push(rel); };
  const ca = p256(); const tls = p256(); const approverClient = p256(); const agent = p256(); const page = p256();
  put(HOOK_FILES.issuerKey, privatePem(ed25519().privateKey));
  put(HOOK_FILES.executorKey, privatePem(p256().privateKey));
  put(HOOK_FILES.issuerClientCa, caCertificate(ca.material, now), 0o644);
  put(HOOK_FILES.issuerTlsKey, privatePem(tls.privateKey));
  put(HOOK_FILES.issuerTlsCert, serverCertificate(ca.material, tls.material, [{ ip: '127.0.0.1' }, { dns: 'localhost' }], now), 0o644);
  put(HOOK_FILES.approverClientKey, privatePem(approverClient.privateKey));
  put(HOOK_FILES.approverClientCert, clientCertificate(ca.material, approverClient.material, APPROVER_SPIFFE, now), 0o644);
  put(HOOK_FILES.agentKey, privatePem(agent.privateKey));
  put(HOOK_FILES.agentCert, clientCertificate(ca.material, agent.material, HOOK_WORKLOAD, now), 0o644);
  put(HOOK_FILES.approverTlsKey, privatePem(page.privateKey));
  put(HOOK_FILES.approverTlsCert, approverPageCertificate(page.material, rpId, now, PAGE_VALIDITY), 0o644);
  const config = {
    format: HOOK_CONFIG_FORMAT, workload_id: HOOK_WORKLOAD, aud: HOOK_AUD, workspace, same_machine: o.sameMachine === true,
    approver: { port: ports.agent, rp_id: rpId, origin: `https://${rpId}:${ports.page}` }, issuer_listen: `127.0.0.1:${ports.issuer}`, profile,
  };
  put(HOOK_CONFIG_FILE, `${JSON.stringify(config, null, 2)}\n`);
  put(HOOK_FILES.approverEnv, approverEnv({ rpId, ports, profile }));
  provisionGateStore({ dir: real, storeId: HOOK_STORE_ID, executorKeyFile: HOOK_FILES.executorKey, now: o.now });
  writeIssuerPin(real, HOOK_FILES.issuerKey);
  written.push('store/', STORE_IDS_FILE, GATE_PIN_FILE);
  const settings = hookSettings({ nodePath: o.nodePath, binPath: o.binPath, hookDir: real, waitS });
  const hook = newestBuiltin('hook');
  o.out(`hook directory: ${real} (0700): workspace ${workspace}, workload ${HOOK_WORKLOAD}, aud ${HOOK_AUD}, same_machine ${config.same_machine}\n`);
  o.out(`written: ${written.join(', ')} (the local CA's key is not kept)\n`);
  o.out([
    'not written: the owner\'s objects; the owner key is not on this machine (MIP-DIV-21). The owner signs, into the hook directory:',
    `  policy.cose and mandate.cose: the mandate's scope.workloads holds ${HOOK_WORKLOAD}, and the policy's or the mandate's translator_digests hold hook/1 ${hex(translatorDigest(hook))};`,
    '  mandate-history.cose and owner-public.pem beside them.',
    ...ownerCommands({ workload: HOOK_WORKLOAD, dir: real }),
    '',
  ].join('\n'));
  o.out(`settings: paste these hooks into a Claude Code settings file (the project's .claude/settings.json or your user settings); riftseal-hook writes no settings file. The timeout is RIFTSEAL_HOOK_WAIT_S ${waitS} + ${HOOK_TIMEOUT_MARGIN_S}; serve with the same RIFTSEAL_HOOK_WAIT_S.\n`);
  o.out(`${JSON.stringify(settings, null, 2)}\n`);
  o.out('optional: an "if" field on a handler narrows it to the calls a permission rule names, for example "if": "Bash(git *)" on the PreToolUse handler of the first group; a call it does not name is not gated, and its Post finds no record and writes nothing.\n');
  o.out(`then: from ${real}: riftseal-approver serve --env approver.env; riftseal-hook serve --hook-dir ${real}; riftseal-hook check --hook-dir ${real} --settings <file>\n`);
  return { hookDir: real, config, settings, written };
}
