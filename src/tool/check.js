// tool-gate-2 (MIP 1.2be, MIP-TOOL-1, MIP-TOOL-7): `riftseal-tool check --tool-dir <dir>`, one PASS or FAIL line per step in the form of
// riftseal-gitea check, then a SUMMARY; a FAIL names the section of the docs that sets the step up; exit 0 only when every step is PASS.
//   (a) config         the tool directory, its tool-config.json and the gate's own keys and certificates are read
//   (b) upstream       the realpath of the server's command is there and executable, its working directory is a directory
//   (c) env file       the environment file is 0600, of this uid, and has the KEY=value grammar (PASS when none is configured)
//   (d) directory      the tool directory is 0700
//   (e) approver       the approver service's agent API answers over mTLS
//   (f) mandate        the owner-signed policy and mandate load as the serve loads them, scope.workloads holds the tool gate's workload
//   (g) translator     mcp/1's digest is on the signed translator list
//   (h) owner files    owner-public.pem and mandate-history.cose are there
//   (i) reattestation  store-reattestation.cose is there, signed by the owner over the ids of the store; or no serve has run yet, and the
//                      step says what the first one does. One of the two without the other is a FAIL: the serve does not start.
//                      fix-080: the store's counter.json is read too: missing, unreadable, of another store or not at the store's last
//                      head is a FAIL. The other states in which a serve stops are in the docs section, and are not looked at here
// It starts nothing, calls no tool and writes nothing. No line has a value of the environment file.
import { createPublicKey } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { approverAgentClient } from '../approver/client.js';
import { ownerObjects } from '../approver/approval.js';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { TYP } from '../issuer/constants.js';
import { readEnvPath } from '../provision/env-file.js';
import { decodeState, loadTpm, STORE_COMMIT_FILE, STORE_FILES } from '../store/soft/file-store.js';
import { newestBuiltin, translatorDigest } from '../xlt/registry.js';
import { readerOf, readToolConfig, readToolKeys, TOOL_FILES, toolIssuer } from './runner.js';
import { resolveServer } from './upstream.js';

export const OPERATOR_SIDE_DOC = 'docs/tool-gate.md#the-operator-side';
export const TOOL_CHECK_STEPS = Object.freeze(['(a) config', '(b) upstream', '(c) env file', '(d) directory', '(e) approver', '(f) mandate', '(g) translator', '(h) owner files', '(i) reattestation']);
const NO_CONFIG = 'no valid tool-config.json';
const hex = (b) => Buffer.from(b).toString('hex');
const modeOf = (path) => statSync(path).mode & 0o777;
const octal = (mode) => `0${mode.toString(8)}`;

function checkConfig({ dir, config, configError }) {
  readdirSync(dir);
  if (!config) throw configError;
  readToolKeys(dir);
  const read = readerOf(dir);
  for (const f of [TOOL_FILES.approverTlsCert, TOOL_FILES.agentKey, TOOL_FILES.agentCert, ...(config.issuer_listen ? [TOOL_FILES.issuerTlsKey, TOOL_FILES.issuerTlsCert, TOOL_FILES.issuerClientCa] : [])]) read(f);
  return [true, `${dir}: workload ${config.workload_id}, aud ${config.aud}`];
}

function checkUpstream({ config }) {
  if (!config) return [false, NO_CONFIG];
  const s = resolveServer(config.upstream);
  return [true, `${JSON.stringify([s.command, ...s.args])} in ${s.cwd}, server_identity_hash ${hex(s.identityHash)}`];
}

function checkEnvFile({ config, uid }) {
  if (!config) return [false, NO_CONFIG];
  const file = config.upstream.env_file;
  if (!file) return [true, 'no environment file is configured'];
  const { uid: owner } = statSync(file);
  const mode = modeOf(file);
  if (mode !== 0o600) return [false, `${file} is ${octal(mode)}, not 0600`];
  if (owner !== uid) return [false, `${file} is of uid ${owner}, not of this uid (${uid})`];
  return [true, `${file} is 0600, of uid ${uid}; names: ${Object.keys(readEnvPath(file)).sort().join(', ') || 'none'}`];
}

function checkDirectory({ dir }) {
  const mode = modeOf(dir);
  return [mode === 0o700, `${dir} is ${octal(mode)}${mode === 0o700 ? '' : ', not 0700'}`];
}

async function checkApprover({ dir, config, approver }) {
  if (!config) return [false, NO_CONFIG];
  const read = (f) => readFileSync(join(dir, f));
  const { port, rp_id: rpId } = config.approver;
  const api = approver ?? approverAgentClient({ port, rpId, ca: read(TOOL_FILES.approverTlsCert), key: read(TOOL_FILES.agentKey), cert: read(TOOL_FILES.agentCert) });
  let r;
  try { r = await api.take('0000000000000000'); } catch (e) { r = { error: e.message }; }
  return r?.status === 404 ? [true, `the agent API on port ${port} answers over mTLS`]
    : [false, `the agent API on port ${port} does not answer as expected (${r?.error ?? `HTTP ${r?.status}`}): riftseal-approver serve --env approver.env, run from ${dir}`];
}

const ownerKeyOf = (dir) => createPublicKey(readFileSync(join(dir, TOOL_FILES.ownerKey)));
const signedObjects = (dir) => ownerObjects({ policyBytes: new Uint8Array(readFileSync(join(dir, TOOL_FILES.policy))), mandateBytes: new Uint8Array(readFileSync(join(dir, TOOL_FILES.mandate))), ownerKey: ownerKeyOf(dir) });

function checkMandate({ dir, config }) {
  if (!config) return [false, NO_CONFIG];
  const workloads = signedObjects(dir).mandate.get('scope')?.get('workloads') ?? [];
  if (!workloads.includes(config.workload_id)) return [false, `scope.workloads does not hold ${config.workload_id}`];
  toolIssuer({ dir, config, now: () => Math.floor(Date.now() / 1000), read: readerOf(dir), keys: readToolKeys(dir) });
  return [true, `the policy and the mandate load; scope.workloads holds ${config.workload_id}`];
}

function checkTranslator({ dir }) {
  const { policy, mandate } = signedObjects(dir);
  const mcp = hex(translatorDigest(newestBuiltin('mcp')));
  const pinned = [policy, mandate].some((p) => (p.get('translator_digests') ?? []).some((d) => hex(d) === mcp));
  return [pinned, `mcp/1 (${mcp}) is ${pinned ? '' : 'not '}on the signed translator list`];
}

function checkOwnerFiles({ dir }) {
  ownerKeyOf(dir);
  if (!existsSync(join(dir, TOOL_FILES.mandateHistory))) return [false, `${join(dir, TOOL_FILES.mandateHistory)} is not there: the verifier would not accept the receipts`];
  return [true, `${TOOL_FILES.ownerKey} and ${TOOL_FILES.mandateHistory} are there`];
}

/** The counter_id and chain_id of the persisted store, read without opening it (the opening writes); null when there is none. */
function storeIds(dir) {
  const store = join(dir, 'store');
  if (!existsSync(store) || !readdirSync(store).length) return null;
  const read = () => readFileSync(join(store, STORE_FILES.disk), 'utf8');
  let text = read();
  let issue = counterIssue(store, decodeState(text));
  // a serve that runs may write both files between the two reads: an issue counts when disk.json stayed the same
  for (let i = 0, next = read(); issue && next !== text && i < 5; i += 1, next = read()) {
    text = next;
    issue = counterIssue(store, decodeState(text));
  }
  const disk = decodeState(text);
  if (issue) throw new Error(`${join(store, STORE_FILES.counter)} ${issue}: riftseal-tool serve does not start on this store`);
  return { counter: hex(disk.registered.counterId), chain: hex(disk.registered.chainId) };
}

/** Why the opening would not take counter.json beside this disk.json, or null; an unfinished write is the opening's to finish. */
function counterIssue(store, disk) {
  if (existsSync(join(store, STORE_COMMIT_FILE))) return null;
  const file = join(store, STORE_FILES.counter);
  if (!existsSync(file)) return `is not there beside ${STORE_FILES.disk}`;
  let t;
  // the parser's own message would show a part of the file
  try { t = loadTpm(decodeState(readFileSync(file, 'utf8'))).read(); } catch { return 'cannot be read as the counter of a store'; }
  if (hex(t.counterId) !== hex(disk.registered.counterId) || hex(t.chainId) !== hex(disk.registered.chainId)) return 'is the counter of another store';
  const head = disk.heads.at(-1);
  if (t.counter < disk.lastSeenCounter || (!disk.inFlight && (t.counter !== head.counter || hex(t.chain) !== hex(head.chain)))) return `is not at the last head of ${STORE_FILES.disk}: one of the two was put back`;
  return null;
}

const STOPS = 'stops with E_REATTESTATION_REQUIRED, and the owner signs the counter_id and chain_id (riftseal-provision store-attest --dir <this directory>)';

function checkReattestation({ dir }) {
  const file = join(dir, TOOL_FILES.reattestation);
  const ids = storeIds(dir);
  if (!existsSync(file)) {
    return ids ? [false, `${TOOL_FILES.reattestation} is not there and the store is provisioned (counter_id ${ids.counter}, chain_id ${ids.chain}): riftseal-tool serve ${STOPS}`]
      : [true, `the first start is ahead: riftseal-tool serve provisions the store, ${STOPS}`];
  }
  const p = decode(coseVerify(new Uint8Array(readFileSync(file)), ownerKeyOf(dir), { expectedTyp: TYP['owner-reattestation'] }).payload);
  if (!ids) return [false, `${TOOL_FILES.reattestation} is there and the store is not: the first riftseal-tool serve provisions one with other ids and ${STOPS}`];
  if (hex(p.get('counter_id')) !== ids.counter || hex(p.get('chain_id')) !== ids.chain) return [false, `${TOOL_FILES.reattestation} is over other ids than the store's (counter_id ${ids.counter}, chain_id ${ids.chain}): riftseal-tool serve ${STOPS}`];
  return [true, `${TOOL_FILES.reattestation} is signed by the owner over the store's counter_id ${ids.counter} and chain_id ${ids.chain}`];
}

const CHECKS = [checkConfig, checkUpstream, checkEnvFile, checkDirectory, checkApprover, checkMandate, checkTranslator, checkOwnerFiles, checkReattestation];

/** @param o { toolDir, out (text), approver (a test's agent API), uid } @returns { rows, exitCode } */
export async function runToolCheck(o) {
  const x = { dir: o.toolDir, approver: o.approver ?? null, uid: o.uid ?? process.getuid?.() ?? null, config: null, configError: null };
  try { x.config = readToolConfig(o.toolDir); } catch (e) { x.configError = e; }
  const rows = [];
  for (const [i, step] of TOOL_CHECK_STEPS.entries()) {
    let r;
    try { r = await CHECKS[i](x); } catch (e) { r = [false, e.message]; }
    const row = { step, pass: r[0], detail: r[0] ? r[1] : `${r[1]} (see ${OPERATOR_SIDE_DOC})` };
    rows.push(row);
    o.out(`${row.pass ? 'PASS' : 'FAIL'} ${step}: ${row.detail}\n`);
  }
  o.out(['', 'SUMMARY', ...rows.map((r) => `${r.pass ? 'PASS' : 'FAIL'} ${r.step}`), ''].join('\n'));
  return { rows, exitCode: rows.every((r) => r.pass) ? 0 : 1 };
}
