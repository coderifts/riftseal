// hook-gate-2 (MIP 1.2bb, MIP-HOOK-4, MIP-HOOK-5, MIP-HOOK-9): `riftseal-hook check --hook-dir <dir> [--settings <path>] [--live]`, one
// PASS / FAIL / SKIP line per step in the self-test's form (src/selftest/selftest.js), then a SUMMARY; exit 0 only without a FAIL.
//   (a) config     hook-config.json is valid and its workspace is canonical (and is CLAUDE_PROJECT_DIR, when that is set)
//   (b) settings   the settings file (only read) has the PreToolUse entry of this bin and hook directory with onFailure "block", a timeout of
//                  at least the window + 30 s and not async, and the PostToolUse and PostToolUseFailure entries of the same bin; SKIP
//                  without --settings
//   (c) service    the hook service answers a ping on its socket, for this workspace
//   (d) approver   the approver service's agent API answers over mTLS
//   (e) mandate    the owner-signed mandate's scope.workloads holds the hook workload and hook/1's digest is on the signed translator list
//   (f) live       with --live: a real PreToolUse and PostToolUse pair (a synthetic tool_use_id, the Bash command "riftseal-hook check"),
//                  decided by a human on the approver page, and the receipt's bundle read by the verifier with exit 0; SKIP without --live
// fix-060 (MIP 1.2bc, review-060 Note 8): (b) reads each handler's command as shell words (single and double quotes, backslash; a
// command with an unquoted shell operator or expansion is no handler of this bin) and wants node, this bin, the subcommand, --hook-dir
// and this hook directory, word for word; each event has a handler in both matcher groups init prints (HOOK_MATCHERS). (c) sends a
// ping and wants the pong of the workspace in hook-config.json.
// gitea-gate-1 (MIP 1.2bd, review-061 Note c): (b) wants the first word to be the absolute path of node (this process's, or the one
// the caller names), or a path to the same file; a relative word or another program is no handler of this bin.
import { createPublicKey, randomBytes } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { ownerObjects } from '../approver/approval.js';
import { approverAgentClient } from '../approver/client.js';
import { loadBundleFile, BUNDLE_FILE_NAME } from '../verifier/bundle-file.js';
import { verifyBundle } from '../verifier/index.js';
import { newestBuiltin, translatorDigest } from '../xlt/registry.js';
import { canonicalPath } from './input.js';
import { callHookGate, pingHookGate } from './ipc.js';
import { HOOK_MATCHERS } from './init.js';
import { HOOK_FILE } from './receipt.js';
import { HOOK_FILES, HOOK_SOCKET, HookRunnerError, readHookConfig } from './runner.js';
import { hookSettingsIssue, HOOK_WAIT_VAR, hookWaitOf } from './service.js';

export const CHECK_STEPS = Object.freeze(['(a) config', '(b) settings', '(c) service', '(d) approver', '(e) mandate', '(f) live']);
export const LIVE_COMMAND = 'riftseal-hook check';
const hex = (b) => Buffer.from(b).toString('hex');

/** Characters a POSIX shell gives a meaning outside quotes; a command with one of them is not read as plain words. */
const SHELL_OPERATORS = new Set(['|', '&', ';', '<', '>', '(', ')', '$', '`', '*', '?', '[', ']', '{', '}', '~', '#', '!', '\n', '\r']);

/**
 * fix-060: the words of a command line as a POSIX shell splits them, for the quoting init uses (shellWord: single quotes, `'\''`) and
 * the plain forms beside it (double quotes, a backslash); null for a command it does not read as plain words.
 */
export function commandWords(command) {
  const words = [];
  let word = null;
  let i = 0;
  const add = (c) => { word = (word ?? '') + c; };
  while (i < command.length) {
    const c = command[i];
    if (c === ' ' || c === '\t') { if (word !== null) words.push(word); word = null; i += 1; continue; }
    if (c === "'") {
      const end = command.indexOf("'", i + 1);
      if (end < 0) return null;
      add(command.slice(i + 1, end));
      i = end + 1;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      let part = '';
      for (; j < command.length && command[j] !== '"'; j += 1) {
        if (command[j] === '$' || command[j] === '`') return null;
        if (command[j] === '\\' && ['"', '\\', '$', '`'].includes(command[j + 1])) { part += command[j + 1]; j += 1; } else part += command[j];
      }
      if (j >= command.length) return null;
      add(part);
      i = j + 1;
      continue;
    }
    if (c === '\\') { if (i + 1 >= command.length || command[i + 1] === '\n') return null; add(command[i + 1]); i += 2; continue; }
    if (SHELL_OPERATORS.has(c)) return null;
    add(c);
    i += 1;
  }
  if (word !== null) words.push(word);
  return words;
}

/** The directory a command names is this hook directory (the canonical path init prints, or a path to it). */
function sameDir(named, hookDir) {
  if (named === hookDir) return true;
  try { return realpathSync(named) === hookDir; } catch { return false; }
}

/** gitea-gate-1 (review-061 Note c): the first word is the node binary: its absolute path, or a path to the same file. */
function sameNode(named, nodePath) {
  if (!isAbsolute(named)) return false;
  if (named === nodePath) return true;
  try { return realpathSync(named) === realpathSync(nodePath); } catch { return false; }
}

/**
 * fix-060: a command that runs `sub` of this bin for this hook directory: node, the bin, the subcommand, --hook-dir and the directory.
 * gitea-gate-1 (MIP 1.2bd, review-061 Note c): the first word is the absolute path of node (the one the check runs with, or the one
 * named), not any word.
 */
function runsBin(command, { nodePath, binPath, hookDir, sub }) {
  const w = typeof command === 'string' ? commandWords(command) : null;
  return Array.isArray(w) && w.length === 5 && sameNode(w[0], nodePath) && w[1] === binPath && w[2] === sub && w[3] === '--hook-dir' && sameDir(w[4], hookDir);
}

/** The handlers of one event in a settings object whose command runs `sub` of this bin for this hook directory. */
function handlersOf(settings, event, { nodePath, binPath, hookDir, sub }) {
  const groups = Array.isArray(settings?.hooks?.[event]) ? settings.hooks[event] : [];
  return groups.flatMap((g) => (Array.isArray(g?.hooks) ? g.hooks.map((h) => ({ ...h, matcher: g.matcher ?? '' })) : []))
    .filter((h) => h?.type === 'command' && runsBin(h.command, { nodePath, binPath, hookDir, sub }));
}

/** (b): null or the reason, from the parsed settings object. */
export function settingsIssue(settings, { nodePath = process.execPath, binPath, hookDir, waitS }) {
  const pre = handlersOf(settings, 'PreToolUse', { nodePath, binPath, hookDir, sub: 'pre' });
  if (!pre.length) return `no PreToolUse handler runs ${nodePath} ${binPath} pre --hook-dir ${hookDir}`;
  const good = pre.filter((h) => hookSettingsIssue(h, waitS) === null);
  if (!good.length) return `the PreToolUse handler: ${hookSettingsIssue(pre[0], waitS)}`;
  const post = {};
  for (const e of ['PostToolUse', 'PostToolUseFailure']) {
    post[e] = handlersOf(settings, e, { nodePath, binPath, hookDir, sub: 'post' });
    if (!post[e].length) return `no ${e} handler runs ${nodePath} ${binPath} post --hook-dir ${hookDir}`;
  }
  // fix-060: both matcher groups, on each event (the exact names, and the MCP tools: a regular-expression matcher is not anchored)
  const byEvent = { PreToolUse: good, ...post };
  for (const [e, hs] of Object.entries(byEvent)) {
    for (const m of HOOK_MATCHERS) if (!hs.some((h) => h.matcher === m)) return `no ${e} handler in the matcher group ${JSON.stringify(m)} runs ${nodePath} ${binPath} ${e === 'PreToolUse' ? 'pre' : 'post'} --hook-dir ${hookDir}${e === 'PreToolUse' ? ' with onFailure "block" and the timeout' : ''}`;
  }
  return null;
}

/** The receipt directory of a tool_use_id (its hook.json names it), or null. */
function receiptOf(dir, toolUseId) {
  const at = join(dir, 'receipts');
  if (!existsSync(at)) return null;
  for (const d of readdirSync(at).filter((x) => /^\d{8}-[0-9a-f]{64}$/.test(x))) {
    try { if (JSON.parse(readFileSync(join(at, d, HOOK_FILE), 'utf8')).tool_use_id === toolUseId) return join(at, d); } catch { /* another directory */ }
  }
  return null;
}

/**
 * @param o { hookDir, settingsPath, live, env, nodePath (the node binary the entries name; default this process's), binPath, out,
 *   approver (a test's agent API), sleep, now }
 * @returns { rows, exitCode }
 */
export async function runHookCheck(o) {
  // the settings entries name the canonical hook directory (init prints its realpath)
  let real = o.hookDir;
  try { real = realpathSync(o.hookDir); } catch { real = o.hookDir; }
  o = { ...o, hookDir: real };
  const rows = [];
  const word = (pass) => (pass === 'skip' ? 'SKIP' : pass ? 'PASS' : 'FAIL');
  const row = (step, pass, detail) => { rows.push({ step, pass, detail }); o.out(`${word(pass)} ${step}: ${detail}\n`); };
  let config = null;
  let waitS = null;
  try {
    config = readHookConfig(o.hookDir);
    waitS = hookWaitOf(o.env?.[HOOK_WAIT_VAR]);
    const real = canonicalPath(config.workspace, 'the workspace');
    if (real !== config.workspace) throw new HookRunnerError(`the workspace ${config.workspace} is not canonical (${real})`);
    const cpd = o.env?.CLAUDE_PROJECT_DIR;
    if (cpd !== undefined && canonicalPath(cpd, 'CLAUDE_PROJECT_DIR') !== config.workspace) throw new HookRunnerError(`CLAUDE_PROJECT_DIR ${cpd} is not the workspace ${config.workspace}`);
    row(CHECK_STEPS[0], true, `${config.workload_id}, workspace ${config.workspace}${cpd === undefined ? ' (CLAUDE_PROJECT_DIR is not set here)' : ' = CLAUDE_PROJECT_DIR'}, window ${waitS} s`);
  } catch (e) { row(CHECK_STEPS[0], false, e.message); }
  if (!o.settingsPath) row(CHECK_STEPS[1], 'skip', 'no --settings: no settings file was read');
  else if (!config) row(CHECK_STEPS[1], false, 'no valid hook-config.json to measure against');
  else {
    let settings = null;
    try { settings = JSON.parse(readFileSync(o.settingsPath, 'utf8')); } catch (e) { row(CHECK_STEPS[1], false, `${o.settingsPath} cannot be read as JSON (${e.message})`); }
    if (settings) {
      const nodePath = o.nodePath ?? process.execPath;
      const why = settingsIssue(settings, { nodePath, binPath: o.binPath, hookDir: o.hookDir, waitS });
      row(CHECK_STEPS[1], why === null, why ?? `${o.settingsPath}: PreToolUse with onFailure "block" and a timeout of at least ${waitS + 30} s, PostToolUse and PostToolUseFailure, all on ${nodePath} ${o.binPath}`);
    }
  }
  const sock = join(o.hookDir, HOOK_SOCKET);
  const ping = await pingHookGate(sock);
  if (ping.error) row(CHECK_STEPS[2], false, `${sock} does not answer (${ping.error}): riftseal-hook serve --hook-dir ${o.hookDir}`);
  else if (config && ping.workspace !== config.workspace) row(CHECK_STEPS[2], false, `${sock} answers for the workspace ${ping.workspace}, not ${config.workspace}`);
  else row(CHECK_STEPS[2], true, `${sock} answers a ping${ping.workspace ? ` for ${ping.workspace}` : ''}`);
  let approver = o.approver ?? null;
  if (!approver && config) {
    try {
      const r = (f) => readFileSync(join(o.hookDir, f));
      approver = approverAgentClient({ port: config.approver.port, rpId: config.approver.rp_id, ca: r(HOOK_FILES.approverTlsCert), key: r(HOOK_FILES.agentKey), cert: r(HOOK_FILES.agentCert) });
    } catch (e) { approver = null; row(CHECK_STEPS[3], false, `the approver's certificate or the hook service's client key cannot be read (${e.message})`); }
  }
  if (approver) {
    let r = null;
    try { r = await approver.take('0000000000000000'); } catch (e) { r = { error: e.message }; }
    row(CHECK_STEPS[3], r?.status === 404, r?.status === 404 ? `the agent API on port ${config?.approver.port} answers over mTLS` : `the agent API on port ${config?.approver.port} does not answer as expected (${r?.error ?? `HTTP ${r?.status}`}): riftseal-approver serve --env approver.env, run from ${o.hookDir}`);
  } else if (!rows.some((x) => x.step === CHECK_STEPS[3])) row(CHECK_STEPS[3], false, 'no valid hook-config.json names the approver');
  try {
    if (!config) throw new Error('no valid hook-config.json');
    const r = (f) => new Uint8Array(readFileSync(join(o.hookDir, f)));
    const { policy, mandate } = ownerObjects({ policyBytes: r(HOOK_FILES.policy), mandateBytes: r(HOOK_FILES.mandate), ownerKey: createPublicKey(readFileSync(join(o.hookDir, HOOK_FILES.ownerKey))) });
    const workloads = mandate.get('scope')?.get('workloads') ?? [];
    const pinned = new Set([policy, mandate].flatMap((p) => (p.get('translator_digests') ?? []).map(hex)));
    const hook = hex(translatorDigest(newestBuiltin('hook')));
    const missing = [!workloads.includes(config.workload_id) ? `scope.workloads does not hold ${config.workload_id}` : null, !pinned.has(hook) ? `hook/1 (${hook}) is not on the signed translator list` : null].filter(Boolean);
    row(CHECK_STEPS[4], missing.length === 0, missing.length ? `${missing.join('; ')}: the owner signs the policy and the mandate again (riftseal-provision sign) with this code's translators and the hook workload` : `scope.workloads holds ${config.workload_id}; hook/1 is on the signed translator list`);
  } catch (e) { row(CHECK_STEPS[4], false, `the owner-signed policy and mandate cannot be read (${e.message})`); }
  if (!o.live) row(CHECK_STEPS[5], 'skip', 'no --live: no tool call was gated');
  else if (rows.some((x) => x.pass === false)) row(CHECK_STEPS[5], false, 'not run: an earlier step failed');
  else row(CHECK_STEPS[5], ...(await live(o, config, waitS)));
  const failed = rows.some((x) => x.pass === false);
  o.out(['', 'SUMMARY', ...CHECK_STEPS.map((s) => `${word(rows.find((x) => x.step === s)?.pass ?? 'skip')} ${s}`), ''].join('\n'));
  return { rows, exitCode: failed ? 1 : 0 };
}

/** (f): a real Pre and Post pair through the socket, decided by a human; the receipt's bundle read by the verifier. */
async function live(o, config, waitS) {
  const toolUseId = `riftseal-check-${randomBytes(6).toString('hex')}`;
  const base = { session_id: 'riftseal-check', cwd: config.workspace, permission_mode: 'default', tool_name: 'Bash', tool_input: { command: LIVE_COMMAND }, tool_use_id: toolUseId };
  o.out(`live: the approvers see the Bash command "${LIVE_COMMAND}" (${toolUseId}) on ${config.approver.origin ?? `the approver page of ${config.approver.rp_id}`}; waiting up to ${waitS} s\n`);
  const sock = join(o.hookDir, HOOK_SOCKET);
  const pre = await callHookGate({ event: 'PreToolUse', socketPath: sock, stdin: JSON.stringify({ ...base, hook_event_name: 'PreToolUse' }), projectDir: config.workspace, waitS });
  if (pre.exit !== 0) return [false, `the PreToolUse was refused (exit ${pre.exit}): ${pre.stderr.trim()}`];
  const post = await callHookGate({ event: 'PostToolUse', socketPath: sock, stdin: JSON.stringify({ ...base, hook_event_name: 'PostToolUse', tool_response: { stdout: '', stderr: '', interrupted: false } }), projectDir: config.workspace, waitS });
  if (post.exit !== 0) return [false, `the PostToolUse was not taken (exit ${post.exit}): ${post.stderr.trim()}`];
  const dir = receiptOf(o.hookDir, toolUseId);
  if (!dir) return [false, `no receipt of ${toolUseId} under ${join(o.hookDir, 'receipts')}`];
  const v = verifyBundle(loadBundleFile(new Uint8Array(readFileSync(join(dir, BUNDLE_FILE_NAME)))));
  return [v.exitCode === 0, `${toolUseId}: the receipt ${dir}, the verifier exit ${v.exitCode}, proves ${v.output?.proves ?? 'none'}`];
}
