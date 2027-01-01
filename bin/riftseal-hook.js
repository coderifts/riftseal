#!/usr/bin/env node
// hook-gate-1 (MIP 1.2bb, MIP-HOOK-4, MIP-HOOK-5): the Claude Code hook gate.
//   riftseal-hook.js serve --hook-dir <dir>                        the service (src/hook/runner.js): issuer, store, socket
//   riftseal-hook.js pre  (--socket <path> | --hook-dir <dir>)     the PreToolUse command hook: stdin → socket → exit code, stdout
//   riftseal-hook.js post (--socket <path> | --hook-dir <dir>)     the PostToolUse and PostToolUseFailure command hook
// hook-gate-2:
//   riftseal-hook.js init --hook-dir <dir> --project-dir <dir> [--same-machine]   a new hook directory, and the settings entries printed
//   riftseal-hook.js check --hook-dir <dir> [--settings <path>] [--live]          the PASS / FAIL / SKIP lines (src/hook/check.js)
// The settings entry of `pre` is type command, onFailure "block", timeout at least RIFTSEAL_HOOK_WAIT_S + 30 s (MIP-HOOK-5). The hook
// passes CLAUDE_PROJECT_DIR on and nothing else of its environment. No subcommand writes a settings file. fix-060: pre and post wait
// for the service at most RIFTSEAL_HOOK_WAIT_S + 60 s (src/hook/ipc.js), then exit 2 (pre) or 1 (post).
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { callHookGate } from '../src/hook/ipc.js';
import { HOOK_SOCKET, HookRunnerError, startHookRunner } from '../src/hook/runner.js';
import { HookInitError, initHookDir } from '../src/hook/init.js';
import { runHookCheck } from '../src/hook/check.js';
import { HOOK_WAIT_VAR, hookWaitOf } from '../src/hook/service.js';

export const HOOK_USAGE = 'usage: riftseal-hook.js serve --hook-dir <dir> | pre|post (--socket <path> | --hook-dir <dir>) | init --hook-dir <dir> --project-dir <dir> [--same-machine] | check --hook-dir <dir> [--settings <path>] [--live]\n';
const POST_EVENTS = ['PostToolUse', 'PostToolUseFailure'];
const BIN = fileURLToPath(import.meta.url);

const usage = () => { process.stderr.write(HOOK_USAGE); process.exit(2); };

/** The options of a subcommand: `valued` take one value, `flags` none; anything else, or a repeat, is a usage error. */
function options(args, valued, flags = []) {
  const o = {};
  for (let i = 0; i < args.length; i += 1) {
    const k = args[i];
    if (valued.includes(k) && i + 1 < args.length && !(k in o)) { o[k] = args[i += 1]; continue; }
    if (flags.includes(k) && !(k in o)) { o[k] = true; continue; }
    usage();
  }
  return o;
}

const [cmd, ...args] = process.argv.slice(2);
const now = () => Math.floor(Date.now() / 1000);

if (cmd === 'serve') {
  const o = options(args, ['--hook-dir']);
  if (!o['--hook-dir']) usage();
  try {
    const r = await startHookRunner({ hookDir: o['--hook-dir'], env: process.env, log: (t) => process.stderr.write(`${t}\n`), alert: (kind, d) => process.stderr.write(`ALERT ${kind}: ${d.message}\n`) });
    const stop = async () => { await r.close(); process.exit(0); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  } catch (e) {
    process.stderr.write(`riftseal-hook serve: ${e instanceof HookRunnerError ? e.message : e.stack}\n`);
    process.exit(2);
  }
} else if (cmd === 'init') {
  const o = options(args, ['--hook-dir', '--project-dir'], ['--same-machine']);
  if (!o['--hook-dir'] || !o['--project-dir']) usage();
  try {
    const waitS = hookWaitOf(process.env[HOOK_WAIT_VAR]);
    initHookDir({ hookDir: o['--hook-dir'], projectDir: o['--project-dir'], sameMachine: o['--same-machine'] === true, waitS, nodePath: process.execPath, binPath: BIN, now, out: (t) => process.stdout.write(t) });
  } catch (e) {
    if (!(e instanceof HookInitError || e instanceof RangeError)) throw e;
    process.stderr.write(`riftseal-hook init: ${e.message}; nothing was written\n`);
    process.exit(2);
  }
} else if (cmd === 'check') {
  const o = options(args, ['--hook-dir', '--settings'], ['--live']);
  if (!o['--hook-dir']) usage();
  const r = await runHookCheck({ hookDir: o['--hook-dir'], settingsPath: o['--settings'] ?? null, live: o['--live'] === true, env: process.env, binPath: BIN, now, out: (t) => process.stdout.write(t) });
  process.exit(r.exitCode);
} else if (cmd === 'pre' || cmd === 'post') {
  const o = options(args, ['--socket', '--hook-dir']);
  const target = o['--socket'] ?? (o['--hook-dir'] ? join(o['--hook-dir'], HOOK_SOCKET) : null);
  if (!target || (o['--socket'] && o['--hook-dir'])) usage();
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  const stdin = Buffer.concat(chunks).toString('utf8');
  let event = 'PreToolUse';
  if (cmd === 'post') {
    let name = null;
    try { name = JSON.parse(stdin)?.hook_event_name ?? null; } catch { name = null; }
    event = POST_EVENTS.includes(name) ? name : 'PostToolUse';
  }
  // fix-060: the hook process waits at most the window + 60 s (an invalid RIFTSEAL_HOOK_WAIT_S here: the default window; serve refuses it)
  let waitS;
  try { waitS = hookWaitOf(process.env[HOOK_WAIT_VAR]); } catch { waitS = hookWaitOf(undefined); }
  const res = await callHookGate({ event, socketPath: target, stdin, projectDir: process.env.CLAUDE_PROJECT_DIR ?? null, waitS });
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  process.exit(res.exit);
} else {
  usage();
}
