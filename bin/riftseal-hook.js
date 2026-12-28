#!/usr/bin/env node
// hook-gate-1 (MIP 1.2bb, MIP-HOOK-4, MIP-HOOK-5): the Claude Code hook gate.
//   riftseal-hook.js serve --hook-dir <dir>                        the service (src/hook/runner.js): issuer, store, socket
//   riftseal-hook.js pre  (--socket <path> | --hook-dir <dir>)     the PreToolUse command hook: stdin → socket → exit code, stdout
//   riftseal-hook.js post (--socket <path> | --hook-dir <dir>)     the PostToolUse and PostToolUseFailure command hook
// The settings entry of `pre` is type command, onFailure "block", timeout at least RIFTSEAL_HOOK_WAIT_S + 30 s (MIP-HOOK-5). The hook
// passes CLAUDE_PROJECT_DIR on and nothing else of its environment.
import { join } from 'node:path';
import { callHookGate } from '../src/hook/ipc.js';
import { HOOK_SOCKET, HookRunnerError, startHookRunner } from '../src/hook/runner.js';

export const HOOK_USAGE = 'usage: riftseal-hook.js serve --hook-dir <dir> | riftseal-hook.js pre|post (--socket <path> | --hook-dir <dir>)\n';
const POST_EVENTS = ['PostToolUse', 'PostToolUseFailure'];

const usage = () => { process.stderr.write(HOOK_USAGE); process.exit(2); };
const [cmd, flag, value, ...rest] = process.argv.slice(2);
if (!['serve', 'pre', 'post'].includes(cmd) || rest.length || !value || !(flag === '--hook-dir' || (flag === '--socket' && cmd !== 'serve'))) usage();

if (cmd === 'serve') {
  try {
    const r = await startHookRunner({ hookDir: value, env: process.env, log: (t) => process.stderr.write(`${t}\n`) });
    const stop = async () => { await r.close(); process.exit(0); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  } catch (e) {
    process.stderr.write(`riftseal-hook serve: ${e instanceof HookRunnerError ? e.message : e.stack}\n`);
    process.exit(2);
  }
} else {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  const stdin = Buffer.concat(chunks).toString('utf8');
  let event = 'PreToolUse';
  if (cmd === 'post') {
    let name = null;
    try { name = JSON.parse(stdin)?.hook_event_name ?? null; } catch { name = null; }
    event = POST_EVENTS.includes(name) ? name : 'PostToolUse';
  }
  const socketPath = flag === '--socket' ? value : join(value, HOOK_SOCKET);
  const res = await callHookGate({ event, socketPath, stdin, projectDir: process.env.CLAUDE_PROJECT_DIR ?? null });
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  process.exit(res.exit);
}
