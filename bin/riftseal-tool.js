#!/usr/bin/env node
// tool-gate-1 (MIP 1.2be, MIP-TOOL-1…MIP-TOOL-8): the MCP tool gate for a stdio MCP server.
//   riftseal-tool.js init --tool-dir <dir> --upstream-cmd <command> [--upstream-arg <arg>]... [--upstream-cwd <dir>] [--env-file <path>]
//                         --project-dir <dir> [--same-machine]            a new tool directory (src/tool/setup.js)
//   riftseal-tool.js serve --tool-dir <dir>                               the gate (src/tool/runner.js)
//   riftseal-tool.js shim --tool-dir <dir>                                the stdio server the MCP client starts (src/tool/shim.js)
//   riftseal-tool.js check --tool-dir <dir>                               the PASS / FAIL lines (src/tool/check.js), exit 0 when all are PASS
// The windows are RIFTSEAL_TOOL_WAIT_S (a decision, default 300, 1 to 900) and RIFTSEAL_TOOL_RESPONSE_WAIT_S (the server's response,
// default 1800, 1 to 86400), of the serve. No subcommand prints a value of an environment
// variable but one: the session id the shim sends (CLAUDE_CODE_SESSION_ID) is a part of the atomicity domain (U-233), so it stands in the
// record, in tool.json and in the serve's log (MIP-TOOL-7, U-239).
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const TOOL_USAGE = 'usage: riftseal-tool.js init --tool-dir <dir> --upstream-cmd <command> [--upstream-arg <arg>]... [--upstream-cwd <dir>] [--env-file <path>] --project-dir <dir> [--same-machine] | serve --tool-dir <dir> | shim --tool-dir <dir> | check --tool-dir <dir>\n';

const usage = () => { process.stderr.write(TOOL_USAGE); process.exit(2); };

function options(args, valued, { flags = [], repeated = [] } = {}) {
  const o = {};
  for (let i = 0; i < args.length; i += 1) {
    const k = args[i];
    if (repeated.includes(k) && i + 1 < args.length) { o[k] = [...(o[k] ?? []), args[i += 1]]; continue; }
    if (valued.includes(k) && i + 1 < args.length && !(k in o)) { o[k] = args[i += 1]; continue; }
    if (flags.includes(k) && !(k in o)) { o[k] = true; continue; }
    usage();
  }
  return o;
}

const [cmd, ...args] = process.argv.slice(2);

if (cmd === 'shim') {
  const o = options(args, ['--tool-dir']);
  if (!o['--tool-dir']) usage();
  const { runShim } = await import('../src/tool/shim.js');
  for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => process.exit(0));
  process.exitCode = await runShim({ socketPath: join(o['--tool-dir'], 'tool.sock'), stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: process.env });
  process.stdin.destroy();
} else if (cmd === 'serve') {
  const o = options(args, ['--tool-dir']);
  if (!o['--tool-dir']) usage();
  const { startToolRunner, ToolRunnerError } = await import('../src/tool/runner.js');
  try {
    const r = await startToolRunner({ toolDir: o['--tool-dir'], env: process.env, log: (t) => process.stderr.write(`${t}\n`), alert: (kind, d) => process.stderr.write(`ALERT ${kind}: ${d.message}\n`) });
    let stopping = false;
    const stop = async () => { if (stopping) return; stopping = true; await r.close(); process.exit(0); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  } catch (e) {
    process.stderr.write(`riftseal-tool serve: ${e instanceof ToolRunnerError ? e.message : e.stack}\n`);
    process.exit(2);
  }
} else if (cmd === 'check') {
  const o = options(args, ['--tool-dir']);
  if (!o['--tool-dir']) usage();
  const { runToolCheck } = await import('../src/tool/check.js');
  process.exitCode = (await runToolCheck({ toolDir: resolve(o['--tool-dir']), out: (t) => process.stdout.write(t) })).exitCode;
} else if (cmd === 'init') {
  const o = options(args, ['--tool-dir', '--upstream-cmd', '--upstream-cwd', '--env-file', '--project-dir'], { flags: ['--same-machine'], repeated: ['--upstream-arg'] });
  if (!['--tool-dir', '--upstream-cmd', '--project-dir'].every((k) => o[k])) usage();
  const { initToolDir, ToolInitError } = await import('../src/tool/setup.js');
  try {
    initToolDir({
      toolDir: o['--tool-dir'], upstreamCmd: o['--upstream-cmd'], upstreamArgs: o['--upstream-arg'], upstreamCwd: o['--upstream-cwd'], envFile: o['--env-file'], projectDir: o['--project-dir'],
      sameMachine: o['--same-machine'] === true, nodePath: process.execPath, binPath: fileURLToPath(import.meta.url), now: () => Math.floor(Date.now() / 1000), out: (t) => process.stdout.write(t),
    });
  } catch (e) {
    if (!(e instanceof ToolInitError)) throw e;
    process.stderr.write(`riftseal-tool init: ${e.message}; nothing was written\n`);
    process.exit(2);
  }
} else {
  usage();
}
