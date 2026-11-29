#!/usr/bin/env node
// The onboarding acceptance run of the hosted solo profile (src/selftest/): next to a running `riftseal-github serve`, as the agent,
// it performs a real merge in the work repository and prints one PASS / FAIL line per step. The GitHub calls go to the configured
// https://api.github.com (the command never takes a test transport); agent-auth-3: the agent's PR is riftseal-agent request's, run
// as a child process with the agent directory only, with the PR App token the executor issues to it (no account token).
import { createInterface } from 'node:readline';
import { runSelftestCli } from '../src/selftest/cli.js';
import { exitAfterOutput } from '../src/exit-after-output.js';

const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: process.stdin.isTTY === true });
const lines = rl[Symbol.asyncIterator]();
const ask = async (q) => { process.stderr.write(q); const r = await lines.next(); return r.done ? '' : r.value; };
const code = await runSelftestCli(process.argv.slice(2), {
  baseDir: process.cwd(), now: () => Math.floor(Date.now() / 1000),
  out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t), ask,
  // live-8b: Ctrl+C / SIGTERM: the open PR closed and the branch deleted before the exit (130 / 143)
  signals: process, exit: (c) => { rl.close(); exitAfterOutput(c); },
});
rl.close();
// hygiene-2 (6): the exit after the output has left the process (a pipe on macOS takes it asynchronously)
exitAfterOutput(code);
