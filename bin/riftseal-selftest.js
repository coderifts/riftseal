#!/usr/bin/env node
// The onboarding acceptance run of the hosted solo profile (src/selftest/): next to a running `riftseal-github serve`, as the agent,
// it performs a real merge in the work repository and prints one PASS / FAIL line per step. The GitHub calls go to the configured
// https://api.github.com (the command never takes a test transport); the agent token is RIFTSEAL_SELFTEST_GITHUB_TOKEN.
import { createInterface } from 'node:readline';
import { runSelftestCli } from '../src/selftest/cli.js';

const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: process.stdin.isTTY === true });
const lines = rl[Symbol.asyncIterator]();
const ask = async (q) => { process.stderr.write(q); const r = await lines.next(); return r.done ? '' : r.value; };
const code = await runSelftestCli(process.argv.slice(2), {
  baseDir: process.cwd(), processEnv: process.env, now: () => Math.floor(Date.now() / 1000),
  out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t), ask,
});
rl.close();
process.exit(code);
