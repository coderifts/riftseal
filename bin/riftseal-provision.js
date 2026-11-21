#!/usr/bin/env node
// The operator's local provisioning of the hosted solo profile (src/provision/cli.js): keys, apps, agent approve, sign, store, env,
// status, run. Questions are read from the terminal (or from stdin line by line); the GitHub calls go to the configured
// https://api.github.com (the command never takes a test transport).
import { createInterface } from 'node:readline';
import { runProvisionCli } from '../src/provision/cli.js';

const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: process.stdin.isTTY === true });
const lines = rl[Symbol.asyncIterator]();
const ask = async (q) => {
  process.stderr.write(q);
  const r = await lines.next();
  return r.done ? '' : r.value;
};
const code = await runProvisionCli(process.argv.slice(2), {
  baseDir: process.cwd(), env: process.env, now: () => Math.floor(Date.now() / 1000), uid: process.getuid(),
  out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t), ask, interactive: process.stdin.isTTY === true,
});
rl.close();
process.exit(code);
