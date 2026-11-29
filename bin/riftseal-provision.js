#!/usr/bin/env node
// The operator's local provisioning of the hosted solo profile (src/provision/cli.js): keys, apps, agent approve, sign, store, env,
// status, run. Questions are read from the terminal (or from stdin line by line); the GitHub calls go to the configured
// https://api.github.com (the command never takes a test transport).
import { runProvisionCli } from '../src/provision/cli.js';
import { terminalQuestions } from '../src/provision/ask.js';
import { exitAfterOutput } from '../src/exit-after-output.js';

// hygiene-1 (1): `askSecret` reads the recovery key without showing it on a terminal (src/provision/ask.js)
const { ask, askSecret, rl } = terminalQuestions({ input: process.stdin, output: process.stderr });
// installer-1b: Ctrl-C at a question in a terminal (readline reads it, no signal) is the process's SIGINT, so the handlers that
// close what a step holds open (the apps create page) run, then the default action ends the process
rl.on('SIGINT', () => process.kill(process.pid, 'SIGINT'));
const code = await runProvisionCli(process.argv.slice(2), {
  baseDir: process.cwd(), env: process.env, now: () => Math.floor(Date.now() / 1000), uid: process.getuid(),
  out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t), ask, askSecret, interactive: process.stdin.isTTY === true,
});
rl.close();
// hygiene-2 (6): the exit after the output has left the process (a pipe on macOS takes it asynchronously)
exitAfterOutput(code);
