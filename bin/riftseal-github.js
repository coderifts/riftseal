#!/usr/bin/env node
// The hosted path runner against a real GitHub installation (RIFTSEAL_GITHUB_LIVE=1; src/issuer/github/config.js and
// src/issuer/github/runtime.js name every variable and file). The commands are in src/issuer/github/cli.js:
//   riftseal-github.js preflight                    the twelve checks, one PASS / FAIL line each; exit 0 only if every check passes
//   riftseal-github.js serve --runtime <module>     the webhook service until SIGINT / SIGTERM (src/issuer/github/runtime.js:
//                                                   the issuer, the persisted store and the receipt writer from files)
// A usage or configuration error exits with 2. There is no switch that skips a check or points the runner at another GitHub.
import { runCli } from '../src/issuer/github/cli.js';

const stop = new Promise((done) => {
  process.once('SIGINT', done);
  process.once('SIGTERM', done);
});
const code = await runCli(process.argv.slice(2), {
  env: process.env, baseDir: process.cwd(), now: () => Math.floor(Date.now() / 1000), uid: process.getuid(),
  out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t), stop,
});
process.exit(code);
