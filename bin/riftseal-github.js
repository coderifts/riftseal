#!/usr/bin/env node
// The hosted path runner against a real GitHub installation (RIFTSEAL_GITHUB_LIVE=1; src/issuer/github/config.js and
// src/issuer/github/runtime.js name every variable and file). The commands are in src/issuer/github/cli.js:
//   riftseal-github.js preflight                    the twelve checks, one PASS / FAIL line each; exit 0 only if every check passes
//   riftseal-github.js serve --runtime <module>     the webhook service until SIGINT / SIGTERM (src/issuer/github/runtime.js:
//                                                   the issuer, the persisted store and the receipt writer from files)
// A usage or configuration error exits with 2. There is no switch that skips a check or points the runner at another GitHub.
import { runCli } from '../src/issuer/github/cli.js';
import { processTime } from '../src/time/nts-client.js';

const stop = new Promise((done) => {
  process.once('SIGINT', done);
  process.once('SIGTERM', done);
});
// hotfix-011 (MIP-PROTO-41): the process time is the local clock corrected by the NTS samples the serve's runtime attaches; the
// consumption and the receipt read the trusted clock itself (src/issuer/github/runtime.js), which fails closed
const time = processTime();
const code = await runCli(process.argv.slice(2), {
  env: process.env, baseDir: process.cwd(), now: time.now, time, uid: process.getuid(),
  out: (t) => process.stdout.write(t), err: (t) => process.stderr.write(t), stop,
});
process.exit(code);
