#!/usr/bin/env node
// The hosted path runner against a real GitHub installation (RIFTSEAL_GITHUB_LIVE=1; src/issuer/github/config.js names every
// variable and file). Two subcommands:
//   riftseal-github.js preflight                    the six checks of src/issuer/github/preflight.js, one PASS / FAIL line each;
//                                                   exit 0 only if every check passes, otherwise 1
//   riftseal-github.js serve --runtime <module>     the webhook service (src/executor/github-hook/service.js) until SIGINT / SIGTERM;
//                                                   the module's default export is async ({ config, clients }) → { iss, cp,
//                                                   executorKey, attesting, writeReceipt }: the issuer and the consumption point of
//                                                   the deployment (this repository has no packaged issuer daemon)
// A usage or configuration error exits with 2. There is no switch that skips a check or points the runner at another GitHub.
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { preflight, formatLine } from '../src/issuer/github/preflight.js';
import { githubConfig, GithubConfigError } from '../src/issuer/github/config.js';
import { appClients, readWebhookSecret, readWebhookTls } from '../src/issuer/github/live.js';
import { startHostedService } from '../src/executor/github-hook/service.js';

const USAGE = 'usage: riftseal-github.js preflight | riftseal-github.js serve --runtime <module>\n';
const now = () => Math.floor(Date.now() / 1000);
const baseDir = process.cwd();
const [cmd, ...rest] = process.argv.slice(2);

async function runPreflight() {
  const r = await preflight({ env: process.env, baseDir, uid: process.getuid(), now });
  for (const l of r.lines) process.stdout.write(`${formatLine(l)}\n`);
  return r.ok ? 0 : 1;
}

async function runServe(args) {
  if (args.length !== 2 || args[0] !== '--runtime') { process.stderr.write(USAGE); return 2; }
  let config; let clients; let secret; let tls;
  try {
    config = githubConfig(process.env);
    secret = readWebhookSecret(config, baseDir);
    tls = readWebhookTls(config, baseDir);
    clients = appClients(config, { baseDir, now });
  } catch (e) {
    if (e instanceof GithubConfigError) { process.stderr.write(`configuration: ${e.message}\n`); return 2; }
    throw e;
  }
  const mod = await import(pathToFileURL(resolve(baseDir, args[1])).href);
  if (typeof mod.default !== 'function') { process.stderr.write('the runtime module has no default export function\n'); return 2; }
  const runtime = await mod.default({ config, clients });
  const svc = await startHostedService({ config, clients, runtime, tls, secret, now, log: (line) => process.stdout.write(`${line}\n`) });
  await new Promise((done) => {
    const stop = () => { svc.close().then(done); };
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
  });
  return 0;
}

let code;
if (cmd === 'preflight' && rest.length === 0) code = await runPreflight();
else if (cmd === 'serve') code = await runServe(rest);
else { process.stderr.write(USAGE); code = 2; }
process.exit(code);
