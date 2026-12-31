#!/usr/bin/env node
// gitea-gate-1 (MIP 1.2bd, MIP-FORGE-1…MIP-FORGE-8): the Gitea required status check gate.
//   riftseal-gitea.js init --gitea-dir <dir> --server <https URL> --repo <owner>/<repo> --token-file <path> --tls-key <pem>
//                         --listen 127.0.0.1:<port> [--branch <name>]     a new gate directory (src/forge/gitea/setup.js)
//   riftseal-gitea.js serve --gitea-dir <dir>                              the gate (src/forge/gitea/runner.js)
//   riftseal-gitea.js check --gitea-dir <dir> [--live]                     the PASS / FAIL / SKIP lines
// The window is RIFTSEAL_GITEA_WAIT_S (default 3600, 1 to 86400); a merge
// gets a receipt for RIFTSEAL_GITEA_OBSERVE_WINDOW_S after its Permit (default 3540, 1 to 3540). No subcommand prints the token or the webhook secret.
import { GiteaRunnerError, startGiteaRunner } from '../src/forge/gitea/runner.js';
import { GiteaInitError, initGiteaDir, runGiteaCheck } from '../src/forge/gitea/setup.js';

export const GITEA_USAGE = 'usage: riftseal-gitea.js init --gitea-dir <dir> --server <https URL> --repo <owner>/<repo> --token-file <path> --tls-key <pem> --listen 127.0.0.1:<port> [--branch <name>] | serve --gitea-dir <dir> | check --gitea-dir <dir> [--live]\n';

const usage = () => { process.stderr.write(GITEA_USAGE); process.exit(2); };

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
  const o = options(args, ['--gitea-dir']);
  if (!o['--gitea-dir']) usage();
  try {
    const r = await startGiteaRunner({ giteaDir: o['--gitea-dir'], env: process.env, log: (t) => process.stderr.write(`${t}\n`) });
    const stop = async () => { await r.close(); process.exit(0); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  } catch (e) {
    process.stderr.write(`riftseal-gitea serve: ${e instanceof GiteaRunnerError ? e.message : e.stack}\n`);
    process.exit(2);
  }
} else if (cmd === 'init') {
  const o = options(args, ['--gitea-dir', '--server', '--repo', '--token-file', '--tls-key', '--listen', '--branch']);
  if (!['--gitea-dir', '--server', '--repo', '--token-file', '--tls-key', '--listen'].every((k) => o[k])) usage();
  try {
    initGiteaDir({ giteaDir: o['--gitea-dir'], server: o['--server'], repo: o['--repo'], tokenFile: o['--token-file'], tlsKey: o['--tls-key'], listen: o['--listen'], branch: o['--branch'], now, out: (t) => process.stdout.write(t) });
  } catch (e) {
    if (!(e instanceof GiteaInitError || e instanceof GiteaRunnerError)) throw e;
    process.stderr.write(`riftseal-gitea init: ${e.message}; nothing more was written\n`);
    process.exit(2);
  }
} else if (cmd === 'check') {
  const o = options(args, ['--gitea-dir'], ['--live']);
  if (!o['--gitea-dir']) usage();
  const r = await runGiteaCheck({ giteaDir: o['--gitea-dir'], live: o['--live'] === true, out: (t) => process.stdout.write(t) });
  process.exit(r.exitCode);
} else {
  usage();
}
