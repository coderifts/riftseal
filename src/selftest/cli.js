// The command of bin/riftseal-selftest.js as a function (the tests run the same code against the P3 mock world).
//   riftseal-selftest.js --env <runtime/riftseal.env> --agent-dir <dir> --authenticator <state file> [--yes] [--timeout <s>] [--poll <s>]
//   riftseal-selftest.js --help
// The agent's GitHub access comes from RIFTSEAL_SELFTEST_GITHUB_TOKEN (never printed; agent-auth-1: through a credential interface,
// `credential` replaces it in tests); the run asks for "yes" unless --yes is given.
// Exit: 0 every step PASS, 1 a step failed or the run was not confirmed, 2 usage or an unreadable deployment.
import { runSelftest, SelftestError, DEFAULT_TIMEOUT_S, DEFAULT_POLL_S, TOKEN_ENV } from './selftest.js';

export const SELFTEST_USAGE = 'usage: riftseal-selftest.js --env <file> --agent-dir <dir> --authenticator <file> [--yes] [--timeout <seconds>] [--poll <seconds>]\n';
/** --help: the options with their defaults (live-6: the default time limit is 1800 s). */
export const SELFTEST_HELP = `${SELFTEST_USAGE}
  --env <file>             the deployment's environment file (runtime/riftseal.env)
  --agent-dir <dir>        the agent's directory (its mTLS client key and certificate)
  --authenticator <file>   the software authenticator state (outside the runtime directory)
  --yes                    do not ask for "yes" before the real merge
  --timeout <seconds>      the time limit of the whole run (default ${DEFAULT_TIMEOUT_S}; the merge queue may build the merge group
                           minutes after the enqueue, measured once 12 minutes)
  --poll <seconds>         the polling interval (default ${DEFAULT_POLL_S})
On a FAIL, a timeout included, the self-test closes its unmerged PRs and deletes its branches.
The agent's GitHub access is ${TOKEN_ENV}: the token of an account with Contents write and Pull requests write on the work
repository. If it is the owner's account, the agent acts in the owner's name; the (a) line says which account it is and where it
stands in the inventory's writer count. With the executor PR App configured (RIFTSEAL_GITHUB_PR_APP_ID and
RIFTSEAL_GITHUB_PR_INSTALLATION_ID in the environment file; Contents read and write, Pull requests read and write, Checks
read-only, Commit statuses read-only, Metadata read-only) the agent uses its installation token instead.
`;
const VALUES = { '--env': 'envFile', '--agent-dir': 'agentDir', '--authenticator': 'authenticatorPath', '--timeout': 'timeoutS', '--poll': 'pollS' };

export async function runSelftestCli(args, { baseDir, processEnv, now, out, err, ask, transport = null, sleep, credential = null }) {
  const o = {};
  if (args.includes('--help')) { out(SELFTEST_HELP); return 0; }
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--yes') { o.yes = true; continue; }
    const k = VALUES[args[i]];
    if (!k || args[i + 1] === undefined || k in o) { err(SELFTEST_USAGE); return 2; }
    o[k] = args[i + 1]; i += 1;
  }
  if (!o.envFile || !o.agentDir || !o.authenticatorPath) { err(SELFTEST_USAGE); return 2; }
  for (const k of ['timeoutS', 'pollS']) {
    if (o[k] === undefined) continue;
    if (!/^[0-9]+(\.[0-9]+)?$/.test(o[k]) || Number(o[k]) <= 0) { err(`--${k === 'timeoutS' ? 'timeout' : 'poll'} is a positive number of seconds\n${SELFTEST_USAGE}`); return 2; }
    o[k] = Number(o[k]);
  }
  try {
    const r = await runSelftest({ ...o, timeoutS: o.timeoutS ?? DEFAULT_TIMEOUT_S, pollS: o.pollS ?? DEFAULT_POLL_S, baseDir, processEnv, now, out, ask, transport, sleep, credential });
    return r.exitCode;
  } catch (e) {
    if (e instanceof SelftestError || e?.name === 'ProvisionError') { err(`${e.message}\n`); return 2; }
    throw e;
  }
}
