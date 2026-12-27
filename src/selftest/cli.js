// The command of bin/riftseal-selftest.js as a function (the tests run the same code against the P3 mock world).
//   riftseal-selftest.js --env <runtime/riftseal.env> --agent-dir <dir> --authenticator <state file> [--yes] [--timeout <s>] [--poll <s>]
//                        [--deploy-workflow <file>]
//   riftseal-selftest.js --help
// agent-auth-3: the agent's PR is opened by `riftseal-agent request` as a child process with the agent directory only, with the PR
// App token the executor issues to the workload; there is no account token (RIFTSEAL_SELFTEST_GITHUB_TOKEN is gone). The run asks
// for "yes" unless --yes is given.
// deploy-gate-2: the (f) step (the deployment gate) runs only where the work repo has an environment with the check App's custom
// deployment protection rule enabled; otherwise its line is a SKIP said by name. Exit: 0 no step FAIL (every step PASS or that SKIP), 1 a step failed or the run was not confirmed, 2 usage or an unreadable deployment.
import { runSelftest, SelftestError, DEFAULT_TIMEOUT_S, DEFAULT_POLL_S } from './selftest.js';
import { DEPLOY_WORKFLOW } from './deploy-step.js';

export const SELFTEST_USAGE = 'usage: riftseal-selftest.js --env <file> --agent-dir <dir> --authenticator <file> [--yes] [--timeout <seconds>] [--poll <seconds>] [--deploy-workflow <file>]\n';
/** --help: the options with their defaults (live-6: the default time limit is 1800 s). */
export const SELFTEST_HELP = `${SELFTEST_USAGE}
  --env <file>             the deployment's environment file (runtime/riftseal.env)
  --agent-dir <dir>        the agent's directory (its mTLS client key and certificate, agent.json): all riftseal-agent request gets
  --authenticator <file>   the software authenticator state (outside the runtime directory)
  --yes                    do not ask for "yes" before the real merge
  --timeout <seconds>      the time limit of the whole run (default ${DEFAULT_TIMEOUT_S}; the merge queue may build the merge group
                           minutes after the enqueue, measured once 12 minutes)
  --poll <seconds>         the polling interval (default ${DEFAULT_POLL_S})
  --deploy-workflow <file> the workflow file the (f) step dispatches (default ${DEPLOY_WORKFLOW}): a workflow_dispatch trigger and a
                           job on the environment whose custom deployment protection rule is the check App's
On a FAIL, a timeout included, the self-test closes its unmerged PRs and deletes its branches.
The agent's PR is opened by riftseal-agent request, run as a child process with the agent directory only (no App key, no
executor or issuer key, no GitHub token of its own): it pushes the canary tree and opens the PR with a one-hour installation token
of the executor PR App that the executor issues to the enrolled workload over mTLS. The executor PR App is required
(RIFTSEAL_GITHUB_PR_APP_ID and RIFTSEAL_GITHUB_PR_INSTALLATION_ID in the environment file; Contents read and write, Pull requests
read and write, Checks read-only, Commit statuses read-only, Metadata read-only); without it the (a) line FAILs, there is no
account token. The approvals go through the approver service (riftseal-approver serve), the self-test playing the browser with
the software authenticator.
The (f) step plays the deployment gate (riftseal-agent deploy as a child process): it runs only where the work repo has an
environment with the check App as an enabled custom deployment protection rule, and dispatches the workflow with the executor PR
App, which needs Actions read and write for it (the gate itself does not); without the environment, or without that permission,
the (f) line is a SKIP that says why.
`;
const VALUES = { '--env': 'envFile', '--agent-dir': 'agentDir', '--authenticator': 'authenticatorPath', '--timeout': 'timeoutS', '--poll': 'pollS', '--deploy-workflow': 'deployWorkflow' };

export async function runSelftestCli(args, { baseDir, now, out, err, ask, transport = null, sleep, signals = null, exit = null }) {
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
    // live-8b: SIGINT / SIGTERM clean up first (the process and its exit, from the command)
    const r = await runSelftest({ ...o, timeoutS: o.timeoutS ?? DEFAULT_TIMEOUT_S, pollS: o.pollS ?? DEFAULT_POLL_S, baseDir, now, out, ask, transport, sleep, signals, exit });
    return r.exitCode;
  } catch (e) {
    if (e instanceof SelftestError || e?.name === 'ProvisionError') { err(`${e.message}\n`); return 2; }
    throw e;
  }
}
