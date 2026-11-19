// The command of bin/riftseal-selftest.js as a function (the tests run the same code against the P3 mock world).
//   riftseal-selftest.js --env <runtime/riftseal.env> --agent-dir <dir> --authenticator <state file> [--yes] [--timeout <s>] [--poll <s>]
// The agent's GitHub access comes from RIFTSEAL_SELFTEST_GITHUB_TOKEN (never printed); the run asks for "yes" unless --yes is given.
// Exit: 0 every step PASS, 1 a step failed or the run was not confirmed, 2 usage or an unreadable deployment.
import { runSelftest, SelftestError, DEFAULT_TIMEOUT_S, DEFAULT_POLL_S } from './selftest.js';

export const SELFTEST_USAGE = 'usage: riftseal-selftest.js --env <file> --agent-dir <dir> --authenticator <file> [--yes] [--timeout <seconds>] [--poll <seconds>]\n';
const VALUES = { '--env': 'envFile', '--agent-dir': 'agentDir', '--authenticator': 'authenticatorPath', '--timeout': 'timeoutS', '--poll': 'pollS' };

export async function runSelftestCli(args, { baseDir, processEnv, now, out, err, ask, transport = null, sleep }) {
  const o = {};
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
    const r = await runSelftest({ ...o, timeoutS: o.timeoutS ?? DEFAULT_TIMEOUT_S, pollS: o.pollS ?? DEFAULT_POLL_S, baseDir, processEnv, now, out, ask, transport, sleep });
    return r.exitCode;
  } catch (e) {
    if (e instanceof SelftestError || e?.name === 'ProvisionError') { err(`${e.message}\n`); return 2; }
    throw e;
  }
}
