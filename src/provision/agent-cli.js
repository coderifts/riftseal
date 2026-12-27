// The commands of bin/riftseal-agent.js (on the agent's machine) as a function.
//   enroll --dir <dir> --invite <file>        the agent key (<dir>/agent.key.pem, 0600) and the enrollment request
//                                              (<dir>/enroll-request.json) for the invitation of `riftseal-provision agent invite`
//                                              (audit-3, H10: the code sealed to the invitation key); prints the invitation key's
//                                              fingerprint and the six-digit pairing code the operator types into
//                                              `riftseal-provision agent approve`; the code is shown once and written nowhere
//   request --agent-dir <dir> --tree <dir> [--message <text>] [--branch <name>]
//                                              agent-auth-3: a PR of the directory's tree on the work repo (src/agent/request.js):
//                                              approved through the approver service, its Permit over mTLS, pushed with a one-hour
//                                              PR App token the executor issues to this workload; prints the PR URL, the jti and the
//                                              end of the activation window. No enqueue, no merge.
//   deploy --agent-dir <dir> [--run <run_id> --environment <env> [--decline]]
//                                              deploy-gate-2: the deployment gate (src/agent/deploy.js): without --run the pending
//                                              deployments; with --run and --environment the Permit for one of them through the
//                                              approver service, handed to the gate (it consumes it and answers the callback); with
//                                              --decline the approvers' refusal (the callback state rejected, nothing consumed)
// Exit: 0 done, 1 a check or a request failed (named), 2 usage or an unreadable agent directory; request: 130 SIGINT, 143 SIGTERM
// (the tokens revoked first, one line on stderr).
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { enrollRequest } from './agent.js';
import { ProvisionError, writeAtomic } from './journal.js';
import { AgentError, agentRequest } from '../agent/request.js';
import { agentDeploy } from '../agent/deploy.js';

export const AGENT_USAGE = 'usage: riftseal-agent.js enroll --dir <dir> --invite <file> | request --agent-dir <dir> --tree <dir> [--message <text>] [--branch <name>] | deploy --agent-dir <dir> [--run <run_id> --environment <env> [--decline]]\n';
const OPTIONS = { enroll: ['--dir', '--invite'], request: ['--agent-dir', '--tree', '--message', '--branch'], deploy: ['--agent-dir', '--run', '--environment'] };
/** deploy-gate-2: the options without a value. */
const FLAGS = { deploy: ['--decline'] };

export async function runAgentCli(args, { baseDir, out, err, signals = null, exit = null }) {
  const [cmd, ...rest] = args;
  const o = {};
  for (let i = 0; i < rest.length; i += 2) {
    if ((FLAGS[cmd] ?? []).includes(rest[i]) && !(rest[i] in o)) { o[rest[i]] = true; i -= 1; continue; }
    if (!(OPTIONS[cmd] ?? []).includes(rest[i]) || rest[i + 1] === undefined || rest[i] in o) { err(AGENT_USAGE); return 2; }
    o[rest[i]] = rest[i + 1];
  }
  if (cmd === 'deploy') {
    // the list takes no run; a run takes its environment; --decline names a run
    if (!o['--agent-dir'] || ('--run' in o) !== ('--environment' in o) || (o['--decline'] && !o['--run'])) { err(AGENT_USAGE); return 2; }
    try {
      await agentDeploy({ agentDir: resolve(baseDir, o['--agent-dir']), runId: o['--run'], environment: o['--environment'], decline: o['--decline'] === true, out, err, signals, exit });
      return 0;
    } catch (e) {
      if (e instanceof AgentError) { err(`deploy: ${e.message}\n`); return e.exit; }
      err(`deploy: ${e?.name ?? 'Error'}: ${e?.message ?? e}\n`);
      return 1;
    }
  }
  if (cmd === 'request') {
    if (!o['--agent-dir'] || !o['--tree']) { err(AGENT_USAGE); return 2; }
    try {
      await agentRequest({ agentDir: resolve(baseDir, o['--agent-dir']), treeDir: resolve(baseDir, o['--tree']), message: o['--message'], branch: o['--branch'], out, err, signals, exit });
      return 0;
    } catch (e) {
      if (e instanceof AgentError) { err(`request: ${e.message}\n`); return e.exit; }
      err(`request: ${e?.name ?? 'Error'}: ${e?.message ?? e}\n`);
      return 1;
    }
  }
  if (cmd !== 'enroll' || !o['--dir'] || !o['--invite']) { err(AGENT_USAGE); return 2; }
  const dir = resolve(baseDir, o['--dir']);
  try {
    if (existsSync(join(dir, 'agent.key.pem'))) throw new ProvisionError('E_AGENT_KEY_EXISTS', `${join(dir, 'agent.key.pem')} exists; an agent enrolls once per key`);
    let invitation;
    try { invitation = JSON.parse(readFileSync(resolve(baseDir, o['--invite']), 'utf8')); } catch { throw new ProvisionError('E_ENROLL_REQUEST', `${o['--invite']} is not a readable JSON invitation`); }
    const e = enrollRequest({ invitation });
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeAtomic(join(dir, 'agent.key.pem'), e.privateKeyPem, 0o600);
    writeAtomic(join(dir, 'enroll-request.json'), `${JSON.stringify(e.request, null, 2)}\n`, 0o644);
    out(`enrollment request: ${join(dir, 'enroll-request.json')} (${e.request.spiffe_id})\ninvitation key: ${e.fingerprint} (compare it with the one riftseal-provision agent invite printed)\npairing code: ${e.code}\n`);
    return 0;
  } catch (e) {
    if (e instanceof ProvisionError) { err(`${e.message}\n`); return 1; }
    throw e;
  }
}
