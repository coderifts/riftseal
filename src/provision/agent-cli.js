// The commands of bin/riftseal-agent.js (on the agent's machine) as a function.
//   enroll --dir <dir> --spiffe <spiffe://…>   the agent key (<dir>/agent.key.pem, 0600) and the enrollment request
//                                              (<dir>/enroll-request.json); prints the six-digit pairing code the operator types into
//                                              `riftseal-provision agent approve`; the code is shown once and written nowhere
// Exit: 0 done, 1 a check failed, 2 usage.
import { existsSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { enrollRequest } from './agent.js';
import { ProvisionError, writeAtomic } from './journal.js';

export const AGENT_USAGE = 'usage: riftseal-agent.js enroll --dir <dir> --spiffe <spiffe://trust-domain/path>\n';

export async function runAgentCli(args, { baseDir, out, err }) {
  const [cmd, ...rest] = args;
  const o = {};
  for (let i = 0; i < rest.length; i += 2) {
    if (!['--dir', '--spiffe'].includes(rest[i]) || rest[i + 1] === undefined || rest[i] in o) { err(AGENT_USAGE); return 2; }
    o[rest[i]] = rest[i + 1];
  }
  if (cmd !== 'enroll' || !o['--dir'] || !o['--spiffe']) { err(AGENT_USAGE); return 2; }
  const dir = resolve(baseDir, o['--dir']);
  try {
    if (existsSync(join(dir, 'agent.key.pem'))) throw new ProvisionError('E_AGENT_KEY_EXISTS', `${join(dir, 'agent.key.pem')} exists; an agent enrolls once per key`);
    const e = enrollRequest({ spiffeId: o['--spiffe'] });
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeAtomic(join(dir, 'agent.key.pem'), e.privateKeyPem, 0o600);
    writeAtomic(join(dir, 'enroll-request.json'), `${JSON.stringify(e.request, null, 2)}\n`, 0o644);
    out(`enrollment request: ${join(dir, 'enroll-request.json')} (${o['--spiffe']})\npairing code: ${e.code}\n`);
    return 0;
  } catch (e) {
    if (e instanceof ProvisionError) { err(`${e.message}\n`); return 1; }
    throw e;
  }
}
