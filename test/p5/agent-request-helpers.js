// The helpers that test/agent-request.test.js and test/agent-request-2.test.js share (`riftseal-agent request` and the executor surface); release-085-prep: moved from
// the one file when it was split in two.
import { spawn } from 'node:child_process';
import { readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { envFile } from './provisioned.js';
import { approverConfig } from '../../src/approver/config.js';
import { approverPageClient } from '../../src/approver/client.js';
import { loadSoftwareAuthenticator, softwareAssertion } from '../../src/provision/software-authenticator.js';
import { trackChild } from '../bounded-after.js';
import { treeDir } from './agent-deployment.js';

export const AGENT_BIN = new URL('../../bin/riftseal-agent.js', import.meta.url).pathname;

/** The child process `riftseal-agent request`, the test playing the approvers' browser for the request it names. */
export function agentRequest(gw, m, { agentDir = m.agentHome, tree, statePath, approve = true }) {
  const env = { PATH: process.env.PATH }; // agent-auth-3: no seam: the mock's API is in agent.json, written by the provisioning
  const child = trackChild(spawn(process.execPath, [AGENT_BIN, 'request', '--agent-dir', agentDir, '--tree', tree, '--message', 'agent-auth-3 request\n\nthe body of the message'], { cwd: agentDir, env }));
  let out = ''; let err = ''; let approving = null;
  const cfg = approverConfig(envFile(m));
  const ca = readFileSync(join(m.baseDir, cfg.tlsCert));
  const creds = loadSoftwareAuthenticator(statePath);
  child.stdout.on('data', (c) => {
    out += c;
    const id = /^approval request ([A-Za-z0-9_-]{16}): /m.exec(out)?.[1];
    if (id && approve && !approving) {
      const page = approverPageClient({ port: cfg.port, rpId: cfg.rpId, origin: cfg.origin, ca });
      approving = (async () => { for (const who of ['approver1', 'approver2']) { const o = await page.options(id); await page.assertion(id, softwareAssertion(creds[who], o.json.publicKey, { origin: cfg.origin, rpId: cfg.rpId })); } })();
    }
  });
  child.stderr.on('data', (c) => { err += c; });
  return new Promise((r) => child.on('close', async (code) => { await approving; r({ code, out, err }); }));
}

/**
 * agent-auth-3 (follow-up 3): the request child, SIGTERM at the moment the mock holds back the PR App's token answer number
 * `nth` (the service is waiting for it, so the agent's pr-token call is in flight). @returns the exit, the outputs and the tokens
 */
export async function interruptAtToken(gw, m, { nth, shortLived = false }) {
  const tree = treeDir(gw);
  const from = gw.mock.tokensIssued.length;
  let seen = 0; let child = null;
  gw.mock.faults = {
    // a token that expires inside the agent's renewal margin (300 s): the next GitHub call of the agent asks for a new one
    ...(shortLived ? { tokenResponse: (a, inst) => (inst.id === 990111 ? { ...a, expires_at: new Date((gw.now() + 200) * 1000).toISOString() } : a) } : {}),
    delay: (e) => {
      if (e.method !== 'POST' || e.path !== '/app/installations/990111/access_tokens') return 0;
      seen += 1;
      if (seen !== nth) return 0;
      setTimeout(() => child.kill('SIGTERM'), 100); // the agent waits for this answer now
      return 1500;
    },
  };
  try {
    child = trackChild(spawn(process.execPath, [AGENT_BIN, 'request', '--agent-dir', m.agentHome, '--tree', tree], { cwd: m.agentHome, env: { PATH: process.env.PATH } }));
    let out = ''; let err = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    const code = await new Promise((res) => child.on('close', (cd) => res(cd)));
    const issued = gw.mock.tokensIssued.slice(from).filter((t) => gw.mock.tokenInstallation.get(t) === 990111);
    return { code, out, err, issued, unrevoked: issued.filter((t) => !gw.mock.tokensRevoked?.includes(t) || gw.mock.tokens.has(t)), seen };
  } finally { gw.mock.faults = {}; rmSync(tree, { recursive: true, force: true }); }
}
