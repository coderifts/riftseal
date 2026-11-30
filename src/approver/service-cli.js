// The commands of bin/riftseal-approver.js as a function (the tests run the same code):
//   riftseal-approver.js serve  [--env <file>]   the approver page and the agent API until `stop` resolves
//   riftseal-approver.js enroll [--env <file>]   the enrollment page: each enrolled key is appended to the credentials file
// The configuration comes from the environment (src/approver/config.js), the environment file given with --env over the process
// environment. Exit: 0 stopped, 1 a server error after the listen, 2 usage, configuration or a port in use (never another port);
// the bin adds 70 (an uncaught exception or an unhandled rejection) and 129 (SIGHUP), each with its stderr line (live-pr-app-1).
import { readFileSync } from 'node:fs';
import { createPublicKey } from 'node:crypto';
import { join, resolve } from 'node:path';
import { ApproverConfigError, approverConfig } from './config.js';
import { approverService } from './service.js';
import { ownerObjects, ApproverError } from './approval.js';
import { loadMds, RegistrationError } from './registration.js';
import { issuerClient } from '../executor/client.js';
import { ISSUER_TLS_PUBLIC, RUNTIME_FILES } from '../issuer/github/runtime.js';
import { EnvFileError, readEnvPath } from '../provision/env-file.js';

export const APPROVER_USAGE = 'usage: riftseal-approver.js serve|enroll [--env <file>]\n';

/**
 * @param o { env, baseDir, now, out, err, stop (Promise: the service stops when it resolves), onListening (svc) }
 * @returns the exit code
 */
export async function runApproverCli(args, { env: processEnv = {}, baseDir, now, out, err, stop, onListening = () => {} }) {
  const [cmd, ...rest] = args;
  if (!['serve', 'enroll'].includes(cmd) || !(rest.length === 0 || (rest.length === 2 && rest[0] === '--env'))) { err(APPROVER_USAGE); return 2; }
  let svc;
  try {
    const env = rest.length ? { ...processEnv, ...readEnvPath(resolve(baseDir, rest[1])) } : processEnv;
    const config = approverConfig(env, { enroll: cmd === 'enroll' });
    const read = (p) => { try { return readFileSync(resolve(baseDir, p)); } catch { throw new ApproverConfigError(`${p} cannot be read`); } };
    const runtimeDir = resolve(baseDir, config.runtimeDir);
    const owner = ownerObjects({ policyBytes: new Uint8Array(read(join(runtimeDir, RUNTIME_FILES.policy))), mandateBytes: new Uint8Array(read(config.mandate)), ownerKey: createPublicKey(read(join(runtimeDir, RUNTIME_FILES.ownerKey))) });
    const tls = { key: read(config.tlsKey), cert: read(config.tlsCert) };
    const log = (m) => err(`approver: ${m}\n`);
    if (cmd === 'enroll') {
      svc = approverService({ config, tls, owner, now, log, mode: 'enroll', enroll: { mds: loadMds(resolve(baseDir, config.mds)), credentialsPath: resolve(baseDir, config.credentials) } });
    } else {
      const ca = read(ISSUER_TLS_PUBLIC.clientCa);
      const issuer = issuerClient({ host: config.issuer.host, port: config.issuer.port, tls: { key: read(config.clientKey), cert: read(config.clientCert), ca } });
      svc = approverService({ config, tls, agentCa: ca, issuer, owner, now, log, mode: 'serve' });
    }
    await svc.listen();
    out(`approver ${cmd}: ${config.origin} (RP ID ${config.rpId}) on ${config.hosts.join(' and ')} port ${config.port}${cmd === 'serve' ? `, agent API port ${config.agentPort}` : ''}\n`);
  } catch (e) {
    if (e instanceof ApproverConfigError) { err(`configuration: ${e.message}\n`); return 2; }
    if (e instanceof EnvFileError) { err(`${e.message}\n`); return 2; }
    if (e instanceof ApproverError || e instanceof RegistrationError) { err(`${e.message}\n`); return 2; }
    if (e?.syscall === 'listen') { err(`${e.message}: the approver service did not start (it never moves to another port)\n`); return 2; }
    throw e;
  }
  onListening(svc);
  // live-pr-app-1 (l14): a server error after the listen stops the service with its line and exit 1; a stop exits 0
  const ended = await Promise.race([stop.then(() => null), svc.fatal]);
  await svc.close();
  if (ended) { err(`approver ${cmd}: stopped by a server error (${ended.code ?? ended.message}); exit 1\n`); return 1; }
  return 0;
}
