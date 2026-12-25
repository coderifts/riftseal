// The commands of bin/riftseal-github.js as a function, so that the tests run the same code path against the P3 mock world. The bin
// passes only process values: the environment, the working directory, the wall clock and SIGINT / SIGTERM; it never passes
// `transport`, so from the command line the runner always talks to the configured https://api.github.com.
//   preflight [--env <file>]     the twelve checks (src/issuer/github/preflight.js); exit 0 only if every check passes, otherwise 1
//   serve --runtime <module> [--env <file>]
//                                the webhook service until `stop` resolves; the module's default export builds the runtime
//                                (src/issuer/github/runtime.js is the one in this repository)
//   pin-head [--env <file>]      semakor-a-4 (T4a, MIP-PROTO-49): the pin's receipt_chain_head element from the last signed checkpoint
//                                of the receipt chain (src/issuer/github/receipt-checkpoint.js), as JSON on stdout; exit 1 with no receipt yet
//   --env <file>                 audit-3 (M10): the provisioning's environment file over the process environment, read by the
//                                strict KEY=value grammar (src/provision/env-file.js; E_ENV with the line, exit 2), never sourced
// A usage or configuration error exits with 2.
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { preflight, outputLines } from './preflight.js';
import { githubConfig, GithubConfigError } from './config.js';
import { appClients, readWebhookSecret, readWebhookTls } from './live.js';
import { startHostedService, logLine } from '../../executor/github-hook/service.js';
import { StoreError } from '../../store/soft/store.js';
import { EnvFileError, readEnvPath } from '../../provision/env-file.js';
import { runtimeConfig, readKey, signerOf, chainAtStart, RUNTIME_KEYS, RECEIPT_CHAIN_FILE } from './runtime.js';
import { checkedHead, pinHeadOf } from './receipt-checkpoint.js';

export const USAGE = 'usage: riftseal-github.js preflight [--env <file>] | riftseal-github.js serve --runtime <module> [--env <file>] | riftseal-github.js pin-head [--env <file>]\n';

/**
 * @param args the arguments after the script name
 * @param o { env, baseDir, now, uid, out (text), err (text), stop: Promise (serve stops when it resolves), transport (tests only:
 *   { baseUrl, ca } of the GitHub mock, webhookCa of the local public webhook URL, tsaCa of a loopback https TSA), onListening (svc) (tests only), faults (tests only: { at(point) }, the failure points the runtime passes),
 *   clock (tests only, hotfix-011: the trusted clock the runtime takes; with a transport and without a clock the runtime gets none and
 *   does not start, so a test never samples the network), time (the bin's process time: { now, attach(sampler) }, src/time/nts-client.js) }
 * @returns the exit code
 */
export async function runCli(args, { env: processEnv, baseDir, now, uid, out, err, stop, transport = null, onListening = () => {}, platform = undefined, exec = undefined, faults = null, clock = undefined, time = null }) {
  const [cmd, ...given] = args;
  // audit-3 (M10): the environment file is read with --env (src/provision/env-file.js: the strict KEY=value grammar), never sourced
  const at = given.indexOf('--env');
  if (at !== -1 && (given[at + 1] === undefined || given.indexOf('--env', at + 1) !== -1)) { err(USAGE); return 2; }
  const rest = at === -1 ? given : [...given.slice(0, at), ...given.slice(at + 2)];
  let env = processEnv;
  if (at !== -1) {
    try { env = { ...processEnv, ...readEnvPath(resolve(baseDir, given[at + 1])) }; } catch (e) { if (e instanceof EnvFileError) { err(`${e.message}\n`); return 2; } throw e; }
  }
  if (cmd === 'preflight' && rest.length === 0) {
    const r = await preflight({ env, baseDir, uid, now, transport, platform, exec });
    for (const l of outputLines(r)) out(`${l}\n`);
    return r.ok ? 0 : 1;
  }
  if (cmd === 'pin-head' && rest.length === 0) return pinHead({ env, baseDir, out, err });
  if (cmd !== 'serve' || rest.length !== 2 || rest[0] !== '--runtime') { err(USAGE); return 2; }
  let svc;
  let runtime = null;
  try {
    const config = githubConfig(env);
    const secret = readWebhookSecret(config, baseDir);
    const tls = readWebhookTls(config, baseDir);
    const clients = appClients(config, { baseDir, now, transport });
    const mod = await import(pathToFileURL(resolve(baseDir, rest[1])).href);
    if (typeof mod.default !== 'function') { err('the runtime module has no default export function\n'); return 2; }
    const log = (line) => out(`${line}\n`);
    // runtime notes are free text (store state, receipt digests): stderr; stdout carries only harness-log lines
    // hotfix-011: against the mock (a transport) the clock is the test's or none; from the command line the runtime builds the live one
    const timeOptions = transport ? { clock: clock ?? null } : { time };
    // tsa-basic-auth: a test's loopback https TSA presents a certificate of the test CA (transport.tsaCa, tests only)
    runtime = await mod.default({ config, clients, env, baseDir, now, uid, faults, ...timeOptions, ...(transport?.tsaCa ? { tsaCa: transport.tsaCa } : {}), log: (msg) => err(`runtime: ${msg}\n`), step: (s) => log(logLine({ at: now(), kind: 'step', step: s })) });
    svc = await startHostedService({ config, clients, runtime, tls, secret, now, log, probe: { ca: transport?.webhookCa } });
  } catch (e) {
    await runtime?.close?.(); // the issuer endpoint the runtime opened does not outlive a failed start
    if (e instanceof GithubConfigError) { err(`configuration: ${e.message}\n`); return 2; }
    if (e instanceof StoreError || e?.name === 'RuntimeError') { err(`runtime: ${e.message}\n`); return 2; }
    // live-5: a listen that fails (the port is taken) is a start failure with exit 2; the runtime log says the epoch stayed
    if (e?.syscall === 'listen') { err(`listen: ${e.code ?? 'error'} ${e.address ?? ''}:${e.port ?? ''}: the service did not start\n`); return 2; }
    throw e;
  }
  onListening(svc);
  await stop;
  await svc.close();
  return 0;
}

/**
 * semakor-a-4 (T4a): `pin-head`: the checkpoint record checked with the issuer key and matched against the receipt chain record; the
 * last checkpoint as the pin's receipt_chain_head element (MIP-VER-32). @returns the exit code (0; 1 with no receipt; 2 on an error)
 */
function pinHead({ env, baseDir, out, err }) {
  try {
    const rc = runtimeConfig(env, baseDir);
    const issuer = signerOf(readKey(baseDir, RUNTIME_KEYS.issuer));
    const last = checkedHead({ storeDir: rc.storeDir, publicKeys: [issuer.publicKey], chain: chainAtStart(rc.receiptDir, join(rc.storeDir, RECEIPT_CHAIN_FILE)) });
    if (!last) { err('pin-head: no receipt has been written yet: the receipt chain has no head to pin\n'); return 1; }
    out(`${JSON.stringify(pinHeadOf(last))}\n`);
    return 0;
  } catch (e) {
    if (e instanceof GithubConfigError) { err(`configuration: ${e.message}\n`); return 2; }
    if (e?.name === 'RuntimeError') { err(`pin-head: ${e.message}\n`); return 2; }
    throw e;
  }
}
