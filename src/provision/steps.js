// The steps of `riftseal provision` for the hosted solo profile, in their order: keys, apps, (agent approve), sign, store, env; and
// status. Each step is journaled (src/provision/journal.js): a done step is adopted on a rerun, a started one runs again from its
// beginning. The files are the ones the hosted runtime reads (src/issuer/github/runtime.js) and the P4a configuration
// (src/issuer/github/config.js); the placement, mode and owner of every file get the P4a measurement (secretFileIssues), and the
// owner signing key gets the MIP-DIV-21 / MIP-CONF-768 measurement (ownerKeyIssues) before the step is done.
import { execFileSync } from 'node:child_process';
import { EXEC_TIMEOUT_MS, timedOut } from '../timed-exec.js';
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { checkPayload } from '../verifier/schema.js';
import { openMandate } from '../issuer/mandate.js';
import { TYP } from '../issuer/constants.js';
import { APP_NAMES, LIVE_KEY_DIR, OPTIONAL_APPS, GithubConfigError, appNamesOf, githubConfig, parseListen, publicUrlIssue } from '../issuer/github/config.js';
import { agentWorkdirs, appClients, configFiles, readWebhookSecret, secretFileIssues } from '../issuer/github/live.js';
import { HOOK_APPS, syncHookConfig } from './hook-config.js';
import { installationMandate } from '../issuer/github/integration.js';
import { ISSUER_TLS_PUBLIC, RUNTIME_FILES, RUNTIME_KEYS, STORE_ID, ownerKeyIssues, runtimeConfig, signerOf, TSA_AUTH_VAR } from '../issuer/github/runtime.js';
import { openFileStore } from '../store/soft/file-store.js';
import { restClient } from '../issuer/github/rest.js';
import { OWNER_KEY_PRESENT, permissionIssues } from '../issuer/github/preflight.js';
import { APPROVER_DEFAULT_AGENT_PORT, APPROVER_DEFAULT_PORT, APPROVER_FILES, ApproverConfigError, approverConfig, approverConfigured } from '../approver/config.js';
import { APPROVER_ORIGIN, APPROVER_RP_ID, OPEN_NOTE, approverParts, openCommands, portUse, trustLabel } from './approver-step.js';
import { installationWriter, openWriterBaseline, WRITER_BASELINE_FILE } from '../issuer/github/writer-baseline.js';
import { ProvisionError, STEPS, writeAtomic } from './journal.js';
import { caCertificate, clientCertificate, ed25519, ed25519SeedHex, fingerprint, materialOf, p256, privatePem, publicPem, serverCertificate, sha256Hex, webhookCertificate } from './material.js';
import { SOFTWARE_MARKER, softwareAuthenticator } from './software-authenticator.js';
import { checkEnrollRequest, enrollInvitation, PAIRING_ATTEMPTS, requestForm, SPIFFE_ID } from './agent.js';
import { AGENT_CONFIG_FILE, AGENT_CONFIG_FORMAT, LIVE_GITHUB_API } from '../agent/request.js';
import { credentialEntries, describe, historyPayload, mandateBase, mandateDigestOf, policyDigestOf, policyPayload, signObject } from './objects.js';
import { pinEntry } from './rotate.js';
import { BUILTINS, translatorDigest } from '../xlt/registry.js';
import { parseVisiblePaths, SYNTAX, WHOLE_TREE } from '../issuer/path-scope.js';
import { agentAddress, commitIssuerRecord, issuerCertificate, issuerInputs, issuerRecord, issuerSan, issuerStatusLine } from './issuer-endpoint.js';
import { RECOVERY_PIN, historyArchiveFile, readHistoryArchive } from '../issuer/github/owner-chain.js';
import { EnvFileError, envLine, envValueIssue, keptEnvVars } from './env-file.js';
import { recoverSign, writeSignStaged } from './sign-staged.js';
import { NTS_EMPTY, NTS_TABLE_VAR, policyStatusLines, signedNtsSources } from './nts-policy.js';
import { anchorSourceLines, TSA_URL, TSA_URL_VAR, tsaAuthLine, tsaUrlShown } from './anchor-sources.js';
import { hasUserinfo, userinfoText, withoutUserinfo } from '../issuer/github/tsa-client.js';
import { readSourceTable } from '../time/nts-client.js';
import { TimeError } from '../time/nts.js';

/** The CA key of the deployment (issues the issuer endpoint certificate and the agents' client certificates). */
export const CA_KEY = `${LIVE_KEY_DIR}/issuer-client-ca.key.pem`;
export const RECOVERY_PUBLIC = 'recovery-public.pem';
export const ENV_FILE = 'riftseal.env';
export const WEBHOOK_TLS = Object.freeze({ key: `${LIVE_KEY_DIR}/github-webhook.key.pem`, cert: `${LIVE_KEY_DIR}/github-webhook.cert.pem` });

const M = (e) => new Map(e);
const hex = (b) => Buffer.from(b).toString('hex');
const inside = (path, dir) => { const r = relative(resolve(dir), resolve(path)); return r === '' || (!r.startsWith(`..${sep}`) && r !== '..' && !isAbsolute(r)); };

/** The public URL GitHub delivers the check App's (and the inventory App's) webhooks to (live-7, U-189). */
export const PUBLIC_URL = 'RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL';

/** The P4a configuration values the apps step adopts (the environment names of src/issuer/github/config.js). */
export const GITHUB_KEYS = Object.freeze([
  ['RIFTSEAL_GITHUB_ORG', 'GitHub organization login'],
  ['RIFTSEAL_GITHUB_REPOSITORY', 'work repository (owner/repo)'],
  ['RIFTSEAL_GITHUB_REPOSITORY_ID', 'work repository ID (decimal)'],
  ['RIFTSEAL_GITHUB_REF', 'protected branch ref (refs/heads/...)'],
  ['RIFTSEAL_GITHUB_CHAIN_REPOSITORY', 'Permit chain repository (owner/repo)'],
  ['RIFTSEAL_GITHUB_CHAIN_REPOSITORY_ID', 'Permit chain repository ID (decimal)'],
  ['RIFTSEAL_GITHUB_OWNER_LOGIN', 'GitHub login of the owner (a repository admin)'],
  ['RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE', 'webhook secret file (relative to the base directory)'],
  ['RIFTSEAL_GITHUB_WEBHOOK_LISTEN', 'webhook listen address (host:port)'],
  ['RIFTSEAL_GITHUB_AGENT_WORKDIRS', 'working directories of the agent and the executor (absolute, colon-separated)'],
  ...APP_NAMES.filter((n) => !OPTIONAL_APPS.includes(n)).flatMap((n) => [[`RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`, `${n} App ID`], [`RIFTSEAL_GITHUB_${n.toUpperCase()}_INSTALLATION_ID`, `${n} App installation ID`]]),
]);

/**
 * approver-3b: one namespace for the operator. The operator's input is RIFTSEAL_<NAME>; the runtime environment file carries the
 * same value as RIFTSEAL_RUNTIME_<NAME>. The GitHub names and RIFTSEAL_ISSUER_LISTEN are the same on both sides (the runtime reads
 * them so). The runtime name in the operator's environment is refused with the name to use, never taken silently; an answer an
 * earlier version kept in the journal under the runtime name is read as the same input.
 */
export const OPERATOR_INPUTS = Object.freeze({
  RIFTSEAL_APPROVAL_ORIGIN: 'RIFTSEAL_RUNTIME_APPROVAL_ORIGIN',
  RIFTSEAL_RP_ID: 'RIFTSEAL_RUNTIME_RP_ID',
  RIFTSEAL_WORKLOAD_ID: 'RIFTSEAL_RUNTIME_WORKLOAD_ID',
  RIFTSEAL_APPROVER_AGENT_PORT: 'RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT',
});

/**
 * agent-auth-2a (D4): the executor's PR App, optional: its two IDs come from the operator's environment (or the journal), never
 * from a question; agent-auth-3: without it the agent has no GitHub token (riftseal-agent request takes it only from the PR App).
 */
export const PR_APP_KEYS = Object.freeze(['RIFTSEAL_GITHUB_PR_APP_ID', 'RIFTSEAL_GITHUB_PR_INSTALLATION_ID']);

/** What the operator creates by hand for the PR App, as the apps step and the status print it. */
export function prAppInstructions(scope) {
  return `create a GitHub App for the executor's PR (no webhook, no events) with exactly Contents: read and write, Pull requests: read and write, Checks: read-only, Commit statuses: read-only, Metadata: read-only; install it on ${scope.owner}/${scope.repo} only ("Only select repositories"), not on the Permit repository ${scope.chain.owner}/${scope.chain.repo}; never add it to a ruleset's bypass list; put its private key at ${LIVE_KEY_DIR}/github-app-pr.pem (mode 0600); then export ${PR_APP_KEYS.join(' and ')} and run riftseal-provision run (the env step writes them; the preflight's pr-app line measures the App)`;
}

/** The PR App's IDs the operator gave: { RIFTSEAL_GITHUB_PR_APP_ID, RIFTSEAL_GITHUB_PR_INSTALLATION_ID } with the given ones only. */
function prAppAnswers(ctx) {
  return Object.fromEntries(PR_APP_KEYS.map((k) => [k, ctx.options[k] ?? ctx.env[k] ?? ctx.journal.answer(k)]).filter(([, v]) => v !== undefined && v !== ''));
}

/** Every name the operator gives a value under (the environment or the question), as the usage lists them. */
export const OPERATOR_NAMES = Object.freeze([...GITHUB_KEYS.map(([k]) => k), ...PR_APP_KEYS, 'RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL', 'RIFTSEAL_ISSUER_LISTEN', 'RIFTSEAL_ISSUER_SAN', 'RIFTSEAL_VISIBLE_PATHS', ...Object.keys(OPERATOR_INPUTS)]);

/** The journal's answer for an operator input (under its name, or under the runtime name of an earlier version). */
const answerOf = (ctx, key) => ctx.journal.answer(key) ?? (OPERATOR_INPUTS[key] ? ctx.journal.answer(OPERATOR_INPUTS[key]) : undefined);

/** The operator's value without the question: the option, the environment, the journal; the runtime name is refused. */
export function given(ctx, key) {
  const runtimeName = OPERATOR_INPUTS[key];
  if (runtimeName && ctx.env[runtimeName] !== undefined) throw runtimeNameError(runtimeNamesIssue({ [runtimeName]: '' }));
  return ctx.options[key] ?? ctx.env[key] ?? answerOf(ctx, key);
}

/** The refusal of a runtime name in the operator's environment (given, and run's check of every RIFTSEAL_RUNTIME_ name). */
const runtimeNameError = (message) => new ProvisionError('E_OPERATOR_INPUT', message);

/** provision-fix-1: `run` stops on every RIFTSEAL_RUNTIME_ name of the operator's environment before its keys step. */
export function refuseRuntimeNames(env) {
  const issue = runtimeNamesIssue(env);
  if (issue) throw runtimeNameError(issue);
}

/**
 * provision-fix-1: the sentence for the RIFTSEAL_RUNTIME_ names in an environment (a sourced runtime environment file; U-212: the
 * file is never sourced); for one of the four operator inputs it is the sentence `given` has always given. @returns it, or null
 */
export function runtimeNamesIssue(env) {
  const names = Object.keys(env ?? {}).filter((k) => k.startsWith('RIFTSEAL_RUNTIME_')).sort();
  if (!names.length) return null;
  const operatorOf = Object.fromEntries(Object.entries(OPERATOR_INPUTS).map(([op, rt]) => [rt, op]));
  const reads = names.filter((n) => operatorOf[n]).map((n) => operatorOf[n]);
  const others = names.length - reads.length;
  const what = reads.length
    ? `the provisioning reads ${reads.join(', ')}${others ? ` and none of the other ${others}` : ''} (export ${reads.join(' and ')} instead; `
    : `the provisioning does not read ${names.length === 1 ? 'it' : 'them'} (`;
  return `${names.join(', ')} ${names.length === 1 ? 'is the name' : 'are names'} in the runtime environment file; ${what}if the environment file is sourced in this shell, unset ${names.join(' ')})`;
}

/**
 * A value of the operator: a command-line option, the environment, the journal (an earlier answer), or the question; with `dflt`
 * an empty answer takes the default. The answer is checked with `valid` (a message on failure) and kept in the journal under the
 * operator's name; nothing secret goes through here.
 */
export async function value(ctx, key, question, valid = () => null, dflt = undefined) {
  const asked = async () => {
    const a = (await ctx.ask(dflt === undefined ? `${question}: ` : `${question} (Enter: ${dflt}): `)).trim();
    return a || (dflt ?? a);
  };
  const v = given(ctx, key) ?? (await asked());
  const problem = valid(v);
  if (problem) throw new ProvisionError('E_OPERATOR_INPUT', `${key}: ${problem}`);
  ctx.journal.remember({ [key]: v });
  return v;
}

export const adopt = (ctx, step) => { ctx.out(`${step}: done (${ctx.journal.data.steps[step].at}), adopting the existing result\n`); return ctx.journal.result(step); };
/** Tests only: `faults.at(point)` may throw at a named point inside a step (an interrupted run). */
const crash = (ctx, point) => ctx.faults?.at?.(point);
const rel = (ctx, p) => relative(ctx.baseDir, p) || '.';
export const put = (path, data, mode) => { mkdirSync(dirname(path), { recursive: true, mode: 0o700 }); writeAtomic(path, data, mode); };

export function workdirsOf(ctx) {
  const v = ctx.options.RIFTSEAL_GITHUB_AGENT_WORKDIRS ?? ctx.env.RIFTSEAL_GITHUB_AGENT_WORKDIRS ?? ctx.journal.answer('RIFTSEAL_GITHUB_AGENT_WORKDIRS');
  return v ? agentWorkdirs({ RIFTSEAL_GITHUB_AGENT_WORKDIRS: v }) : [];
}

export function ownerSigner(ctx) {
  // schema-4 (1.2at U-200): after an owner key change the journal's current owner key
  const path = ctx.journal.currentOwnerKey()?.path;
  let key;
  try { key = createPrivateKey(readFileSync(path)); } catch { throw new ProvisionError('E_OWNER_KEY', `the owner signing key ${path} cannot be read (it is needed to sign; bring it back to this path for the step)`); }
  return signerOf(key);
}

/** The owner pin and the measurement of the key files against it (P4a placement + MIP-CONF-768). */
export function measure(ctx, { secrets = [], publics = [], keyFiles = [] }) {
  const workdirs = workdirsOf(ctx);
  const issues = [
    ...secrets.flatMap((p) => secretFileIssues(p, { baseDir: ctx.baseDir, uid: ctx.uid, workdirs })),
    ...publics.flatMap((p) => secretFileIssues(p, { baseDir: ctx.baseDir, uid: ctx.uid, workdirs, secret: false })),
  ];
  const pinPath = join(ctx.runtimeDir, RUNTIME_FILES.ownerKey);
  const pin = readFileSync(pinPath);
  issues.push(...ownerKeyIssues({ ownerPem: pin, ownerKey: createPublicKey(pin), keyFiles, baseDir: ctx.baseDir, scanDirs: [ctx.runtimeDir] }));
  return issues;
}

// ---- keys ----

export async function keysStep(ctx) {
  const { journal } = ctx;
  if (journal.done('keys')) return adopt(ctx, 'keys');
  const restarting = journal.state('keys') === 'started';
  const ownerPath = resolve(await value(ctx, 'owner_key_path', 'Path of the owner signing key file (absolute, outside the runtime directory and the key directory; mode 0600)', (v) => {
    if (!isAbsolute(v ?? '')) return 'an absolute path';
    if (inside(v, ctx.runtimeDir)) return 'the owner signing key is not kept in the runtime directory (MIP-DIV-21)';
    if (inside(v, join(ctx.baseDir, LIVE_KEY_DIR))) return 'the owner signing key is not kept with the runtime keys (MIP-DIV-21)';
    return null;
  }));
  // audit-6 (M12, U-216): a restarted keys step does not overwrite an existing owner key either (the interrupted run may have
  // written it, and it may be the only copy of a key in use; the step cannot tell): it stops, and the owner moves the file away
  // for a new key, or keeps it and changes the owner key with owner-key rotate (U-200) once the keys step is done
  if (existsSync(ownerPath)) {
    throw new ProvisionError('E_OWNER_KEY_EXISTS', restarting
      ? `${ownerPath} exists; the interrupted keys step is not run over it (a restarted step does not overwrite a key file either): move the file away to have this step write a new owner key, or choose another path`
      : `${ownerPath} exists; this provisioning does not overwrite a key it did not write (choose another path)`);
  }
  // installer-2: the listen address (default loopback, 127.0.0.1:8443) and the names agents of other machines use
  const issuerEndpoint = await issuerInputs(ctx, value);
  const listen = issuerEndpoint.listen;
  // the webhook TLS pair of the P4a configuration: adopted when both files exist, generated when neither does (or when this
  // journal generated it in an interrupted run), refused when only one exists
  const have = [WEBHOOK_TLS.key, WEBHOOK_TLS.cert].map((p) => existsSync(join(ctx.baseDir, p)));
  const generateWebhook = journal.answer('webhook_tls_generated') === true || (!have[0] && !have[1]);
  if (!generateWebhook && have[0] !== have[1]) throw new ProvisionError('E_KEY_PLACEMENT', `only one of ${WEBHOOK_TLS.key} and ${WEBHOOK_TLS.cert} exists; provide both or neither`);
  const webhookListen = generateWebhook ? await value(ctx, 'RIFTSEAL_GITHUB_WEBHOOK_LISTEN', 'webhook listen address (host:port)', (v) => (parseListen(v) ? null : '"host:port"')) : null;
  const now = ctx.now();
  journal.begin('keys', now);
  if (generateWebhook) journal.remember({ webhook_tls_generated: true });
  const owner = ed25519();
  put(ownerPath, privatePem(owner.privateKey), 0o600);
  put(join(ctx.runtimeDir, RUNTIME_FILES.ownerKey), publicPem(owner.publicKey), 0o644);
  crash(ctx, 'keys:after-owner');
  // provision-fix-1: the owner key file's mode and owner are measured before the recovery key (on a volume that does not keep 0600,
  // exFAT for example, the step stops here: no recovery pin, no seed shown)
  const placement = (issues) => { if (issues.length) throw new ProvisionError('E_KEY_PLACEMENT', issues.join('; ')); };
  placement(secretFileIssues(ownerPath, { baseDir: ctx.baseDir, uid: ctx.uid, workdirs: workdirsOf(ctx) }));
  const recovery = ed25519();
  put(join(ctx.runtimeDir, RECOVERY_PUBLIC), publicPem(recovery.publicKey), 0o644);
  // schema-4 (1.2at U-200): the recovery key in the pin form (the bundle pin's recovery_keys); only a key set of this step carries it
  put(join(ctx.runtimeDir, RECOVERY_PIN), `${JSON.stringify(pinEntry(recovery.publicKey))}\n`, 0o644);
  const issuer = ed25519(); const executor = p256(); const tls = p256(); const ca = p256();
  const at = (p) => join(ctx.baseDir, p);
  put(at(RUNTIME_KEYS.issuer), privatePem(issuer.privateKey), 0o600);
  put(at(RUNTIME_KEYS.executor), privatePem(executor.privateKey), 0o600);
  put(at(RUNTIME_KEYS.issuerTlsKey), privatePem(tls.privateKey), 0o600);
  put(at(CA_KEY), privatePem(ca.privateKey), 0o600);
  put(at(ISSUER_TLS_PUBLIC.clientCa), caCertificate(ca.material, now), 0o644);
  put(at(ISSUER_TLS_PUBLIC.cert), serverCertificate(ca.material, tls.material, issuerSan(issuerEndpoint), now), 0o644);
  if (generateWebhook) {
    const hook = p256();
    put(at(WEBHOOK_TLS.key), privatePem(hook.privateKey), 0o600);
    put(at(WEBHOOK_TLS.cert), webhookCertificate(hook.material, parseListen(webhookListen).host, now), 0o644);
  }
  placement(measure(ctx, { secrets: [...Object.values(RUNTIME_KEYS), CA_KEY, ...(generateWebhook ? [WEBHOOK_TLS.key] : [])], publics: [...Object.values(ISSUER_TLS_PUBLIC), ...(generateWebhook ? [WEBHOOK_TLS.cert] : [])], keyFiles: [...Object.values(RUNTIME_KEYS), CA_KEY, ...(generateWebhook ? [WEBHOOK_TLS.key] : [])] }));
  const result = {
    owner_key_path: ownerPath, owner_fingerprint: fingerprint(owner.publicKey), recovery_fingerprint: fingerprint(recovery.publicKey),
    issuer_fingerprint: fingerprint(issuer.publicKey), executor_fingerprint: fingerprint(executor.publicKey), ca_fingerprint: fingerprint(ca.publicKey), issuer_listen: listen,
    webhook_tls: generateWebhook ? 'generated (self-signed)' : 'adopted', recovery_pinned: true,
  };
  ctx.out(`owner signing key: ${ownerPath} (0600), fingerprint ${result.owner_fingerprint}\n`);
  ctx.out(`recovery key fingerprint ${result.recovery_fingerprint}; its private key, shown once and written nowhere (write it down offline):\n`);
  ctx.out(`  ${ed25519SeedHex(recovery.privateKey)}\n`);
  ctx.out(`runtime keys under ${LIVE_KEY_DIR}/ (0600): issuer ${result.issuer_fingerprint}, executor ${result.executor_fingerprint}, deployment CA ${result.ca_fingerprint}; webhook TLS pair ${result.webhook_tls}\n`);
  journal.recordIssuer({ ...issuerEndpoint, at: ctx.now() });
  journal.finish('keys', ctx.now(), result);
  return result;
}

// ---- apps ----

/**
 * live-pr-app-1 (l10): the inputs of the apps step, each as its sha256 (as the env step keeps them): the App IDs, the scope and the
 * files, and the executor PR App's two IDs (absent: the empty string). A done apps step is adopted only with the same inputs; a new
 * or changed PR App ID measures the installations again instead of adopting a result that never measured it.
 */
function appsInputs(ctx) {
  const pr = prAppAnswers(ctx);
  return Object.fromEntries([
    ...GITHUB_KEYS.map(([k]) => [k, sha256Hex(String(given(ctx, k) ?? ''))]),
    ...PR_APP_KEYS.map((k) => [k, sha256Hex(String(pr[k] ?? ''))]),
  ]);
}

/**
 * installer-1: the webhook of the check and the inventory App (PATCH /app/hook/config: the public URL, json, the deployment's
 * secret) when the public URL is known (the operator's, or an earlier answer); a configuration that is already that is not written.
 */
async function hookConfigs(ctx, config, clients) {
  const url = given(ctx, PUBLIC_URL);
  if (url === undefined) return;
  const problem = publicUrlIssue(url);
  if (problem) throw new ProvisionError('E_OPERATOR_INPUT', `${PUBLIC_URL}: ${problem}`);
  let secret;
  try { secret = readWebhookSecret(config, ctx.baseDir); } catch (e) {
    if (e instanceof GithubConfigError) throw new ProvisionError('E_APPS', e.message);
    throw e;
  }
  for (const name of HOOK_APPS) {
    const h = await syncHookConfig(clients[name], { name, url, secret, journal: ctx.journal });
    if (h.error) throw new ProvisionError('E_APPS', `the ${name} App's webhook configuration: ${h.error}`);
    if (h.written) ctx.out(`apps: the ${name} App's webhook written (${h.changed.join(', ')}): ${url}, json, the deployment's secret\n`);
  }
  ctx.journal.remember({ [PUBLIC_URL]: url, hook_config_url: url });
}

export async function appsStep(ctx) {
  const { journal } = ctx;
  if (journal.done('apps')) {
    const before = journal.result('apps');
    const now = appsInputs(ctx);
    if (before?.inputs_sha256 === inputsDigest(now)) {
      // installer-1: a public URL other than the one last written to the Apps' webhooks is written, the rest adopted
      const url = given(ctx, PUBLIC_URL);
      if (url !== undefined && url !== journal.answer('hook_config_url')) {
        const config = provisionConfig(journal);
        await hookConfigs(ctx, config, appClients(config, { baseDir: ctx.baseDir, now: ctx.now, transport: ctx.transport }));
      }
      return adopt(ctx, 'apps');
    }
    const why = before?.inputs ? changedInputs(before.inputs, now).join(', ') : 'not recorded by the earlier run';
    ctx.out(`apps: inputs changed (${why}); the App installations are measured again\n`);
  }
  journal.requireBefore('apps');
  const answers = {};
  for (const [key, question] of GITHUB_KEYS) answers[key] = await value(ctx, key, question);
  const pr = prAppAnswers(ctx);
  let config;
  try { config = githubConfig({ ...answers, ...pr, RIFTSEAL_GITHUB_LIVE: '1' }, null, { provisioning: true }); agentWorkdirs(answers); } catch (e) {
    if (e instanceof GithubConfigError) throw new ProvisionError('E_APPS', e.message);
    throw e;
  }
  ctx.journal.remember(pr);
  journal.begin('apps', ctx.now());
  const files = configFiles(config);
  const issues = measure(ctx, { secrets: files.filter((f) => f.secret).map((f) => f.path), publics: files.filter((f) => !f.secret).map((f) => f.path), keyFiles: [...appNamesOf(config).map((n) => config.apps[n].keyPath), config.webhook.tlsKeyPath] });
  if (issues.length) throw new ProvisionError('E_APPS', `the existing App and webhook files: ${issues.join('; ')}`);
  // the installation permissions, measured as the preflight does (live-5: the check App needs merge_queues: read for merge_group)
  let clients;
  try { clients = appClients(config, { baseDir: ctx.baseDir, now: ctx.now, transport: ctx.transport }); } catch (e) {
    if (e instanceof GithubConfigError) throw new ProvisionError('E_APPS', e.message);
    throw e;
  }
  const permissions = await permissionIssues(clients, config.scope.org);
  if (permissions.length) throw new ProvisionError('E_APPS', `App installation permissions: ${permissions.join('; ')}`);
  await hookConfigs(ctx, config, clients);
  const names = appNamesOf(config);
  const inputs = appsInputs(ctx);
  const result = { apps: Object.fromEntries(names.map((n) => [n, { app_id: config.apps[n].appId, installation_id: config.apps[n].installationId }])), repository: `${config.scope.owner}/${config.scope.repo}`, inputs_sha256: inputsDigest(inputs), inputs };
  ctx.out(`apps: the ${names.length === 5 ? 'five' : 'four'} existing App installations adopted (${names.join(', ')}); key files, webhook files and installation permissions measured\n`);
  // agent-auth-2a: the executor's PR App, adopted when given, else what to create (agent-auth-3: no agent PR without it)
  ctx.out(config.apps.pr
    ? `apps: the executor PR App (app id ${config.apps.pr.appId}, installation ${config.apps.pr.installationId}) opens the PR with its own identity; the preflight's pr-app line measures that it is no bypass actor\n`
    : `apps: no executor PR App (${PR_APP_KEYS.join(', ')} not given); the agent cannot open a PR without it (riftseal-agent request takes its GitHub token only from the executor PR App), and the preflight's pr-app line fails until it is configured. Create and install it: ${prAppInstructions(config.scope)}\n`);
  journal.finish('apps', ctx.now(), result);
  return result;
}

// ---- agent invite, agent approve ----

/** audit-3 (H10): the invitation's private key, next to the deployment CA key (0600); it never leaves this machine. */
export const inviteKeyPath = (id) => `${LIVE_KEY_DIR}/agent-invite-${id}.key.pem`;

/** audit-3 (H10): `agent invite --spiffe <id> --out <file>`: a new invitation (src/provision/agent.js); the file goes to the agent. */
export function agentInvite(ctx, { spiffeId, outPath }) {
  const { journal } = ctx;
  if (!journal.done('keys')) throw new ProvisionError('E_STEP_ORDER', 'agent invite needs keys done first');
  const now = ctx.now();
  const inv = enrollInvitation({ spiffeId, now });
  put(join(ctx.baseDir, inviteKeyPath(inv.id)), inv.privateKeyPem, 0o600);
  journal.putInvitation({ id: inv.id, spiffe_id: spiffeId, fingerprint: inv.fingerprint, expires_at: inv.invitation.expires_at, failures: 0, state: 'open' });
  const out = resolve(ctx.baseDir, outPath);
  put(out, `${JSON.stringify(inv.invitation, null, 2)}\n`, 0o644);
  ctx.out(`agent invitation: ${out} for ${spiffeId} (it goes to the agent machine: riftseal-agent enroll --invite <file>), valid until ${new Date(inv.invitation.expires_at * 1000).toISOString()}, ${PAIRING_ATTEMPTS} pairing attempts\ninvitation key: ${inv.fingerprint} (the agent prints the key it used: compare the two)\n`);
  return { id: inv.id };
}

/** audit-3 (H10): an invitation that is no longer open: its key deleted, its state recorded (used, refused, expired). */
function closeInvitation(ctx, inv, state, extra = {}) {
  rmSync(join(ctx.baseDir, inviteKeyPath(inv.id)), { force: true });
  ctx.journal.putInvitation({ ...inv, ...extra, state });
}

export async function agentApprove(ctx, { requestPath, code, outDir }) {
  const { journal } = ctx;
  if (!journal.done('keys')) throw new ProvisionError('E_STEP_ORDER', 'agent approve needs keys done first');
  if (journal.done('sign') || journal.state('sign') === 'started') throw new ProvisionError('E_MANDATE_SIGNED', 'the mandate is signed: a new agent needs a new mandate version (not in this provisioning)');
  let request;
  try { request = JSON.parse(readFileSync(resolve(ctx.baseDir, requestPath), 'utf8')); } catch { throw new ProvisionError('E_ENROLL_REQUEST', `${requestPath} is not a readable JSON enrollment request`); }
  // audit-3 (H10): the request names its invitation; the code is checked here, online, at most PAIRING_ATTEMPTS times, until expiry
  const inv = journal.invitations().find((x) => x.id === requestForm(request).invite_id);
  if (!inv) throw new ProvisionError('E_ENROLL_REQUEST', `the request names the invitation ${request.invite_id}, which this provisioning did not issue (riftseal-provision agent invite)`);
  if (inv.state !== 'open') throw new ProvisionError('E_PAIRING_CODE', `the invitation ${inv.id} is ${inv.state}: refused for good; a new invitation (riftseal-provision agent invite)`);
  if (ctx.now() > inv.expires_at) {
    closeInvitation(ctx, inv, 'expired');
    throw new ProvisionError('E_PAIRING_CODE', `the invitation ${inv.id} expired at ${new Date(inv.expires_at * 1000).toISOString()}: refused for good; a new invitation (riftseal-provision agent invite)`);
  }
  ctx.out(`invitation ${inv.id} for ${inv.spiffe_id}, key ${inv.fingerprint} (the agent printed the key it used: compare the two)\n`);
  const pairing = code ?? (await ctx.ask(`Pairing code shown on the agent for ${inv.spiffe_id}: `)).trim();
  let r;
  try {
    let keyPem;
    try { keyPem = readFileSync(join(ctx.baseDir, inviteKeyPath(inv.id)), 'utf8'); } catch { throw Object.assign(new ProvisionError('E_PAIRING_CODE', `the key of the invitation ${inv.id} cannot be read`), { pairing: true }); }
    r = checkEnrollRequest(request, pairing, { invitationKeyPem: keyPem, spiffeId: inv.spiffe_id });
  } catch (e) {
    if (!e.pairing) throw e;
    const failures = inv.failures + 1;
    if (failures >= PAIRING_ATTEMPTS) {
      closeInvitation(ctx, inv, 'refused', { failures });
      throw new ProvisionError(e.code, `${e.message.slice(e.code.length + 2)}; the invitation ${inv.id} is refused for good after ${failures} failed pairings`);
    }
    journal.putInvitation({ ...inv, failures });
    throw new ProvisionError(e.code, `${e.message.slice(e.code.length + 2)} (${PAIRING_ATTEMPTS - failures} attempt(s) left on the invitation ${inv.id})`);
  }
  closeInvitation(ctx, inv, 'used');
  const caKey = createPrivateKey(readFileSync(join(ctx.baseDir, CA_KEY)));
  const now = ctx.now();
  const cert = clientCertificate(materialOf(caKey), r.point, r.spiffeId, now);
  const out = resolve(ctx.baseDir, outDir);
  put(join(out, 'agent.cert.pem'), cert, 0o644);
  put(join(out, 'issuer-ca.pem'), readFileSync(join(ctx.baseDir, ISSUER_TLS_PUBLIC.clientCa)), 0o644);
  journal.addAgent({ spiffe_id: r.spiffeId, key_fingerprint: fingerprint(r.publicKey), cert_sha256: sha256Hex(cert), approved_at: now });
  ctx.out(`agent ${r.spiffeId} approved: ${join(out, 'agent.cert.pem')} and ${join(out, 'issuer-ca.pem')} go back to the agent; it joins scope.workloads when the mandate is signed\n`);
  writeAgentConfig(ctx, out, r.spiffeId);
  return { spiffeId: r.spiffeId };
}

/**
 * agent-auth-3: the agent's configuration (agent.json in its directory, src/agent/request.js): the issuer endpoint's address and the
 * work repository with its ID and ref, as this provisioning knows them. No secret: the agent's credential is its key and certificate.
 * Without the apps step the work repository is not known yet: the line says to write it later with `agent config`.
 */
function writeAgentConfig(ctx, out, spiffeId) {
  // installer-2: the address an agent on another machine uses (the record's first name; loopback without one)
  const listen = ctx.journal.result('keys')?.issuer_listen;
  const issuer = listen ? agentAddress(ctx.journal.issuer() ?? { listen, san: [] }) : null;
  const repository = answerOf(ctx, 'RIFTSEAL_GITHUB_REPOSITORY'); const repositoryId = Number(answerOf(ctx, 'RIFTSEAL_GITHUB_REPOSITORY_ID')); const ref = answerOf(ctx, 'RIFTSEAL_GITHUB_REF');
  if (!issuer || !repository || !Number.isSafeInteger(repositoryId) || !ref) {
    ctx.out(`agent configuration: not written yet (the work repository is known after the apps step): riftseal-provision agent config --out ${out}\n`);
    return null;
  }
  // agent-auth-3: the GitHub API the agent pushes to, from this provisioning (the CLI never has a test transport: api.github.com
  // with the system CAs; a test's provisioning names its mock and the mock's CA)
  const github = ctx.transport?.baseUrl ? { github_api: ctx.transport.baseUrl, ...(ctx.transport.ca ? { github_ca_pem: String(ctx.transport.ca) } : {}) } : { github_api: LIVE_GITHUB_API };
  const config = { format: AGENT_CONFIG_FORMAT, spiffe_id: spiffeId, issuer, repository, repository_id: repositoryId, ref, ...github };
  put(join(out, AGENT_CONFIG_FILE), `${JSON.stringify(config, null, 2)}\n`, 0o644);
  ctx.out(`agent configuration: ${join(out, AGENT_CONFIG_FILE)} (issuer ${issuer}, ${repository} ${ref}, GitHub API ${config.github_api}); it goes back to the agent with the certificate\n`);
  return config;
}

/** `riftseal-provision agent config --out <dir>`: agent.json for an agent this journal approved (the SPIFFE ID of its certificate). */
export function agentConfig(ctx, { outDir }) {
  const out = resolve(ctx.baseDir, outDir);
  let cert;
  try { cert = readFileSync(join(out, 'agent.cert.pem')); } catch { throw new ProvisionError('E_AGENT_CONFIG', `${join(out, 'agent.cert.pem')} cannot be read: agent config writes the configuration of an approved agent`); }
  const spiffeId = /URI:(spiffe:\/\/[^,\s]+)/.exec(new X509Certificate(cert).subjectAltName ?? '')?.[1];
  if (!spiffeId || !(ctx.journal.data.agents ?? []).some((x) => x.spiffe_id === spiffeId && x.cert_sha256 === sha256Hex(cert))) {
    throw new ProvisionError('E_AGENT_CONFIG', `${join(out, 'agent.cert.pem')} is not a certificate this provisioning issued (riftseal-provision agent approve)`);
  }
  const config = writeAgentConfig(ctx, out, spiffeId);
  if (!config) throw new ProvisionError('E_AGENT_CONFIG', 'the work repository is not known: run riftseal-provision apps first');
  return config;
}

// ---- writers (the owner-signed writer baseline, MIP 1.2as U-188) ----

/**
 * live-pr-app-1 (l10): the repository list of another App's `selected` installation. GET /orgs/{org}/installations (the owner token,
 * admin:org) gives `repository_selection`, not the repositories; the only documented list is GET /user/installations/{id}/repositories,
 * whose docs name "GitHub App user access tokens" as its fine-grained token type, and which refuses an OAuth app token (the one
 * `gh auth token` gives, gho_) with HTTP 403, measured live 2026-11-22: no scope of that token helps (read:user did not).
 */
export const OWNER_LIST_TOKEN = 'a GitHub App user access token (Metadata: read) or a personal access token (classic)';

/** The owner's own GitHub token: GH_TOKEN, else the output of `gh auth token`; never printed, never stored. */
function ownerToken(ctx) {
  if (ctx.env.GH_TOKEN) return ctx.env.GH_TOKEN;
  // hygiene-2 (7): `gh auth token` with a time limit (EXEC_TIMEOUT_MS, or the test's ghTimeoutMs); its expiry is named
  const limit = ctx.ghTimeoutMs ?? EXEC_TIMEOUT_MS;
  let why = 'no owner GitHub token: set GH_TOKEN, or log in with `gh auth login` (the token is read once and never stored)';
  try {
    const t = execFileSync('gh', ['auth', 'token'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], env: { ...ctx.env, GH_PROMPT_DISABLED: '1' }, timeout: limit }).trim();
    if (t) return t;
  } catch (e) {
    // no gh, or not logged in: the message above; a gh that does not answer: named
    if (timedOut(e)) why = `no owner GitHub token: \`gh auth token\` gave no answer within ${limit} ms (the time limit, then SIGTERM); set GH_TOKEN, or check \`gh auth status\``;
  }
  throw new ProvisionError('E_WRITER_BASELINE', why);
}

/** Every page of a GitHub list (per_page 100) under `key`; a non-200 page is returned as { status }. */
async function allPages(call, path, key) {
  const out = [];
  for (let page = 1; ; page += 1) {
    const r = await call('GET', path, { query: { per_page: 100, page } });
    if (r.status !== 200) return { status: r.status, message: typeof r.body?.message === 'string' ? r.body.message : null };
    const items = r.body?.[key] ?? [];
    out.push(...items);
    if (items.length < 100) return { status: 200, items: out };
  }
}

/**
 * Measures, with the owner's own token, which other Apps' `contents: write` installations reach the work repo and the chain repo,
 * and signs the result as the writer baseline (runtime/writer-baseline.cose). A run measures again only when the installations
 * changed since the signed baseline (live-pr-app-2: narrowing an installation moves its updated_at); with the recorded inventory
 * unchanged it adopts the baseline without the owner token. A baseline file that this journal did not write is not overwritten.
 */
export async function writersStep(ctx) {
  const { journal } = ctx;
  journal.requireBefore('writers');
  const file = join(ctx.runtimeDir, WRITER_BASELINE_FILE);
  if (existsSync(file) && journal.state('writers') === 'pending') throw new ProvisionError('E_WRITER_BASELINE_EXISTS', `${file} exists and this journal did not write it; it is not replaced`);
  const config = provisionConfig(journal);
  const { scope } = config;
  const own = appNamesOf(config).map((n) => config.apps[n].appId);
  // live-pr-app-2 (l16): an unchanged inventory adopts the signed baseline (no owner token, no new signature, the same digest)
  const adopted = await adoptWriters(ctx, { config, own, file });
  if (adopted) return adopted;
  // provision-fix-1: the owner key before the owner token (a missing key is E_OWNER_KEY, not the token's E_WRITER_BASELINE)
  const owner = ownerSigner(ctx);
  const token = ownerToken(ctx);
  const rest = restClient({ baseUrl: ctx.transport?.baseUrl ?? config.baseUrl, ca: ctx.transport?.ca ?? config.ca });
  const call = (method, path, o = {}) => rest.call(method, path, { ...o, auth: `token ${token}` });
  const org = await allPages(call, `/orgs/${scope.org}/installations`, 'installations');
  if (org.status !== 200) throw new ProvisionError('E_WRITER_BASELINE', `GET /orgs/${scope.org}/installations with the owner token: HTTP ${org.status} (the owner must be an owner of the organization)`);
  const entries = [];
  for (const i of org.items.filter((x) => x.permissions?.contents === 'write' && !own.includes(x.app_id))) {
    let work = true; let chain = true;
    if (i.repository_selection === 'selected') {
      const r = await allPages(call, `/user/installations/${i.id}/repositories`, 'repositories');
      if (r.status === 403) {
        throw new ProvisionError('E_WRITER_BASELINE', `GET /user/installations/${i.id}/repositories (${i.app_slug}, repository_selection: selected): HTTP 403${r.message ? ` (${r.message})` : ''}; `
          + `the repository list of another App's installation is readable only with ${OWNER_LIST_TOKEN} of the owner, not with an OAuth app token `
          + '(the one `gh auth token` gives) or an App installation token: export GH_TOKEN as such a token for this step (read once, never stored) and run riftseal-provision writers again');
      }
      if (r.status !== 200) throw new ProvisionError('E_WRITER_BASELINE', `GET /user/installations/${i.id}/repositories (${i.app_slug}): HTTP ${r.status}`);
      const ids = r.items.map((x) => x.id);
      work = ids.includes(scope.repositoryId); chain = ids.includes(scope.chain.repositoryId);
    }
    entries.push(new Map([
      ['installation_id', i.id], ['app_id', i.app_id], ['app_slug', String(i.app_slug)], ['repository_selection', i.repository_selection === 'selected' ? 'selected' : 'all'],
      ['updated_at', String(i.updated_at ?? '')], ['reaches_work_repo', work], ['reaches_chain_repo', chain],
    ]));
  }
  const payload = new Map([[6, ctx.now()], ['work_repository_id', scope.repositoryId], ['chain_repository_id', scope.chain.repositoryId], ['installations', entries]]);
  journal.begin('writers', ctx.now());
  const bytes = signObject(owner, 'writer-baseline', payload);
  const opened = openWriterBaseline(bytes, { ownerKey: owner.publicKey, scope });
  put(file, bytes, 0o644);
  const verdict = entries.map((e) => ({ slug: e.get('app_slug'), ...installationWriter({ id: e.get('installation_id'), repository_selection: e.get('repository_selection'), updated_at: e.get('updated_at') }, opened, 'work') }));
  const writers = verdict.filter((v) => v.writer).map((v) => v.slug);
  const others = verdict.filter((v) => !v.writer).map((v) => v.slug);
  ctx.out([
    `writer baseline (the owner signs it): ${entries.length} other App installation(s) with contents: write in ${scope.org}`,
    ...verdict.map((v) => `  ${v.writer ? 'writer    ' : 'not writer'} ${v.slug}: ${v.reason}`),
    `signed by the owner: ${rel(ctx, file)} (digest ${hex(opened.digest)})`, '',
  ].join('\n'));
  journal.finish('writers', ctx.now(), { file: rel(ctx, file), digest: hex(opened.digest), installations: entries.length, writers, not_writers: others, inventory: inventoryRecord(org.items, { own, scope }) });
  return { writers, notWriters: others };
}

/**
 * live-pr-app-2 (l16): what the writer baseline was measured from, as the journal keeps it: the organization's installations of
 * the other Apps (id, App, contents permission, repository selection, updated_at as an instant: a user token sees the user's time
 * zone, an App token UTC, U-188), the deployment's own App IDs and the two repository IDs. No token, no repository list.
 */
function inventoryRecord(items, { own, scope }) {
  const instant = (v) => { const t = Date.parse(v); return Number.isFinite(t) ? t : `unparsed:${v ?? ''}`; };
  return {
    own: [...own].sort((a, b) => a - b), work_repository_id: scope.repositoryId, chain_repository_id: scope.chain.repositoryId,
    installations: items.filter((x) => !own.includes(x.app_id)).map((x) => ({
      id: x.id, app_id: x.app_id, contents: x.permissions?.contents ?? null, repository_selection: x.repository_selection ?? null, updated_at: instant(x.updated_at),
    })).sort((a, b) => a.id - b.id),
  };
}

/**
 * A done writers step is adopted only when the organization's installations read now (with the inventory App, as the hosted
 * inventory reads them) are the ones the journal recorded and the signed baseline file is the one it wrote (its digest, opened with
 * the owner key). Fail closed: no recorded inventory (an earlier version), a read that fails, any difference: null, and the step
 * measures with the owner token and signs again.
 */
async function adoptWriters(ctx, { config, own, file }) {
  const before = ctx.journal.result('writers');
  if (!ctx.journal.done('writers') || !before?.inventory || !existsSync(file)) return null;
  let clients;
  try { clients = appClients(config, { baseDir: ctx.baseDir, now: ctx.now, transport: ctx.transport }); } catch { return null; }
  const now = await allPages((m, p, o) => clients.inventory.call(m, p, o), `/orgs/${config.scope.org}/installations`, 'installations');
  if (now.status !== 200) { ctx.out(`writers: the installations cannot be read with the inventory App (HTTP ${now.status}); measured again\n`); return null; }
  if (JSON.stringify(inventoryRecord(now.items, { own, scope: config.scope })) !== JSON.stringify(before.inventory)) {
    ctx.out('writers: the installations changed since the signed writer baseline; measured again\n');
    return null;
  }
  // provision-fix-1: E_OWNER_KEY (the key file cannot be read) stops the step here, before the owner token is asked for; any other
  // failure of the baseline (unreadable, not opened, another digest) is measured again
  const ownerKey = ownerSigner(ctx).publicKey;
  let opened;
  try { opened = openWriterBaseline(new Uint8Array(readFileSync(file)), { ownerKey, scope: config.scope }); } catch { return null; }
  if (hex(opened.digest) !== before.digest) return null;
  ctx.out(`writers: done (${ctx.journal.data.steps.writers.at}), the ${before.inventory.installations.length} other App installation(s) unchanged (updated_at unchanged), adopting the signed writer baseline (digest ${before.digest}); no owner token needed\n`);
  return { writers: before.writers, notWriters: before.not_writers };
}

/** Whether the deployment has a writer baseline, as status and env name it. */
export function writerBaselineMarker(ctx) {
  const r = ctx.journal.result('writers');
  if (r && existsSync(join(ctx.runtimeDir, WRITER_BASELINE_FILE))) return `signed by the owner (${r.file}, digest ${r.digest}; writers: ${r.writers.length ? r.writers.join(', ') : 'none'})`;
  return 'none (every App installation with contents: write counts as a writer)';
}

/** The live configuration from the journal's answers (before the env step, without the public webhook URL). */
export function provisionConfig(journal) {
  const pr = Object.fromEntries(PR_APP_KEYS.map((k) => [k, journal.answer(k)]).filter(([, v]) => v !== undefined));
  return githubConfig({ ...Object.fromEntries(GITHUB_KEYS.map(([k]) => [k, journal.answer(k)])), ...pr, RIFTSEAL_GITHUB_LIVE: '1' }, null, { provisioning: true });
}

// ---- credentials (software authenticator) ----

/**
 * The approvers' credential list from the software authenticator (src/provision/software-authenticator.js): two approvers and the
 * owner credential, `key_class` B (MIP-OBJ-19: a software key), journaled as "software authenticator, not a passkey". The
 * authenticator state (the private keys) goes to a file the operator names (absolute, outside the runtime directory, 0600).
 */
export async function credentialsStep(ctx) {
  const { journal } = ctx;
  if (journal.done('credentials')) return adopt(ctx, 'credentials');
  if (!journal.done('keys')) throw new ProvisionError('E_STEP_ORDER', 'credentials needs keys done first');
  if (journal.done('sign') || journal.state('sign') === 'started') throw new ProvisionError('E_MANDATE_SIGNED', 'the mandate is signed: a new credential list needs a new mandate version (not in this provisioning)');
  const restarting = journal.state('credentials') === 'started';
  const statePath = resolve(await value(ctx, 'authenticator_state_path', 'Path of the software authenticator state file (absolute, outside the runtime directory; mode 0600)', (v) => {
    if (!isAbsolute(v ?? '')) return 'an absolute path';
    if (inside(v, ctx.runtimeDir)) return 'the authenticator state is not kept in the runtime directory (it holds private keys)';
    if (inside(v, join(ctx.baseDir, LIVE_KEY_DIR))) return 'the authenticator state is not kept with the runtime keys';
    return null;
  }));
  // audit-6 (M12, U-216): a restarted credentials step does not overwrite an existing state either (its private keys may be the
  // ones a credentials file was made from): it stops, and the owner moves the file away for a new state, or chooses another path
  if (existsSync(statePath)) {
    throw new ProvisionError('E_AUTHENTICATOR_EXISTS', restarting
      ? `${statePath} exists; the interrupted credentials step is not run over it (a restarted step does not overwrite a state file either): move the file away to have this step write a new state, or choose another path`
      : `${statePath} exists; this provisioning does not overwrite a state it did not write`);
  }
  journal.begin('credentials', ctx.now());
  const sa = softwareAuthenticator();
  put(statePath, `${JSON.stringify(sa.state, null, 2)}\n`, 0o600);
  const issues = secretFileIssues(statePath, { baseDir: ctx.baseDir, uid: ctx.uid, workdirs: workdirsOf(ctx) });
  if (issues.length) throw new ProvisionError('E_KEY_PLACEMENT', issues.join('; '));
  const result = { kind: 'software-authenticator', marker: SOFTWARE_MARKER, state_path: statePath, entries: sa.entries };
  ctx.out(`approver credentials: ${SOFTWARE_MARKER}; ${sa.entries.length} credentials (key_class B), state in ${statePath} (0600)\n`);
  journal.finish('credentials', ctx.now(), result);
  return result;
}

// ---- sign ----

/** The sha256 of a credentials file (the journal records which one was signed), or null when it cannot be read. */
export function credentialsDigest(ctx, path) {
  if (!path) return null;
  try { return sha256Hex(readFileSync(resolve(ctx.baseDir, path))); } catch { return null; }
}

/**
 * The mandate_version of the signed mandate in the runtime directory (owner-signed; its payload read without the issuer); 0 when
 * there is none. render-hardening-1 (audit M11): the next signature takes this + 1 whether or not the journal records the sign step
 * done, so an interrupted re-sign never signs version 1 again; a mandate that cannot be read is refused by name (its version is not
 * known), never taken as version 1.
 */
export function signedMandateVersion(ctx) {
  const file = join(ctx.runtimeDir, RUNTIME_FILES.mandate);
  if (!existsSync(file)) return 0;
  let v;
  try { v = decode(decode(new Uint8Array(readFileSync(file)))[2]).get('mandate_version'); } catch (e) { v = e; }
  if (!Number.isSafeInteger(v) || v < 1) throw new ProvisionError(E_MANDATE, `the signed mandate ${file} cannot be read or carries no mandate_version: the next version is not known; put the signed mandate back, or move it away to sign again`);
  return v;
}

/**
 * provision-nts-1: the nts_sources of the policy signed before, which a signature here keeps (the list is the owner's decision, made
 * with nts-sources set; before, every signature wrote an empty one). No policy: none. A policy the owner key does not open is refused
 * by name (its list is not known), never taken as an empty one.
 */
export function keptNtsSources(ctx, owner, field = 'nts_sources') {
  const file = join(ctx.runtimeDir, RUNTIME_FILES.policy);
  if (!existsSync(file)) return [];
  try { return decode(coseVerify(new Uint8Array(readFileSync(file)), owner.publicKey, { expectedTyp: TYP.policy }).payload).get(field) ?? []; } catch (e) {
    throw new ProvisionError(E_MANDATE, `the signed policy ${file} is not opened by the owner signing key (${e.message}): the nts_sources it names are not known; put the signed policy back, or move it away to sign one with an empty list`);
  }
}

/** ci-hang-1: the current mandate history element of the runtime directory { bytes, digest (its mandate_digest) }, or null. */
function currentHistoryHead(ctx) {
  let bytes;
  try { bytes = new Uint8Array(readFileSync(join(ctx.runtimeDir, RUNTIME_FILES.mandateHistory))); } catch { return null; }
  return { bytes, digest: decode(decode(bytes)[2]).get('mandate_digest') };
}

/** The mandate step's code, for the refusals of the sign step too (issuer-sweep-1 (12)). */
export const E_MANDATE = 'E_MANDATE';
/** provision-nts-1: the code of an answer that is not "yes", shared with nts-sources set. */
export const E_NOT_CONFIRMED = 'E_NOT_CONFIRMED';

/** render-hardening-1 (audit M11): an open sign of an interrupted run is rolled back first (src/provision/sign-staged.js). */
export function rollBackInterruptedSign(ctx) {
  const r = recoverSign(ctx);
  if (!r) return;
  if (r.diverged) throw new ProvisionError(E_MANDATE, `the interrupted sign (mandate_version ${ctx.journal.signInProgress().mandate_version}) cannot be rolled back: ${r.diverged}; nothing was changed, the open entry stays in the journal`);
  ctx.out(`sign: an interrupted sign (mandate_version ${r.mandateVersion}) was rolled back: every runtime file it wrote is back at its old content, and the mandate signed before stays the valid one\n`);
}

/**
 * path-scope-1: whether the signed mandate in the runtime directory pins exactly this code's translator digests. issuer-sweep-1
 * (12): a mandate that cannot be read or decoded is refused by name (its pins are not known), not taken as the same pins.
 */
export function sameTranslators(ctx) {
  const file = join(ctx.runtimeDir, RUNTIME_FILES.mandate);
  let pinned;
  try { pinned = decode(decode(new Uint8Array(readFileSync(file)))[2]).get('translator_digests'); } catch (e) {
    throw new ProvisionError(E_MANDATE, `the signed mandate ${file} cannot be read or decoded (${e.code === 'ENOENT' ? 'missing' : e.message}): the translator digests it pins are not known; put the signed mandate back, or move it away to sign again`);
  }
  const want = BUILTINS.map((t) => hex(translatorDigest(t))).sort().join(',');
  return Array.isArray(pinned) && pinned.map((d) => hex(d)).sort().join(',') === want;
}

/** path-scope-1: whether the new path scope covers a path the old one does not (a widening, MIP-PROTO-36). */
function widensPaths(old, next) {
  if (old.length === 1 && old[0] === WHOLE_TREE) return false;
  return next.some((e) => e === WHOLE_TREE || !old.some((p) => (p.endsWith('/') ? e.startsWith(p) : p === e)));
}

/**
 * The approvers' and the owner's credentials of a signature (the hosted sign's and gate-provision-1's gate sign).
 * @returns { software (the credentials step's record, or null), list, rpId }
 */
export async function credentialList(ctx, credentialsPath) {
  const { journal } = ctx;
  const software = !credentialsPath && journal.done('credentials') ? journal.result('credentials') : null;
  let list;
  if (software) {
    list = software.entries;
    // installer-1b: said, not checked: the software authenticator's key signs for whatever RP ID it is asked for
    ctx.out(`approver credentials: ${software.marker}; a software key signs for any RP ID, so no RP ID is checked (the RP ID recorded for this signature: ${currentRpId(ctx)})\n`);
  } else {
    const credFile = credentialsPath ?? journal.answer('credentials_path') ?? (await ctx.ask('Credentials file of the approvers and the owner (JSON): ')).trim();
    try { list = JSON.parse(readFileSync(resolve(ctx.baseDir, credFile), 'utf8')); } catch { throw new ProvisionError('E_CREDENTIALS', `${credFile} is not a readable JSON file`); }
    journal.remember({ credentials_path: credFile });
  }
  // installer-1: the approver side's keys (not the software authenticator's, which signs for any RP ID) are for the current RP ID
  const rpId = software ? currentRpId(ctx) : credentialsRpIdCheck(ctx, list);
  return { software, list, rpId };
}

export async function signStep(ctx, { credentialsPath, m } = {}) {
  const { journal } = ctx;
  rollBackInterruptedSign(ctx);
  // approver-3: a done sign step is signed again when the given credentials file is not the one signed (the hardware keys
  // enrolled after the first signature); otherwise it is adopted
  const fileDigest = credentialsPath ? credentialsDigest(ctx, credentialsPath) : null;
  // path-scope-1 (MIP-PROTO-48): a path scope other than the one signed signs the mandate again, with the next mandate_version (a
  // signature before path-scope-1 carried `src/`, the value the code wrote then)
  // path-scope-1b: without the operator's value or answer, the list the journal recorded at the last signature is the value (no
  // question); without any of them the question below (no default: no answer is E_OPERATOR_INPUT)
  const recordedPaths = journal.result('sign')?.visible_paths;
  if (given(ctx, 'RIFTSEAL_VISIBLE_PATHS') === undefined && Array.isArray(recordedPaths) && recordedPaths.length) journal.remember({ RIFTSEAL_VISIBLE_PATHS: recordedPaths.join(', ') });
  const pathsGiven = given(ctx, 'RIFTSEAL_VISIBLE_PATHS');
  const pathsNow = pathsGiven === undefined ? null : parseVisiblePaths(pathsGiven);
  if (pathsNow?.error) throw new ProvisionError('E_OPERATOR_INPUT', `RIFTSEAL_VISIBLE_PATHS: ${pathsNow.error}`);
  const signedPaths = journal.done('sign') ? journal.result('sign')?.visible_paths ?? ['src/'] : null;
  // gate-provision-1 (U-245): the mandate signed is for gates without GitHub (src/provision/gate-sign.js): the hosted one is signed now
  const gatesSigned = journal.signedForGates();
  const pathsChanged = !gatesSigned && journal.done('sign') && pathsNow !== null && pathsNow.list.join('\n') !== signedPaths.join('\n');
  // path-scope-1: a translator whose digest the signed mandate does not pin (git/2) signs the policy and the mandate again, with the
  // next mandate_version (the running serve renders only with pinned translators)
  const translatorsChanged = journal.done('sign') && !sameTranslators(ctx);
  const resign = journal.done('sign') && ((fileDigest !== null && fileDigest !== journal.result('sign')?.credentials_sha256) || pathsChanged || translatorsChanged || gatesSigned);
  if (journal.done('sign') && !resign) {
    // installer-1: a mandate signed with the approver side's keys for another RP ID is not adopted (its keys cannot approve);
    // installer-1b: nor one whose record names no RP ID (signed before the RP ID was recorded: it is not known what it is for)
    const signed = journal.result('sign');
    if (signed?.credentials === 'credentials file' && signed.rp_id !== currentRpId(ctx)) {
      throw new ProvisionError('E_CREDENTIALS_RP_ID', signed.rp_id
        ? `the mandate is signed with credentials registered for ${signed.rp_id}, and the RP ID is now ${currentRpId(ctx)}; a WebAuthn key signs only for the RP ID it was registered for: ${reenrollCommands(ctx).join(', then ')}`
        : `the journal's record of the signed mandate names no RP ID (signed before the RP ID was recorded), so it is not known that its credentials are for ${currentRpId(ctx)}; ${migrationLine(ctx)}`);
    }
    const adopted = adopt(ctx, 'sign');
    if (signedNtsSources(ctx.runtimeDir)?.length === 0) ctx.out(`warning: ${NTS_EMPTY}\n`);
    return adopted;
  }
  if (translatorsChanged) ctx.out(`sign: the signed mandate pins other translator digests than this code's translators (${BUILTINS.map((t) => `${t.kind}/${t.version}`).join(', ')}); the policy and the mandate are signed again with the next mandate_version\n`);
  if (gatesSigned) ctx.out('sign: the signed mandate is for gates without GitHub; the policy and the mandate are signed again for the hosted deployment, with the next mandate_version\n');
  if (resign && !pathsChanged && !translatorsChanged && !gatesSigned) ctx.out(`sign: ${credentialsPath} is not the credentials file signed before; the mandate is signed again with it\n`);
  if (pathsChanged) {
    const wider = widensPaths(signedPaths, pathsNow.list);
    ctx.out(`sign: the path scope changes from ${signedPaths.join(', ')} to ${pathsNow.list.join(', ')} (${wider ? 'a widening: MIP-PROTO-36, the new owner signature and the next mandate_version; the issuer raises the mandate_epoch when it loads it' : 'a narrowing: the next mandate_version'}); the mandate is signed again\n`);
  }
  journal.requireBefore('sign');
  const workloadId = await value(ctx, 'RIFTSEAL_WORKLOAD_ID', 'SPIFFE ID of the hosted check (RIFTSEAL_WORKLOAD_ID)', (v) => (SPIFFE_ID.test(v ?? '') ? null : 'a SPIFFE ID'));
  // path-scope-1: no default; an empty answer is E_OPERATOR_INPUT with the syntax
  const visiblePaths = parseVisiblePaths(await value(ctx, 'RIFTSEAL_VISIBLE_PATHS', `Paths of the tree a Permit may change (RIFTSEAL_VISIBLE_PATHS; ${SYNTAX})`, (v) => parseVisiblePaths(v).error ?? null)).list;
  const { software, list, rpId } = await credentialList(ctx, credentialsPath);
  const now = ctx.now();
  const owner = ownerSigner(ctx);
  // semakor-a-4: the anchor_sources of the policy signed before are kept too (the owner's anchor-sources set-tsa)
  const policy = policyPayload({ now, ntsSources: keptNtsSources(ctx, owner), anchorSources: keptNtsSources(ctx, owner, 'anchor_sources') });
  const config = provisionConfig(journal);
  const clients = appClients(config, { baseDir: ctx.baseDir, now: ctx.now, transport: ctx.transport });
  const agents = journal.agents().map((a) => a.spiffe_id);
  const base = mandateBase({ now, policyDigest: policyDigestOf(policy), credentials: credentialEntries(list, now), m, visiblePaths, mandateId: `solo-${config.scope.owner}-${config.scope.repo}` });
  // render-hardening-1 (audit M11): the version after the signed one in the runtime directory (1 when there is none), re-sign or not
  base.set('mandate_version', signedMandateVersion(ctx) + 1);
  let mandate;
  try { mandate = await installationMandate(clients.issuer, { scope: config.scope, adminLogin: config.scope.ownerLogin, workloads: [workloadId, ...agents.filter((a) => a !== workloadId)], base }); } catch (e) {
    if (e?.name === 'GithubError') throw new ProvisionError(E_MANDATE, e.message);
    throw e;
  }
  const note = agents.length ? '' : 'note: no agent is approved; only the hosted check is in scope.workloads, so no agent can request a Permit with this mandate\n';
  const result = await signAndWrite(ctx, {
    owner, policy, mandate, profile: 'solo', note,
    record: { credentials: software ? software.marker : 'credentials file', credentials_sha256: fileDigest ?? (software ? null : credentialsDigest(ctx, journal.answer('credentials_path'))), rp_id: rpId, visible_paths: visiblePaths },
  });
  if (!policy.get('nts_sources').length) ctx.out(`warning: ${NTS_EMPTY}\n`);
  ctx.out(`signed: policy ${result.policy_digest}, mandate ${result.mandate_digest} (scope.workloads: ${result.workloads.join(', ')}; scope.visible_paths: ${visiblePaths.join(', ')}; mandate_version ${result.mandate_version})\n`);
  return result;
}

/**
 * The owner's question and signature over the policy, the mandate and its history element, and the recoverable write of the three
 * (the hosted sign's, and gate-provision-1's gate sign).
 * @param o { owner, policy, mandate, profile (of the mandate checks), note, record (the journal's further fields) } @returns the sign step's result
 */
export async function signAndWrite(ctx, { owner, policy, mandate, profile, note, record }) {
  // ci-hang-1: signed again, the new history element chains to the current one (previous_mandate_digest: its mandate_digest), and the
  // current element is archived (the rotate's form, src/provision/rotate.js): the history stays one chain under the pin, after an owner
  // key change too (the key change's mandate_history_head stays on it); a first signature starts the history (previous null)
  // render-hardening-1 (audit M11): the head of the runtime directory's history whenever there is one, so a sign after an
  // interrupted re-sign chains to it too and the history keeps one root
  const head = currentHistoryHead(ctx);
  const history = historyPayload(mandate, mandateDigestOf(mandate));
  if (head) history.set('previous_mandate_digest', head.digest);
  ctx.out(['The owner signs these three objects (MIP 2.1). Read them in full:', '', 'POLICY', ...describe(policy), '', 'MANDATE', ...describe(mandate), '', `MANDATE HISTORY (${head ? 'the next element, chained to the current one' : 'first element'})`, ...describe(history), ''].join('\n') + '\n');
  if (note) ctx.out(note);
  const yes = (await ctx.ask('Type "yes" to sign the policy, the mandate and the mandate history with the owner signing key: ')).trim();
  if (yes !== 'yes') throw new ProvisionError(E_NOT_CONFIRMED, 'not signed: the answer was not "yes"');
  const policyBytes = signObject(owner, 'policy', policy);
  const mandateBytes = signObject(owner, 'mandate', mandate);
  const historyBytes = signObject(owner, 'mandate-history', history);
  // the objects as the runtime opens them: the policy schema and the mandate checks of the profile (before anything is written)
  checkPayload('policy', decode(coseVerify(policyBytes, owner.publicKey, { expectedTyp: TYP.policy }).payload));
  openMandate(mandateBytes, { ownerKey: owner.publicKey, policy, profile });
  const result = { policy_digest: hex(policyDigestOf(policy)), mandate_digest: hex(mandateDigestOf(mandate)), workloads: mandate.get('scope').get('workloads'), m_of_n: [mandate.get('m_of_n').get('m'), mandate.get('m_of_n').get('n')], mandate_version: mandate.get('mandate_version'), ...record };
  // render-hardening-1 (audit M11): the four files as one recoverable change (staged, backed up, renamed, closed with the step)
  const files = [
    ...(head ? [[historyArchiveFile(readHistoryArchive(ctx.runtimeDir).length), head.bytes]] : []),
    [RUNTIME_FILES.policy, policyBytes], [RUNTIME_FILES.mandate, mandateBytes], [RUNTIME_FILES.mandateHistory, historyBytes],
  ];
  writeSignStaged(ctx, files, { mandateVersion: result.mandate_version, put, done: () => result });
  return result;
}

// ---- store ----

export async function storeStep(ctx) {
  const { journal } = ctx;
  if (journal.done('store')) return adopt(ctx, 'store');
  journal.requireBefore('store');
  const storeDir = join(ctx.runtimeDir, 'store');
  if (existsSync(storeDir) && journal.state('store') !== 'started') throw new ProvisionError('E_STORE_EXISTS', `${storeDir} exists and was not provisioned by this journal; a store is not re-attested blindly (MIP-PROTO-43)`);
  const owner = ownerSigner(ctx);
  const executorKey = createPrivateKey(readFileSync(join(ctx.baseDir, RUNTIME_KEYS.executor)));
  const now = ctx.now();
  journal.begin('store', now);
  const { store, fresh } = openFileStore({ dir: storeDir, storeId: STORE_ID, signingKey: executorKey, now: ctx.now });
  crash(ctx, 'store:after-provision');
  const ids = store.disk.registered;
  const reattestation = signObject(owner, 'owner-reattestation', M([[6, now], ['counter_id', ids.counterId], ['chain_id', ids.chainId], ['predecessor_chain_id', null]]));
  put(join(ctx.runtimeDir, RUNTIME_FILES.reattestation), reattestation, 0o644);
  const result = { store_id: STORE_ID, counter_id: hex(ids.counterId), chain_id: hex(ids.chainId), provisioned_now: fresh };
  ctx.out(`store ${STORE_ID} ${fresh ? 'provisioned' : 'adopted from the interrupted run'}; the owner re-attestation of counter_id ${result.counter_id} and chain_id ${result.chain_id} is in ${RUNTIME_FILES.reattestation} (MIP-PROTO-43)\n`);
  journal.finish('store', ctx.now(), result);
  return result;
}

// ---- env ----

/**
 * approver-2: the approver service variables, only when its four files are in place; the port is the one the origin carries, the
 * agent API RIFTSEAL_APPROVER_AGENT_PORT (default 8445), the issuer the runtime's issuer endpoint, the mandate the runtime's.
 * approver-3b: no measurement of the ports here (the env step measures them only before it writes, so that an adopted environment
 * does not fail on the running approver service). @returns { vars, ports: [[description, port]] }
 */
/** installer-2b: the approver on this machine reaches a 0.0.0.0 listen on 127.0.0.1. The address is the journal's issuer.listen. */
export function approverIssuerAddress(listen) {
  return String(listen ?? '').replace(/^0\.0\.0\.0:/, '127.0.0.1:');
}

function approverVars(ctx, origin) {
  if (!Object.values(APPROVER_FILES).every((f) => existsSync(join(ctx.baseDir, f)))) {
    ctx.out('approver service: not configured (its certificate and key files are not in place; approvals go through riftseal-approve or the selftest)\n');
    return { vars: [], ports: [] };
  }
  const issues = measure(ctx, { secrets: [APPROVER_FILES.tlsKey, APPROVER_FILES.clientKey], publics: [APPROVER_FILES.tlsCert, APPROVER_FILES.clientCert], keyFiles: [APPROVER_FILES.tlsKey, APPROVER_FILES.clientKey] });
  if (issues.length) throw new ProvisionError('E_ENV', `approver service files: ${issues.join('; ')}`);
  const port = new URL(origin).port;
  if (!port) throw new ProvisionError('E_ENV', `the approver origin ${origin} carries no port; the approver service serves https://<RP ID>:<port> (default ${APPROVER_DEFAULT_PORT})`);
  const agentPort = String(given(ctx, 'RIFTSEAL_APPROVER_AGENT_PORT') ?? APPROVER_DEFAULT_AGENT_PORT);
  if (!/^[0-9]{1,5}$/.test(agentPort) || agentPort === port) throw new ProvisionError('E_ENV', `RIFTSEAL_APPROVER_AGENT_PORT ${agentPort} is not a port other than the page port ${port}`);
  ctx.journal.remember({ RIFTSEAL_APPROVER_AGENT_PORT: agentPort });
  return {
    vars: [
      ['RIFTSEAL_RUNTIME_APPROVER_PORT', port], ['RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT', agentPort],
      ['RIFTSEAL_RUNTIME_APPROVER_TLS_CERT', APPROVER_FILES.tlsCert], ['RIFTSEAL_RUNTIME_APPROVER_TLS_KEY', APPROVER_FILES.tlsKey],
      // installer-2b: the address is the journal's issuer.listen; a 0.0.0.0 listen is reached on loopback from this machine
      ['RIFTSEAL_RUNTIME_APPROVER_ISSUER', approverIssuerAddress(ctx.journal.issuer()?.listen)],
      ['RIFTSEAL_RUNTIME_APPROVER_CLIENT_CERT', APPROVER_FILES.clientCert], ['RIFTSEAL_RUNTIME_APPROVER_CLIENT_KEY', APPROVER_FILES.clientKey],
      ['RIFTSEAL_RUNTIME_APPROVER_MANDATE', `${ctx.runtimeRel}/${RUNTIME_FILES.mandate}`],
      // enroll: the hardware keys are appended to this file, and its MDS entries come from the owner (the FIDO MDS3 roots of the key models)
      ['RIFTSEAL_RUNTIME_APPROVER_CREDENTIALS', `${ctx.runtimeRel}/${APPROVER_ENROLL_FILES.credentials}`], ['RIFTSEAL_RUNTIME_APPROVER_MDS', `${ctx.runtimeRel}/${APPROVER_ENROLL_FILES.mds}`],
    ],
    ports: [[`the approver page port ${port} (from RIFTSEAL_APPROVAL_ORIGIN)`, port], [`RIFTSEAL_APPROVER_AGENT_PORT ${agentPort}`, agentPort]],
  };
}

/** approver-3: both ports free now (the approver service is not running yet when the environment is written), never another port. */
async function checkPorts(ctx, ports) {
  for (const [what, p] of ports) {
    const u = await portUse(Number(p), ctx.exec);
    if (!u.free) throw new ProvisionError('E_ENV', `${what} is in use: ${u.owner}; stop it or choose another port (RIFTSEAL_APPROVAL_ORIGIN, RIFTSEAL_APPROVER_AGENT_PORT)`);
  }
}

/**
 * approver-3b: the inputs of the environment file, each as a sha256 (never the value): every variable it writes, the two markers of
 * its header, and the files it names or the runtime reads by their fixed names (the four approver files, the issuer endpoint
 * certificate and the client CA, the mandate, the store re-attestation, the approver credentials and MDS files; "absent" for a
 * missing one). The webhook secret file and the private runtime keys are not hashed.
 */
function envInputs(ctx, vars, header) {
  const files = [
    ...Object.values(APPROVER_FILES), ISSUER_TLS_PUBLIC.cert, ISSUER_TLS_PUBLIC.clientCa,
    `${ctx.runtimeRel}/${RUNTIME_FILES.mandate}`, `${ctx.runtimeRel}/${RUNTIME_FILES.reattestation}`,
    `${ctx.runtimeRel}/${APPROVER_ENROLL_FILES.credentials}`, `${ctx.runtimeRel}/${APPROVER_ENROLL_FILES.mds}`,
  ];
  const fileDigest = (f) => (existsSync(join(ctx.baseDir, f)) ? sha256Hex(readFileSync(join(ctx.baseDir, f))) : 'absent');
  return Object.fromEntries([
    // tsa-basic-auth: the TSA's credentials are no digest in the journal (a password's hash can be searched): only that they are set
    ...vars.map(([k, v]) => [k, k === TSA_AUTH_VAR ? 'set' : sha256Hex(String(v))]),
    ...Object.entries(header).map(([k, v]) => [`header ${k}`, sha256Hex(v)]),
    ...files.map((f) => [`file ${f}`, fileDigest(f)]),
  ]);
}

const inputsDigest = (inputs) => sha256Hex(JSON.stringify(Object.keys(inputs).sort().map((k) => [k, inputs[k]])));

/** The names of the inputs that differ (added, removed or changed), never their values. */
function changedInputs(before, now) {
  return [...new Set([...Object.keys(before), ...Object.keys(now)])].filter((k) => before[k] !== now[k]).sort();
}

// ---- approver (approver-3) ----

export const APPROVER_ENROLL_FILES = Object.freeze({ credentials: 'approver-credentials.json', mds: 'approver-mds.json' });

const httpsOrigin = (v) => { try { const u = new URL(v); return u.protocol === 'https:' && u.origin === v ? null : 'an https:// origin'; } catch { return 'an https:// origin'; } };

/** The approver page's origin and RP ID, the same operator inputs for the approver and the env step (defaults: D2). */
async function approvalInputs(ctx) {
  const origin = await value(ctx, 'RIFTSEAL_APPROVAL_ORIGIN', 'https:// origin of the approver page (RIFTSEAL_APPROVAL_ORIGIN)', httpsOrigin, APPROVER_ORIGIN);
  const rpId = await value(ctx, 'RIFTSEAL_RP_ID', 'WebAuthn RP ID of the approver page, its host name (RIFTSEAL_RP_ID)', (v) => (/^[a-z0-9.-]{1,253}$/i.test(v ?? '') ? null : 'a host name'), APPROVER_RP_ID);
  return { origin, rpId };
}

/** approver-3c: how the operator opens the page once the service runs (a command, not the address bar). */
function openPageLines(ctx, origin) {
  const cmds = openCommands(ctx.platform ?? process.platform, origin);
  if (!cmds.length) return [`approver: open ${origin} in the browser with the full https:// address (${OPEN_NOTE})`];
  return [`approver: open the page with one of these (${OPEN_NOTE}):`, ...cmds.map((c) => `    ${c}`)];
}

/** installer-1: the re-enrollment the operator runs after an RP ID change (the approver side, then the mandate signed again). */
export function reenrollCommands(ctx) {
  const envRel = rel(ctx, join(ctx.runtimeDir, ENV_FILE));
  return ['riftseal-provision approver', 'riftseal-provision env', `node bin/riftseal-approver.js serve --env ${envRel} (restarted with the new environment)`, `node bin/riftseal-approver.js enroll --env ${envRel} (each hardware key into a new ${ctx.runtimeRel}/${APPROVER_ENROLL_FILES.credentials}, the owner credential added)`, `riftseal-provision run --credentials ${ctx.runtimeRel}/${APPROVER_ENROLL_FILES.credentials}`];
}

function rpIdChangeLines(ctx, previous, rpId, origin) {
  return [
    `approver: the RP ID changes from ${previous} to ${rpId}: the approval origin is now ${origin}, the page certificate is issued again for ${rpId} (its SAN and CN), the hosts lines and the browser trust are measured for ${rpId}, and the environment file carries the new RIFTSEAL_RUNTIME_RP_ID and RIFTSEAL_RUNTIME_APPROVAL_ORIGIN`,
    `approver: the hardware keys enrolled for ${previous} do not sign for ${rpId} (their assertions carry the hash of the RP ID they were registered for); enroll them again and sign the mandate with the new list:`,
    ...reenrollCommands(ctx).map((c) => `    ${c}`),
  ];
}

/** The RP ID the approver page runs under now (the operator's input, the journal's, else the D2 default). */
const currentRpId = (ctx) => given(ctx, 'RIFTSEAL_RP_ID') ?? APPROVER_RP_ID;

/**
 * installer-1b: what the operator does with credentials whose entries name no RP ID (an enrollment before the entries carried it),
 * once: the keys enrolled at the approver page of the current RP ID get "rp_id" added by hand; any other key is enrolled again.
 */
function migrationLine(ctx) {
  const rpId = currentRpId(ctx);
  return `once, for each entry without "rp_id": if the key was enrolled at the approver page of ${rpId}, add "rp_id": "${rpId}" to its entry in the credentials file; otherwise enroll it again (${reenrollCommands(ctx).join(', then ')}); then riftseal-provision run --credentials <file> signs with it`;
}

/**
 * installer-1: the credentials of the approver side are for the current RP ID: every entry names the RP ID it was registered for
 * (rp_id). installer-1b: an entry without one is refused by its index with the migration (it inherits no RP ID); one for another
 * RP ID is refused with the re-enrollment. Both are E_CREDENTIALS_RP_ID.
 */
function credentialsRpIdCheck(ctx, list) {
  const rpId = currentRpId(ctx);
  const entries = (Array.isArray(list) ? list : []).map((c, i) => [i, c?.rp_id]);
  const none = entries.filter(([, r]) => typeof r !== 'string' || r === '');
  const other = entries.filter(([, r]) => typeof r === 'string' && r !== '' && r !== rpId);
  if (!none.length && !other.length) return rpId;
  // one refusal: the entries without rp_id first (with the migration), else the ones for another RP ID (with the re-enrollment)
  throw new ProvisionError('E_CREDENTIALS_RP_ID', none.length
    ? `credentials ${none.map(([i]) => `[${i}]`).join(', ')} ${none.length === 1 ? 'names' : 'name'} no RP ID ("rp_id", written by the enrollment since installer-1); a WebAuthn key signs only for the RP ID it was registered for, and an entry without it is not taken for ${rpId}: ${migrationLine(ctx)}`
    : `credentials ${other.map(([i, r]) => `[${i}] (${r})`).join(', ')} ${other.length === 1 ? 'is' : 'are'} registered for another RP ID than ${rpId}; a WebAuthn key signs only for the RP ID it was registered for: enroll the keys again (${reenrollCommands(ctx).join(', then ')})`);
}

export async function approverStep(ctx) {
  const { journal } = ctx;
  journal.requireBefore('approver');
  const { origin, rpId } = await approvalInputs(ctx);
  // measured every time (each part keeps what is valid), so a rerun re-measures the hosts and the trust instead of adopting
  // installer-1: a new RP ID (a real DNS name instead of the .invalid one) moves the origin and the page certificate's SAN with it,
  // and the hardware keys enrolled for the old one do not sign for it
  const previous = journal.result('approver')?.rp_id ?? null;
  if (previous && previous !== rpId) ctx.out(rpIdChangeLines(ctx, previous, rpId, origin).join('\n') + '\n');
  journal.begin('approver', ctx.now());
  const parts = await approverParts(ctx, {
    origin, rpId, caKeyPath: join(ctx.baseDir, CA_KEY), put,
    measure: (secrets, publics, keyFiles) => measure(ctx, { secrets, publics, keyFiles }),
  });
  const result = { ...parts, rp_id: rpId, origin };
  journal.finish('approver', ctx.now(), result);
  const envRel = rel(ctx, join(ctx.runtimeDir, ENV_FILE));
  ctx.out([
    `approver: start the service with: node bin/riftseal-approver.js serve --env ${envRel}`,
    ...openPageLines(ctx, origin),
    `approver: the hardware keys: node bin/riftseal-approver.js enroll --env ${envRel} (each key is appended to ${ctx.runtimeRel}/${APPROVER_ENROLL_FILES.credentials}; add the owner credential to that file), then riftseal-provision run --credentials ${ctx.runtimeRel}/${APPROVER_ENROLL_FILES.credentials} re-signs the mandate`,
    '',
  ].join('\n'));
  return result;
}

/** The check App's webhook URL from GitHub (GET /app/hook/config, App JWT). @returns { url } | { error } */
async function appWebhookUrl(ctx) {
  let r;
  try { r = await appClients(provisionConfig(ctx.journal), { baseDir: ctx.baseDir, now: ctx.now, transport: ctx.transport }).check.appCall('GET', '/app/hook/config'); } catch (e) {
    return { error: e.message };
  }
  if (r.status !== 200 || typeof r.body?.url !== 'string') return { error: `GET /app/hook/config answered ${r.status || `no answer (${r.error ?? 'error'})`}` };
  return { url: r.body.url };
}

/**
 * live-7 (MIP 1.2as U-189): the public URL GitHub delivers the check App's webhooks to, which serve and the preflight probe. The
 * operator's RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL must be the App's; without it the App's configuration gives it; when the App cannot
 * be read, the journal's earlier answer or the question (the preflight compares it with the App).
 */
async function webhookPublicUrl(ctx) {
  const app = await appWebhookUrl(ctx);
  const mine = ctx.options[PUBLIC_URL] ?? ctx.env[PUBLIC_URL];
  if (mine !== undefined) {
    const problem = publicUrlIssue(mine);
    if (problem) throw new ProvisionError('E_OPERATOR_INPUT', `${PUBLIC_URL}: ${problem}`);
    if (app.url !== undefined && app.url !== mine) throw new ProvisionError('E_ENV', `the check App delivers its webhooks to ${app.url}, not to ${PUBLIC_URL} ${mine}; make them the same`);
    if (app.error) ctx.out(`env: ${PUBLIC_URL} is the operator's; the check App's webhook URL cannot be read (${app.error}), the preflight compares them\n`);
    ctx.journal.remember({ [PUBLIC_URL]: mine });
    return mine;
  }
  if (app.url !== undefined) {
    const problem = publicUrlIssue(app.url);
    if (problem) throw new ProvisionError('E_ENV', `the check App's webhook URL ${app.url} is not ${problem}`);
    ctx.journal.remember({ [PUBLIC_URL]: app.url });
    return app.url;
  }
  ctx.out(`env: the check App's webhook URL cannot be read (${app.error})\n`);
  return value(ctx, PUBLIC_URL, `public https:// URL GitHub delivers the check App's webhooks to (${PUBLIC_URL})`, publicUrlIssue);
}

/** An error's text without its leading `CODE: ` (ProvisionError writes the code itself). */
const codeless = (e) => (e.code && e.message.startsWith(`${e.code}: `) ? e.message.slice(e.code.length + 2) : e.message);

/**
 * cleanup-1: the lines of the existing environment file the env step keeps when it writes the file again: the deployment's NTS
 * source table (NTS_TABLE_VAR, added by hand, docs/operations.md). The table is read as serve reads it, so a line that names a
 * missing or malformed table stops the step with the runtime's own code and nothing is written. semakor-a-4: the TSA URL;
 * tsa-basic-auth: the TSA's Basic credentials (TSA_AUTH_VAR, added by hand), kept as they are and never printed.
 */
function keptEnvLines(ctx, envPath) {
  const name = rel(ctx, envPath);
  let kept;
  try { kept = keptEnvVars(envPath, [NTS_TABLE_VAR, TSA_URL_VAR, TSA_AUTH_VAR], name); } catch (e) {
    if (e instanceof EnvFileError) throw new ProvisionError(e.code, `${codeless(e)}; nothing was written`);
    throw e;
  }
  for (const [k, v] of kept) {
    // tsa-basic-auth: the TSA's credentials, added by hand, are kept as they are; the value is never printed
    if (k === TSA_AUTH_VAR) {
      ctx.out(`env: ${k} is kept from ${name} (the TSA's Basic credentials; the value is not shown)\n`);
      continue;
    }
    // semakor-a-4: the TSA's URL (anchor-sources set-tsa) is kept as it is
    if (k === TSA_URL_VAR) {
      // fix-041: a kept URL with a user name or password is refused before it is printed (the message names it without them)
      if (hasUserinfo(v)) throw new ProvisionError(null, `${k} of ${name} is not an http:// or https:// URL the environment file keeps: ${withoutUserinfo(v)} carries ${userinfoText(v)} (the TSA credentials belong in ${TSA_AUTH_VAR}); nothing was written`);
      if (!TSA_URL.test(v)) throw new ProvisionError(null, `${k} of ${name} is not an http:// or https:// URL; nothing was written`);
      ctx.out(`env: ${k}=${v} is kept from ${name} (the deployment's RFC 3161 TSA)\n`);
      continue;
    }
    try { readSourceTable(resolve(ctx.baseDir, v)); } catch (e) {
      if (e instanceof TimeError) throw new ProvisionError(e.code, `${k} of ${name}: ${codeless(e)}; nothing was written`);
      throw e;
    }
    ctx.out(`env: ${k}=${v} is kept from ${name} (the deployment's NTS source table)\n`);
  }
  return kept;
}

/** semakor-a-4: the status lines of the policy's anchor_sources and the TSA URL of the environment file (read without a key). */
function anchorStatusLines(ctx) {
  let sources = null;
  try { sources = decode(decode(new Uint8Array(readFileSync(join(ctx.runtimeDir, RUNTIME_FILES.policy))))[2]).get('anchor_sources') ?? []; } catch { return ['anchor_sources: no signed policy (sign)']; }
  let url = null; let auth = false;
  try {
    const kept = new Map(keptEnvVars(join(ctx.runtimeDir, ENV_FILE), [TSA_URL_VAR, TSA_AUTH_VAR]));
    url = kept.get(TSA_URL_VAR) ?? null;
    auth = (kept.get(TSA_AUTH_VAR) ?? '') !== ''; // tsa-basic-auth: set or unset, never the value
  } catch (e) {
    if (e instanceof EnvFileError) return [...anchorSourceLines(sources), `${TSA_URL_VAR}: ${codeless(e)}`];
    throw e;
  }
  return [...anchorSourceLines(sources), ...(sources.some((s) => s.get('kind') === 'tsa') ? [`${TSA_URL_VAR}: ${url === null ? 'not set (no receipt gets a token)' : tsaUrlShown(url)}`, tsaAuthLine(auth)] : [])];
}

/** cleanup-1: the status line of the deployment's NTS source table, when the environment file names one. */
function ntsTableStatus(ctx) {
  const envPath = join(ctx.runtimeDir, ENV_FILE);
  let kept;
  try { kept = keptEnvVars(envPath, [NTS_TABLE_VAR], rel(ctx, envPath)); } catch (e) {
    if (e instanceof EnvFileError) return [`nts source table: ${codeless(e)}`];
    throw e;
  }
  return kept.map(([k, v]) => `nts source table: ${v} (${k} in ${rel(ctx, envPath)}${existsSync(resolve(ctx.baseDir, v)) ? '' : '; the file is missing'})`);
}

export async function envStep(ctx) {
  const { journal } = ctx;
  journal.requireBefore('env');
  const { origin, rpId } = await approvalInputs(ctx);
  const publicUrl = await webhookPublicUrl(ctx);
  // installer-2: the issuer endpoint's record (an earlier journal adopts its listen address) and its certificate's names
  const issuerDecision = issuerRecord(ctx, given);
  const issuerEndpoint = issuerDecision.record;
  await issuerCertificate(ctx, issuerEndpoint, { put, caKeyPath: join(ctx.baseDir, CA_KEY) });
  commitIssuerRecord(ctx, issuerDecision);
  const prApp = prAppAnswers(ctx);
  ctx.journal.remember(prApp);
  const approver = approverVars(ctx, origin);
  const envPath = join(ctx.runtimeDir, ENV_FILE);
  const kept = keptEnvLines(ctx, envPath);
  const vars = [
    ['RIFTSEAL_GITHUB_LIVE', '1'],
    ...GITHUB_KEYS.map(([k]) => [k, journal.answer(k)]),
    // agent-auth-2a: the executor's PR App, written only when the operator gave both IDs (the config refuses one of the two)
    ...Object.entries(prApp),
    [PUBLIC_URL, publicUrl],
    ['RIFTSEAL_RUNTIME_DIR', ctx.runtimeRel], ['RIFTSEAL_RUNTIME_STORE_BACKEND', 'soft'], ['RIFTSEAL_RUNTIME_PROFILE', 'solo'],
    ['RIFTSEAL_RUNTIME_APPROVAL_ORIGIN', origin], ['RIFTSEAL_RUNTIME_RP_ID', rpId],
    ['RIFTSEAL_RUNTIME_WORKLOAD_ID', answerOf(ctx, 'RIFTSEAL_WORKLOAD_ID')], ['RIFTSEAL_ISSUER_LISTEN', issuerEndpoint.listen],
    ...approver.vars,
    ...kept,
  ];
  const env = Object.fromEntries(vars);
  // the whole set is checked as the runner, the runtime and the approver service read it, before anything is written
  try { githubConfig(env); runtimeConfig(env, ctx.baseDir); agentWorkdirs(env); if (approverConfigured(env)) approverConfig(env); } catch (e) {
    if (e instanceof GithubConfigError) throw new ProvisionError('E_ENV', e.message);
    if (e instanceof ApproverConfigError) throw new ProvisionError('E_ENV', `approver service: ${e.message}`);
    throw e;
  }
  // audit-3 (M10): the strict value grammar of src/provision/env-file.js, the one every reader applies (the file is never sourced)
  for (const [k, v] of vars) { const issue = envValueIssue(v, k); if (issue) throw new ProvisionError('E_ENV', `${k}: ${issue}`); }
  const marker = credentialsMarker(ctx);
  const baseline = writerBaselineMarker(ctx);
  // approver-3b: a done env step is adopted only when its inputs are the ones it wrote (the digest in the journal) and the file is there
  const inputs = envInputs(ctx, vars, { 'approver credentials': marker, 'writer baseline': baseline });
  const digest = inputsDigest(inputs);
  if (journal.done('env')) {
    const before = journal.result('env');
    if (before?.inputs_sha256 === digest && existsSync(envPath)) {
      ctx.out(`env: done (${journal.data.steps.env.at}), inputs unchanged, adopting the existing result\n`);
      return { env };
    }
    const why = !existsSync(envPath) ? `${rel(ctx, envPath)} is missing`
      : before?.inputs ? changedInputs(before.inputs, inputs).join(', ') : 'not recorded by the earlier run';
    ctx.out(`env: inputs changed (${why}); the environment file is written again\n`);
  }
  await checkPorts(ctx, approver.ports);
  journal.begin('env', ctx.now());
  const text = ['# RiftSeal hosted runtime environment, written by riftseal-provision; the commands read it with --env <this file>, it is never sourced', `# approver credentials: ${marker}`, `# writer baseline: ${baseline}`, ...vars.map(([k, v]) => envLine(k, v)), ''].join('\n');
  writeAtomic(envPath, text, 0o600, { beforeRename: () => crash(ctx, 'env:before-rename') });
  ctx.out(`environment: ${rel(ctx, envPath)} (${vars.length} variables); approver credentials: ${marker}; writer baseline: ${baseline}\n`);
  journal.finish('env', ctx.now(), { file: rel(ctx, envPath), variables: vars.length, inputs_sha256: digest, inputs });
  return { env };
}

// ---- status ----

export const MANUAL_STEPS = Object.freeze([
  'Tunnel: cloudflared tunnel login, cloudflared tunnel create <name> and cloudflared tunnel route dns <name> <hostname> are the operator\'s (a Cloudflare account); riftseal-provision tunnel writes the config, prints the service install command (sudo, the operator runs it) and probes the public URL',
  'Apps: riftseal-provision apps create posts each manifest from a local page; on GitHub you confirm "Create GitHub App" and install it with the repositories it names (GitHub has no endpoint for either); Apps whose IDs you give are adopted',
  'Approver keys: in the solo profile the approvers are attested hardware keys: riftseal-approver enroll, then riftseal-provision run --credentials <file> re-signs the mandate',
  'Owner key: move the owner signing key file off this machine (MIP-DIV-21) once the objects are signed and the store is re-attested',
  'Selftest: node bin/riftseal-github.js preflight (twelve PASS), then serve --runtime src/issuer/github/runtime.js, and riftseal-approver serve, each with --env <the environment file> (never sourced)',
]);

/**
 * installer-1: the provisioning's steps in the order an operator runs them: keys, apps create (while an App ID is missing), apps,
 * writers, sign, store, approver, env, rulesets, tunnel. @returns [[name, done]]
 */
export function installerSteps(ctx) {
  const { journal } = ctx;
  const done = (s) => journal.done(s);
  const appIds = APP_NAMES.every((n) => given(ctx, `RIFTSEAL_GITHUB_${n.toUpperCase()}_APP_ID`) && given(ctx, `RIFTSEAL_GITHUB_${n.toUpperCase()}_INSTALLATION_ID`));
  return [
    ['keys', done('keys')],
    ...(appIds || done('apps') ? [] : [['apps create', false]]),
    ...STEPS.filter((s) => s !== 'keys').map((s) => [s, done(s)]),
    ['rulesets', journal.rulesets() !== null], ['tunnel', journal.tunnel() !== null],
  ];
}

/** The approver key_class A credentials of the signed mandate: their number, or null when the mandate is not readable. */
function mandateHardwareKeys(ctx) {
  try {
    const mandate = decode(decode(new Uint8Array(readFileSync(join(ctx.runtimeDir, RUNTIME_FILES.mandate))))[2]);
    return mandate.get('credentials').filter((c) => c.get('role') === 'approver' && c.get('key_class') === 'A').length;
  } catch { return null; }
}

/**
 * The kind of the approver credentials, as status and the environment file name it. provision-fix-1: it follows the signed
 * mandate: with approver key_class A credentials in it, their number (and the credentials file signed); a software mandate or an
 * unreadable one keeps the journal's marker.
 */
export function credentialsMarker(ctx) {
  const { journal } = ctx;
  const hardware = mandateHardwareKeys(ctx);
  if (hardware) return `${hardware} hardware key(s) (key_class A) in the signed mandate${journal.answer('credentials_path') ? ` (credentials file ${journal.answer('credentials_path')})` : ''}`;
  if (journal.done('credentials')) return `${journal.result('credentials').marker} (state: ${journal.result('credentials').state_path})`;
  if (journal.answer('credentials_path')) return `credentials file ${journal.answer('credentials_path')} (from the approver side)`;
  return 'not given yet';
}

/** approver-3: the approver step's parts as the status names them, and whether the solo approver is still the software authenticator. */
function approverStatus(ctx) {
  const r = ctx.journal.result('approver');
  const at = (p) => join(ctx.baseDir, p);
  const lines = [
    `approver hosts: ${r?.hosts ? `measured (127.0.0.1 and ::1${r.hosts.difference ? `; ${r.hosts.difference}` : ''})` : 'not measured (riftseal-provision approver)'}`,
    `approver page certificate: ${existsSync(at(APPROVER_FILES.tlsCert)) ? `${APPROVER_FILES.tlsCert}${r?.page_cert ? `, valid until ${r.page_cert.valid_to}` : ''}` : 'missing (riftseal-provision approver)'}`,
    `approver trust: ${r?.trust ? trustLabel(r.trust) : 'not measured (riftseal-provision approver)'}`,
    `approver client certificate: ${existsSync(at(APPROVER_FILES.clientCert)) ? `${APPROVER_FILES.clientCert} (${r?.client_cert?.spiffe_id ?? 'not measured by this journal'})` : 'missing (riftseal-provision approver)'}`,
  ];
  let envText = '';
  try { envText = readFileSync(join(ctx.runtimeDir, ENV_FILE), 'utf8'); } catch { envText = ''; }
  lines.push(`approver environment: ${/^RIFTSEAL_RUNTIME_APPROVER_PORT=/m.test(envText) ? `the approver variables are in ${rel(ctx, join(ctx.runtimeDir, ENV_FILE))}` : 'no approver variables (the env step writes them after the approver step)'}`);
  const hardware = mandateHardwareKeys(ctx) ?? 0;
  lines.push(hardware >= 2
    ? `solo approver: ${hardware} hardware keys (key_class A) in the signed mandate`
    : `solo approver: still the software authenticator, not a hardware key (${hardware} of 2 hardware keys in the signed mandate; enroll them with riftseal-approver enroll, then riftseal-provision run --credentials re-signs)`);
  return lines;
}

/**
 * hygiene-1 (MIP-DIV-21): the owner signing key is kept off the deployment's machine. `riftseal-provision owner-key removed`
 * measures that the file the keys step wrote is gone and records it (the path, the fingerprint, the time; never the key); while
 * the file is there it refuses (E_OWNER_KEY_PRESENT). The preflight's owner-key line and the status read the record; the selftest
 * and serve do not depend on it. A later step that signs needs the key back at the path (it says so), and the preflight fails
 * while it is there.
 */
export function ownerKeyRemoved(ctx) {
  const { journal } = ctx;
  // schema-4 (1.2at U-200): the current owner key (after an owner key change, the new key file)
  const keys = journal.currentOwnerKey();
  if (!journal.done('keys') || !keys) throw new ProvisionError('E_STEP_ORDER', 'owner-key removed needs keys done first (the journal names the owner signing key file)');
  if (existsSync(keys.path)) throw new ProvisionError('E_OWNER_KEY_PRESENT', OWNER_KEY_PRESENT(keys.path));
  const entry = { path: keys.path, fingerprint: keys.fingerprint, removed_at: ctx.now() };
  journal.recordOwnerKeyRemoved(entry);
  ctx.out(`owner signing key: not on this machine (${entry.path} is gone), fingerprint ${entry.fingerprint}; recorded (MIP-DIV-21)\n`);
  return entry;
}

/** The status line of the owner signing key. */
function ownerKeyStatus(ctx) {
  const keys = ctx.journal.currentOwnerKey();
  if (!keys) return 'owner signing key: not generated yet (keys)';
  if (existsSync(keys.path)) return `owner signing key: ${OWNER_KEY_PRESENT(keys.path)}`;
  const r = ctx.journal.ownerKeyRemoved();
  return r && r.path === keys.path ? `owner signing key: removed from this machine (${new Date(r.removed_at * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')}, fingerprint ${r.fingerprint})`
    : `owner signing key: ${keys.path} is gone, but its removal is not recorded: riftseal-provision owner-key removed`;
}

export function status(ctx) {
  const { journal } = ctx;
  const lines = STEPS.map((s) => `${s}: ${journal.state(s)}`);
  // gate-provision-1 (U-245): a mandate signed for gates is not the hosted deployment's
  if (journal.signedForGates()) lines.push(`the mandate is signed for gates without GitHub (scope.workloads: ${journal.result('sign').workloads.join(', ')}): riftseal-provision sign --dir <gate directory> delivers it, store-attest --dir <gate directory> signs the gate's store; the steps below are a hosted deployment's`);
  const agents = journal.agents();
  lines.push(`agents approved: ${agents.length ? agents.map((a) => a.spiffe_id).join(', ') : 'none'}`);
  lines.push(`approver credentials: ${credentialsMarker(ctx)}`);
  // provision-nts-1: the policy's time sources (with the warning of an empty list) and the mandate's expiry
  lines.push(...policyStatusLines(ctx.runtimeDir, ctx.now()));
  lines.push(...ntsTableStatus(ctx));
  lines.push(...anchorStatusLines(ctx));
  lines.push(`writer baseline: ${writerBaselineMarker(ctx)}`);
  lines.push(ownerKeyStatus(ctx));
  lines.push(issuerStatusLine(journal.issuer()));
  lines.push(...approverStatus(ctx));
  // live-7 (U-189): the webhook path; the status itself does not probe (no network), serve and the preflight do
  // agent-auth-2a: the executor's PR App (the agent's own GitHub identity; agent-auth-3: the only one)
  const pr = PR_APP_KEYS.map((k) => journal.answer(k));
  lines.push(pr.every(Boolean)
    ? `executor PR App: app id ${pr[0]}, installation ${pr[1]} (the agent's own GitHub identity; its private key ${LIVE_KEY_DIR}/github-app-pr.pem stays on this machine)`
    : 'executor PR App: not configured: the agent cannot open a PR (riftseal-agent request takes its GitHub token only from it) and the preflight\'s pr-app line fails; riftseal-provision apps prints what to create');
  const url = journal.answer(PUBLIC_URL);
  lines.push(url
    ? `webhook public URL: ${url} (from the check App; serve probes it every RIFTSEAL_GITHUB_PROBE_S seconds, default 300, and polls the PR and group heads every RIFTSEAL_GITHUB_POLL_S seconds, default 300; the preflight's webhook line probes it once)`
    : 'webhook public URL: not recorded yet (riftseal-provision env reads it from the check App\'s webhook configuration)');
  // installer-1: the rulesets and the tunnel, then every step left in the operator's order
  const rs = journal.rulesets();
  lines.push(`rulesets: ${rs ? `${rs.work.name} (id ${rs.work.id}) and ${rs.chain.name} (id ${rs.chain.id}) measured` : 'not measured (riftseal-provision rulesets)'}`);
  const tn = journal.tunnel();
  lines.push(`tunnel: ${tn ? `${tn.hostname} → ${tn.service} measured (${tn.config})` : 'not measured (riftseal-provision tunnel)'}`);
  const left = installerSteps(ctx).filter(([, d]) => !d).map(([n]) => n);
  lines.push(left.length ? `steps left, in order: ${left.join(', ')}` : 'steps left: none');
  const next = left[0];
  lines.push(next ? `next step: ${next}` : 'all steps done');
  lines.push('manual steps (outside this provisioning):', ...MANUAL_STEPS.map((x) => `  - ${x}`));
  ctx.out(`${lines.join('\n')}\n`);
  return { next: next ?? null, left, states: Object.fromEntries(STEPS.map((s) => [s, journal.state(s)])), agents };
}
