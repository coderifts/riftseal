// The hosted path service (bin/riftseal-github.js serve): the webhook receiver, the hosted check (HostedCheck), the GitHub
// integration (GithubIntegration: reconciliation, countersignature) and its writer inventory, wired to the four Apps of the live
// configuration. Event routing (MIP-GIT-17, MIP-GIT-28): `pull_request`, `merge_group` and `push` belong to the check App and go to
// the hosted check; `repository_ruleset` and `branch_protection_rule` belong to the inventory App and go to the inventory. An event
// whose `installation.id` is not the installation of the App it belongs to, or an event outside both lists, is ignored and logged.
// The issuer and the consumption point are the runtime of the deployment (this repository has no packaged issuer daemon): the caller
// passes them in. The log lines have the shape of the executor harness log (src/executor/harness-log.js): only schema fields, a
// short identifier as the step, no bodies.
import { GithubIntegration } from '../../issuer/github/integration.js';
import { INVENTORY_EVENTS } from '../../issuer/github/inventory.js';
import { HARNESS_FIELDS, HARNESS_TOKEN } from '../harness-log.js';
import { HostedCheck } from './hosted-check.js';
import { createWebhookServer } from './webhook.js';
import { writerAdvice } from '../../issuer/github/writer-baseline.js';
import { FALLBACK_DEFAULTS, OBSERVE_DEFAULTS, GithubConfigError } from '../../issuer/github/config.js';
import { FallbackPoller } from './fallback.js';
import { probeWebhook } from './probe.js';
import { CLOSE_GRACE_MS, boundedTask, closeServer } from '../../server-close.js';
import { DeployGate, DEPLOY_EVENT } from './deploy-gate.js';

// deploy-gate-1 (MIP 1.2az): the deployment_protection_rule event belongs to the check App too; it goes to the deployment gate
export const CHECK_EVENTS = Object.freeze(['pull_request', 'merge_group', 'push', DEPLOY_EVENT]);

/** One log line in the harness log shape: { at, kind: 'step', step }; a field outside the harness schema is an error. */
export function logLine(entry) {
  const extra = Object.keys(entry).filter((k) => !HARNESS_FIELDS.includes(k));
  if (extra.length) throw new Error(`log field outside the harness log schema: ${extra.join(', ')}`);
  if (entry.kind !== 'step' || !Number.isSafeInteger(entry.at) || !HARNESS_TOKEN.test(entry.step ?? '')) throw new Error('a log line is { at, kind: step, step: short identifier }');
  return JSON.stringify(entry);
}

/**
 * The shape of a merge_group payload for the runtime log (live-5): the top-level key names, the action, the key names under
 * `merge_group`, and for `destroyed` whether a `reason` key exists; never a value besides the action.
 */
export function payloadShape(payload) {
  const keys = (o) => (o && typeof o === 'object' && !Array.isArray(o) ? Object.keys(o).sort().join(', ') : '(none)');
  const action = typeof payload?.action === 'string' ? payload.action.replace(/[^a-z_]/gi, '_').slice(0, 40) : '(none)';
  const reason = action === 'destroyed' ? `; reason key: ${payload && Object.hasOwn(payload, 'reason') ? 'present' : 'absent'}` : '';
  return `merge_group payload shape (first live delivery of this kind, key names only): action ${action}; keys: ${keys(payload)}; merge_group keys: ${keys(payload?.merge_group)}${reason}`;
}

/** The step identifier of a handled event: `<event>.<outcome>` (outcome: the record state, ok, denied, ignored, error). */
function stepOf(event, r) {
  const outcome = r?.ignored ? 'ignored' : r?.state ? String(r.state).toLowerCase() : r?.ok === true ? 'ok' : r?.ok === false ? 'denied' : 'done';
  return `${event}.${outcome}`.replace(/[^a-z0-9_.:-]/gi, '_').slice(0, 64);
}

/**
 * audit-3 F1 (H6b): the work repository's id, read at the start with the check App (GET /repos/{owner}/{repo}): the observer and
 * the integration compare every push with it, never with the name alone. A configured id that is not the repository's, or a read
 * that does not answer, stops the start by name (E_ENV); a scope without an id gets the one read. @returns the scope with its id
 */
export async function workScope(scope, checkApp) {
  const r = await checkApp.call('GET', `/repos/${scope.owner}/${scope.repo}`);
  const id = r.status === 200 && Number.isSafeInteger(r.body?.id) ? r.body.id : null;
  if (id === null) throw new GithubConfigError(`E_ENV: the work repository ${scope.owner}/${scope.repo} cannot be read with the check App (HTTP ${r.status}); the service does not start without the repository's id (no push is matched by its name alone)`);
  if (scope.repositoryId !== undefined && scope.repositoryId !== id) throw new GithubConfigError(`E_ENV: RIFTSEAL_GITHUB_REPOSITORY_ID ${scope.repositoryId} is not the id of ${scope.owner}/${scope.repo} (${id})`);
  return scope.repositoryId === id ? scope : { ...scope, repositoryId: id };
}

/**
 * @param o { config (githubConfig live shape), clients { check, issuer, inventory, executor: GithubApp }, runtime { iss, cp,
 *   executorKey, attesting, writeReceipt(async o), bind?({ integ }) (the runtime gets the integration for the countersignature),
 *   onPermitIssued?(fn) (live-7c: fn runs after every issued Permit; live-7d: its absence is logged once at start) },
 *   tls { key, cert }, secret, now () => seconds, log (line) => void, probe { ca } (tests only: the CA of the local public URL),
 *   closeGraceMs (ci-flake-3: a test's shorter stop grace, the function's option only) }
 * @returns { server, hook, integ, fallback, address, close() }
 */
export async function startHostedService({ config, clients, runtime, tls, secret, now, log = () => {}, probe = {}, closeGraceMs = CLOSE_GRACE_MS }) {
  for (const k of ['iss', 'cp', 'executorKey', 'writeReceipt']) if (!runtime?.[k]) throw new Error(`the runtime lacks ${k}`);
  // live-7 (MIP 1.2as U-189): the probe of the public webhook URL has no default and no off switch
  if (!config.webhook?.publicUrl) throw new Error('the configuration lacks the public webhook URL (RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL)');
  const { apps } = config;
  const scope = await workScope(config.scope, clients.check);
  const write = (step) => log(logLine({ at: now(), kind: 'step', step }));
  const integ = new GithubIntegration({
    iss: runtime.iss, issuerApp: clients.issuer, inventoryApp: clients.inventory, checkApp: apps.check, scope,
    // agent-auth-2a: the executor's own Apps: the Permit chain publisher and the PR App (when configured) are not writers outside it
    ownerLogin: scope.ownerLogin, executorAppIds: [apps.executor.appId, ...(apps.pr ? [apps.pr.appId] : [])], writerBaseline: runtime.writerBaseline ?? null,
  });
  await integ.baseline();
  await integ.inventory.refresh();
  // MIP 1.2as U-188: App writers in the start log of the runtime (free text, not the harness log), with the owner's fix
  const advice = writerAdvice({ org: scope.org, appWriters: integ.inventory.appWriters ?? [], baseline: runtime.writerBaseline ?? null });
  if (advice) runtime.note?.(`inventory: ${advice}`);
  runtime.bind?.({ integ });
  write('service.inventory_' + integ.inventory.current());
  // MIP-GIT-17: enforce only with an attesting (TPM) store; the mode follows from the runtime's store, not from a switch
  write(runtime.attesting === true ? 'service.enforcement_required_check_post' : 'service.enforcement_observe_only');
  const hook = new HostedCheck({
    app: clients.check, scope, chain: scope.chain, cp: runtime.cp, executorKey: runtime.executorKey,
    reportFailure: (b) => integ.recordFailureReport(b), refreshInventory: () => integ.inventory.refresh(), enforceAllowed: () => integ.enforceAllowed(),
    // agent-auth-2a (MIP-GIT-23): the writers outside the executor and the observe rule, read at the moment of consumption
    writersAtConsumption: () => integ.writersAtConsumption(), observeAllowed: () => integ.observeAllowed(),
    attesting: runtime.attesting === true, writeReceipt: runtime.writeReceipt, onPush: (p) => integ.onEvent('push', p),
    // t6a-collect: the evidence beside each receipt, collected by the observer with the check App; the runtime alerts its causes
    evidence: runtime.evidence ?? null,
    log: (m) => runtime.note?.(m), // live-6: the activation rejection with its code and hint, next to the *.denied step
    // MIP 1.2as U-190: the transition observer; the pending activations of the previous run go on with the rest of their window
    observe: { ...OBSERVE_DEFAULTS, ...(config.observe ?? {}), file: runtime.observeFile ?? null, log: (m) => runtime.note?.(m), step: write,
      // receipt-ref-2 (MIP-GIT-30): the runtime's publication of the receipt bundle on the receipt ref (none: not published)
      publishReceipt: runtime.publishReceipt ?? null,
      // t6b-sidecar (MIP-GIT-31): the evidence sidecar beside the bundle on the receipt ref (none: not published)
      publishSidecar: runtime.publishSidecar ?? null,
      // hosted-sweep-1 (1): the receipt directory's jtis, for the resume of a COMMITTED record without an observer entry
      receiptJtis: runtime.receiptJtis ?? null, alert: runtime.alert ?? null },
  });
  // deploy-gate-1 (MIP 1.2az, MIP-GIT-32): the custom deployment protection rule, a second consumption point on the runtime's store
  const deploy = new DeployGate({
    app: clients.check, scope, cp: runtime.cp, executorKey: runtime.executorKey, issuerPublicKey: runtime.issuerPublicKey ?? null, installationId: apps.check.installationId,
    file: runtime.deployFile ?? null, waitS: runtime.deployWaitS, now: () => runtime.cp.now(), log: (m) => runtime.note?.(m), step: write,
    alert: runtime.alert ?? null, writeReceipt: runtime.writeReceipt, publishReceipt: runtime.publishReceipt ?? null, publishSidecar: runtime.publishSidecar ?? null,
    publishDeploy: runtime.publishDeploy ?? null, inventory: () => integ.inventory.current(), writers: () => integ.writersAtConsumption(),
    // fix-050: a callback URL names the origin of the GitHub API the check App calls (its REST client's base), or the event is ignored
    apiBase: clients.check.rest?.baseUrl ?? null,
  });
  runtime.bindDeploy?.(deploy);
  // live-5: the shape of the first live merge_group delivery (key names only, no values), once per process and action kind
  const shapes = new Set();
  const noteShape = (event, payload) => {
    if (event !== 'merge_group') return;
    const kind = payload?.action === 'destroyed' ? 'destroyed' : 'other';
    if (shapes.has(kind)) return;
    shapes.add(kind);
    runtime.note?.(payloadShape(payload));
  };
  const owner = (event) => (CHECK_EVENTS.includes(event) ? 'check' : INVENTORY_EVENTS.includes(event) ? 'inventory' : null);
  const server = createWebhookServer({
    key: tls.key, cert: tls.cert, secret,
    onEvent: async (event, payload) => {
      const app = owner(event);
      if (!app || payload?.installation?.id !== apps[app].installationId) {
        write(`${String(event ?? 'unknown').replace(/[^a-z0-9_]/gi, '_').slice(0, 40)}.ignored`);
        return { ok: false, ignored: true, reason: app ? `the installation is not the ${app} App's` : 'an event the service does not handle' };
      }
      noteShape(event, payload);
      try {
        const r = app === 'inventory' ? (await integ.onEvent(event, payload), { ok: true }) : event === DEPLOY_EVENT ? await deploy.handle(payload) : await hook.handle(event, payload);
        write(stepOf(event, r));
        return { ok: r?.ok ?? null, state: r?.state ?? null };
      } catch (e) {
        write(`${event}.error`);
        throw e;
      }
    },
  });
  const { host, port } = config.webhook.listen;
  try {
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, resolve); });
  } catch (e) {
    // live-5: a failed listen (EADDRINUSE) does not step the writer epoch
    runtime.writerEpochNote?.(`the webhook listen on ${host}:${port} failed: ${e.code ?? e.message}`);
    throw e;
  }
  write('service.listening');
  runtime.startWriter?.(); // the writer epoch steps only now (MIP-PROTO-9: on a writer switch)
  const loaded = hook.observer.load();
  if (loaded.file === 'unreadable') write('service.observation_file_unreadable');
  if (loaded.resumed) write('service.observation_resumed');
  if (loaded.receipts) await hook.observer.retryReceipts(); // a COMMITTED whose receipt is still missing: retried at once
  hook.observer.start();
  deploy.start();
  // live-7 (MIP 1.2as U-189): the webhook is the primary event source; the poll covers the PR heads and the group heads it missed
  const fallback = new FallbackPoller({
    app: clients.check, scope, hook, pollS: config.fallback?.pollS ?? FALLBACK_DEFAULTS.pollS, probeS: config.fallback?.probeS ?? FALLBACK_DEFAULTS.probeS,
    probe: () => probeWebhook({ url: config.webhook.publicUrl, secret, ca: probe.ca }), step: write, note: (m) => runtime.note?.(m),
  });
  fallback.start();
  // live-7c: a Permit issued while the webhook path is down must not wait for the next probe of the schedule (up to 300 s): the
  // probe runs at once (one request; a probe in flight is shared), and a failure enters the degraded mode from that moment.
  // live-7d: a runtime without the hook would skip that probe in silence; say so once.
  if (typeof runtime.onPermitIssued === 'function') runtime.onPermitIssued(() => { fallback.probeOnce().catch((e) => runtime.note?.(`probe: ${e.message}`)); });
  else runtime.note?.('the runtime offers no permit-issued hook; the probe runs only on its schedule');
  return {
    server, hook, integ, fallback, deploy, address: server.address(),
    // ci-flake-3: the stop is bounded at every step (src/server-close.js): a poll or an observer task still running, a webhook
    // connection still open and the runtime's own close (the issuer endpoint) each get CLOSE_GRACE_MS, then are named and left
    close: async () => {
      const bound = { graceMs: closeGraceMs, note: (m) => runtime.note?.(m) };
      await boundedTask(fallback.stop(), { ...bound, what: 'the fallback poll' });
      await boundedTask(hook.observer.stop(), { ...bound, what: 'the transition observer' });
      deploy.stop();
      await closeServer(server, { ...bound, what: 'the webhook listener' });
      await boundedTask(runtime.close?.({ graceMs: closeGraceMs }), { ...bound, what: 'the runtime close (the issuer endpoint)' });
      write('service.stopped');
    },
  };
}
