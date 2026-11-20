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
import { OBSERVE_DEFAULTS } from '../../issuer/github/config.js';

export const CHECK_EVENTS = Object.freeze(['pull_request', 'merge_group', 'push']);

/** One log line in the harness log shape: { at, kind: 'step', step }; a field outside the harness schema is an error. */
export function logLine(entry) {
  const extra = Object.keys(entry).filter((k) => !HARNESS_FIELDS.includes(k));
  if (extra.length) throw new Error(`log field outside the harness log schema: ${extra.join(', ')}`);
  if (entry.kind !== 'step' || !Number.isSafeInteger(entry.at) || !HARNESS_TOKEN.test(entry.step ?? '')) throw new Error('a log line is { at, kind: step, step: short identifier }');
  return JSON.stringify(entry);
}

/** The step identifier of a handled event: `<event>.<outcome>` (outcome: the record state, ok, denied, ignored, error). */
function stepOf(event, r) {
  const outcome = r?.ignored ? 'ignored' : r?.state ? String(r.state).toLowerCase() : r?.ok === true ? 'ok' : r?.ok === false ? 'denied' : 'done';
  return `${event}.${outcome}`.replace(/[^a-z0-9_.:-]/gi, '_').slice(0, 64);
}

/**
 * @param o { config (githubConfig live shape), clients { check, issuer, inventory, executor: GithubApp }, runtime { iss, cp,
 *   executorKey, attesting, writeReceipt(async o), bind?({ integ }) (the runtime gets the integration for the countersignature) },
 *   tls { key, cert }, secret, now () => seconds, log (line) => void }
 * @returns { server, hook, integ, address, close() }
 */
export async function startHostedService({ config, clients, runtime, tls, secret, now, log = () => {} }) {
  for (const k of ['iss', 'cp', 'executorKey', 'writeReceipt']) if (!runtime?.[k]) throw new Error(`the runtime lacks ${k}`);
  const { scope, apps } = config;
  const write = (step) => log(logLine({ at: now(), kind: 'step', step }));
  const integ = new GithubIntegration({
    iss: runtime.iss, issuerApp: clients.issuer, inventoryApp: clients.inventory, checkApp: apps.check, scope,
    ownerLogin: scope.ownerLogin, executorAppIds: [apps.executor.appId], writerBaseline: runtime.writerBaseline ?? null,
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
    attesting: runtime.attesting === true, writeReceipt: runtime.writeReceipt, onPush: (p) => integ.onEvent('push', p),
    // MIP 1.2as U-190: the transition observer; the pending activations of the previous run go on with the rest of their window
    observe: { ...OBSERVE_DEFAULTS, ...(config.observe ?? {}), file: runtime.observeFile ?? null, log: (m) => runtime.note?.(m), step: write },
  });
  const resumed = hook.observer.load();
  if (resumed) write('service.observation_resumed');
  hook.observer.start();
  const owner = (event) => (CHECK_EVENTS.includes(event) ? 'check' : INVENTORY_EVENTS.includes(event) ? 'inventory' : null);
  const server = createWebhookServer({
    key: tls.key, cert: tls.cert, secret,
    onEvent: async (event, payload) => {
      const app = owner(event);
      if (!app || payload?.installation?.id !== apps[app].installationId) {
        write(`${String(event ?? 'unknown').replace(/[^a-z0-9_]/gi, '_').slice(0, 40)}.ignored`);
        return { ok: false, ignored: true, reason: app ? `the installation is not the ${app} App's` : 'an event the service does not handle' };
      }
      try {
        const r = app === 'inventory' ? (await integ.onEvent(event, payload), { ok: true }) : await hook.handle(event, payload);
        write(stepOf(event, r));
        return { ok: r?.ok ?? null, state: r?.state ?? null };
      } catch (e) {
        write(`${event}.error`);
        throw e;
      }
    },
  });
  const { host, port } = config.webhook.listen;
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, resolve); });
  write('service.listening');
  return {
    server, hook, integ, address: server.address(),
    close: () => hook.observer.stop().then(() => new Promise((r) => server.close(() => r()))).then(() => runtime.close?.()).then(() => write('service.stopped')),
  };
}
