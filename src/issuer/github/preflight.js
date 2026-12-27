// The preflight of the hosted path (bin/riftseal-github.js preflight): twelve checks that must all pass before the hosted check is run
// against a real GitHub installation. 1 config: the live configuration parses and every file it names is in place (secret files
// mode 0600, owned by this process's user, outside the agent and executor working directories); 2 permissions: per App an
// installation token, and the token's `permissions` equal REQUIRED_PERMISSIONS exactly (a missing and an extra permission both fail;
// a missing one is named with the App slug and the owner's fix: the App settings path, then the acceptance on the installation);
// 3 installation-repositories: per App the repositories of the installation equal requiredRepos exactly; 4 inventory: the writer
// inventory (MIP-GIT-18/19/28) is clean with no writer outside the executor (MIP-GIT-23); 5 work-ruleset: an active ruleset on the
// protected ref with merge_queue (MERGE, 1/1) and the `riftseal` required check bound to the check App (MIP-GIT-15, MIP-GIT-17);
// 6 chain-ruleset: in the chain repo, the two branches refs/heads/coderifts/permits (CHAIN_REF, U-187) and refs/heads/coderifts/receipts
// (the receipt ref, MIP-GIT-30), each by its exact name in an active ruleset with non_fast_forward and deletion and without a bypass
// actor (an include of ~ALL or ~DEFAULT_BRANCH, or a pattern, is not read as the branch: it fails with its token), and no
// refs/coderifts/* ref and no branch of either name in the work repo (MIP-GIT-7, MIP-GIT-8, MIP-GIT-30).
// 7 approver: the approver service's configuration, page certificate and trust (approver-2, approver-3); 8 webhook: the check App
// delivers to the configured public URL, and a probe of it reaches this deployment's runtime (live-7, MIP 1.2as U-189); 9 pr-app:
// the executor's PR App is configured (agent-auth-3) and is no bypass actor (agent-auth-2a, MIP-GIT-8); 10 owner-key: the owner
// signing key is not on this machine and its removal is recorded in the provisioning journal (hygiene-1, MIP-DIV-21);
// 11 issuer-endpoint: the environment's listen address is the journal's and the certificate names every recorded name (installer-2);
// 12 mandate-history: the runtime directory's owner chain judged as the verifier judges a receipt bundle's (ci-hang-1). A pass
// also counts the open pull requests on the protected branch with no riftseal check run yet (live-7d); a count that cannot be
// read stays a pass.
// A check that cannot run because an earlier one failed fails too. t6a-collect: an App without one of its OPTIONAL_PERMISSIONS is a
// WARN line after the permissions line, which stays PASS (the result's `warnings`, not one of the twelve lines).
import { createPublicKey, X509Certificate } from 'node:crypto';
import { ApproverConfigError, approverConfig, approverConfigured } from '../../approver/config.js';
import { measureTrust, pageCertIssue, trustCommand } from '../../provision/approver-step.js';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { APP_NAMES, OPTIONAL_PERMISSIONS, REQUIRED_EVENTS, REQUIRED_PERMISSIONS, appNamesOf, requiredRepos, githubConfig } from './config.js';
import { agentWorkdirs, appClients, configFiles, readWebhookSecret, secretFileIssues } from './live.js';
import { Inventory, listAll } from './inventory.js';
import { loadWriterBaseline, writerAdvice, WriterBaselineError } from './writer-baseline.js';
import { RUNTIME_FILES } from './runtime.js';
import { CHECK_NAME } from '../../executor/github-hook/hosted-check.js';
import { RESERVED_BRANCHES, workRepoReservedRefs } from '../../executor/github-hook/permit-chain.js';
import { webhookCheck } from './webhook-check.js';
import { JOURNAL_FILE } from '../../provision/journal.js';
import { openRotationOf } from '../../provision/rotate-staged.js';
import { openSignOf } from '../../provision/sign-staged.js';
import { certSan, issuerSan, sanText } from '../../provision/issuer-endpoint.js';
import { connect as tlsConnect } from 'node:tls';
import { E_ISSUER_LISTEN, ISSUER_TLS_PUBLIC } from './runtime.js';
import { OWNER_ROOT_PUBLIC, readHistoryArchive, readKeyChanges, readRecoveryPin } from './owner-chain.js';
import { ownerChainReasons } from '../../verifier/index.js';
import { coseKeyFromKeyObject, thumbprint } from '../../thumbprint.js';
import { encode } from '../../cbor.js';

export const PREFLIGHT_CHECKS = Object.freeze(['config', 'permissions', 'installation-repositories', 'inventory', 'work-ruleset', 'chain-ruleset', 'approver', 'webhook', 'pr-app', 'owner-key', 'issuer-endpoint', 'mandate-history']);

/** hygiene-1 (MIP-DIV-21): the line while the owner signing key file is on this machine (the provision command says the same). */
export const OWNER_KEY_PRESENT = (path) => `the owner signing key is still on this machine at ${path}: move it to an external medium (MIP-DIV-21) and record it with riftseal-provision owner-key removed`;

const pass = (check, detail) => ({ check, ok: true, detail });
const fail = (check, detail) => ({ check, ok: false, detail });
/** t6a-collect: a warning line; it does not change ok (preflight's `warnings`, printed as WARN after the line of its check). */
const warn = (check, detail) => ({ check, ok: true, warn: true, detail });

/**
 * Permission difference: [missing or lower, extra] against the required map; levels compare exactly. t6a-collect: `optional` (an
 * App's OPTIONAL_PERMISSIONS) is not extra at exactly its level; one that is not carried at that level is `optionalMissing` (the
 * key only when `optional` names a permission, so the two-key answer of an App without one stays as it was).
 */
export function permissionDiff(have, want, optional = {}) {
  const h = Object.fromEntries(Object.entries(have ?? {}).filter(([, v]) => v && v !== 'none'));
  const missing = Object.entries(want).filter(([k, v]) => h[k] !== v).map(([k, v]) => `${k}: ${v} (has ${h[k] ?? 'none'})`);
  const extra = Object.keys(h).filter((k) => !(k in want) && optional[k] !== h[k]).map((k) => `${k}: ${h[k]}`);
  if (!Object.keys(optional).length) return { missing, extra };
  const optionalMissing = Object.entries(optional).filter(([k, v]) => h[k] !== v && !(k in want)).map(([k, v]) => `${k}: ${v} (has ${h[k] ?? 'none'})`);
  return { missing, extra, optionalMissing };
}

function configCheck(env, { baseDir, uid }) {
  let config;
  try { config = githubConfig(env); } catch (e) { return { line: fail('config', e.message), config: null }; }
  let workdirs;
  try { workdirs = agentWorkdirs(env); } catch (e) { return { line: fail('config', e.message), config: null }; }
  const issues = configFiles(config).flatMap((f) => secretFileIssues(f.path, { baseDir, uid, workdirs, secret: f.secret }));
  if (!issues.length) {
    try { readWebhookSecret(config, baseDir); } catch (e) { issues.push(e.message); }
  }
  if (issues.length) return { line: fail('config', issues.join('; ')), config: null };
  return { line: pass('config', `${appNamesOf(config).length} Apps, ${config.scope.owner}/${config.scope.repo} ${config.scope.ref}, chain ${config.scope.chain.owner}/${config.scope.chain.repo}, ${configFiles(config).length} files in place`), config };
}

/** The names of the permissions on the App settings page (Repository permissions; `organization_*`: Organization permissions). */
const PERMISSION_LABELS = Object.freeze({
  metadata: 'Metadata', contents: 'Contents', checks: 'Checks', pull_requests: 'Pull requests', merge_queues: 'Merge queues',
  administration: 'Administration', organization_administration: 'Administration', statuses: 'Commit statuses',
  actions: 'Actions', deployments: 'Deployments',
});
const LEVEL_LABELS = Object.freeze({ read: 'Read-only', write: 'Read and write' });
/** The names of the events in the App settings, Subscribe to events. */
const EVENT_LABELS = Object.freeze({
  merge_group: 'Merge group', pull_request: 'Pull request', push: 'Push', deployment_protection_rule: 'Deployment protection rule', repository_ruleset: 'Repository ruleset', branch_protection_rule: 'Branch protection rule',
});

/** The owner's fix for missing event subscriptions: the App settings path by slug, Subscribe to events. */
export function eventFix({ org, slug, missing }) {
  return `in the settings of the App ${slug} (https://github.com/organizations/${org}/settings/apps/${slug}/permissions) under Subscribe to events select ${missing.map((e) => EVENT_LABELS[e] ?? e).join(', ')}, then save the changes`;
}

/** The owner's fix for missing permissions: the App settings path by slug, then the acceptance on the installation. */
export function permissionFix({ org, slug, installationId, missing }) {
  const keys = Object.keys(missing);
  const group = (orgLevel) => keys.filter((k) => k.startsWith('organization_') === orgLevel).map((k) => `${PERMISSION_LABELS[k] ?? k}: ${LEVEL_LABELS[missing[k]] ?? missing[k]}`);
  const parts = [['Repository permissions', group(false)], ['Organization permissions', group(true)]].filter(([, l]) => l.length).map(([h, l]) => `${h}, ${l.join(', ')}`);
  return `in the settings of the App ${slug} (https://github.com/organizations/${org}/settings/apps/${slug}/permissions) set ${parts.join('; ')}, then accept the new permissions on the installation (https://github.com/organizations/${org}/settings/installations/${installationId})`;
}

/**
 * Per App: the installation token's permissions against REQUIRED_PERMISSIONS (a missing and an extra permission both count), and
 * the installation's event subscriptions (GET /app/installations/{id} `events`) against REQUIRED_EVENTS (a missing one counts); a
 * missing permission or event is named with the App slug and the owner's fix. @returns [issue text]
 */
export async function permissionIssues(clients, org) {
  return (await permissionReport(clients, org)).bad;
}

/**
 * permissionIssues with t6a-collect's warnings: per App an OPTIONAL_PERMISSIONS entry it does not carry at its level is one warning
 * (what is lost without it, and the owner's fix); a warning never fails the permissions line. @returns { bad, warnings }
 */
export async function permissionReport(clients, org) {
  const bad = []; const warnings = [];
  for (const name of APP_NAMES.filter((n) => clients[n])) {
    const lease = await clients[name].token();
    if (!lease) { bad.push(`${name}: no installation token`); continue; }
    const optional = OPTIONAL_PERMISSIONS[name] ?? {};
    const { missing, extra, optionalMissing = [] } = permissionDiff(lease.permissions, REQUIRED_PERMISSIONS[name], optional);
    const inst = await clients[name].appCall('GET', `/app/installations/${clients[name].installationId}`);
    const slug = inst.status === 200 && typeof inst.body?.app_slug === 'string' ? inst.body.app_slug : clients[name].slug;
    if (optionalMissing.length) {
      const want = Object.fromEntries(Object.entries(optional).filter(([k]) => optionalMissing.some((m) => m.startsWith(`${k}:`))));
      warnings.push(`${name} lacks the optional ${optionalMissing.join(', ')}: the evidence beside each receipt carries no commit status of the other checks (null with its reason, an evidence_degraded alert); T6c makes it required; fix: ${permissionFix({ org, slug, installationId: clients[name].installationId, missing: want })}`);
    }
    if (missing.length) {
      const want = Object.fromEntries(Object.entries(REQUIRED_PERMISSIONS[name]).filter(([k]) => missing.some((m) => m.startsWith(`${k}:`))));
      bad.push(`${name} missing ${missing.join(', ')}; fix: ${permissionFix({ org, slug, installationId: clients[name].installationId, missing: want })}`);
    }
    if (extra.length) bad.push(`${name} extra ${extra.join(', ')}`);
    if (REQUIRED_EVENTS[name].length) {
      const events = inst.status === 200 && Array.isArray(inst.body?.events) ? inst.body.events : null;
      if (!events) bad.push(`${name}: the installation's event subscriptions cannot be read (GET /app/installations/${clients[name].installationId}: HTTP ${inst.status})`);
      else {
        const lack = REQUIRED_EVENTS[name].filter((e) => !events.includes(e));
        if (lack.length) bad.push(`${name} missing events ${lack.join(', ')}; fix: ${eventFix({ org, slug, missing: lack })}`);
      }
    }
  }
  return { bad, warnings };
}

/** The permissions line, and t6a-collect's warnings (WARN lines after it; the line itself stays PASS). */
async function permissionsCheck(clients, org) {
  const { bad, warnings } = await permissionReport(clients, org);
  const line = bad.length ? fail('permissions', bad.join('; ')) : pass('permissions', 'every App token carries exactly the required permissions, and every App is subscribed to its required events');
  return { line, warnings: warnings.map((detail) => warn('permissions', detail)) };
}

async function reposCheck(clients, scope) {
  const want = requiredRepos(scope);
  const bad = [];
  const chain = `${scope.chain.owner}/${scope.chain.repo}`;
  for (const name of APP_NAMES.filter((n) => clients[n])) {
    const r = await clients[name].paginate('/installation/repositories', { key: 'repositories' });
    if (!r.ok) { bad.push(`${name}: GET /installation/repositories HTTP ${r.status}`); continue; }
    const have = r.items.map((x) => x.full_name).sort();
    // agent-auth-2a: the executor's PR App reaching the Permit repo is named by its rule (MIP-GIT-8)
    const why = name === 'pr' && have.includes(chain) ? ' (the executor PR App must not reach the Permit repository, MIP-GIT-8)' : '';
    if (JSON.stringify(have) !== JSON.stringify(want[name])) bad.push(`${name} reaches [${have.join(', ')}], required [${want[name].join(', ')}]${why}`);
  }
  return bad.length ? fail('installation-repositories', bad.join('; ')) : pass('installation-repositories', 'every installation reaches exactly its required repositories');
}

/**
 * MIP 1.2as U-188: the owner-signed writer baseline from the runtime directory (RIFTSEAL_RUNTIME_DIR), checked with the owner pin
 * there; none: null; an invalid one: { error }.
 */
export function preflightBaseline(env, baseDir, scope) {
  if (!env.RIFTSEAL_RUNTIME_DIR) return { baseline: null };
  const dir = resolve(baseDir, env.RIFTSEAL_RUNTIME_DIR);
  let ownerKey;
  try { ownerKey = createPublicKey(readFileSync(join(dir, RUNTIME_FILES.ownerKey))); } catch { return { baseline: null }; }
  try { return { baseline: loadWriterBaseline(dir, { ownerKey, scope }) }; } catch (e) {
    if (e instanceof WriterBaselineError) return { error: e.message };
    throw e;
  }
}

/** The executor's own Apps besides the check, issuer and inventory Apps: the Permit chain publisher and, when configured, the PR App. */
export const executorAppIdsOf = (config) => [config.apps.executor.appId, ...(config.apps.pr ? [config.apps.pr.appId] : [])];

/** @returns { line, inv } (inv: the Inventory after its read, or null when the baseline is rejected) */
async function inventoryCheck(clients, config, { env, baseDir }) {
  const b = preflightBaseline(env, baseDir, config.scope);
  if (b.error) return { line: fail('inventory', `the writer baseline is rejected: ${b.error}`), inv: null };
  const inv = new Inventory({
    inventoryApp: clients.inventory, issuerApp: clients.issuer, scope: config.scope, checkAppId: config.apps.check.appId,
    ownerLogin: config.scope.ownerLogin, executorAppIds: executorAppIdsOf(config), writerBaseline: b.baseline,
  });
  const state = await inv.refresh();
  // provision-fix-1: a tainted inventory keeps { reason } (inventory.js #taint): the line names the reason's text
  const why = (inv.tainted && typeof inv.tainted === 'object' ? inv.tainted.reason : inv.tainted) ?? inv.reason ?? 'no reason given';
  if (state !== 'clean') return { line: fail('inventory', `${state}: ${why}`), inv };
  if (inv.writers !== 0) {
    const others = inv.writerList.filter((k) => !k.startsWith('app:'));
    const advice = writerAdvice({ org: config.scope.org, appWriters: inv.appWriters, baseline: b.baseline });
    return { line: fail('inventory', `${inv.writers} writer(s) outside the executor${others.length ? `: ${others.join(', ')}` : ''}${advice ? `${others.length ? '; ' : '. '}${advice}` : ''}`), inv };
  }
  return { line: pass('inventory', `clean, no writer outside the executor, mode ${inv.mode}${inv.protections?.chain_unprotected?.length ? ` (not protected by an exact-name ruleset without a bypass actor: ${inv.protections.chain_unprotected.join(', ')})` : ''}${b.baseline ? ', writer baseline signed by the owner' : ''}${inv.chainIndexNote ? `; ${inv.chainIndexNote}` : ''}`), inv };
}

/**
 * 9 pr-app (agent-auth-2a, MIP-GIT-8, MIP-GIT-15): the executor's PR App, when configured, is no bypass actor of a ruleset of the
 * work repo or of the Permit chain repo, read from the bypass_actors lists the inventory has just read (its permissions and its
 * repositories are on the permissions and installation-repositories lines). Not configured: a FAIL (agent-auth-3: the agent has no
 * other GitHub credential, so no agent PR can be opened), naming where the instructions are.
 */
export async function prAppCheck(clients, config, inv) {
  // agent-auth-3: the configuration may lack it (the provisioning order), the preflight does not: without it no agent PR exists
  if (!config.apps.pr) return fail('pr-app', 'no executor PR App configured: the agent cannot open a PR (riftseal-agent request takes its GitHub token only from the executor PR App); create and install it (riftseal-provision apps prints what)');
  const { appId, installationId } = config.apps.pr;
  const snap = inv?.prevOwn;
  if (!Array.isArray(snap?.rulesets)) return fail('pr-app', 'not run: the inventory could not read the rulesets of the work repo');
  // the work repo's rulesets and the Permit chain repo's (MIP-GIT-8): the PR App is a bypass actor of neither
  const { scope } = config;
  const repos = [
    { name: `${scope.owner}/${scope.repo}`, rulesets: snap.rulesets },
    { name: `${scope.chain.owner}/${scope.chain.repo}`, rulesets: snap.chain?.rulesets ?? [] },
  ];
  for (const repo of repos) {
    for (const r of repo.rulesets) {
      const hit = (r.bypass_actors ?? []).find((a) => a.actor_type === 'Integration' && Number(a.actor_id) === appId);
      if (!hit) continue;
      const got = await clients.inventory.call('GET', `/repos/${repo.name}/rulesets/${r.id}`);
      const name = got.status === 200 && typeof got.body?.name === 'string' ? got.body.name : `id ${r.id}`;
      return fail('pr-app', `the executor PR App (app id ${appId}) is a bypass actor (bypass_mode ${hit.bypass_mode ?? 'unknown'}) of the ruleset "${name}" (id ${r.id}) of ${repo.name}; remove it from that ruleset's bypass list: the PR App is never a bypass actor (MIP-GIT-8)`);
    }
  }
  return pass('pr-app', `the executor PR App (app id ${appId}, installation ${installationId}) is no bypass actor of a ruleset of the work repo or the Permit repo; its permissions and its repositories are on the lines above (MIP-GIT-8, MIP-GIT-15)`);
}

/**
 * The active rulesets of a repo that apply to `ref` (exact include, ~ALL, or ~DEFAULT_BRANCH on the default branch). `app` is any
 * client with `call(method, path, { query })` (an App installation here; the self-test reads the same with the agent's token).
 */
export async function rulesetsFor(app, { owner, repo }, ref) {
  const base = `/repos/${owner}/${repo}`;
  const list = await listAll(app, `${base}/rulesets`, { includes_parents: 'true' });
  if (list.status !== 200) return { error: `GET ${base}/rulesets HTTP ${list.status}` };
  const meta = await app.call('GET', base);
  const defaultRef = meta.status === 200 ? `refs/heads/${meta.body.default_branch}` : null;
  const out = [];
  for (const s of list.body) {
    const d = await app.call('GET', `${base}/rulesets/${s.id}`);
    if (d.status !== 200) return { error: `GET ${base}/rulesets/${s.id} HTTP ${d.status}` };
    const inc = d.body.conditions?.ref_name?.include ?? [];
    const exc = d.body.conditions?.ref_name?.exclude ?? [];
    const applies = (inc.includes(ref) || inc.includes('~ALL') || (inc.includes('~DEFAULT_BRANCH') && ref === defaultRef)) && !exc.includes(ref);
    if (d.body.enforcement === 'active' && applies) out.push(d.body);
  }
  return { rulesets: out };
}

/** The required status checks of the rulesets: [{ context, integration_id }], once each. */
export function requiredChecksOf(rulesets) {
  const seen = new Map();
  for (const c of rulesets.flatMap((s) => s.rules ?? []).filter((x) => x.type === 'required_status_checks').flatMap((x) => x.parameters?.required_status_checks ?? [])) {
    seen.set(`${c.context}\u0000${c.integration_id ?? ''}`, { context: c.context, integration_id: c.integration_id ?? null });
  }
  return [...seen.values()];
}

async function workRulesetCheck(clients, config) {
  const { scope } = config;
  const r = await rulesetsFor(clients.inventory, scope, scope.ref);
  if (r.error) return fail('work-ruleset', r.error);
  const rules = r.rulesets.flatMap((s) => s.rules ?? []);
  const mq = rules.find((x) => x.type === 'merge_queue');
  const bad = [];
  if (!mq) bad.push(`no active merge_queue rule on ${scope.ref}`);
  else {
    const p = mq.parameters ?? {};
    if (p.merge_method !== 'MERGE') bad.push(`merge_queue merge_method ${p.merge_method}, not MERGE`);
    if (p.max_entries_to_merge !== 1 || p.max_entries_to_build !== 1) bad.push(`merge_queue max_entries_to_merge ${p.max_entries_to_merge} / max_entries_to_build ${p.max_entries_to_build}, not 1/1`);
  }
  const bound = rules.some((x) => x.type === 'required_status_checks' && (x.parameters?.required_status_checks ?? []).some((c) => c.context === CHECK_NAME && c.integration_id === config.apps.check.appId));
  if (!bound) bad.push(`no required status check "${CHECK_NAME}" bound to the check App (integration_id ${config.apps.check.appId})`);
  return bad.length ? fail('work-ruleset', bad.join('; ')) : pass('work-ruleset', `merge_queue MERGE 1/1 and required check "${CHECK_NAME}" bound to the check App on ${scope.ref}`);
}

/** receipt-ref-2b: the active rulesets of a repository with their details (the include is read as written, no token or pattern applied). */
async function activeRulesets(app, { owner, repo }) {
  const base = `/repos/${owner}/${repo}`;
  const list = await listAll(app, `${base}/rulesets`, { includes_parents: 'true' });
  if (list.status !== 200) return { error: `GET ${base}/rulesets HTTP ${list.status}` };
  const out = [];
  for (const s of list.body) {
    const d = await app.call('GET', `${base}/rulesets/${s.id}`);
    if (d.status !== 200) return { error: `GET ${base}/rulesets/${s.id} HTTP ${d.status}` };
    if (d.body.enforcement === 'active') out.push(d.body);
  }
  return { rulesets: out };
}

/** The include tokens that cover every branch (or the default branch) instead of naming it. */
export const INCLUDE_TOKENS = Object.freeze(['~ALL', '~DEFAULT_BRANCH']);

async function chainRulesetCheck(clients, config) {
  const { scope } = config;
  const bad = [];
  const where = `${scope.chain.owner}/${scope.chain.repo}`;
  const r = await activeRulesets(clients.inventory, scope.chain);
  if (r.error) return fail('chain-ruleset', r.error);
  // receipt-ref-2b (MIP-GIT-30): an include token is not the exact branch name: the deployment check names it and fails
  for (const s of r.rulesets) {
    const tokens = (s.conditions?.ref_name?.include ?? []).filter((x) => INCLUDE_TOKENS.includes(x));
    for (const t of tokens) bad.push(`the ruleset ${s.name ?? s.id} includes ${t}, not the exact branch names; the deployment check reads exact names`);
  }
  // receipt-ref-2 (MIP-GIT-30): both branches of the Permit repository, each by its exact name in an active ruleset's include,
  // without a bypass actor (receipt-ref-2b)
  for (const ref of RESERVED_BRANCHES) {
    const own = r.rulesets.filter((s) => (s.conditions?.ref_name?.include ?? []).includes(ref) && !(s.conditions?.ref_name?.exclude ?? []).includes(ref));
    const rules = own.flatMap((s) => s.rules ?? []).map((x) => x.type);
    for (const t of ['non_fast_forward', 'deletion']) if (!rules.includes(t)) bad.push(`no active ${t} rule on ${ref} in ${where}`);
    for (const s of own) for (const a of s.bypass_actors ?? []) bad.push(`the ruleset ${s.name ?? s.id} on ${ref} has a bypass actor (${a.actor_type} ${a.actor_id ?? '—'}, ${a.bypass_mode ?? 'always'})`);
  }
  const stray = await workRepoReservedRefs(clients.inventory, scope);
  if (!stray.ok) bad.push(stray.error);
  else if (stray.refs.length) bad.push(`the work repo carries ${stray.refs.join(', ')}`);
  return bad.length ? fail('chain-ruleset', bad.join('; ')) : pass('chain-ruleset', `${RESERVED_BRANCHES.join(' and ')} protected (non_fast_forward, deletion), no refs/coderifts/* and neither branch in the work repo`);
}

/**
 * @param o { env (process.env shape), baseDir, uid, now () => seconds, transport { baseUrl, ca } (tests only) }
 * @returns { ok, lines: [{ check, ok, detail }] } in PREFLIGHT_CHECKS order
 */
export async function preflight({ env, baseDir, uid, now, transport = null, platform = process.platform, exec = undefined }) {
  const first = configCheck(env, { baseDir, uid });
  const lines = [first.line];
  if (!first.config) {
    for (const c of PREFLIGHT_CHECKS.slice(1)) lines.push(fail(c, 'not run: the configuration is not valid'));
    return { ok: false, lines };
  }
  const { config } = first;
  let clients;
  try { clients = appClients(config, { baseDir, now, transport }); } catch (e) {
    lines.push(fail('permissions', e.message));
    for (const c of PREFLIGHT_CHECKS.slice(2)) lines.push(fail(c, 'not run: an App key cannot be loaded'));
    return { ok: false, lines };
  }
  const permissions = await permissionsCheck(clients, config.scope.org);
  lines.push(permissions.line);
  lines.push(await reposCheck(clients, config.scope));
  const inventory = await inventoryCheck(clients, config, { env, baseDir });
  lines.push(inventory.line);
  lines.push(await workRulesetCheck(clients, config));
  lines.push(await chainRulesetCheck(clients, config));
  lines.push(approverCheck(env, { baseDir, now, platform, exec }));
  lines.push(await webhookCheck(clients, config, { baseDir, ca: transport?.webhookCa }));
  lines.push(await prAppCheck(clients, config, inventory.inv));
  lines.push(ownerKeyCheck(env, baseDir));
  lines.push(await issuerEndpointCheck(env, baseDir));
  lines.push(mandateHistoryCheck(env, baseDir, now));
  return { ok: lines.every((l) => l.ok), lines, warnings: permissions.warnings };
}

/**
 * installer-2b: the certificate a listening endpoint presents.
 * `refused` — the connection was refused (nothing listens); the caller reads the certificate file.
 * `presented` — the handshake yielded a peer certificate.
 * `no-certificate` — something accepted the connection and no peer certificate arrived.
 * `timeout` — the wait ended before a refusal or an acceptance.
 */
export function servedSan(host, port, { timeoutMs = 2000, connect = tlsConnect } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (v) => { if (settled) return; settled = true; resolve(v); };
    const target = host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host;
    const s = connect({ host: target, port, servername: 'localhost', rejectUnauthorized: false, timeout: timeoutMs });
    // installer-2c: whether the TCP connection was accepted; an error before it is not "something listens"
    let accepted = false;
    s.once('connect', () => { accepted = true; });
    const stop = () => { s.destroy(); };
    s.once('secureConnect', () => {
      const cert = s.getPeerCertificate();
      const alt = cert?.subjectaltname ?? '';
      const names = alt.split(', ').filter(Boolean).map((x) => x.replace(/^IP Address:/, 'IP:'));
      stop();
      finish(cert?.raw ? { branch: 'presented', names } : { branch: 'no-certificate' });
    });
    s.once('error', (e) => {
      stop();
      if (e?.code === 'ECONNREFUSED') finish({ branch: 'refused' });
      else finish(accepted ? { branch: 'no-certificate', code: e?.code } : { branch: 'unreachable', code: e?.code ?? e?.message });
    });
    s.once('timeout', () => {
      const open = s.readyState === 'open';
      stop();
      finish(open ? { branch: 'no-certificate', code: 'timeout' } : { branch: 'timeout' });
    });
  });
}

/**
 * 11 issuer-endpoint (installer-2): the environment's RIFTSEAL_ISSUER_LISTEN (the address serve listens on) is the provisioning
 * journal's issuer.listen, and the endpoint certificate names everything the record requires (127.0.0.1, localhost, the listen
 * host when it is an IPv4 address or a DNS name, issuer.san). The certificate is the one the running endpoint presents. The file
 * is read only when the connection is refused. A listener that presents no peer certificate fails the line. Any difference: FAIL.
 */
export async function issuerEndpointCheck(env, baseDir, probeOptions = {}) {
  const listen = env.RIFTSEAL_ISSUER_LISTEN;
  if (!listen) return fail('issuer-endpoint', `${E_ISSUER_LISTEN}: RIFTSEAL_ISSUER_LISTEN is not in the environment (riftseal-provision env writes it from the journal)`);
  if (!env.RIFTSEAL_RUNTIME_DIR) return fail('issuer-endpoint', 'the environment names no runtime directory (RIFTSEAL_RUNTIME_DIR): the provisioning journal cannot be read');
  let record;
  try { record = JSON.parse(readFileSync(join(resolve(baseDir, env.RIFTSEAL_RUNTIME_DIR), JOURNAL_FILE), 'utf8')).issuer ?? null; } catch { record = null; }
  if (!record) return fail('issuer-endpoint', 'the provisioning journal records no issuer endpoint (riftseal-provision env records it)');
  if (record.listen !== listen) return fail('issuer-endpoint', `RIFTSEAL_ISSUER_LISTEN is ${listen}, the journal records ${record.listen}; riftseal-provision env writes the journal's value`);
  const [, host, port] = /^\[?(.+?)\]?:(\d+)$/.exec(listen) ?? [];
  const probe = await servedSan(host, Number(port), probeOptions);
  if (probe.branch === 'no-certificate') return fail('issuer-endpoint', `something listens on the address and does not present a certificate (${listen}; branch: accepted, no peer certificate${probe.code ? `; ${probe.code}` : ''})`);
  if (probe.branch === 'timeout') return fail('issuer-endpoint', `no peer certificate from ${listen} (branch: timeout before the connection was refused or accepted)`);
  if (probe.branch === 'unreachable') return fail('issuer-endpoint', `no peer certificate from ${listen} (branch: the connection failed before it was accepted; ${probe.code})`);
  let names;
  let source;
  if (probe.branch === 'presented') {
    names = probe.names;
    source = `the endpoint listening on ${listen} (branch: the running endpoint presented a certificate)`;
  } else {
    try { names = certSan(readFileSync(join(baseDir, ISSUER_TLS_PUBLIC.cert))); } catch { return fail('issuer-endpoint', `connection refused on ${listen} (branch: connection refused, nothing listens) and ${ISSUER_TLS_PUBLIC.cert} cannot be read`); }
    source = `${ISSUER_TLS_PUBLIC.cert} (branch: connection refused, nothing listens on ${listen})`;
  }
  const missing = issuerSan(record).map(sanText).filter((n) => !names.includes(n));
  if (missing.length) return fail('issuer-endpoint', `the certificate of ${source} does not name ${missing.join(', ')} (it names ${names.join(', ') || 'nothing'}); riftseal-provision env issues it again, then restart serve`);
  return pass('issuer-endpoint', `${listen} is the journal's; the certificate of ${source} names ${names.join(', ')}`);
}

/**
 * 10 owner-key (hygiene-1, MIP-DIV-21): the owner signing key is not on this machine: the file the provisioning wrote (the journal's
 * keys step) is gone, and the journal records its removal (riftseal-provision owner-key removed). Read from the provisioning journal
 * in the runtime directory; no journal, no recorded key file, the file still there, or a removal not recorded: FAIL.
 */
export function ownerKeyCheck(env, baseDir) {
  if (!env.RIFTSEAL_RUNTIME_DIR) return fail('owner-key', 'the environment names no runtime directory (RIFTSEAL_RUNTIME_DIR): the provisioning journal cannot be read');
  const path = join(resolve(baseDir, env.RIFTSEAL_RUNTIME_DIR), JOURNAL_FILE);
  let journal;
  try { journal = JSON.parse(readFileSync(path, 'utf8')); } catch { return fail('owner-key', `no provisioning journal at ${path}: the removal of the owner signing key is not recorded (riftseal-provision owner-key removed, MIP-DIV-21)`); }
  // schema-4 (1.2at U-200): after an owner key change the current owner key is the last key change's new key file
  const keyPath = (Array.isArray(journal?.owner_key_rotations) ? journal.owner_key_rotations.at(-1)?.owner_key_path : undefined) ?? journal?.steps?.keys?.result?.owner_key_path;
  if (typeof keyPath !== 'string') return fail('owner-key', 'the provisioning journal names no owner signing key file (riftseal-provision keys)');
  if (existsSync(keyPath)) return fail('owner-key', OWNER_KEY_PRESENT(keyPath));
  const r = journal.owner_key_removed;
  if (!r || r.path !== keyPath) return fail('owner-key', `the owner signing key is not at ${keyPath}, but its removal is not recorded: riftseal-provision owner-key removed (MIP-DIV-21)`);
  return pass('owner-key', `the owner signing key is not on this machine (removed ${new Date(r.removed_at * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')}, fingerprint ${r.fingerprint}; MIP-DIV-21)`);
}

/**
 * 12 mandate-history (ci-hang-1): the owner chain of the runtime directory as the runtime puts it into every receipt bundle (the pin's
 * owner key, the chain root; the key changes; the recovery key; the archived and the current mandate history element; the mandate),
 * judged with the verifier's own rules at the current time: the history continuous and bound to the key change chain by position,
 * the mandate signed with the key of its place and current per the history (MIP-DEF-21, MIP-OBJ-46). A failure here is a receipt
 * that would not verify (E_MANDATE_NOT_CURRENT, E_KEY_CHANGE_HEAD, …), named before serve writes one.
 */
export function mandateHistoryCheck(env, baseDir, now) {
  if (!env.RIFTSEAL_RUNTIME_DIR) return fail('mandate-history', 'the environment names no runtime directory (RIFTSEAL_RUNTIME_DIR)');
  const dir = resolve(baseDir, env.RIFTSEAL_RUNTIME_DIR);
  // hygiene-1 (2): an owner key rotate open in the journal may have replaced part of the owner chain
  let open;
  try { open = openRotationOf(join(dir, JOURNAL_FILE)); } catch (e) { return fail('mandate-history', `the provisioning journal of ${env.RIFTSEAL_RUNTIME_DIR} cannot be read (${e.message}): an open owner key rotate cannot be ruled out`); }
  if (open) return fail('mandate-history', `an owner key rotate is open in the provisioning journal (generation ${open.generation}, the new owner signing key ${open.owner_key_path}): the owner chain of the runtime directory may be half replaced; riftseal-provision owner-key rotate completes it or rolls it back`);
  // render-hardening-1 (audit M11): an interrupted sign may have replaced part of the policy, the mandate and its history
  let sign;
  try { sign = openSignOf(join(dir, JOURNAL_FILE)); } catch (e) { return fail('mandate-history', `the provisioning journal of ${env.RIFTSEAL_RUNTIME_DIR} cannot be read (${e.message}): an interrupted sign cannot be ruled out`); }
  if (sign) return fail('mandate-history', `a sign is open in the provisioning journal (mandate_version ${sign.mandate_version}): the policy, the mandate and its history may be half replaced; riftseal-provision sign rolls it back to the mandate signed before`);
  let input;
  try {
    const at = (f) => join(dir, f);
    const root = createPublicKey(readFileSync(existsSync(at(OWNER_ROOT_PUBLIC)) ? at(OWNER_ROOT_PUBLIC) : at(RUNTIME_FILES.ownerKey)));
    const cose = coseKeyFromKeyObject(root);
    const recovery = readRecoveryPin(dir);
    const pin = { owner_keys: [{ kid: Buffer.from(thumbprint(cose)).toString('hex'), cose_key: Buffer.from(encode(cose)).toString('hex') }], issuer_keys: [], ...(recovery ? { spec_version: '1.2at', recovery_keys: [recovery] } : {}) };
    const read = (f) => new Uint8Array(readFileSync(at(f)));
    input = { pin, keyChanges: readKeyChanges(dir), mandateHistory: [...readHistoryArchive(dir), read(RUNTIME_FILES.mandateHistory)], mandate: read(RUNTIME_FILES.mandate) };
  } catch (e) {
    return fail('mandate-history', `the owner objects of ${env.RIFTSEAL_RUNTIME_DIR} cannot be read (${e.code === 'ENOENT' ? `missing ${e.path?.split('/').pop()}` : e.message}): riftseal-provision sign`);
  }
  const reasons = ownerChainReasons({ ...input, T: now() });
  const where = `${input.mandateHistory.length} history element(s), ${input.keyChanges.length} key change(s)`;
  if (reasons.length) return fail('mandate-history', `${reasons.map((r) => `${r.code}: ${r.message}`).join('; ')} (${where}): a receipt written now would not verify; riftseal-provision sign signs the mandate and its history again`);
  return pass('mandate-history', `the mandate is current under the pin's owner chain (${where}; MIP-DEF-21, MIP-OBJ-46)`);
}

/**
 * 7 approver (approver-2): the approver service's origin and RP ID are consistent (https, the origin host is the RP ID, its port is
 * the service's), and its page certificate is a valid leaf (not a CA) for the RP ID name whose key is the configured key. Without
 * any approver variable the deployment has no approver service; the line says so and passes (the approvals go through
 * riftseal-approve or the selftest).
 */
export function approverCheck(env, { baseDir, now, platform = process.platform, exec }) {
  if (!approverConfigured(env)) return pass('approver', 'no approver service configured (the approvals go through riftseal-approve or the selftest)');
  let cfg;
  try { cfg = approverConfig(env); } catch (e) {
    if (e instanceof ApproverConfigError) return fail('approver', `${e.message}; fix the approver variables in the environment file (riftseal-provision env)`);
    throw e;
  }
  const fix = `run riftseal-provision approver (it issues a self-signed leaf certificate for ${cfg.rpId} into ${cfg.tlsCert} and ${cfg.tlsKey})`;
  let certPem; let keyPem;
  try { certPem = readFileSync(resolve(baseDir, cfg.tlsCert)); } catch (e) { return fail('approver', `${cfg.tlsCert} is not readable (${e.code ?? e.message}); ${fix}`); }
  try { keyPem = readFileSync(resolve(baseDir, cfg.tlsKey)); } catch (e) { return fail('approver', `${cfg.tlsKey} is not readable (${e.code ?? e.message}); ${fix}`); }
  const why = pageCertIssue({ certPem, keyPem, rpId: cfg.rpId, now: now() });
  if (why) return fail('approver', `the certificate ${cfg.tlsCert}: ${why}; ${fix}`);
  // approver-3: the trust of the page certificate, measured where the OS has a command for it
  const certPath = resolve(baseDir, cfg.tlsCert);
  const trust = measureTrust(platform, certPath, cfg.rpId, exec);
  const base = `${cfg.origin} (RP ID ${cfg.rpId}), the page certificate is a leaf for ${cfg.rpId}, valid until ${new X509Certificate(certPem).validTo}`;
  // approver-3c: verify-cert passes with a host-name-restricted setting, which Chrome does not take (measured); fail closed with the fix
  if (trust.state === 'restricted') return fail('approver', `${base}; trusted for Safari, but restricted by host name, which Chrome does not take: ${trust.detail}; run: ${trustCommand(platform, certPath, cfg.rpId).replace}`);
  if (trust.state === 'not_trusted') return fail('approver', `${base}; the browser does not trust it: ${trust.detail}; run: ${trustCommand(platform, certPath, cfg.rpId).command ?? trustCommand(platform, certPath, cfg.rpId).note}`);
  return pass('approver', `${base}; trust ${trust.state === 'verified' ? 'verified' : 'not measured'} (${trust.detail})`);
}

/** One output line per check: `PASS <check>: <detail>` or `FAIL <check>: <reason>`; t6a-collect: `WARN <check>: <detail>`. */
export const formatLine = (l) => `${l.warn ? 'WARN' : l.ok ? 'PASS' : 'FAIL'} ${l.check}: ${l.detail}`;

/** The output lines of a preflight result: every check's line, each followed by the warnings of its check (t6a-collect). */
export const outputLines = (r) => r.lines.flatMap((l) => [l, ...(r.warnings ?? []).filter((w) => w.check === l.check)]).map(formatLine);
