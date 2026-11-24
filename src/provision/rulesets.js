// installer-1: `riftseal-provision rulesets`: the two repository rulesets the deployment measures (the preflight's work-ruleset and
// chain-ruleset lines), written with the inventory App's installation token (Administration: write, the REST rules page:
// POST /repos/{owner}/{repo}/rulesets, PUT /repos/{owner}/{repo}/rulesets/{ruleset_id}). The work repo: on RIFTSEAL_GITHUB_REF the
// merge queue (MERGE, 1/1), the required check "riftseal" bound to the check App (integration_id), non_fast_forward and deletion, no
// bypass actor. installer-1c (the live coderifts/demo ruleset names three required checks): the required form is the existing
// ruleset with these added, not a replacement: its other required checks, its strict policy and do_not_enforce_on_create, its other
// rules and the merge queue parameters it has stay; only what is missing is filled with riftseal's defaults (MERGE_QUEUE_DEFAULTS;
// a new ruleset: strict true). The Permit repo: the two branches by their exact names (the Permit chain and the receipt ref,
// MIP-GIT-30), non_fast_forward and deletion, no bypass actor. A repository ruleset that names the ref is the one updated (else one
// is created). The same form is adopted and nothing is written; a difference is printed first (only the differing fields); it is
// written without a question only when the journal's digest is the current form's (riftseal wrote it and nobody changed it since),
// any other only after an explicit "yes". When the write is refused (HTTP 403), the JSON and the settings page are printed for the
// operator, and the step measures the result after the Enter. Every outcome is measured by reading the ruleset back.
import { createHash } from 'node:crypto';
import { CHECK_NAME } from '../executor/github-hook/hosted-check.js';
import { RESERVED_BRANCHES } from '../executor/github-hook/permit-chain.js';
import { appClients } from '../issuer/github/live.js';
import { ProvisionError } from './journal.js';
import { provisionConfig } from './steps.js';

export const RULESET_NAMES = Object.freeze({ work: 'riftseal-work', chain: 'riftseal-permit' });
/** The merge queue parameters the preflight and the enforce mode require (MERGE, 1/1); always written. */
export const MERGE_QUEUE_REQUIRED = Object.freeze({ merge_method: 'MERGE', max_entries_to_build: 1, max_entries_to_merge: 1 });
/**
 * riftseal's defaults of the merge queue parameters the REST schema requires besides those three (installer-1c: the live
 * coderifts/demo ruleset has these values); written only when the ruleset does not have them, an existing value is kept.
 */
export const MERGE_QUEUE_DEFAULTS = Object.freeze({ grouping_strategy: 'ALLGREEN', min_entries_to_merge: 1, min_entries_to_merge_wait_minutes: 0, check_response_timeout_minutes: 60 });
export const MERGE_QUEUE = Object.freeze({ ...MERGE_QUEUE_REQUIRED, ...MERGE_QUEUE_DEFAULTS });
/** A new ruleset's required status check policy (installer-1c); an existing ruleset keeps its own. */
export const STATUS_CHECKS_NEW = Object.freeze({ strict_required_status_checks_policy: true, do_not_enforce_on_create: false });
export const GITHUB_WEB = 'https://github.com';

const fail = (message) => new ProvisionError('E_RULESETS', message);
const sha = (s) => createHash('sha256').update(s).digest('hex');
const OWN_RULES = ['non_fast_forward', 'deletion', 'merge_queue', 'required_status_checks'];

/**
 * The work repo's required ruleset: `current` (the ruleset that names the ref, or null) with riftseal's rules added. installer-1c:
 * the required checks of `current` stay in their order; the riftseal check is appended, or replaces a riftseal check bound to
 * another integration_id; the strict policy and do_not_enforce_on_create stay (a new rule: STATUS_CHECKS_NEW); the merge queue's
 * parameters stay, MERGE 1/1 is set and a missing default is filled; other rule types stay; non_fast_forward and deletion are added
 * when missing; the include gets the ref, the exclude loses it; the bypass list is empty; the enforcement is active.
 */
export function workRuleset(scope, checkAppId, current = null) {
  const rules = current?.rules ?? [];
  const find = (t) => rules.find((r) => r.type === t);
  const own = { context: CHECK_NAME, integration_id: checkAppId };
  const rsc = find('required_status_checks')?.parameters ?? null;
  const checks = rsc?.required_status_checks ?? [];
  const kept = checks.map((c) => (c?.context === CHECK_NAME ? own : c)).filter((c, i, a) => a.findIndex((x) => JSON.stringify(x) === JSON.stringify(c)) === i);
  const nextChecks = kept.some((c) => c.context === CHECK_NAME) ? kept : [...kept, own];
  const built = {
    non_fast_forward: find('non_fast_forward') ?? { type: 'non_fast_forward' },
    deletion: find('deletion') ?? { type: 'deletion' },
    merge_queue: { type: 'merge_queue', parameters: { ...MERGE_QUEUE_DEFAULTS, ...(find('merge_queue')?.parameters ?? {}), ...MERGE_QUEUE_REQUIRED } },
    required_status_checks: { type: 'required_status_checks', parameters: { ...(rsc ?? STATUS_CHECKS_NEW), required_status_checks: nextChecks } },
  };
  const include = current?.conditions?.ref_name?.include ?? [];
  return {
    name: current?.name ?? RULESET_NAMES.work, target: 'branch', enforcement: 'active', bypass_actors: [],
    conditions: { ref_name: { include: include.includes(scope.ref) ? [...include] : [...include, scope.ref], exclude: (current?.conditions?.ref_name?.exclude ?? []).filter((r) => r !== scope.ref) } },
    rules: [...rules.map((r) => built[r.type] ?? r).filter((r, i, a) => !OWN_RULES.includes(r.type) || a.findIndex((x) => x.type === r.type) === i),
      ...OWN_RULES.filter((t) => !rules.some((r) => r.type === t)).map((t) => built[t])],
  };
}

/** The Permit repo's ruleset: both of its branches by their exact names. */
export function chainRuleset() {
  return {
    name: RULESET_NAMES.chain, target: 'branch', enforcement: 'active', bypass_actors: [],
    conditions: { ref_name: { include: [...RESERVED_BRANCHES], exclude: [] } },
    rules: [{ type: 'non_fast_forward' }, { type: 'deletion' }],
  };
}

const sortKeys = (v) => (Array.isArray(v) ? v.map(sortKeys) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])])) : v);

/** The compared form of a ruleset (its name aside): the fields this step writes, keys and lists in a fixed order. */
export function rulesetForm(s) {
  return sortKeys({
    target: s.target ?? 'branch', enforcement: s.enforcement ?? null, bypass_actors: s.bypass_actors ?? null,
    conditions: { ref_name: { include: [...(s.conditions?.ref_name?.include ?? [])].sort(), exclude: [...(s.conditions?.ref_name?.exclude ?? [])].sort() } },
    rules: [...(s.rules ?? [])].map((r) => ({ type: r.type, ...(r.parameters ? { parameters: r.parameters } : {}) })).sort((a, b) => a.type.localeCompare(b.type)),
  });
}
const formText = (s) => JSON.stringify(rulesetForm(s), null, 2);
/** The digest the journal keeps of a ruleset this step wrote (its compared form). */
export const rulesetDigest = (s) => sha(formText(s));
const digestOf = rulesetDigest;

/** The leaves of a form by path: objects by key, a rule by its type, a required check by its context, other lists by index. */
function leaves(v, path = '', out = new Map()) {
  if (Array.isArray(v)) {
    if (!v.length) out.set(path, '[]');
    v.forEach((x, i) => leaves(x, `${path}[${x?.type ?? x?.context ?? i}]`, out));
  } else if (v && typeof v === 'object') {
    if (!Object.keys(v).length) out.set(path, '{}');
    for (const k of Object.keys(v)) leaves(v[k], path ? `${path}.${k}` : k, out);
  } else out.set(path, JSON.stringify(v));
  return out;
}

/** installer-1c: the difference of two forms, only the differing fields: "- path: value" (current), "+ path: value" (written). */
export function formDiff(current, desired) {
  const a = leaves(rulesetForm(current)); const b = leaves(rulesetForm(desired));
  return [...new Set([...a.keys(), ...b.keys()])].sort().flatMap((p) => (a.get(p) === b.get(p) ? [] : [
    ...(a.has(p) ? [`- ${p}: ${a.get(p)}`] : []), ...(b.has(p) ? [`+ ${p}: ${b.get(p)}`] : []),
  ]));
}

/** The repository's own rulesets with their details (a parent's cannot be written here). */
async function repoRulesets(app, repo) {
  const base = `/repos/${repo.owner}/${repo.repo}`;
  const list = await app.call('GET', `${base}/rulesets`);
  if (list.status !== 200 || !Array.isArray(list.body)) throw fail(`GET ${base}/rulesets answered ${list.status || 'no answer'}`);
  const out = [];
  for (const s of list.body.filter((x) => (x.source_type ?? 'Repository') === 'Repository')) {
    const d = await app.call('GET', `${base}/rulesets/${s.id}`);
    if (d.status !== 200) throw fail(`GET ${base}/rulesets/${s.id} answered ${d.status || 'no answer'}`);
    out.push(d.body);
  }
  return out;
}

/** The ruleset this step owns or updates: the one with its name, else the single one that names a ref of the desired include. */
function targetOf(list, desired, where) {
  const own = list.find((s) => s.name === desired.name);
  if (own) return own;
  const naming = list.filter((s) => (s.conditions?.ref_name?.include ?? []).some((r) => desired.conditions.ref_name.include.includes(r)));
  if (naming.length > 1) throw fail(`${where}: ${naming.length} repository rulesets name ${desired.conditions.ref_name.include.join(', ')} (${naming.map((s) => s.name ?? s.id).join(', ')}); keep one, or rename one ${desired.name}, then run rulesets again`);
  return naming[0] ?? null;
}

/** The manual path after a refused write: the JSON and the page, the operator's Enter, then the same measurement. */
async function manual(ctx, { where, body, page, status }) {
  ctx.out([`rulesets: ${where}: the write was refused (HTTP ${status}); the App that writes rulesets needs Administration: write on the repository (the inventory App's installation has it in REQUIRED_PERMISSIONS)`,
    `rulesets: ${where}: save this ruleset by hand on ${page} (Import a ruleset takes this JSON):`, JSON.stringify(body, null, 2), ''].join('\n'));
  await ctx.ask(`Press Enter when the ruleset is saved on ${where}: `);
}

/** One repository's ruleset: measured, written or adopted. @returns the journal record { id, name, digest, by } */
async function oneRuleset(ctx, { app, repo, required, recorded }) {
  const where = `${repo.owner}/${repo.repo}`;
  const base = `/repos/${repo.owner}/${repo.repo}/rulesets`;
  const current = targetOf(await repoRulesets(app, repo), required(null), where);
  // installer-1c: the required form is the current ruleset with riftseal's rules added (the work repo), its name kept
  const desired = required(current);
  const body = current ? { ...desired, name: current.name } : desired;
  // installer-1b: the same form is adopted and nothing is written, whoever wrote it
  if (current && formText(current) === formText(desired)) {
    ctx.out(`rulesets: ${where}: the ruleset ${current.name} (id ${current.id}) is the one required, adopted, nothing written\n`);
    const same = recorded?.id === current.id;
    return { id: current.id, name: current.name, digest: digestOf(current), by: same ? recorded.by : 'adopted', merge_queue_written: same ? recorded.merge_queue_written ?? null : null };
  }
  ctx.out(current
    ? [`rulesets: ${where}: the ruleset ${current.name} (id ${current.id}) differs in these fields (- current, + written; the others stay as they are):`, ...formDiff(current, desired), ''].join('\n')
    : [`rulesets: ${where}: no repository ruleset names ${desired.conditions.ref_name.include.join(', ')}; created:`, JSON.stringify(desired, null, 2), ''].join('\n'));
  // installer-1b: a PUT without a question only when the journal's digest is the current form's (riftseal wrote it and nobody
  // changed it since) and that form differs from the required one; every other change is asked
  const ours = current && recorded?.id === current.id && recorded?.by === 'riftseal' && recorded?.digest === digestOf(current);
  if (ours) ctx.out(`rulesets: ${where}: riftseal wrote ${current.name} (id ${current.id}) and it is unchanged since (the journal's digest); it is replaced with the required form without a question\n`);
  if (current && !ours) {
    const removed = bypassRemoved(current, desired);
    const yes = (await ctx.ask(`Type "yes" to replace the ruleset ${current.name} of ${where} with the form above${removed ? `; this replaces the bypass actor${removed.count === 1 ? '' : 's'} ${removed.text} with none` : ''}: `)).trim();
    if (yes !== 'yes') throw new ProvisionError('E_NOT_CONFIRMED', `the ruleset of ${where} is not changed: the answer was not "yes"`);
  }
  const r = current ? await app.call('PUT', `${base}/${current.id}`, { body }) : await app.call('POST', base, { body });
  let by = 'riftseal';
  if (r.status === 403) {
    await manual(ctx, { where, body, page: `${GITHUB_WEB}/${where}/settings/rules${current ? `/${current.id}` : '/new'}`, status: r.status });
    by = 'operator';
  } else if (r.status !== (current ? 200 : 201)) throw fail(`${current ? 'PUT' : 'POST'} ${base}${current ? `/${current.id}` : ''} answered ${r.status || `no answer (${r.error ?? 'error'})`}${r.body?.message ? `: ${r.body.message}` : ''}`);
  // read back: the ruleset on GitHub is the one required
  // read back: the ruleset on GitHub has everything required (nothing is missing from it; the operator's save is measured the same way)
  const after = targetOf(await repoRulesets(app, repo), required(null), where);
  if (!after || formText(after) !== formText(required(after))) {
    throw fail(`${where}: the ruleset read back is not the one required${after ? `:\n${formDiff(after, required(after)).join('\n')}` : ' (none names the ref)'}`);
  }
  ctx.out(`rulesets: ${where}: ${after.name} (id ${after.id}) ${by === 'riftseal' ? (current ? 'updated' : 'created') : 'saved by the operator'} and measured\n`);
  // installer-1b: the merge queue parameters riftseal wrote (its own defaults, MERGE_QUEUE), as the journal keeps them
  const mq = by === 'riftseal' ? desired.rules.find((x) => x.type === 'merge_queue')?.parameters ?? null : null;
  return { id: after.id, name: after.name, digest: digestOf(after), by, merge_queue_written: mq ? { ...mq } : null };
}

/** installer-1b: the bypass actors of the current ruleset the required form drops (it has none), named for the question. */
function bypassRemoved(current, desired) {
  const gone = (current.bypass_actors ?? []).filter(() => (desired.bypass_actors ?? []).length === 0);
  return gone.length ? { count: gone.length, text: gone.map((a) => `${a.actor_type} ${a.actor_id ?? '—'} (${a.bypass_mode ?? 'always'})`).join(', ') } : null;
}

export async function rulesetsStep(ctx) {
  const { journal } = ctx;
  if (!journal.done('apps')) throw new ProvisionError('E_STEP_ORDER', 'rulesets needs apps done first (the check App\'s ID binds the required check)');
  const config = provisionConfig(journal);
  const clients = appClients(config, { baseDir: ctx.baseDir, now: ctx.now, transport: ctx.transport });
  const before = journal.rulesets() ?? {};
  const work = await oneRuleset(ctx, { app: clients.inventory, repo: config.scope, required: (cur) => workRuleset(config.scope, config.apps.check.appId, cur), recorded: before.work });
  const chain = await oneRuleset(ctx, { app: clients.inventory, repo: config.scope.chain, required: () => chainRuleset(), recorded: before.chain });
  const result = { work, chain, at: ctx.now() };
  journal.recordRulesets(result);
  return result;
}
