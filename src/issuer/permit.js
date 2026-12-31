// The Permit round (MIP-PROTO-1–8, MIP-PROTO-13, MIP-PROTO-32–36, MIP-PROTO-45, MIP-UI-1, MIP-UI-3): a single request-response
// whose response is a Permit signed with the issuer key (COSE_Sign1) or a MIP-PROTO-8 structured rejection.
import { randomBytes } from 'node:crypto';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { signWith } from '../cose.js';
import { Rejection, BadRequest } from './rejection.js';
import { checkBody, PERMIT_REQUEST } from './wire.js';
import { ACCEPTED_MIP_VERSIONS, MIP_VERSION, ISSUER_NAME, TYP, LEEWAY, BREAK_GLASS_MAX_SECONDS } from './constants.js';
import { isExpired } from './mandate.js';
import { evaluate } from './policy-loader.js';
import { verifyAssertionRecord, AssertionError } from './webauthn.js';
import { checkBreakGlass } from './break-glass.js';
import { bindingBlocker } from './bindings.js';
import { targetScopeIssue } from './activation.js';
import { repoUrlHash } from '../git-hook/scope.js';
import { checkDisplay } from './display.js';
import { soloDescriptorFor } from './solo.js';
import { WHOLE_TREE, pathScopeIssue, pathScopeRefusal } from './path-scope.js';

const hex = (b) => Buffer.from(b).toString('hex');
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
/** MIP-UI-3: for a browser agent these never get an automatic Permit. */
export const NO_AUTO_KINDS = Object.freeze(['payment', 'state_creating_form', 'upload', 'login']);
/** The uniform shape of a policy rejection: a canary rejection cannot be told apart from it (MIP-PROTO-13). */
const policyRejection = () => new Rejection('E_POLICY_DENIED', { fieldPath: 'package', hint: 'the policy does not allow issuance', nextAction: 'none' });

/** The shape of the package inner fields (a missing or wrongly typed field is HTTP 400, not an exception). */
function checkPackageShape(pkg) {
  const b32 = (v) => v instanceof Uint8Array && v.length === 32;
  const ok = b32(pkg.get('policy_digest')) && b32(pkg.get('mandate_digest')) && Number.isSafeInteger(pkg.get('expires_at'))
    && typeof pkg.get('workload_id') === 'string' && Array.isArray(pkg.get('bindings')) && pkg.get('bindings').length > 0
    && pkg.get('bindings').every((x) => x instanceof Map && typeof x.get('atomicity_domain') === 'string' && typeof x.get('effect_class') === 'string');
  if (!ok) throw new BadRequest('Permit request: the package does not have the 2.1 EffectPackage shape');
  // P5a (MIP-OBJ-13, MIP-WIRE-10, MIP-CONF-405): the request binding carries wire_digest at send time; it is not bound in the Permit subject
  if (pkg.get('bindings').some((x) => x.has('wire_digest') && x.get('wire_digest') !== null)) throw new BadRequest('Permit request: the binding wire_digest must be null at sealing (MIP-WIRE-10)');
  // P5b (MIP-OBJ-12, MIP-CONF-129): reversibility is a closed enum
  if (pkg.get('bindings').some((x) => !REVERSIBILITY.includes(x.get('reversibility')))) throw new BadRequest('Permit request: reversibility ∈ {exact, compensating, none} (MIP-OBJ-12)');
}

function checkScope(iss, req, ctx) {
  const pkg = req.get('package');
  const allowed = iss.mandate.payload.get('scope').get('workloads') ?? []; // the mandate scope.workloads list (MIP-PROTO-7, MIP-DEF-21)
  if (!ctx.workloadId || !allowed.includes(ctx.workloadId) || pkg.get('workload_id') !== ctx.workloadId) {
    throw new Rejection('E_MANDATE_SCOPE', { fieldPath: 'workload_id', hint: 'the client certificate SPIFFE ID is outside the mandate scope (MIP-PROTO-7)' });
  }
}

/**
 * MIP 1.2ap U-115 (MIP-PROTO-46, extending MIP-PROTO-7): `target_scope` checked against the mandate scope. For a git target
 * `ref` = `refs/heads/<scope.branch>`, the repo on the hosted path `repository_full_name` = `scope.repo`, on the self-hosted path
 * `repo_url_hash` is that of the canonical form of `scope.repo` (MIP-OBJ-40); for an MCP/HTTP target `host` ∈ `scope.hosts`
 * (lowercase, exact match). Other targets (DB, CI) are outside this rule. On mismatch E_MANDATE_SCOPE (`field_path: target_scope`),
 * without a Permit or lease. hook-gate-1 (MIP 1.2bb): a hook target {workspace_hash, tool_name} (MIP-HOOK-1) is bound by the mandate's
 * scope.workloads alone (checkScope: the hook service's workload); no other mandate field binds it. A map that is none of the shapes of
 * MIP-OBJ-40 (git, deploy, hook, tool, MCP/HTTP with a host, DB with dsn_hash, CI with ci_oidc_digest) is refused by name, not let through.
 */
function checkTargetScope(iss, req) {
  const ts = req.get('target_scope');
  const scope = iss.mandate.payload.get('scope');
  const deny = (hint) => { throw new Rejection('E_MANDATE_SCOPE', { fieldPath: 'target_scope', hint: `${hint} (MIP-PROTO-46)` }); };
  if (!(ts instanceof Map)) return;
  // deploy-gate-1 (MIP 1.2az, U-223): a deploy target {repository_id, installation_id, environment}: the repo is the mandate's
  // scope.repo, and the run the deployment waits in came from refs/heads/<scope.branch> (the ref of the gate's pending deployment the
  // binding names, read by the issuer's material source); another branch or a tag gets no Permit. The environment itself is not a
  // mandate field (the 2.1 table is closed): it is bound by the target_scope and the approved package
  if (isDeployTarget(ts)) {
    if (ts.get('repository_full_name') !== scope.get('repo')) deny('the repo is outside the mandate scope.repo');
    let ref = null;
    try { ref = iss.config.xlt?.deployRef?.(digest('package-hash', encode(req.get('package'))), req.get('binding_index')) ?? null; } catch { ref = null; }
    if (ref !== `refs/heads/${scope.get('branch')}`) deny(`the deployment's ref ${ref ?? '(no pending deployment is the binding)'} is outside the mandate scope.branch`);
    return;
  }
  // hook-gate-1 (MIP-PROTO-46 hook branch, MIP-HOOK-1): the workload check of checkScope is the hook target's whole mandate binding
  if (isHookTarget(ts)) return;
  // tool-gate-1 (MIP 1.2be, MIP-PROTO-46 tool branch, MIP-TOOL-1): the same for a tool target {server_identity_hash, tool_name}
  if (isToolTarget(ts)) return;
  const git = ts.has('repository_id') || ts.has('repo_url_hash');
  if (git) {
    if (ts.get('ref') !== `refs/heads/${scope.get('branch')}`) deny('the ref is outside the mandate scope.branch');
    if (ts.has('repository_id') && ts.get('repository_full_name') !== scope.get('repo')) deny('the repo is outside the mandate scope.repo');
    if (ts.has('repo_url_hash')) {
      let want = null;
      try { want = repoUrlHash(scope.get('repo')); } catch { want = null; }
      if (!want || Buffer.compare(Buffer.from(want), Buffer.from(ts.get('repo_url_hash'))) !== 0) deny('the repo_url_hash is not that of the canonical form of the mandate scope.repo');
    }
    return;
  }
  if (ts.has('host')) {
    const host = String(ts.get('host'));
    if (!(scope.get('hosts') ?? []).map((h) => String(h).toLowerCase()).includes(host.toLowerCase())) deny('the host is outside the mandate scope.hosts');
    return;
  }
  // hook-gate-1 (hook-measure): the DB and the CI target by name stay outside this rule; any other map is no target of MIP-OBJ-40.
  // fix-060 (review-060 Note 9, MIP 1.2bc U-228): another key beside dsn_hash or ci_oidc_digest is not refused here (the 2.1 table's
  // target_scope is an open map, the activation reads only `tables`); it is part of the target_scope_hash, so a consumption point
  // whose own target has no such key does not take the Permit (MIP-PROTO-11)
  if (ts.has('dsn_hash') || ts.has('ci_oidc_digest')) return;
  const keys = [...ts.keys()].map((k) => String(k)).sort().join(', ') || 'none';
  deny(`the target_scope (keys: ${keys}) is none of the MIP-OBJ-40 shapes: git, deploy, hook, tool, MCP/HTTP (host), DB (dsn_hash), CI (ci_oidc_digest)`);
}

/**
 * path-scope-1 (MIP 1.2at U-202, MIP-PROTO-48): on a git target every path the requested tree changes against its parent falls under
 * an element of the mandate's scope.visible_paths, else E_MANDATE_SCOPE (`field_path: package.bindings[<i>]`), without a Permit or
 * lease. The changed paths come from the issuer's own read of both trees (`iss.config.xlt.pathChanges`, the hosted runtime); where
 * the issuer reads no tree, only the whole-tree scope `/` is issued (fail closed). The receipt does not carry this check.
 */
function checkPathScope(iss, req) {
  const ts = req.get('target_scope');
  // hook-gate-1: a hook target has no tree the issuer reads (MIP-HOOK-1); the path scope is not its check
  if (!(ts instanceof Map) || isDeployTarget(ts) || isHookTarget(ts) || isToolTarget(ts) || !(ts.has('repository_id') || ts.has('repo_url_hash'))) return null;
  const list = iss.mandate.payload.get('scope').get('visible_paths');
  const idx = req.get('binding_index');
  const deny = (hint) => { throw new Rejection('E_MANDATE_SCOPE', { fieldPath: `package.bindings[${idx}]`, hint }); };
  const problem = pathScopeIssue(list);
  if (problem) deny(pathScopeRefusal(list, []));
  // the one-shot read is taken even for the whole tree, so it does not stay behind
  const read = iss.config.xlt?.pathChanges?.(digest('package-hash', encode(req.get('package'))), idx) ?? null;
  // path-scope-1b: with the whole tree the issuance goes on without the read; its failure is named in the refusal that follows
  if (list.length === 1 && list[0] === WHOLE_TREE) return read?.error ?? null;
  if (!read || read.error) deny(`the changed paths of the requested tree are not known to the issuer${read?.error ? ` (${read.error})` : ' (it reads no tree for this target)'}; without them only the whole-tree scope \`/\` is issued (MIP-PROTO-48)`);
  const refusal = pathScopeRefusal(list, read.list);
  if (refusal) deny(refusal);
  return null;
}

function checkPackage(iss, req) {
  const pkg = req.get('package');
  const d = digest('package-hash', encode(pkg));
  if (!same(pkg.get('policy_digest'), iss.policy.digest) || !same(pkg.get('mandate_digest'), iss.mandate.digest)) {
    throw new Rejection('E_DIGEST_MISMATCH', { fieldPath: 'package', hint: 'the package mandate or policy digest is not the current one; reseal required (MIP-PROTO-45)', nextAction: 'reseal' });
  }
  const idx = req.get('binding_index');
  if (!Array.isArray(pkg.get('bindings')) || idx >= pkg.get('bindings').length) {
    throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'binding_index', hint: 'binding index does not exist in the package (MIP-PROTO-13)' });
  }
  if (!iss.executorByKid(req.get('cnf').get(3))) {
    throw new Rejection('E_AUDIENCE_MISMATCH', { fieldPath: 'cnf', hint: 'the cnf is not a registered executor key' });
  }
  if (req.get('aud') !== iss.config.aud) throw new Rejection('E_AUDIENCE_MISMATCH', { fieldPath: 'aud', hint: 'unknown aud' });
  return d;
}

function checkBudget(iss, req) {
  const task = req.get('task_id');
  const n = (iss.attempts.get(task) ?? 0) + 1;
  // audit-6 (M3, U-216): the count into the issuer's signed book first (the hosted runtime keeps one), so a restart, within the
  // window or beyond it, reads it back and gives no new try; the memory after it
  iss.config.permitBook?.recordAttempt(task, n);
  iss.attempts.set(task, n);
  if (n > iss.policy.payload.get('retry_limit')) {
    throw new Rejection('E_BUDGET', { fieldPath: 'task_id', hint: 'the task retry limit is exhausted (MIP-PROTO-32)', nextAction: 'human' });
  }
}

function checkPolicyDecision(iss, req, d, ctx) {
  if (iss.canary.has(d)) {
    iss.alert('canary_permit_request', { package_digest: hex(d) });
    throw policyRejection();
  }
  const binding = req.get('package').get('bindings')[req.get('binding_index')];
  // MIP-OBJ-11: no Permit for an UNKNOWN binding, regardless of the Cedar rule (before the decision)
  if (binding.get('effect_class') === 'UNKNOWN') {
    throw new Rejection('E_POLICY_DENIED', { fieldPath: `package.bindings[${req.get('binding_index')}].effect_class`, hint: 'no Permit for an UNKNOWN binding (MIP-OBJ-11)', nextAction: 'human' });
  }
  const decision = evaluate(iss.policy.cedarText, {
    principal: { type: 'Workload', id: ctx.workloadId }, action: { type: 'Action', id: binding.get('effect_class') },
    resource: { type: 'Target', id: binding.get('atomicity_domain') }, context: {},
  });
  if (decision !== 'allow') throw policyRejection();
}

export const REVERSIBILITY = Object.freeze(['exact', 'compensating', 'none']);

/**
 * P5b (MIP-UI-2): the count and time budget of an interactive pattern per task. The `count_limit` (Permits per pattern and task)
 * and `task_seconds` (from the task's first interactive Permit) fields of a policy `interactive_patterns` element (U-37); when
 * exceeded there is no Permit (E_BUDGET). issuer-sweep-1 (2): MIP-UI-2 makes every interactive request a separate Permit and
 * puts the count budget on that unit, so the check runs before the decision and the use is recorded only once the Permit is
 * issued (recordInteractiveUse): a request the policy refuses, or one still waiting for its approvals, does not use the budget.
 */
function interactivePattern(iss, req) {
  const it = req.get('interactive');
  if (!it) return null;
  const p = iss.policy.payload.get('interactive_patterns').find((x) => x instanceof Map && x.get('name') === it.get('pattern'));
  return p ? { p, key: `${req.get('task_id')}\u0000${it.get('pattern')}` } : null;
}

function checkInteractiveBudget(iss, req) {
  const found = interactivePattern(iss, req);
  if (!found) return;
  const { p, key } = found;
  const task = iss.interactiveUsage?.get(req.get('task_id')) ?? { first: iss.now() };
  const n = iss.interactiveUsage?.get(key) ?? 0;
  if (p.has('count_limit') && n >= p.get('count_limit')) throw new Rejection('E_BUDGET', { fieldPath: 'interactive', hint: 'the pattern count budget is exhausted (MIP-UI-2)', nextAction: 'human' });
  if (p.has('task_seconds') && iss.now() > task.first + p.get('task_seconds')) throw new Rejection('E_BUDGET', { fieldPath: 'interactive', hint: 'the task time budget has expired (MIP-UI-2)', nextAction: 'human' });
}

/** mip-window-1b (review item 2): the task and pattern of an interactive request the budget counts (the issued-Permit book keeps them), or null. */
function interactiveOf(iss, req) {
  const found = interactivePattern(iss, req);
  return found ? { task_id: req.get('task_id'), pattern: req.get('interactive').get('pattern') } : null;
}

/**
 * mip-window-1b (review item 2, U-207): the count budget rebuilt from the kept interactive Permits after a restart (the hosted runtime's
 * issued-Permit book): per task and pattern their number, per task the first one's issuance time. @param uses [{ taskId, pattern, issuedAt }]
 */
export function restoreInteractiveUse(iss, uses) {
  if (!uses.length) return;
  const next = new Map(iss.interactiveUsage ?? []);
  for (const u of uses) {
    const task = next.get(u.taskId);
    next.set(u.taskId, { first: Math.min(task?.first ?? u.issuedAt, u.issuedAt) });
    const key = `${u.taskId}\u0000${u.pattern}`;
    next.set(key, (next.get(key) ?? 0) + 1);
  }
  iss.interactiveUsage = next;
}

/** The issued interactive Permit counted: the pattern's count, and the task's first Permit time when it is the first. */
function recordInteractiveUse(iss, req) {
  const found = interactivePattern(iss, req);
  if (!found) return;
  const next = new Map(iss.interactiveUsage ?? []);
  next.set(req.get('task_id'), next.get(req.get('task_id')) ?? { first: iss.now() });
  next.set(found.key, (next.get(found.key) ?? 0) + 1);
  // audit-6 (M3, U-216): the use into the issuer's signed book first (it outlives the Permit's window), the memory after it
  iss.config.permitBook?.recordInteractive(next);
  iss.interactiveUsage = next;
}

/**
 * deploy-gate-1 (MIP-OBJ-40 deploy target): a target_scope that names an environment. fix-050: the three keys of the deploy target
 * (repository_id, installation_id, environment) and no git `ref`; a target_scope with an environment and a ref is no deploy target.
 */
/** hook-gate-1 (MIP 1.2bb, MIP-HOOK-1): a hook target has exactly the keys workspace_hash (bstr 32) and tool_name (tstr), nothing else. */
export const HOOK_TARGET_KEYS = Object.freeze(['tool_name', 'workspace_hash']);
export const isHookTarget = (ts) => ts instanceof Map && ts.size === HOOK_TARGET_KEYS.length && HOOK_TARGET_KEYS.every((k) => ts.has(k))
  && typeof ts.get('tool_name') === 'string' && ts.get('workspace_hash') instanceof Uint8Array && ts.get('workspace_hash').length === 32;

/** tool-gate-1 (MIP 1.2be, MIP-TOOL-1): a tool target has exactly the keys server_identity_hash (bstr 32) and tool_name (tstr). */
export const TOOL_TARGET_KEYS = Object.freeze(['server_identity_hash', 'tool_name']);
export const isToolTarget = (ts) => ts instanceof Map && ts.size === TOOL_TARGET_KEYS.length && TOOL_TARGET_KEYS.every((k) => ts.has(k))
  && typeof ts.get('tool_name') === 'string' && ts.get('server_identity_hash') instanceof Uint8Array && ts.get('server_identity_hash').length === 32;

export const isDeployTarget = (ts) => ts instanceof Map && ['repository_id', 'installation_id', 'environment'].every((k) => ts.has(k)) && !ts.has('ref');

/** MIP-UI-1 / MIP-UI-3: an automatic Permit only for an idempotent, exact, F2 pattern named in the mandate. */
export function autoAllowed(iss, interactive) {
  if (!interactive) return false;
  const name = interactive.get('pattern');
  if (NO_AUTO_KINDS.includes(interactive.get('kind'))) return false;
  if (!iss.mandate.payload.get('scope').get('auto_permit_allowlist').includes(name)) return false;
  const p = iss.policy.payload.get('interactive_patterns').find((x) => x instanceof Map && x.get('name') === name);
  return Boolean(p && p.get('idempotent') === true && p.get('reversibility') === 'exact' && p.get('translator') === 'F2');
}

function verifyApprovals(iss, req, d) {
  const m = iss.mandate.payload.get('m_of_n').get('m');
  const ok = new Set();
  for (const rec of req.get('approvals')) {
    let cred;
    try {
      cred = verifyAssertionRecord(rec, { mandate: iss.mandate.payload, role: 'approver', nonces: iss.nonces, purpose: 'approval', rpIdHash: iss.rpIdHash, forbidBackupEligible: iss.config.profile === 'solo', origin: iss.config.approvalOrigin ?? null, signCounts: iss.signCounts });
    } catch (e) {
      if (e instanceof AssertionError) throw new Rejection('E_HUMAN_PENDING', { fieldPath: 'approvals', hint: `invalid approval (${e.code})`, retryable: true, nextAction: 'human' });
      throw e;
    }
    const [decision, pd, dd] = rec.get('content');
    if (!same(pd, d) || !same(dd, req.get('display_digest'))) throw new Rejection('E_DIGEST_MISMATCH', { fieldPath: 'approvals', hint: 'the approval is for another package or display' });
    if (decision === 'veto') return { veto: true, approvals: [] };
    if (decision === 'approve') ok.add(hex(cred.get('credential_id')));
  }
  return { veto: false, satisfied: ok.size >= m, approvals: req.get('approvals') };
}

/** The decision (APPROVAL_DECIDED) and the veto window (MIP-PROTO-5), the lease (MIP-PROTO-33) and the deadline (MIP-PROTO-4). */
function decide(iss, req, d, st) {
  const now = iss.now();
  if (st.state === 'EXPIRED' || now > st.deadline - LEEWAY) {
    st.state = 'EXPIRED';
    iss.leases.release(st.domain, hex(d), { terminal: true });
    throw new Rejection('E_EXPIRED', { fieldPath: 'package', hint: 'WAITING reached the package deadline minus the 30 s leeway; the package is EXPIRED (MIP-PROTO-4)' });
  }
  if (st.state === 'VETOED') throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'approvals', hint: 'veto: no Permit is created (MIP-PROTO-5)' });
  if (st.decisionAt === null) {
    // P5b (MIP-UI-1, MIP-XLT-2): an automatic Permit only with F2, for a pattern renderable without unrendered elements
    // deploy-gate-1 (MIP 1.2az, MIP-GIT-33): a deploy target takes no automatic Permit (the deployment protection rule's callback is
    // neither idempotent nor reversible); its decision is human, also under an interactive pattern the mandate allows
    const deployTarget = isDeployTarget(req.get('target_scope'));
    // hook-gate-1 (MIP 1.2bb, MIP-HOOK-3): a hook target takes no automatic Permit either (the tool call is neither idempotent nor
    // reversible, MIP-UI-1, the pattern of MIP-GIT-33)
    const hookTarget = isHookTarget(req.get('target_scope'));
    // tool-gate-1 (MIP 1.2be, MIP-TOOL-1): nor does a tool target
    const toolTarget = isToolTarget(req.get('target_scope'));
    const auto = !deployTarget && !hookTarget && !toolTarget && autoAllowed(iss, req.get('interactive')) && (st.render?.autoEligible ?? true);
    const r = auto ? { veto: false, satisfied: true, approvals: [] } : verifyApprovals(iss, req, d);
    if (r.veto) { st.state = 'VETOED'; throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'approvals', hint: 'veto: no Permit is created (MIP-PROTO-5)' }); }
    if (!r.satisfied) throw new Rejection('E_HUMAN_PENDING', { fieldPath: 'approvals', hint: auto ? '' : deployTarget ? 'human approval required: a deploy target takes no automatic Permit (MIP-GIT-33)' : hookTarget ? 'human approval required: a hook target takes no automatic Permit (MIP-HOOK-3)' : toolTarget ? 'human approval required: a tool target takes no automatic Permit (MIP-TOOL-1)' : 'human approval required (MIP-UI-1)', retryable: true, nextAction: 'human' });
    Object.assign(st, { decisionAt: now, state: 'WAITING', approvals: r.approvals, auto });
    iss.leases.enqueue(st.domain, hex(d), { decisionAt: now, vetoUntil: now + iss.config.vetoWindow, waitUntil: now + iss.config.vetoWindow + iss.config.leaseQueueMax });
  }
  // audit-6 follow-up 2 (MIP-PROTO-1, MIP-PROTO-33): a lease that waited in the queue past lease_queue_max after the veto window
  // left the queue; the package is not served (the deadline invariant it was sealed under no longer holds): reseal
  if (iss.leases.overWaited(st.domain, hex(d))) {
    throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'package', hint: `the lease waited in the queue longer than lease_queue_max (${iss.config.leaseQueueMax} s) after the veto window (MIP-PROTO-1, MIP-PROTO-33)`, nextAction: 'reseal' });
  }
  // new Permit for the same package (MIP-PROTO-13): the lease is queued again if the previous activation released it (its wait
  // counts from now, or from the end of the veto window if that is later)
  if (iss.leases.position(st.domain, hex(d)) < 0) {
    const vetoUntil = st.decisionAt + iss.config.vetoWindow;
    iss.leases.enqueue(st.domain, hex(d), { decisionAt: st.decisionAt, vetoUntil, waitUntil: Math.max(now, vetoUntil) + iss.config.leaseQueueMax });
  }
  if (now < st.decisionAt + iss.config.vetoWindow) {
    throw new Rejection('E_HUMAN_PENDING', { fieldPath: 'package', hint: 'within the veto window (MIP-PROTO-5)', retryable: true, nextAction: 'retry_after', extra: { retry_after: st.decisionAt + iss.config.vetoWindow - now } });
  }
  if (!iss.leases.isHead(st.domain, hex(d))) {
    throw new Rejection('E_HUMAN_PENDING', { fieldPath: 'package', hint: 'a package is ahead in the lease queue (FIFO, MIP-PROTO-33)', retryable: true, nextAction: 'retry_after' });
  }
}

function packageState(iss, req, d) {
  const key = hex(d);
  if (!iss.packages.has(key)) {
    const pkg = req.get('package');
    const c = iss.config;
    if (!(c.vetoWindow + c.leaseQueueMax + c.margin < pkg.get('expires_at') - iss.now())) {
      throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'package.expires_at', hint: 'the package deadline violates the veto_window + lease_queue_max + margin < package_deadline − decision_at invariant (MIP-PROTO-1)', nextAction: 'reseal' });
    }
    iss.packages.set(key, { state: 'SEALED', decisionAt: null, deadline: pkg.get('expires_at'), domain: pkg.get('bindings')[0].get('atomicity_domain'), bindings: pkg.get('bindings').length });
  }
  return iss.packages.get(key);
}

/** The Permit of a decision: the package's (decide) or, for a break-glass request, that request's own (audit-1 H5). @returns { bytes, notAfter } */
function buildPermit(iss, req, d, decision) {
  const now = iss.now();
  // MIP-PROTO-35: a break-glass Permit is valid at most for the approved duration (and 15 minutes), regardless of profile
  // fix-081 (U-240): the deployment gate and the merge queue share the hosted issuer and have windows of their own
  const own = (isDeployTarget(req.get('target_scope')) ? iss.config.deployPermitTtl : null) ?? iss.config.permitTtl;
  const ttl = decision.breakGlassDuration ? Math.min(own, decision.breakGlassDuration, BREAK_GLASS_MAX_SECONDS) : own;
  const jti = iss.config.newJti ? iss.config.newJti() : new Uint8Array(randomBytes(16)); // the deterministic vector generator may inject it
  const payload = new Map([
    [1, ISSUER_NAME], [3, req.get('aud')], [7, jti], [6, now], [5, now], [4, now + ttl], [8, req.get('cnf')],
    ['package_digest', d], ['policy_digest', iss.policy.digest], ['mandate_digest', iss.mandate.digest],
    ['policy_epoch', iss.policyEpoch], ['mandate_epoch', iss.mandateEpoch], ['secret_ref', req.get('secret_ref')],
    ['broker_transform', req.get('broker_transform')], ['attestation_profile', iss.config.attestationProfile],
    ['approvals', decision.approvals], ['approvals_satisfied', !decision.auto && decision.approvals.length > 0],
    // semakor-a-3b (1.2av, MIP-VER-33): how the Permit was decided; an automatic one names the pattern autoAllowed read
    ['decision', decision.auto ? 'auto' : 'human'], ...(decision.auto ? [['auto_pattern', req.get('interactive').get('pattern')]] : []),
    ['binding_index', req.get('binding_index')],
    ['target_scope', req.get('target_scope')], ['inventory_state', iss.config.inventory(req.get('target_scope'))],
    ['enforcement', iss.config.enforcement], ['mip_version', MIP_VERSION],
  ]);
  const bytes = signWith({ alg: iss.signer.alg, kid: iss.signer.kid, typ: TYP.permit, payload: encode(payload) }, iss.signer.signRaw);
  iss.recordPermit({ jti, payload, bytes, packageDigest: d, bindingIndex: req.get('binding_index'), auto: decision.auto, solo: iss.config.profile === 'solo' ? soloDescriptorFor(decision, iss.mandate?.payload ?? null) : null, interactive: interactiveOf(iss, req) });
  return { bytes, notAfter: payload.get(4) };
}

/** Handles the Permit request. @param ctx { workloadId } from the client certificate SPIFFE URI SAN. */
export function requestPermit(iss, body, ctx) {
  const req = checkBody(body, PERMIT_REQUEST, 'Permit request');
  if (!ACCEPTED_MIP_VERSIONS.includes(req.get('mip_version'))) {
    throw new Rejection('E_UNSUPPORTED_VERSION', { fieldPath: 'mip_version', hint: 'only the current or a newer MIP version (MIP-PROTO-34)', nextAction: 'reseal' });
  }
  checkPackageShape(req.get('package'));
  if (!(req.get('cnf').get(3) instanceof Uint8Array)) throw new BadRequest('Permit request: cnf must be {3: kid}');
  const tsIssue = targetScopeIssue(req.get('target_scope')); // P9 (MIP-OBJ-40): unsorted tables is a schema error
  if (tsIssue) throw new BadRequest(`Permit request: ${tsIssue}`);
  checkScope(iss, req, ctx);
  checkTargetScope(iss, req);
  // path-scope-1b: a tree read that failed under the whole-tree scope is named in whichever refusal decides without it
  const readError = checkPathScope(iss, req);
  try { return issueAfterScope(iss, req, ctx); } catch (e) {
    if (readError && e instanceof Rejection && !e.hint.includes(readError)) {
      throw new Rejection(e.code, { fieldPath: e.fieldPath, hint: `${e.hint}; the issuer's tree read for the path scope failed: ${readError}`, retryable: e.retryable, nextAction: e.nextAction, extra: e.extra });
    }
    throw e;
  }
}

/** The issuance after the scope checks (path-scope-1b: split out so a failed tree read is named in its refusals). */
function issueAfterScope(iss, req, ctx) {
  if (isExpired(iss.mandate.payload, iss.now())) throw new Rejection('E_EXPIRED', { fieldPath: 'mandate', hint: 'no Permit can be issued under an expired mandate (MIP-DEF-21)' });
  const d = checkPackage(iss, req);
  const display = checkDisplay(iss, req, d); // P5b (MIP-XLT-10)
  const target = iss.config.targetBlocker(req.get('target_scope'));
  if (target) throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'target_scope', hint: target, nextAction: 'human' });
  checkBudget(iss, req);
  checkInteractiveBudget(iss, req);
  checkPolicyDecision(iss, req, d, ctx);
  const blocker = bindingBlocker(iss, d, req.get('binding_index'));
  if (blocker) throw new Rejection('E_BINDING_HELD', { fieldPath: 'binding_index', hint: blocker });
  const st = packageState(iss, req, d);
  if (display) st.render = display;
  // audit-1 (H5, MIP-PROTO-35): the break-glass decision is this request's alone (its binding, at most 15 minutes, in the solo
  // profile within the time lock's window): it is not written onto the package, so a later request without break_glass for another
  // binding goes through the approvals (decide) and is refused without them
  let decision = st;
  if (req.get('break_glass')) {
    checkBreakGlass(iss, req, d, st);
    // the two owner assertions (MIP-PROTO-35); `breakGlassAssertions` is the source of the solo descriptor (MIP-SOLO-8, 1.2aq-c)
    const assertions = req.get('break_glass').get('assertions');
    decision = { approvals: assertions, breakGlassAssertions: assertions, auto: false, breakGlassDuration: req.get('break_glass').get('duration') };
  } else {
    decide(iss, req, d, st);
  }
  const { bytes, notAfter } = buildPermit(iss, req, d, decision);
  // audit-6 (M2, U-216): the lease this Permit holds ends with its window (not_after + leeway, as the activation's, U-205): a Permit
  // never activated no longer holds the domain's queue after it (the activation releases it before, as before)
  if (decision === st) iss.leases.hold(st.domain, hex(d), notAfter + LEEWAY);
  st.state = 'ISSUED';
  recordInteractiveUse(iss, req);
  return bytes;
}
