// deploy-gate-2 (MIP 1.2az, MIP-GIT-32…MIP-GIT-37): the self-test's deployment-gate step, the path of MIP-CONF-947 against the live
// GitHub of the deployment. It runs only where the work repository has an environment whose custom deployment protection rule is
// the check App's, enabled (read through the check App: GET …/environments and GET …/environments/{name}/deployment_protection_rules,
// Actions read); without one it is a SKIP said by name, not a FAIL. The dispatch (POST …/actions/workflows/{file}/dispatches) needs
// Actions write, which no App of the deployment requires: the executor PR App carries it only where the operator granted it for
// this step; without it the step is a SKIP said by name too. Then:
//   1. the workflow dispatched on the protected ref (the self-test's PR App token); its job waits on the environment
//   2. the gate's pending deployment of that commit, by `riftseal-agent deploy --agent-dir <dir>` (a child process, the list)
//   3. `riftseal-agent deploy --agent-dir <dir> --run <run_id> --environment <env>` (a child process): the approvals through the
//      approver service (the self-test plays the browser), the Permit, the Permit handed to the gate, the callback approved
//   4. the run no longer waiting (GET …/actions/runs/{run_id}, the check App), the receipt bundle receipts/<jti>/bundle.cbor on the
//      receipt ref verified with the deployment's own pin (proves decision, enforcement observe) and deploy.json beside it
// The administrators' bypass of the environment's protection rules enabled is a FAIL (a deployment obligation, MIP-GIT-36). fix-050:
// when the list's answer carries no can_admins_bypass it is read with Get an environment (GET …/environments/{name}). fix-050-f1: the
// docs' schemas of both answers carry no such field (docs.github.com, 2026-12-27), so a bypass that neither answer names is a PASS
// whose line says it is not measured and that disabling it is the deployment's obligation; true is a FAIL, false a PASS. The dispatch
// is taken with 200 (the docs' status table, "Response including the workflow run ID and URLs") or 204. A PR App installation the
// self-test cannot read (or no PR App client) is the same SKIP as one without Actions: write.
import { spawn } from 'node:child_process';
import { decode } from '../cbor.js';
import { RECEIPT_REF, receiptPath, deployPath } from '../executor/github-hook/receipt-ref.js';
import { loadBundleFile } from '../verifier/bundle-file.js';
import { verifyBundle } from '../verifier/index.js';
import { boundedStop } from '../bounded-stop.js';

/** The workflow file the step dispatches (docs/operations.md, the deployment gate's step 7), unless --deploy-workflow names another. */
export const DEPLOY_WORKFLOW = 'riftseal-deploy.yml';
/** How long a stopped `riftseal-agent deploy` child may take to exit before SIGKILL (it holds no token). */
const DEPLOY_STOP_MS = 5000;

const LINES = {
  pending: (env, sha) => new RegExp(`^deploy: run (\\d+) on ${env.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}: ${sha} \\(([^)]+)\\) `, 'm'),
  approval: /^approval request ([A-Za-z0-9_-]{16}): /m,
  permit: /^permit: jti ([0-9a-f]{32}), display_digest ([0-9a-f]{64}), /m,
  approved: /^deploy: run (\d+) on \S+ approved under Permit ([0-9a-f]{32}); receipt bundle (\S+)$/m,
};

/**
 * The environment of the gate: the first (by name) whose enabled custom deployment protection rule is the check App's.
 * @returns { name, bypass (true | false | null: in neither answer), bypassFrom (the GET that named it, or both GETs), rule } or { none: the reason }
 */
export async function gateEnvironment(d, SelftestError) {
  const { owner, repo } = d.config.scope;
  const base = `/repos/${owner}/${repo}`;
  const list = await d.clients.check.call('GET', `${base}/environments`);
  if (list.status !== 200) throw new SelftestError(`GET ${base}/environments through the check App: HTTP ${list.status}${list.body?.message ? ` (${list.body.message})` : ''}`);
  const envs = (Array.isArray(list.body?.environments) ? list.body.environments : []).filter((e) => typeof e?.name === 'string').sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  if (!envs.length) return { none: `the work repository ${owner}/${repo} has no environment` };
  const checkAppId = d.config.apps.check.appId;
  for (const e of envs) {
    const path = `${base}/environments/${encodeURIComponent(e.name)}/deployment_protection_rules`;
    const r = await d.clients.check.call('GET', path);
    if (r.status !== 200) throw new SelftestError(`GET ${path} through the check App: HTTP ${r.status}${r.body?.message ? ` (${r.body.message})` : ''}`);
    const rule = (r.body?.custom_deployment_protection_rules ?? []).find((x) => x?.enabled === true && x?.app?.id === checkAppId);
    if (!rule) continue;
    if (typeof e.can_admins_bypass === 'boolean') return { name: e.name, bypass: e.can_admins_bypass, rule, bypassFrom: `GET ${base}/environments` };
    // fix-050: Get an environment, when the list does not name the bypass
    const one = `${base}/environments/${encodeURIComponent(e.name)}`;
    const g = await d.clients.check.call('GET', one);
    if (g.status !== 200) throw new SelftestError(`GET ${one} through the check App: HTTP ${g.status}${g.body?.message ? ` (${g.body.message})` : ''}`);
    // fix-050-f1: in neither answer: not measured (null), the line says so
    if (typeof g.body?.can_admins_bypass !== 'boolean') return { name: e.name, bypass: null, rule, bypassFrom: `GET ${base}/environments, GET ${one}` };
    return { name: e.name, bypass: g.body.can_admins_bypass, rule, bypassFrom: `GET ${one}` };
  }
  return { none: `no environment of ${owner}/${repo} (${envs.map((e) => e.name).join(', ')}) has the check App (ID ${checkAppId}) as an enabled custom deployment protection rule` };
}

/** `riftseal-agent deploy …` as a child process with the agent directory only; the self-test approves the request it names. */
function agentDeploy(d, tools, args, { approver = null, deadline }) {
  const env = { PATH: process.env.PATH ?? '/usr/bin:/bin' };
  const child = spawn(process.execPath, [tools.agentBin, 'deploy', '--agent-dir', d.agentDir, ...args], { cwd: d.agentDir, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = ''; let stderr = ''; let approving = null; let approvalError = null; let timedOut = false;
  const limit = setTimeout(() => { timedOut = true; boundedStop(child, { graceMs: DEPLOY_STOP_MS }); }, Math.max(0, deadline - Date.now()));
  return new Promise((done, fail) => {
    child.stdout.on('data', (c) => {
      stdout += c;
      const m = LINES.approval.exec(stdout);
      if (m && approver && !approving) approving = tools.approveAsBrowser(d, approver, m[1]).catch((e) => { approvalError = e; child.kill('SIGTERM'); });
    });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('error', (e) => { clearTimeout(limit); fail(new tools.SelftestError(`riftseal-agent deploy did not start: ${e.message}`)); });
    child.on('close', async (code, signal) => {
      clearTimeout(limit);
      await approving;
      const last = stderr.trim().split('\n').at(-1) ?? '';
      if (timedOut) { fail(new tools.SelftestError(`riftseal-agent deploy did not end within the self-test's time limit: stopped${last ? `: ${last}` : ''}`)); return; }
      if (approvalError) { fail(new tools.SelftestError(`${approvalError.message}; riftseal-agent deploy stopped (${code === null ? signal : `exit ${code}`})`)); return; }
      if (code !== 0) { fail(new tools.SelftestError(`riftseal-agent deploy ${args.join(' ')} ${code === null ? `was stopped by ${signal}` : `exited ${code}`}: ${last}`)); return; }
      done(stdout);
    });
  });
}

/**
 * The step. @param tools { SelftestError, approverOf, approveAsBrowser, agentBin, workflow }
 * @returns { skip: text } or the PASS text
 */
export async function deployGateStep(d, o, until, ctx, tools) {
  const { SelftestError } = tools;
  const { owner, repo, ref } = d.config.scope;
  const base = `/repos/${owner}/${repo}`;
  const gate = await gateEnvironment(d, SelftestError);
  if (gate.none) return { skip: `${gate.none}: the deployment gate is not set up (docs/operations.md, "The deployment gate"), nothing to run` };
  if (gate.bypass === true) throw new SelftestError(`the environment ${gate.name} lets administrators bypass its protection rules (can_admins_bypass true, ${gate.bypassFrom}): the deployment gate requires the bypass disabled (MIP-GIT-36)`);
  // fix-050: no PR App client, or an installation the self-test cannot read, is the same SKIP (the dispatch is not tried)
  const instPath = d.clients.pr ? `/app/installations/${d.clients.pr.installationId}` : null;
  const inst = instPath ? await d.clients.pr.appCall('GET', instPath).catch((e) => ({ status: null, error: e.message })) : null;
  const tail = `so it cannot tell that the App carries Actions: write to dispatch ${tools.workflow} (the gate itself needs no such permission)`;
  if (!inst) return { skip: `the environment ${gate.name} has the check App's rule, but no executor PR App is configured, ${tail}` };
  if (inst.status !== 200) return { skip: `the environment ${gate.name} has the check App's rule, but the self-test cannot read the executor PR App's installation (GET ${instPath}: ${inst.status ? `HTTP ${inst.status}` : `no answer: ${inst.error}`}), ${tail}` };
  if (inst.body?.permissions?.actions !== 'write') {
    return { skip: `the environment ${gate.name} has the check App's rule, but the executor PR App carries no Actions: write, so the self-test cannot dispatch ${tools.workflow} (the gate itself needs no such permission)` };
  }
  // 1. the dispatch on the protected ref's head
  const head = await d.agentGh.call('GET', `${base}/git/ref/${ref.replace(/^refs\//, '')}`);
  if (head.status !== 200 || typeof head.body?.object?.sha !== 'string') throw new SelftestError(`the protected ref ${ref}: HTTP ${head.status}`);
  const sha = head.body.object.sha;
  const wf = `${base}/actions/workflows/${encodeURIComponent(tools.workflow)}/dispatches`;
  const dispatched = await d.agentGh.call('POST', wf, { body: { ref: ref.replace(/^refs\/heads\//, '') } });
  if (dispatched.status !== 200 && dispatched.status !== 204) throw new SelftestError(`POST ${wf}: HTTP ${dispatched.status}${dispatched.body?.message ? ` (${dispatched.body.message})` : ''} (the workflow file ${tools.workflow} with a workflow_dispatch trigger and a job on the environment ${gate.name})`);
  // 2. the gate's pending deployment of that commit (the deployment_protection_rule event reached the runtime)
  const found = await until(`the gate's pending deployment of ${sha} on ${gate.name} (the deployment_protection_rule event)`, async () => {
    const out = await agentDeploy(d, tools, [], { deadline: until.deadline });
    const m = LINES.pending(gate.name, sha).exec(out);
    return m ? { runId: m[1], ref: m[2] } : undefined;
  });
  ctx.deploy = { runId: found.runId, environment: gate.name };
  // 3. the Permit through the approver service, handed to the gate
  const approver = tools.approverOf(d);
  const out = await agentDeploy(d, tools, ['--run', found.runId, '--environment', gate.name], { approver, deadline: until.deadline });
  const done = LINES.approved.exec(out);
  const permit = LINES.permit.exec(out);
  if (!done || !permit) throw new SelftestError(`riftseal-agent deploy printed no ${done ? 'permit' : 'approved'} line`);
  const jti = done[2];
  ctx.deploy = { ...ctx.deploy, jti };
  // 4. the run goes on, the receipt bundle and deploy.json on the receipt ref
  const run = await until(`the run ${found.runId} past its wait on ${gate.name}`, async () => {
    const r = await d.clients.check.call('GET', `${base}/actions/runs/${found.runId}`);
    if (r.status !== 200) throw new SelftestError(`GET ${base}/actions/runs/${found.runId} through the check App: HTTP ${r.status}`);
    return r.body.status === 'waiting' ? undefined : r.body;
  });
  const { owner: co, repo: cr } = d.config.scope.chain;
  const onRef = async (path) => {
    const r = await d.clients.check.call('GET', `/repos/${co}/${cr}/contents/${path}`, { query: { ref: RECEIPT_REF.replace(/^refs\/heads\//, '') } });
    if (r.status !== 200) throw new SelftestError(`GET ${path} on ${RECEIPT_REF}: HTTP ${r.status}`);
    return new Uint8Array(Buffer.from(r.body.content, 'base64'));
  };
  let bundle;
  try { bundle = loadBundleFile(await onRef(receiptPath(jti))); } catch (e) { if (e instanceof SelftestError) throw e; throw new SelftestError(`${receiptPath(jti)} on ${RECEIPT_REF}: ${e.message}`); }
  const v = verifyBundle({ ...bundle, pin: d.pin });
  if (v.exitCode !== 0) throw new SelftestError(`verifier exit ${v.exitCode} (${v.output?.receipt_verdict ?? 'no verdict'}) for the deployment receipt of jti ${jti}`);
  const receipt = decode(decode(bundle.receipt)[2]);
  if (receipt.get('outcome') !== 'REQUEST_DISPATCHED' || receipt.get('enforcement') !== 'observe' || v.output.proves !== 'decision') {
    throw new SelftestError(`the deployment receipt of jti ${jti} is outcome ${receipt.get('outcome')}, enforcement ${receipt.get('enforcement')}, proves ${v.output.proves}, not REQUEST_DISPATCHED, observe, decision`);
  }
  let deploy;
  try { deploy = JSON.parse(Buffer.from(await onRef(deployPath(jti))).toString('utf8')); } catch (e) { if (e instanceof SelftestError) throw e; throw new SelftestError(`${deployPath(jti)} on ${RECEIPT_REF} is not JSON`); }
  if (deploy.run_id !== found.runId || deploy.environment !== gate.name || deploy.sha !== sha) throw new SelftestError(`${deployPath(jti)} names run ${deploy.run_id} on ${deploy.environment} at ${deploy.sha}, not run ${found.runId} on ${gate.name} at ${sha}`);
  return `environment ${gate.name} (the check App's rule ${gate.rule.id}, ${gate.bypass === false ? `administrators' bypass disabled (${gate.bypassFrom})` : `administrators' bypass not in GitHub's answers (${gate.bypassFrom}): not measured; disabling it is the deployment's obligation (MIP-GIT-36)`}), ${tools.workflow} dispatched (HTTP ${dispatched.status}) on ${sha}, run ${found.runId}; Permit jti ${jti} (display_digest ${permit[2]}) by riftseal-agent deploy, the callback approved (run status ${run.status}); receipt bundle ${done[3]}: verifier exit 0, proves decision, enforcement observe; ${deployPath(jti)} callback_status ${deploy.callback_status}`;
}
