// deploy-gate-2 (MIP 1.2az, MIP-GIT-32…MIP-GIT-37): `riftseal-agent deploy`, the enrolled workload's side of the deployment gate,
// as `riftseal-agent request` is its side of the merge queue. The agent runs with its enrolled key and certificate only (the agent
// directory); it holds no GitHub credential: the three executor routes of the gate do the GitHub work at the deployment's machine.
//   deploy --agent-dir <dir>                                       the pending deployments (POST /v1/executor/deploys)
//   deploy --agent-dir <dir> --run <run_id> --environment <env>    the Permit for one of them:
//      1. the deployment (POST /v1/executor/deployment), checked against agent.json; the pending deployment with the material the
//         issuer reads for it (POST /v1/executor/deploys naming the run and the environment); the deployment's ref against the
//         mandate's scope.branch (the issuer's check, MIP-PROTO-46 deploy branch), before the approvals
//      2. the package sealed over the deploy binding (its atomicity_domain names the run), the approvals through the approver
//         service (a deploy target takes no automatic Permit, MIP-GIT-33), the Permit (POST /v1/permit)
//      3. the Permit handed to the gate (POST /v1/executor/deploy-permit): the executor publishes it on the chain, the gate consumes
//         it and answers the callback approved, the receipt and its bundle on the receipt ref
//   deploy --agent-dir <dir> --run <run_id> --environment <env> --decline
//                                                                  the approvers give no Permit (POST /v1/executor/deploy-decline):
//                                                                  the callback is state rejected, nothing is consumed
// Exit: 0 done, 1 a refusal or a failure (named on stderr), 2 usage or an unreadable agent directory, 130 / 143 SIGINT / SIGTERM.
import { randomBytes } from 'node:crypto';
import { decode } from '../cbor.js';
import { digest } from '../digest.js';
import { sealPackage, deployBinding } from '../executor/package.js';
import { permitRequest } from '../executor/stub.js';
import { deployDomain } from '../executor/github-hook/deploy-gate.js';
import { descriptorOf, newestBuiltin } from '../xlt/registry.js';
import { isOid, oidBytes } from '../git-oid.js';
import { LEEWAY } from '../issuer/constants.js';
import {
  AgentError, SIGNAL_EXIT, PERMIT_TIMEOUT_S, answer, ask, approvalsOf, deploymentOf, issuerCaller, prepareCeiling, prepareWait, readAgentDir,
} from './request.js';

const DEPLOY = descriptorOf(newestBuiltin('deploy'));
const M = (e) => new Map(e);
const hex = (b) => Buffer.from(b).toString('hex');
const iso = (t) => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
/** A decoded CBOR value as JSON (maps as objects): the material for the approver service's agent API. */
const plain = (v) => {
  if (v instanceof Map) return Object.fromEntries([...v].map(([k, x]) => [String(k), plain(x)]));
  if (Array.isArray(v)) return v.map(plain);
  return v;
};

/** The pending deployment of the gate's answer: one record with the fields the package and the material need. */
function pendingOf(r, runId, environment) {
  const rec = (r.get('deploys') ?? [])[0];
  const ok = rec instanceof Map && rec.get('run_id') === runId && rec.get('environment') === environment && isOid(rec.get('sha')) && /^[0-9a-f]{64}$/.test(rec.get('tree_sha256') ?? '')
    && rec.get('material') instanceof Map && rec.get('material').get('kind') === 'deploy';
  if (!ok) throw new AgentError(`the gate's answer for run ${runId} on ${environment} is not one pending deployment with its sha, tree_sha256 and deploy material`);
  return rec;
}

/**
 * The deployment's ref against the mandate's scope.branch, before the approvals: the issuer's own check (MIP-PROTO-46 deploy branch)
 * with its code and its text, so that a deployment from another branch or from a tag asks no approver.
 */
export function checkDeployRef(mandateBytes, ref) {
  const branch = decode(decode(mandateBytes)[2]).get('scope')?.get('branch');
  if (ref !== `refs/heads/${branch}`) throw new AgentError(`E_MANDATE_SCOPE: the deployment's ref ${ref} is outside the mandate scope.branch (${branch}); no approval was asked`);
  return branch;
}

/**
 * @param o { agentDir, runId, environment, decline, out, err, pollS, sleep, signals, exit, issuerTimeoutMs }
 * @returns { deploys } (the list), { state } (a decline) or { state, jti, bundleUrl } (a Permit handed to the gate)
 */
export async function agentDeploy(o) {
  const a = readAgentDir(o.agentDir);
  const state = { approval: null, handing: null, aborted: null };
  // SIGINT / SIGTERM: an open approval wait or hand-over is aborted and the run ends through its own error (exit 130 / 143); between
  // the calls the line and the exit (the agent holds no token here: nothing to revoke)
  const handlers = Object.fromEntries(Object.entries(SIGNAL_EXIT).map(([sig, code]) => [sig, () => {
    const open = state.handing ?? state.approval;
    if (open) { state.aborted = { sig, code }; open.abort(sig); return; }
    o.err(`deploy: interrupted (${sig})\n`);
    o.exit?.(code);
  }]));
  for (const [sig, fn] of Object.entries(handlers)) o.signals?.once(sig, fn);
  try { return await deployWith(o, a, state); } catch (e) {
    if (state.aborted) throw new AgentError(e.message, state.aborted.code);
    throw e;
  } finally {
    for (const [sig, fn] of Object.entries(handlers)) o.signals?.removeListener(sig, fn);
  }
}

async function deployWith(o, a, state) {
  const say = (t) => o.out(`${t}\n`);
  const { issuer, call } = issuerCaller(o, a);
  const listing = o.runId === undefined;
  const { dep, work, repositoryId, now } = await deploymentOf(a, call, { approver: !listing && !o.decline });
  const [owner, repo] = work.split('/');

  // the pending deployments
  if (listing) {
    const list = answer('the pending deployments', await call('/v1/executor/deploys', ask())).get('deploys') ?? [];
    if (!list.length) say(`deploy: no pending deployment at the gate of ${work}`);
    for (const r of list) say(`deploy: run ${r.get('run_id')} on ${r.get('environment')}: ${r.get('sha')} (${r.get('ref')}) ${JSON.stringify(r.get('message') ?? '')}, the gate's window ends ${iso(r.get('deadline'))}`);
    return { deploys: list.map(plain) };
  }
  const runId = o.runId; const environment = o.environment;
  const pair = [['run_id', runId], ['environment', environment]];

  // the approvers give no Permit: state rejected, nothing is consumed
  if (o.decline) {
    const r = answer('the decline', await call('/v1/executor/deploy-decline', ask(pair)));
    const st = r.get('state');
    if (st === 'REJECTED') say(`deploy: run ${runId} on ${environment} declined: the gate answers the callback with state rejected; nothing is consumed`);
    else if (st === 'REJECTING') say(`deploy: run ${runId} on ${environment} declined; GitHub did not take the callback yet, the gate sends it again with the same body; nothing is consumed`);
    else throw new AgentError(`the gate answered ${st} to the decline of run ${runId} on ${environment}`);
    return { state: st };
  }

  // 1. the pending deployment and the material the issuer reads for it; the ref against the mandate's scope.branch
  const rec = pendingOf(answer('the pending deployment', await call('/v1/executor/deploys', ask(pair))), runId, environment);
  if (rec.get('repository_id') !== repositoryId) throw new AgentError(`the pending deployment names repository ${rec.get('repository_id')}, the deployment serves ${repositoryId}`);
  const branch = checkDeployRef(dep.get('mandate'), rec.get('ref'));
  const material = plain(rec.get('material'));
  const sha = rec.get('sha');
  say(`deploy: run ${runId} on ${environment}: ${sha} (${rec.get('ref')}, inside the mandate's scope.branch ${branch}), tree_sha256 ${rec.get('tree_sha256')}, ${material.body?.base_sha ? `against the last successful deployment ${material.body.base_sha}` : 'no earlier successful deployment known: the whole tree'}`);

  // 2. the package over the deploy binding, the approvals, the Permit
  const policy = dep.get('policy'); const mandate = dep.get('mandate');
  const sealed = sealPackage({
    bindings: [deployBinding({ repositoryId, environment, sha: oidBytes(sha), treeSha256: new Uint8Array(Buffer.from(rec.get('tree_sha256'), 'hex')), domain: deployDomain({ owner, repo }, runId, environment) })],
    policyDigest: digest('policy-digest', decode(policy)[2]), mandateDigest: digest('mandate-digest', decode(mandate)[2]), workloadId: a.workloadId, executorId: 'riftseal-agent',
    expiresAt: now() + 3600, commitments: [{ path: ['deploy', environment], value: sha }], translators: [DEPLOY],
  });
  const records = await approvalsOf(o, a, { dep, sealed, material, state, now, say, expired: `the gate answers rejected at the end of its window, or decline it now: riftseal-agent deploy --agent-dir <dir> --run ${runId} --environment ${environment} --decline` });
  const shown = records[0].get('content')[2];
  const checkInstallationId = Number(dep.get('aud').split(':')[1]); // aud is "<check App ID>:<its installation ID>"
  const targetScope = M([['repository_id', repositoryId], ['installation_id', checkInstallationId], ['environment', environment], ['repository_full_name', work]]);
  const stamp = `${now()}-${randomBytes(3).toString('hex')}`;
  const req = permitRequest({ pkg: sealed.pkg, aud: dep.get('aud'), executorKid: dep.get('executor_kid'), targetScope, approvals: records, displayDigest: shown, taskId: `agent-deploy-${stamp}`, gitTreeOid: oidBytes(rec.get('tree_oid')) });
  const permitBytes = answer('the Permit request', await call('/v1/permit', req, { timeoutMs: PERMIT_TIMEOUT_S * 1000 })).get('permit');
  const permit = decode(decode(permitBytes)[2]);
  const jti = hex(permit.get(7));
  say(`permit: jti ${jti}, display_digest ${hex(shown)}, ${records.length} approval(s)`);

  // 3. the Permit handed to the gate: published on the chain, consumed, the callback, the receipt (the wait: the Permit's window)
  const limitS = prepareWait({ jti, notAfter: permit.get(4), now: now(), maxS: prepareCeiling(dep.get('permit_ttl')) });
  const handing = new AbortController();
  state.handing = handing;
  const named = `Permit ${jti} (not_after ${iso(permit.get(4))}, leeway ${LEEWAY} s)`;
  let r;
  try { r = await issuer.call('POST', '/v1/executor/deploy-permit', ask([...pair, ['permit', permitBytes], ['package', sealed.pkg]]), { timeoutMs: limitS * 1000, signal: handing.signal }); } catch (e) {
    if (handing.signal.aborted) throw new AgentError(`interrupted (${handing.signal.reason}) while the gate takes ${named}: the gate may consume it and answer the callback after this client exits`);
    if (/^timeout:/.test(e.message)) throw new AgentError(`the issuer endpoint ${a.issuer.host}:${a.issuer.port} gave no answer to /v1/executor/deploy-permit within ${limitS} s (${e.message}): the gate may have consumed ${named} meanwhile`);
    throw new AgentError(`the issuer endpoint ${a.issuer.host}:${a.issuer.port} does not answer /v1/executor/deploy-permit (${e.message}); is riftseal-github serve running? ${named} was not handed to the gate`);
  } finally { state.handing = null; }
  const done = answer('the gate', r);
  const st = done.get('state');
  if (st === 'COMMITTED') say(`deploy: run ${runId} on ${environment} approved under Permit ${jti}; ${done.get('bundle_url') ? `receipt bundle ${done.get('bundle_url')}` : 'the receipt bundle is not on the receipt ref yet (the gate retries)'}`);
  else if (st === 'ATTEMPTED') say(`deploy: run ${runId} on ${environment}: Permit ${jti} consumed; GitHub did not take the callback yet, the gate sends it again with the same body (the deploy_callback_failed alert names it)`);
  else throw new AgentError(`the gate answered ${st} for run ${runId} on ${environment} under Permit ${jti}`);
  return { state: st, jti, bundleUrl: done.get('bundle_url') ?? null };
}
