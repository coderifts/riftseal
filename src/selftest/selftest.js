// `riftseal selftest`: the onboarding acceptance run of the hosted solo profile, next to a running `riftseal-github serve`, in the role
// of the agent. It reads the deployment from the provisioned environment file and performs a real merge in the work repository:
//   (a) agent-auth-3 (D6 b): the agent's own command, `riftseal-agent request`, run as a child process with the agent directory only
//       (no App key, no executor or issuer key, no GitHub token): the canary tree (the protected ref's tree and a canary file), the
//       approvals through the approver service (the self-test plays the browser with the software authenticator), the Permit over
//       mTLS, the Permit published and the activation evidence signed by the executor, the PR pushed with the PR App token the
//       executor issued to the workload; there is no account-token fallback (without the PR App the (a) line FAILs by name);
//   (b) the Permit the agent got, read back from the chain by the PR head's trailers and verified with the issuer key;
//   (c) the hosted check's run on the PR head, the PR enqueued into the merge queue (GraphQL enqueuePullRequest) with the PR App's
//       installation token, the merge;
//   (d) the receipt from the runtime's receipt directory, verified here (the bundle from the runtime files and the issuer snapshots);
//   (e) replay: a second PR with the same Permit must be refused by the hosted check (the code is printed);
//   (f) deploy-gate-2: the deployment gate (src/selftest/deploy-step.js), the path of MIP-CONF-947: the workflow dispatched, the
//       deployment_protection_rule event, the Permit by `riftseal-agent deploy`, the callback, the receipt; only where the work repo
//       has an environment with the check App's custom rule enabled, else a SKIP said by name (not a FAIL);
//   the summary: one PASS / FAIL / SKIP line per step, the URLs and the receipt digest; exit 0 only if no line is FAIL.
// Every wait has one deadline (default 10 minutes in all) and fails closed on it.
import { spawn } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, randomBytes, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { thumbprint, coseKeyFromKeyObject } from '../thumbprint.js';
import { githubConfig, GithubConfigError } from '../issuer/github/config.js';
import { appClients } from '../issuer/github/live.js';
import { restClient, GITHUB_CALL_TIMEOUT_MS } from '../issuer/github/rest.js';
import { OBSERVATION_FILE, RUNTIME_FILES, RUNTIME_KEYS, runtimeConfig } from '../issuer/github/runtime.js';
import { OWNER_ROOT_PUBLIC, readHistoryArchive, readRecoveryPin } from '../issuer/github/owner-chain.js';
import { deploymentPin } from '../executor/stub.js';
import { compareRoots, COMPARED_TEXT } from '../verifier/pin-source.js';
import { issuerClient } from '../executor/client.js';
import { permitTrailers, parseTrailers } from '../executor/github-hook/trailers.js';
import { findPermit } from '../executor/github-hook/permit-chain.js';
import { RECEIPT_REF, receiptPath } from '../executor/github-hook/receipt-ref.js';
import { loadBundleFile, BUNDLE_FILE_NAME } from '../verifier/bundle-file.js';
import { boundedStop } from '../bounded-stop.js';
import { pythonVerify } from './python-verifier.js';
import { fetchTree, treeSha256 } from '../executor/github-hook/tree.js';
import { covered } from '../issuer/path-scope.js';
import { CHECK_NAME } from '../executor/github-hook/hosted-check.js';
import { rulesetsFor, requiredChecksOf } from '../issuer/github/preflight.js';
import { verifyBundle } from '../verifier/index.js';
import { loadSoftwareAuthenticator, softwareAssertion, SOFTWARE_MARKER } from '../provision/software-authenticator.js';
import { approverConfig, ApproverConfigError } from '../approver/config.js';
import { approverPageClient } from '../approver/client.js';
import { probeWebhook } from '../executor/github-hook/probe.js';
import { LEEWAY } from '../issuer/constants.js';
import { SIGNAL_EXIT, INFLIGHT_WAIT_MS } from '../agent/request.js';
import { EnvFileError, readEnvText } from '../provision/env-file.js';
import { deployGateStep, DEPLOY_WORKFLOW } from './deploy-step.js';

// live-6: the merge queue built the group 12 minutes after the enqueue once (coderifts/demo); 600 s was shorter than that
export const DEFAULT_TIMEOUT_S = 1800;
export const DEFAULT_POLL_S = 3;
/** The Permit request waits for the issuer's own GitHub fetch (MIP-XLT-10): at most 120 s and never more than --timeout. */
export const PERMIT_TIMEOUT_S = 120;
const CANARY_FILE = 'riftseal-selftest.txt';
const AGENT_BIN = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'bin', 'riftseal-agent.js');
const hex = (b) => Buffer.from(b).toString('hex');

/**
 * agent-auth-2a (D4): the executor's PR App as the self-test's own GitHub credential (the enqueue, the waits, the replay, the cleanup):
 * an installation token of one hour from the GithubApp client (renewed before it expires); the App's private key stays on the
 * deployment's side. agent-auth-3: the agent's PR itself is the child process's, with the token the executor issues to the workload.
 */
export function appCredential(app) {
  return {
    kind: 'app', source: 'the executor PR App',
    authorization: async () => {
      const t = await app.token();
      if (!t) throw new SelftestError(`the executor PR App (installation ${app.installationId}) gave no installation token`);
      return `token ${t.token}`;
    },
    identity: async () => {
      const inst = await app.appCall('GET', `/app/installations/${app.installationId}`);
      return { installationId: app.installationId, slug: inst.status === 200 && typeof inst.body?.app_slug === 'string' ? inst.body.app_slug : app.slug };
    },
  };
}

/** The self-test's GitHub client: every call goes through it, with the credential's header. */
export function agentClient(rest, credential) {
  return { call: async (method, path, o = {}) => rest.call(method, path, { ...o, auth: await credential.authorization() }) };
}

/** agent-auth-3: without the PR App the agent has no GitHub token at all; the (a) line names it (no account-token fallback). */
export const NO_PR_APP = 'no executor PR App is configured (RIFTSEAL_GITHUB_PR_APP_ID, RIFTSEAL_GITHUB_PR_INSTALLATION_ID): the agent gets its GitHub token only from the executor PR App, and there is no account-token fallback';

export class SelftestError extends Error {
  /**
   * hygiene-1 (3): `summary` is the reason the SUMMARY line names beside the FAIL; `independent` lets the later steps run (they do
   * not need what this step failed on).
   */
  constructor(message, { summary = null, independent = false } = {}) { super(message); this.name = 'SelftestError'; this.summary = summary; this.independent = independent; }
}

/** The environment file of the provisioning: audit-3 (M10) the strict KEY=value grammar (src/provision/env-file.js), never sourced. */
export function readEnvFile(path) {
  let text;
  try { text = readFileSync(path, 'utf8'); } catch { throw new SelftestError(`the environment file ${path} cannot be read`); }
  try { return readEnvText(text, path); } catch (e) { if (e instanceof EnvFileError) throw new SelftestError(e.message); throw e; }
}

/** The deployment as the agent and the executor on this machine see it. */
function deployment({ envFile, baseDir, agentDir, authenticatorPath, transport, now }) {
  const env = readEnvFile(resolve(baseDir, envFile));
  let config; let rc;
  try { config = githubConfig(env); rc = runtimeConfig(env, baseDir); } catch (e) {
    if (e instanceof GithubConfigError) throw new SelftestError(`environment file: ${e.message}`);
    throw e;
  }
  const read = (p) => { try { return readFileSync(p); } catch { throw new SelftestError(`${p} cannot be read`); } };
  const ownerKey = createPublicKey(read(join(rc.dir, RUNTIME_FILES.ownerKey)));
  const open = (f, typ) => { const bytes = new Uint8Array(read(join(rc.dir, f))); const o = coseVerify(bytes, ownerKey, { expectedTyp: typ }); return { bytes, raw: o.payload, payload: decode(o.payload) }; };
  const policy = open(RUNTIME_FILES.policy, 'application/vnd.riftseal.policy.v1+cwt');
  const mandate = open(RUNTIME_FILES.mandate, 'application/vnd.riftseal.mandate.v1+cwt');
  const issuerPublic = createPublicKey(createPrivateKey(read(join(baseDir, RUNTIME_KEYS.issuer))));
  const cert = read(join(agentDir, 'agent.cert.pem'));
  const workloadId = /URI:(spiffe:\/\/[^,\s]+)/.exec(new X509Certificate(cert).subjectAltName ?? '')?.[1];
  if (!workloadId) throw new SelftestError('the agent certificate has no SPIFFE URI SAN');
  const listen = /^(.*):(\d+)$/.exec(env.RIFTSEAL_ISSUER_LISTEN);
  const rest = restClient({ baseUrl: transport?.baseUrl ?? config.baseUrl, ca: transport?.ca ?? config.ca });
  const clients = appClients(config, { baseDir, now, transport });
  // agent-auth-3: the PR App is the self-test's own credential; without it there is none (the (a) line FAILs with NO_PR_APP)
  const credential = clients.pr ? appCredential(clients.pr) : null;
  const agentGh = agentClient(rest, credential ?? { authorization: async () => { throw new SelftestError(NO_PR_APP); } });
  return {
    env, config, rc, policy, mandate, issuerPublic, workloadId, agentGh, credential, baseDir, agentDir,
    agentTls: { key: read(join(agentDir, 'agent.key.pem')), cert },
    clients,
    issuer: issuerClient({ host: listen[1], port: Number(listen[2]), tls: { key: read(join(agentDir, 'agent.key.pem')), cert, ca: read(join(agentDir, 'issuer-ca.pem')) } }),
    creds: loadSoftwareAuthenticator(authenticatorPath),
    ownerPin: { kid: thumbprint(coseKeyFromKeyObject(ownerKey)), coseKey: coseKeyFromKeyObject(ownerKey) },
    issuerPin: { kid: thumbprint(coseKeyFromKeyObject(issuerPublic)), coseKey: coseKeyFromKeyObject(issuerPublic) },
    historyBytes: new Uint8Array(read(join(rc.dir, RUNTIME_FILES.mandateHistory))),
    // recovery-pin-1b (U-203): the deployment's own pin, from its runtime directory (the owner chain root, the issuer key, the mandate
    // history and the recovery key), configured for the receipt check (d) in place of the bundle's pin.json
    pin: deploymentPin({
      owner: keyPin(existsSync(join(rc.dir, OWNER_ROOT_PUBLIC)) ? createPublicKey(read(join(rc.dir, OWNER_ROOT_PUBLIC))) : ownerKey),
      issuer: keyPin(issuerPublic), recovery: readRecoveryPin(rc.dir),
      mandateHistory: [...readHistoryArchive(rc.dir), new Uint8Array(read(join(rc.dir, RUNTIME_FILES.mandateHistory)))],
    }),
  };
}

const keyPin = (k) => ({ kid: thumbprint(coseKeyFromKeyObject(k)), coseKey: coseKeyFromKeyObject(k) });

/**
 * One deadline for every wait; `until` polls `probe` until it returns a value (not undefined) or the deadline passes (fail closed).
 * live-7: a wait may also end at `notAfter` (seconds on the self-test clock `now`), with the `expired` text: the Permit's
 * activation window (measured 2026-11-21: a wait that outlived it ended in "expired Permit" at the issuer).
 */
function clock({ timeoutS, pollS, sleep, now, stopped = () => null }) {
  const deadline = Date.now() + timeoutS * 1000;
  const until = async function until(what, probe, { notAfter = null, expired = null } = {}) {
    for (;;) {
      // live-8b: a SIGINT / SIGTERM ends the wait; the handler cleans up
      if (stopped()) throw new SelftestError(`interrupted (${stopped()}) while waiting for ${what}`);
      const v = await probe();
      if (v !== undefined) return v;
      if (notAfter !== null && now() > notAfter) throw new SelftestError(expired);
      if (Date.now() >= deadline) throw new SelftestError(`timeout waiting for ${what} (the self-test waits at most ${timeoutS} s in all)`);
      await sleep(pollS * 1000);
    }
  };
  // hygiene-2 (4): the deadline of the whole run, for the agent child (it gets what is left of it)
  return Object.assign(until, { deadline, timeoutS });
}

/** The Permit's activation window: not_after − issued_at (the issuer's Permit lifetime), and the last instant the issuer accepts. */
function activationWindow(permit) {
  const seconds = permit.get(4) - permit.get(6);
  return { seconds, notAfter: permit.get(4) + LEEWAY, text: `activation window ${Math.round(seconds / 60)} min (not after ${new Date(permit.get(4) * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')}, the issuer's leeway ${LEEWAY} s)` };
}

/**
 * live-7: why no hosted check arrived on the PR head: an unsigned probe of the public webhook URL (the self-test does not hold the
 * webhook secret, so it reads only the status); 401 is the runtime's answer to an unsigned request.
 */
async function webhookDiagnosis(d, o, waitedS) {
  const r = await probeWebhook({ url: d.config.webhook.publicUrl, secret: null, ca: o.transport?.webhookCa });
  const head = `no ${CHECK_NAME} check on the PR head after ${waitedS} s; the public webhook URL ${d.config.webhook.publicUrl} answered`;
  if (r.status === 401) return `${head} 401: the runtime is reachable, the delivery is missing or late (see the App's Recent Deliveries)`;
  return `${head} ${r.status ?? `nothing (${r.detail})`} (expected 401): the deliveries did not reach the runtime`;
}

const ok = (s, what) => { if (s.status < 200 || s.status > 299) throw new SelftestError(`${what}: HTTP ${s.status}${s.body?.message ? ` (${s.body.message})` : ''}`); return s.body; };

/**
 * agent-auth-2a: an answer that says the agent cannot read (401, 403) or the commit is not there (404) does not change by waiting:
 * it is a FAIL with the status and the endpoint at once (fail closed). A 200 without a check run yet waits; another status (a 5xx,
 * no answer) also waits, until the deadline.
 */
const FINAL_READ = Object.freeze([401, 403, 404]);
function finalRead(r, path) {
  if (FINAL_READ.includes(r.status)) {
    throw new SelftestError(`GET ${path} answered HTTP ${r.status}${r.body?.message ? ` (${r.body.message})` : ''}: the agent's credential cannot read it, so waiting would only time out`);
  }
}

async function checkRun(d, until, sha, what, window = {}) {
  const { owner, repo } = d.config.scope;
  const path = `/repos/${owner}/${repo}/commits/${sha}/check-runs`;
  return until(what, async () => {
    const r = await d.agentGh.call('GET', path, { query: { check_name: CHECK_NAME } });
    finalRead(r, path);
    // hygiene-1 (3): the check App's own run only, as requiredChecksClosed binds it (another App may name a check run riftseal too)
    const run = r.status === 200 ? hostedRuns(d, r.body).find((x) => x.status === 'completed') : null;
    return run ?? undefined;
  }, window);
}

/** Whether `sha` carries any check run of the hosted check (queued, in progress or completed). */
async function anyHostedRun(d, sha) {
  const { owner, repo } = d.config.scope;
  const path = `/repos/${owner}/${repo}/commits/${sha}/check-runs`;
  const r = await d.agentGh.call('GET', path, { query: { check_name: CHECK_NAME } });
  finalRead(r, path);
  return r.status === 200 && hostedRuns(d, r.body).length > 0;
}

/** The check runs of the hosted check: the name and the check App's app.id. */
const hostedRuns = (d, body) => (body.check_runs ?? []).filter((x) => x.name === CHECK_NAME && x.app?.id === d.config.apps.check.appId);

/**
 * The hosted check on the PR head, within the activation window; a wait that ends without any hosted check run on the head names the
 * cause from the probe of the public webhook URL (live-7, measured 2026-11-21: the tunnel was down and the self-test only waited).
 */
async function prHeadCheck(d, until, o, ctx, head) {
  const started = o.now();
  try {
    return await checkRun(d, until, head, 'the hosted check on the PR head', ctx.window);
  } catch (e) {
    if (!(e instanceof SelftestError) || await anyHostedRun(d, head)) throw e;
    throw new SelftestError(`${e.message}: ${await webhookDiagnosis(d, o, o.now() - started)}`);
  }
}

/**
 * The conclusions of another App's required check that count as closed for the merge, the way GitHub counts them: a skipped
 * (measured 2026-11-19) and a neutral (measured 2026-11-20, PR #39 mergeStateStatus CLEAN) required check satisfies the ruleset.
 * MIP-GIT-16 binds the hosted check's own conclusion only: the `riftseal` check passes on `success` and nothing else.
 */
export const CHECK_PASSED = Object.freeze(['success', 'skipped', 'neutral']);
export const CHECK_FAILED = Object.freeze(['failure', 'cancelled', 'timed_out', 'action_required']);

/** The hosted check's own conclusion: `success` only; neutral is named with MIP-GIT-16. */
function hostedConclusion(run, what) {
  if (run.conclusion === 'success') return;
  const rule = run.conclusion === 'neutral' ? ' (MIP-GIT-16: neutral is not a pass for the hosted check)' : '';
  throw new SelftestError(`${what} concluded ${run.conclusion}${rule}: ${run.output?.title ?? ''} ${run.output?.summary ?? ''}`.trim());
}

/** The required checks of the protected branch, from the work repo's rulesets (the preflight's source), read with the self-test's PR App token. */
async function requiredChecks(d) {
  const r = await rulesetsFor(d.agentGh, d.config.scope, d.config.scope.ref);
  if (r.error) throw new SelftestError(`the work repo rulesets: ${r.error}`);
  return requiredChecksOf(r.rulesets);
}

/** Every page of a commit's check runs. */
async function checkRunsOf(d, sha) {
  const { owner, repo } = d.config.scope;
  const out = [];
  for (let page = 1; ; page += 1) {
    const r = await d.agentGh.call('GET', `/repos/${owner}/${repo}/commits/${sha}/check-runs`, { query: { per_page: 100, page } });
    if (r.status !== 200) throw new SelftestError(`check runs of ${sha}: HTTP ${r.status}`);
    out.push(...(r.body.check_runs ?? []));
    if ((r.body.check_runs ?? []).length < 100) return out;
  }
}

/**
 * Waits until every required check of `sha` is closed: a check run of that name (from the ruleset's integration_id, when set) or a
 * commit status of that context. Another App's check: success, skipped, neutral closed (GitHub's rule); the hosted check: success
 * only (MIP-GIT-16). failure, cancelled, timed_out, action_required (or a status failure / error), and any other conclusion of the
 * hosted check: a FAIL naming the check; any other state (in progress, stale): wait. @returns [{ name, conclusion }]
 */
function requiredChecksClosed(d, until, sha, required, what, window = {}) {
  return until(what, () => probeRequired(d, sha, required), window);
}

/** One probe of the required checks of `sha`: the list when every one is closed, undefined while waiting. */
async function probeRequired(d, sha, required) {
  const { owner, repo } = d.config.scope;
  const runs = await checkRunsOf(d, sha);
  const st = await d.agentGh.call('GET', `/repos/${owner}/${repo}/commits/${sha}/status`);
  if (st.status !== 200) throw new SelftestError(`commit statuses of ${sha}: HTTP ${st.status}`);
  const out = []; let waiting = false;
  for (const c of required) {
    const hosted = c.context === CHECK_NAME && (c.integration_id == null || c.integration_id === d.config.apps.check.appId);
    const mine = runs.filter((x) => x.name === c.context && (c.integration_id == null || x.app?.id === c.integration_id));
    const done = mine.filter((x) => x.status === 'completed');
    const bad = done.find((x) => CHECK_FAILED.includes(x.conclusion) || (hosted && x.conclusion !== 'success'));
    if (bad) throw new SelftestError(`the required check "${c.context}" concluded ${bad.conclusion} on ${sha}${hosted && bad.conclusion === 'neutral' ? ' (MIP-GIT-16: neutral is not a pass for the hosted check)' : ''}${bad.html_url ? ` (${bad.html_url})` : ''}`);
    // live-9b: a commit status of the required name counts beside the check run, with an integration_id too (the ruleset binds the
    // check run to the App; a commit status is not bound to an App, the line says so). The troubleshooting page: "If a check and a
    // commit status have the same name, both must pass when that name is required": a pending one keeps the name open
    const status = (st.body.statuses ?? []).find((x) => x.context === c.context) ?? null;
    const unbound = c.integration_id != null ? ', not bound to an App' : '';
    if (status && ['failure', 'error'].includes(status.state)) throw new SelftestError(`the required check "${c.context}" (commit status${unbound}) is ${status.state} on ${sha}`);
    const good = done.find((x) => CHECK_PASSED.includes(x.conclusion));
    if (good && (!status || status.state === 'success')) {
      out.push({ name: c.context, conclusion: status ? `${good.conclusion}, commit status success${unbound}` : good.conclusion, id: good.id, completedAt: good.completed_at ?? null });
      continue;
    }
    if (!good && status?.state === 'success' && c.integration_id == null) { out.push({ name: c.context, conclusion: 'success (status)' }); continue; }
    waiting = true; // not yet closed (a check run still open, or a commit status of the same name still pending): wait
  }
  return waiting ? undefined : out;
}

const checkList = (l) => l.map((c) => `${c.name} ${c.conclusion}`).join(', ');
/** live-9: the required checks as the check-run API showed them (the run id and its completion), for an enqueue FAIL. */
const checkRunsSeen = (l) => l.map((c) => `${c.name} ${c.conclusion}${c.id != null ? ` (check run ${c.id}, completed ${c.completedAt ?? '—'})` : ''}`).join(', ');

/**
 * live-9 (measured 2026-11-24, PR #55): GitHub refused the enqueue with 'Required status check "CodeRifts / contract-gate" is
 * queued.' while the check-run API showed that check's one run completed with success three seconds after its start: the merge
 * queue's own view of the required checks lags the check-run API. A refusal that names a required check as not yet closed (queued,
 * pending, expected, in progress; or GitHub's "N of M required status checks have not succeeded: K expected" form, K > 0) is
 * transient: the self-test waits for the required checks again and repeats the enqueue within the Permit's activation window.
 */
export const ENQUEUE_TRANSIENT = /status check "[^"]+" is (queued|pending|expected|in_progress|in progress)\b|have not succeeded: [1-9]\d* expected\b/i;

/**
 * live-9: the enqueue, repeated while GitHub's refusal is transient (ENQUEUE_TRANSIENT), at the self-test's poll interval, until the
 * Permit's activation window (not_after + leeway) passes; one line per attempt with GitHub's text. live-9b: before each attempt the
 * PR is read (GET …/pulls/{n}); a `mergeable` of null is GitHub's background job computing it (the pulls REST page: "After giving
 * the job time to complete, resubmit the request"), read again at the poll interval; the attempt's line says `mergeable` and
 * `mergeable_state`. The mutation carries `expectedHeadOid`, the head the (c) PR-head step measured: a refusal for another head is
 * not transient. @returns the attempt count
 */
async function enqueueWithin(d, o, until, ctx, pause) {
  const { owner, repo } = d.config.scope;
  const query = 'mutation($pullRequestId: ID!, $expectedHeadOid: GitObjectID) { enqueuePullRequest(input: { pullRequestId: $pullRequestId, expectedHeadOid: $expectedHeadOid }) { mergeQueueEntry { id } } }';
  let last = null; // the last refusal: { text, attempt }
  const passed = () => new SelftestError(last
    ? `enqueue: ${last.text} (attempt ${last.attempt}, the last); ${ctx.window.expired}; the check-run API showed: ${checkRunsSeen(ctx.closed ?? [])}`
    : ctx.window.expired);
  const inWindow = async (fn) => {
    try { return await fn(); } catch (e) { throw e instanceof SelftestError && e.message === ctx.window.expired ? passed() : e; }
  };
  for (let attempt = 1; ; attempt += 1) {
    const pr = await inWindow(() => until('the mergeability of the PR (mergeable null: GitHub computes it in the background)', async () => {
      const p = ok(await d.agentGh.call('GET', `/repos/${owner}/${repo}/pulls/${ctx.pr.number}`), 'pull request');
      return p.mergeable === null ? undefined : p;
    }, ctx.window));
    const merge = `mergeable ${pr.mergeable ?? '—'}, mergeable_state ${pr.mergeable_state ?? '—'}`;
    const q = ok(await d.agentGh.call('POST', '/graphql', { body: { query, variables: { pullRequestId: ctx.pr.node_id, expectedHeadOid: ctx.head } } }), 'enqueue');
    if (!q.errors?.length) { o.out(`enqueue attempt ${attempt} (${merge}): enqueued\n`); return attempt; }
    const text = q.errors.map((e) => e.message).join('; ');
    if (!ENQUEUE_TRANSIENT.test(text)) throw new SelftestError(`enqueue: ${text} (expected head ${ctx.head}; ${merge})`);
    o.out(`enqueue attempt ${attempt} (${merge}): refused, GitHub names a required check as not closed yet: ${text}\n`);
    last = { text, attempt };
    if (o.now() > ctx.window.notAfter) throw passed();
    await pause();
    ctx.closed = await inWindow(() => requiredChecksClosed(d, until, ctx.head, ctx.required, 'the required checks on the PR head', ctx.window));
  }
}

/** An instant as ISO UTC to the second, or "—". */
const isoUtc = (t) => (t && Number.isFinite(Date.parse(t)) ? new Date(Date.parse(t)).toISOString().replace(/\.\d{3}Z$/, 'Z') : '—');
const since = (from, to) => (Number.isFinite(Date.parse(from)) && Number.isFinite(Date.parse(to)) ? `${Math.round((Date.parse(to) - Date.parse(from)) / 1000)} s` : '—');

/** The runtime's observation file of the receipt directory (live-5), or null. */
function readObservation(path) {
  try { return JSON.parse(readFileSync(path, 'utf8')); } catch { return null; }
}

/**
 * The three instants of one jti, ISO UTC, with the differences in seconds: the riftseal check run completed on the merge group
 * head, the observed transition (and its source), the COMMITTED record.
 */
function timeline(ctx, obs) {
  const jti = hex(ctx.permit.get(7));
  if (!obs || obs.jti !== jti) return `jti ${jti}: riftseal check completed ${isoUtc(ctx.checkCompletedAt)}; transition observation not recorded`;
  return `jti ${jti}: riftseal check completed ${isoUtc(ctx.checkCompletedAt)}; transition observed ${isoUtc(obs.observed_at)} by ${obs.observed_by} (+${since(ctx.checkCompletedAt, obs.observed_at)}); COMMITTED ${isoUtc(obs.committed_at)} (+${since(ctx.checkCompletedAt, obs.committed_at)})`;
}

/** approver-2: the approver service's configuration and its page certificate (the self-test trusts the page with it). */
function approverOf(d) {
  let cfg;
  try { cfg = approverConfig(d.env); } catch (e) {
    if (e instanceof ApproverConfigError) throw new SelftestError(`approver service: ${e.message} (agent-auth-3: the agent asks for the approvals only through it)`);
    throw e;
  }
  let ca;
  try { ca = readFileSync(resolve(d.baseDir, cfg.tlsCert)); } catch { throw new SelftestError(`approver service: ${cfg.tlsCert} cannot be read`); }
  return { cfg, ca };
}

/**
 * The approvers' side of the approver service: the software authenticator plays the browser on the page API (the options, the
 * assertion) for the request the agent put down (agent-auth-3: the agent is the child process; it takes the records itself).
 */
async function approveAsBrowser(d, { cfg, ca }, id) {
  const page = approverPageClient({ port: cfg.port, rpId: cfg.rpId, origin: cfg.origin, ca });
  const said = (what, r) => `approver service: ${what}: HTTP ${r.status}${r.json?.error ? `: ${r.json.error}` : ''}`;
  for (const who of ['approver1', 'approver2']) {
    const o = await page.options(id);
    if (o.status !== 200) throw new SelftestError(said('the approval options', o));
    const a = await page.assertion(id, softwareAssertion(d.creds[who], o.json.publicKey, { origin: cfg.origin, rpId: cfg.rpId }));
    if (a.status !== 200) throw new SelftestError(said(`the approval of ${who}`, a));
  }
}

/**
 * agent-auth-3: the canary directory: the protected ref's tree (read with the self-test's PR App token) and the canary file, as the
 * agent's working copy would hold it. A submodule cannot be a file in a directory: refused by name.
 */
/**
 * path-scope-1 (MIP-PROTO-48): the canary file's path inside the mandate's path scope: at the root for the whole tree `/`, else in
 * the first directory prefix; a scope of exact paths only has no place for it, so it stays at the root, outside the scope, and the
 * agent (and the issuer) refuse it by name.
 */
export function canaryPath(visiblePaths) {
  const list = Array.isArray(visiblePaths) ? visiblePaths : [];
  if (list.length === 1 && list[0] === '/') return CANARY_FILE;
  const dir = list.find((p) => typeof p === 'string' && p.endsWith('/'));
  return dir ? `${dir}${CANARY_FILE}` : CANARY_FILE;
}

/** The canary's path and whether the mandate's path scope covers it (the run's opening line). */
const canaryLine = (visible) => {
  const p = canaryPath(visible);
  return Array.isArray(visible) && covered(p, visible) ? `${p} (inside the mandate's path scope)` : `${p} (outside the mandate's path scope ${Array.isArray(visible) ? visible.join(', ') : '—'}: the agent and the issuer refuse it)`;
};

async function canaryDirectory(d, stamp) {
  const { owner, repo, ref } = d.config.scope;
  const base = `/repos/${owner}/${repo}`;
  const head = ok(await d.agentGh.call('GET', `${base}/git/ref/${ref.replace(/^refs\//, '')}`), 'protected ref').object.sha;
  const commit = ok(await d.agentGh.call('GET', `${base}/git/commits/${head}`), 'base commit');
  const entries = await fetchTree(d.agentGh, { owner, repo }, commit.tree.sha);
  const dir = mkdtempSync(join(tmpdir(), 'riftseal-canary-'));
  for (const e of entries) {
    if (e.mode === '160000') throw new SelftestError(`the work repo's tree holds a submodule (${e.path}): the canary directory cannot carry it`);
    mkdirSync(dirname(join(dir, e.path)), { recursive: true });
    if (e.mode === '120000') symlinkSync(e.target, join(dir, e.path));
    else writeFileSync(join(dir, e.path), e.content, { mode: e.mode === '100755' ? 0o755 : 0o644 });
  }
  const canary = Buffer.from(`riftseal selftest ${stamp}\n`);
  const path = canaryPath(d.mandate.payload.get('scope')?.get('visible_paths'));
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  writeFileSync(join(dir, path), canary);
  const expected = treeSha256([...entries.filter((e) => e.path !== path), { path, mode: '100644', content: new Uint8Array(canary) }]);
  return { dir, head, expected, path };
}

/**
 * How long the self-test waits for a stopped agent child process to exit: it awaits a pr-token request in flight (INFLIGHT_WAIT_MS,
 * live-9: longer than the issuer's own GitHub deadlines) and revokes its tokens (a GitHub call, GITHUB_CALL_TIMEOUT_MS).
 */
export const AGENT_STOP_S = Math.ceil((INFLIGHT_WAIT_MS + GITHUB_CALL_TIMEOUT_MS) / 1000);

/** live-8b: stops the agent child (SIGTERM: it revokes its tokens and exits 143), SIGKILL after AGENT_STOP_S. */
function stopChild(child) {
  return new Promise((r) => {
    if (child.exitCode !== null || child.signalCode !== null) { r(); return; } // already gone
    const t = setTimeout(() => child.kill('SIGKILL'), AGENT_STOP_S * 1000);
    child.once('close', () => { clearTimeout(t); r(); });
    child.kill('SIGTERM');
  });
}

/** The named lines of `riftseal-agent request` (src/agent/request.js). */
const AGENT_LINES = {
  approval: /^approval request ([A-Za-z0-9_-]{16}): /m,
  token: /^github: an installation token of the executor PR App \(installation (\d+), (\S+) only\), expires (\S+); held in this process only$/m,
  tree: /^tree: ([0-9a-f]{40}) on ([0-9a-f]{40}) \(\d+ files, tree_sha256 ([0-9a-f]{64})\)$/m,
  permit: /^permit: jti ([0-9a-f]{32}), display_digest ([0-9a-f]{64}), /m,
  window: /^activation window ends: (\S+) /m,
  pr: /^pr: (\S+) \(#(\d+), branch (\S+), head ([0-9a-f]{40})\)$/m,
};

/** receipt-ref-1c: how the agent child ended: its exit code, or the signal that stopped it (a signalled child has no exit code). */
export const childEnded = (code, signal) => (code === null ? `was stopped by ${signal}` : `exited ${code}`);

/**
 * agent-auth-3: `riftseal-agent request` as a child process: the agent directory is all it gets (its arguments: the directory, the
 * canary tree, the message, the branch; its environment: PATH only). The self-test approves on the
 * page API as soon as the child names its approval request. @returns the child's stdout and the parsed lines
 */
function runAgentRequest(d, o, { tree, message, branch, approver, ctx = {}, deadline = null, timeoutS = null }) {
  // the GitHub API comes from the agent directory's agent.json (the provisioning wrote it), not from the environment
  const env = { PATH: process.env.PATH ?? '/usr/bin:/bin' };
  const child = spawn(process.execPath, [AGENT_BIN, 'request', '--agent-dir', d.agentDir, '--tree', tree, '--message', message, '--branch', branch], { cwd: d.agentDir, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = ''; let stderr = ''; let approving = null; let approvalError = null; let killTimer = null;
  // hygiene-2 (4): the child gets the time left of the self-test's limit; at its end it is stopped (SIGTERM: it revokes its tokens
  // and exits 143), SIGKILL after AGENT_STOP_S (src/bounded-stop.js), and the FAIL line says so
  let timedOut = null;
  const limit = deadline === null ? null : setTimeout(() => {
    timedOut = { killed: false };
    boundedStop(child, { graceMs: AGENT_STOP_S * 1000, onKill: () => { timedOut.killed = true; } });
  }, Math.max(0, deadline - Date.now()));
  // live-8b: the child is the self-test's to stop on a signal, and a failure carries what it printed (its pr and permit lines)
  ctx.child = child;
  return new Promise((done, failWith) => {
    const fail = (e) => failWith(Object.assign(e, { stdout }));
    child.stdout.on('data', (c) => {
      stdout += c;
      ctx.childStdout = stdout; // live-8d: what the child printed, for the signal handler's noteAgent
      const m = AGENT_LINES.approval.exec(stdout);
      // agent-auth-3: a failed approval stops the child with SIGTERM (it revokes its tokens and exits 143); the self-test waits for
      // its exit, at most AGENT_STOP_S, then SIGKILL (a token that could not be revoked then lives until its expiry: said in the line)
      if (m && !approving) {
        approving = approveAsBrowser(d, approver, m[1]).catch((e) => {
          approvalError = e;
          child.kill('SIGTERM');
          killTimer = setTimeout(() => child.kill('SIGKILL'), AGENT_STOP_S * 1000);
        });
      }
    });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('error', (e) => fail(new SelftestError(`riftseal-agent request did not start: ${e.message}`)));
    child.on('close', async (code, signal) => {
      ctx.child = null;
      clearTimeout(limit);
      await approving;
      clearTimeout(killTimer);
      const last = stderr.trim().split('\n').at(-1) ?? '';
      if (timedOut) { fail(new SelftestError(`riftseal-agent request did not end within the self-test's time limit (${timeoutS} s in all): stopped with SIGTERM${timedOut.killed ? `, then SIGKILL after ${AGENT_STOP_S} s (its tokens may not be revoked)` : ` (${childEnded(code, signal)})`}${last ? `: ${last}` : ''}`)); return; }
      if (approvalError) { fail(new SelftestError(`${approvalError.message}; riftseal-agent request stopped (${signal === 'SIGKILL' ? `SIGKILL after ${AGENT_STOP_S} s: its tokens may not be revoked` : `exit ${code}: ${last}`})`)); return; }
      if (code !== 0) { fail(new SelftestError(`riftseal-agent request ${childEnded(code, signal)}: ${last}`)); return; }
      const got = Object.fromEntries(Object.entries(AGENT_LINES).map(([k, re]) => [k, re.exec(stdout)]));
      const missing = Object.keys(got).filter((k) => !got[k]);
      if (missing.length) { fail(new SelftestError(`riftseal-agent request printed no ${missing.join(', ')} line`)); return; }
      done({ stdout, got });
    });
  });
}

/**
 * live-8b: the one cleanup of every branch (PASS, every FAIL, a timeout, SIGINT / SIGTERM): what the run knows when it is called (the
 * PR number and the branch from the agent's own lines too, live-8b: (a) failed after the agent's PR), each item said as found: an
 * unmerged PR closed (closing also takes an entry out of the merge queue), a merged one left, one that did not exist; a branch
 * deleted or not there; a Permit issued and not consumed named. The calls carry the executor PR App's identity, the one the PR was
 * opened with (a fresh installation token; the agent's own was revoked at its exit); a call it cannot make leaves the item as it
 * is, said with the reason. Never throws. @returns the cleanup line
 */
export async function cleanUp(d, base, ctx) { // exported for the tests (test/selftest.test.js)
  const done = [];
  const call = async (what, method, path, body, { absent = null, refused = what } = {}) => {
    try {
      const r = await d.agentGh.call(method, path, body ? { body } : {});
      // live-8: deleting a branch that does not exist answers 422 (GitHub: "Reference does not exist") or 404: not "deleted"
      if (absent && [404, 422].includes(r.status)) done.push(`${absent} (DELETE answered HTTP ${r.status})`);
      else if (r.status >= 200 && r.status < 300) done.push(`${what} ok`);
      // live-8d: a refused call left the item as it was: said so, not "deleted HTTP 401" / "closed HTTP 422"
      else done.push(`${refused} (HTTP ${r.status})`);
    } catch (e) { done.push(`${what} failed (${e.message})`); }
  };
  const closePr = async (label, number) => {
    let p;
    try { p = await d.agentGh.call('GET', `${base}/pulls/${number}`); } catch (e) { done.push(`${label} #${number} left open: the PR App identity could not read it (${e.message})`); return; }
    if (p.status === 404) { done.push(`${label} #${number} did not exist`); return; }
    // live-8d: the PR App identity cannot read it (an expired or refused credential): no PATCH, the PR is left as it is
    if (p.status === 401 || p.status === 403) { done.push(`${label} #${number} left open: the PR App identity could not read it (HTTP ${p.status})`); return; }
    if (p.status === 200 && p.body.merged) { done.push(`${label} #${number} merged, left as is`); return; }
    if (p.status === 200 && p.body.state === 'closed') { done.push(`${label} #${number} already closed`); return; }
    await call(`${label} #${number} closed`, 'PATCH', `${base}/pulls/${number}`, { state: 'closed' }, { refused: `${label} #${number} left open` });
  };
  const number = ctx.pr?.number ?? ctx.prNumber ?? null;
  if (number) await closePr('PR', number);
  if (ctx.replay) await closePr('replay PR', ctx.replay.pr.number);
  for (const b of [ctx.branch, ctx.replay && `${ctx.branch}-replay`].filter(Boolean)) await call(`branch ${b} deleted`, 'DELETE', `${base}/git/refs/heads/${b}`, undefined, { absent: `branch ${b} did not exist, nothing to delete`, refused: `branch ${b} not deleted` });
  // live-7: a Permit issued and never consumed by a merge stays behind at the issuer until it expires; the cleanup names it (live-8b:
  // also when only the agent's permit line names it)
  const jti = ctx.permit ? hex(ctx.permit.get(7)) : ctx.jti ?? null;
  if (jti && !ctx.mergeSha) done.push(`Permit jti ${jti} abandoned (issued, not consumed; it expires with its activation window)`);
  // deploy-gate-2: a deployment the step left pending (no Permit handed to the gate): the gate rejects it at the end of its window
  if (ctx.deploy && !ctx.deploy.jti) done.push(`deployment run ${ctx.deploy.runId} on ${ctx.deploy.environment}: riftseal-agent deploy printed no approved line (if the deployment is still pending, the gate answers it rejected at the end of its window, RIFTSEAL_RUNTIME_DEPLOY_WAIT_S)`);
  return done.length ? done.join(', ') : 'nothing to clean up';
}

/** live-8b: the PR number and the jti from the agent's own lines, as soon as it printed them (also when the run fails afterwards). */
function noteAgent(ctx, stdout) {
  const pr = AGENT_LINES.pr.exec(stdout ?? '');
  if (pr) ctx.prNumber = Number(pr[2]);
  const permit = AGENT_LINES.permit.exec(stdout ?? '');
  if (permit) ctx.jti = permit[1];
}

/** A commit with the Permit trailers on `parent`, a branch for it, and the PR. */
async function pullRequest(d, { parent, treeOid, trailers, branch, title }) {
  const { owner, repo, ref } = d.config.scope;
  const base = `/repos/${owner}/${repo}`;
  const commit = ok(await d.agentGh.call('POST', `${base}/git/commits`, { body: { message: `${title}\n\n${trailers}\n`, tree: treeOid, parents: [parent] } }), 'commit');
  ok(await d.agentGh.call('POST', `${base}/git/refs`, { body: { ref: `refs/heads/${branch}`, sha: commit.sha } }), 'branch');
  const pr = ok(await d.agentGh.call('POST', `${base}/pulls`, { body: { title, head: branch, base: ref.replace(/^refs\/heads\//, '') } }), 'pull request');
  return { head: commit.sha, pr };
}

/**
 * @param o { envFile, baseDir, agentDir, authenticatorPath, yes, ask, out, now () => s, transport (tests only: the mock's GitHub
 *   API, also handed to the agent's child process), timeoutS, pollS, sleep (ms) => Promise, deployWorkflow (the (f) step's workflow
 *   file, default DEPLOY_WORKFLOW) }
 * @returns { rows, exitCode }
 */
export async function runSelftest(o) {
  const rows = [];
  // deploy-gate-2: `pass` 'skip' is a step that did not apply (said by name; not a FAIL)
  const word = (pass) => (pass === 'skip' ? 'SKIP' : pass ? 'PASS' : 'FAIL');
  const row = (step, pass, detail, summary = null) => { rows.push({ step, pass, detail, summary }); o.out(`${word(pass)} ${step}: ${detail}\n`); };
  const sleep = o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  const until = clock({ timeoutS: o.timeoutS ?? DEFAULT_TIMEOUT_S, pollS: o.pollS ?? DEFAULT_POLL_S, sleep, now: o.now, stopped: () => ctx.stopping ?? null });
  const pause = () => sleep((o.pollS ?? DEFAULT_POLL_S) * 1000);
  const d = deployment(o);
  const { owner, repo, ref } = d.config.scope;
  const base = `/repos/${owner}/${repo}`;
  o.out(`The self-test performs a real merge into ${owner}/${repo} ${ref}: a canary file ${canaryLine(d.mandate.payload.get('scope')?.get('visible_paths'))}, a PR and a merge queue entry, approved by the ${SOFTWARE_MARKER}.\n`);
  if (!o.yes && (await o.ask('Type "yes" to run it: ')).trim() !== 'yes') { o.out('not run: the answer was not "yes"\n'); return { rows, exitCode: 1 }; }
  const stamp = `${o.now()}-${randomBytes(3).toString('hex')}`;
  const ctx = {};
  // live-8b: one cleanup, its line written once, whoever calls it first: the end of the steps (PASS, a FAIL, a timeout) or a signal
  let cleaning = null;
  const cleanupOnce = () => (cleaning ??= cleanUp(d, base, ctx).then((line) => { o.out(`cleanup: ${line}\n`); return line; }));
  // live-8b: SIGINT / SIGTERM (when the caller passes the process): the agent child stopped first (it revokes its own tokens), then
  // its lines read (live-8d), the cleanup, a line, and exit 130 / 143; the steps stop at their next wait or step
  const handlers = Object.fromEntries(Object.entries(SIGNAL_EXIT).map(([sig, code]) => [sig, () => {
    ctx.stopping = sig;
    ctx.interrupted = (async () => {
      // live-8d: the child stopped and closed first, then its lines read (the PR number and the jti it printed), then the cleanup
      if (ctx.child) await stopChild(ctx.child);
      noteAgent(ctx, ctx.childStdout);
      await cleanupOnce();
      o.out(`selftest: interrupted (${sig}); cleanup done\n`);
      o.exit?.(code);
    })();
  }]));
  for (const [sig, fn] of Object.entries(handlers)) o.signals?.once(sig, fn);
  const steps = [
    ['(a) the agent\'s PR (riftseal-agent request)', async () => {
      if (!d.credential) throw new SelftestError(NO_PR_APP);
      const approver = approverOf(d);
      ctx.branch = `riftseal-selftest-${stamp}`;
      const canary = await canaryDirectory(d, stamp);
      let r;
      try {
        r = await runAgentRequest(d, o, { tree: canary.dir, message: `riftseal selftest ${stamp}`, branch: ctx.branch, approver, ctx, deadline: until.deadline, timeoutS: until.timeoutS });
      } catch (e) { noteAgent(ctx, e.stdout); throw e; } finally { rmSync(canary.dir, { recursive: true, force: true }); }
      noteAgent(ctx, r.stdout);
      const [, treeOid, parent, treeHex] = r.got.tree;
      ctx.parent = parent; ctx.treeOid = treeOid; ctx.head = r.got.pr[4]; ctx.prNumber = Number(r.got.pr[2]);
      ctx.approvalPath = `the approver service ${approver.cfg.origin}`;
      // the agent read the head itself: the canary tree is the one the self-test built only on that same head
      if (parent !== canary.head || treeHex !== hex(canary.expected)) throw new SelftestError(`the agent's tree ${treeOid} on ${parent} is not the canary tree on ${canary.head} (the protected ref moved meanwhile?)`);
      const pr = ok(await d.agentGh.call('GET', `${base}/pulls/${ctx.prNumber}`), 'pull request');
      ctx.pr = pr;
      const who = await d.credential.identity().catch(() => null);
      return `tree ${treeOid} on ${parent}, PR #${ctx.prNumber} by riftseal-agent request (a child process with the agent directory only: no App key, no executor or issuer key, no GitHub token of its own); agent identity: the PR's author ${pr.user?.login ?? '—'}, with a token of the App installation ${r.got.token[1]}${who?.slug ? ` (${who.slug})` : ''} issued to the workload by the executor, expiring ${r.got.token[3]}`;
    }],
    ['(b) approvals and the Permit over mTLS', async () => {
      // the Permit the agent got: by the PR head's trailers on the chain (the executor published it), verified with the issuer key
      const commit = ok(await d.agentGh.call('GET', `${base}/git/commits/${ctx.head}`), 'the PR head commit');
      const t = permitTrailers(commit.message);
      if (!t.ok) throw new SelftestError(`the PR head ${ctx.head}: ${t.reason}`);
      const found = await findPermit(d.clients.check, d.config.scope.chain, t.permitDigest, { jti: t.jti });
      if (!found) throw new SelftestError(`the Permit ${t.permitDigest} of the PR head is not on the chain`);
      ctx.permitBytes = found.permitBytes;
      ctx.permit = decode(coseVerify(ctx.permitBytes, d.issuerPublic).payload);
      if (hex(ctx.permit.get(7)) !== t.jti) throw new SelftestError(`the chain's Permit is jti ${hex(ctx.permit.get(7))}, the PR head names ${t.jti}`);
      ctx.sealed = { pkg: found.packagePayload, digest: ctx.permit.get('package_digest') };
      const trailers = parseTrailers(commit.message);
      ctx.trailers = [...trailers].map(([k, v]) => `${k}: ${v}`).join('\n');
      const shown = (ctx.permit.get('approvals') ?? []).find((x) => x instanceof Map && Array.isArray(x.get('content')))?.get('content')[2];
      // live-7: the waits that need the activation still to come end with the Permit's activation window
      const w = activationWindow(ctx.permit);
      ctx.window = { notAfter: w.notAfter, expired: `the Permit's activation window has passed (${w.text})` };
      return `jti ${t.jti}, display_digest ${shown ? hex(shown) : '—'}, ${w.text}`;
    }],
    ['(c) PR, the hosted check on the PR head', async () => {
      const p = { head: ctx.head, pr: ctx.pr };
      ctx.pr = p.pr;
      const run = await prHeadCheck(d, until, o, ctx, p.head);
      ctx.prCheckUrl = run.html_url;
      hostedConclusion(run, 'the hosted check');
      // live 2026-11-19: the enqueue right after the hosted check was refused while the ruleset's other required checks were still
      // running ("2 of 3 required status checks have not succeeded"); every required check of the PR head is closed first
      ctx.required = await requiredChecks(d);
      const closed = await requiredChecksClosed(d, until, p.head, ctx.required, 'the required checks on the PR head', ctx.window);
      ctx.closed = closed;
      return `PR ${p.pr.html_url}, check run ${run.html_url}; required checks: ${checkList(closed)}`;
    }],
    ['(c) merge queue and merge', async () => {
      const attempts = await enqueueWithin(d, o, until, ctx, pause);
      // hygiene-2 (3): a PR closed without a merge, or one that left the merge queue (not in it on two reads in a row: one read may
      // lag the enqueue), ends the wait by name instead of the timeout
      let outOfQueue = 0;
      const merged = await until('the merge (GitHub may build the merge group minutes after the enqueue; measured once 12 minutes)', async () => {
        const p = ok(await d.agentGh.call('GET', `${base}/pulls/${ctx.pr.number}`), 'pull request');
        if (p.merged) return p;
        if (p.state === 'closed') throw new SelftestError(`the pull request #${ctx.pr.number} was closed without a merge (state closed) while the self-test waited for the merge; nothing was merged`);
        const q = await d.agentGh.call('POST', '/graphql', { body: { query: 'query($pullRequestId: ID!) { node(id: $pullRequestId) { ... on PullRequest { state merged isInMergeQueue } } }', variables: { pullRequestId: ctx.pr.node_id } } });
        const node = q.status === 200 ? q.body?.data?.node : null;
        if (node && node.merged !== true && node.isInMergeQueue === false) outOfQueue += 1; else outOfQueue = 0;
        if (outOfQueue >= 2) throw new SelftestError(`the pull request #${ctx.pr.number} left the merge queue without a merge (not in the merge queue on two reads in a row, state ${String(node.state).toLowerCase()}) while the self-test waited for the merge; nothing was merged`);
        return undefined;
      });
      ctx.mergeSha = merged.merge_commit_sha;
      const run = await checkRun(d, until, ctx.mergeSha, 'the hosted check on the merge group');
      ctx.mergeCheckUrl = run.html_url;
      hostedConclusion(run, 'the merge group check');
      ctx.checkCompletedAt = run.completed_at ?? null;
      const closed = await requiredChecksClosed(d, until, ctx.mergeSha, ctx.required, 'the required checks on the merge group');
      return `${attempts > 1 ? `enqueued on attempt ${attempts}; ` : ''}merged as ${ctx.mergeSha}, check run ${run.html_url}; required checks: ${checkList(closed)}; jti ${hex(ctx.permit.get(7))}: riftseal check completed ${isoUtc(ctx.checkCompletedAt)}`;
    }],
    ['(d) receipt verified', async () => {
      // receipt-ref-2 (D10, MIP-GIT-30): the receipt bundle as the receipt ref of the Permit repository carries it (read with the check
      // App, which reads that repository), checked with both verifiers; the runtime's receipt directory is a second measurement
      const jti = hex(ctx.permit.get(7));
      const { owner: co, repo: cr } = d.config.scope.chain;
      const path = receiptPath(jti);
      const published = await until(`${path} on ${RECEIPT_REF}`, async () => {
        const r = await d.clients.check.call('GET', `/repos/${co}/${cr}/contents/${path}`, { query: { ref: RECEIPT_REF.replace(/^refs\/heads\//, '') } });
        if (r.status === 404) return undefined;
        if (r.status !== 200) throw new SelftestError(`GET ${path} on ${RECEIPT_REF}: HTTP ${r.status}`);
        return { bytes: new Uint8Array(Buffer.from(r.body.content, 'base64')), blob: r.body.sha };
      });
      let bundle;
      try { bundle = loadBundleFile(published.bytes); } catch (e) { throw new SelftestError(`${path} on ${RECEIPT_REF}: ${e.message}`); }
      if (Buffer.compare(Buffer.from(bundle.permit ?? []), Buffer.from(ctx.permitBytes)) !== 0) throw new SelftestError(`${path} on ${RECEIPT_REF} carries another Permit than jti ${jti}`);
      const receipt = bundle.receipt;
      // recovery-pin-1b (U-203): judged with the deployment's own pin, not the bundle's pin.json; the comparison is reported
      // verifier-sweep-1: the comparison's three states, in the CLI's words (same; other trust-root keys; other spec_version only)
      const compared = COMPARED_TEXT[compareRoots(d.pin, bundle.pin)];
      const v = verifyBundle({ ...bundle, pin: d.pin });
      ctx.receiptDigest = createHash('sha256').update(receipt).digest('hex');
      if (v.exitCode !== 0) throw new SelftestError(`verifier exit ${v.exitCode} (${v.output?.receipt_verdict ?? 'no verdict'}) for receipt ${ctx.receiptDigest} (${path} on ${RECEIPT_REF})`);
      const py = await pythonVerify(published.bytes, { pin: d.pin });
      if (py.ran && (py.exitCode !== v.exitCode || py.json !== v.json)) throw new SelftestError(`the Python verifier gives exit ${py.exitCode} and ${py.json === v.json ? 'the same' : 'another'} output for ${path}, the JS exit ${v.exitCode} (MIP-VER-25)`);
      const pyText = py.ran ? 'Python exit 0, the same output' : `Python not run (${py.reason}; RIFTSEAL_PYTHON names the interpreter)`;
      // hygiene-1 (3): both verifiers or a FAIL (MIP-VER-25), and the runtime's own copy of the receipt is the second measurement
      const problems = py.ran ? [] : [`the Python verifier did not run (${py.reason}): MIP-VER-25 judges every receipt with both verifiers`];
      const short = py.ran ? [] : ['the Python verifier did not run'];
      // the second measurement: the runtime's receipt directory of this Permit, and its copy of the bundle
      const dir = d.rc.receiptDir;
      const local = existsSync(dir) ? readdirSync(dir).sort().reverse().find((n) => { try { return Buffer.compare(readFileSync(join(dir, n, 'permit.cose')), Buffer.from(ctx.permitBytes)) === 0; } catch { return false; } }) : undefined;
      const at = (f) => join(dir, local, f);
      const same = local && existsSync(at(BUNDLE_FILE_NAME)) && Buffer.compare(readFileSync(at(BUNDLE_FILE_NAME)), Buffer.from(published.bytes)) === 0;
      const localText = !local ? 'not found in the receipt directory' : same ? 'the receipt directory holds the same bundle.cbor' : 'the receipt directory holds another or no bundle.cbor';
      if (!local || !same) short.push(!local ? 'no receipt in the receipt directory' : 'another bundle.cbor in the receipt directory');
      if (!local) problems.push(`the receipt directory ${dir} holds no receipt of the Permit ${jti}: the runtime keeps every receipt there too`);
      else if (!same) problems.push(`the receipt directory ${dir} holds another bundle.cbor for the Permit ${jti} than ${path} on ${RECEIPT_REF} (or none: ${join(local, BUNDLE_FILE_NAME)})`);
      ctx.receiptSource = `${path} on ${RECEIPT_REF}, blob ${published.blob}`;
      const enforcement = decode(decode(receipt)[2]).get('enforcement') ?? '—';
      const text = `receipt sha256 ${ctx.receiptDigest} from ${ctx.receiptSource}; verifier exit 0 (JS; ${pyText}) with the deployment's own pin (compared: ${compared}), proves ${v.output.proves}, enforcement ${enforcement}, countersign ${v.output.countersign}; second measurement: ${localText}; ${timeline(ctx, local ? readObservation(at(OBSERVATION_FILE)) : null)}; approvals: ${ctx.approvalPath}`;
      if (problems.length) throw new SelftestError(`${problems.join('; ')}; ${text}`, { summary: short.join('; '), independent: true });
      return text;
    }],
    ['(e) replay of the same Permit refused', async () => {
      // the same Permit and evidence on a new commit with the same parent and tree (only the message differs), so the hosted check's
      // commit-shape check (MIP-GIT-11) passes and the second activation itself is what is refused
      const p = await pullRequest(d, { parent: ctx.parent, treeOid: ctx.treeOid, trailers: ctx.trailers, branch: `${ctx.branch}-replay`, title: `riftseal selftest ${stamp} replay` });
      ctx.replay = p;
      const run = await checkRun(d, until, p.head, 'the hosted check on the replay PR');
      if (run.conclusion === 'success') throw new SelftestError(`the second use of the Permit was accepted (check run ${run.html_url})`);
      // hygiene-1 (3): refused as the consumed Permit (the hosted check's sentence with this jti), not for any other reason
      const jti = hex(ctx.permit.get(7));
      const said = run.output?.summary || run.output?.title || 'no reason given';
      if (!said.includes(`the Permit is already consumed (jti ${jti},`)) throw new SelftestError(`the replay was refused (${run.conclusion}), but not as the consumed Permit ${jti}: the check run says "${said}" (check run ${run.html_url})`);
      return `refused (${run.conclusion}): ${said}; check run ${run.html_url}`;
    }],
    ['(f) the deployment gate (riftseal-agent deploy)', async () => deployGateStep(d, o, until, ctx, { SelftestError, approverOf, approveAsBrowser, agentBin: AGENT_BIN, workflow: o.deployWorkflow ?? DEPLOY_WORKFLOW })],
  ];
  for (const [name, fn] of steps) {
    if (ctx.stopping) break;
    // fail closed: any error of a step is its FAIL line (a SelftestError carries the measured reason, anything else its message)
    try { const r = await fn(); if (r?.skip) row(name, 'skip', r.skip); else row(name, true, r); } catch (e) {
      // receipt-ref-1c: under a signal the step's failure is the signal's own doing; its line is the signal's, not a FAIL row
      if (ctx.stopping) break;
      row(name, false, e instanceof SelftestError ? e.message : `${e?.name ?? 'Error'}: ${e?.message ?? e}`, e instanceof SelftestError ? e.summary : null);
      if (e instanceof SelftestError && e.independent) continue;
      break; // the later steps need the earlier ones
    }
  }
  // cleanup on every branch, the FAIL and timeout ones too (live-6: #41 stayed open after a timeout): an unmerged PR and the replay
  // PR are closed (closing also takes an entry out of the merge queue), the self-test branches deleted; the merge stays in history
  await cleanupOnce();
  for (const [sig, fn] of Object.entries(handlers)) o.signals?.removeListener(sig, fn);
  if (ctx.interrupted) { await ctx.interrupted; return { rows, exitCode: SIGNAL_EXIT[ctx.stopping] }; }
  const all = rows.length === steps.length && rows.every((r) => r.pass);
  o.out(['', 'SUMMARY', ...steps.map(([name]) => { const r = rows.find((x) => x.step === name); return `${r ? word(r.pass) : 'SKIP'} ${name}${r?.summary ? ` (${r.summary})` : ''}`; }),
    `PR: ${ctx.pr?.html_url ?? '—'}`, `check runs: ${[ctx.prCheckUrl, ctx.mergeCheckUrl].filter(Boolean).join(', ') || '—'}`, `receipt: ${ctx.receiptDigest ?? '—'}`,
    `approver credentials: ${SOFTWARE_MARKER}`, all ? 'selftest: PASS' : 'selftest: FAIL', ''].join('\n'));
  return { rows, exitCode: all ? 0 : 1 };
}
