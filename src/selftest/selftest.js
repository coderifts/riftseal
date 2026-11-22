// `riftseal selftest`: the onboarding acceptance run of the hosted solo profile, next to a running `riftseal-github serve`, in the role
// of the agent. It reads the deployment from the provisioned environment file and performs a real merge in the work repository:
//   (a) a canary tree pushed to the work repo with the agent's own GitHub access (RIFTSEAL_SELFTEST_GITHUB_TOKEN; never logged);
//   (b) the issuer nonce (POST /v1/approval), two approvals from the software authenticator over the rendering of the sealed binding,
//       and the Permit request over mTLS with the agent certificate;
//   (c) the Permit published to the chain repo (executor App), the PR with the trailers, the hosted check's run on the PR head, the PR
//       enqueued into the merge queue (GraphQL enqueuePullRequest), the merge;
//   (d) the receipt from the runtime's receipt directory, verified here (the bundle from the runtime files and the issuer snapshots);
//   (e) replay: a second PR with the same Permit must be refused by the hosted check (the code is printed);
//   (f) the summary: one PASS / FAIL line per step, the URLs and the receipt digest; exit 0 only if every line is PASS.
// Every wait has one deadline (default 10 minutes in all) and fails closed on it.
import { createHash, createPrivateKey, createPublicKey, randomBytes, X509Certificate } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { decode, encode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { digest } from '../digest.js';
import { thumbprint, coseKeyFromKeyObject } from '../thumbprint.js';
import { githubConfig, GithubConfigError } from '../issuer/github/config.js';
import { appClients } from '../issuer/github/live.js';
import { restClient } from '../issuer/github/rest.js';
import { CONSUMPTION_POINT_ID, OBSERVATION_FILE, RUNTIME_FILES, RUNTIME_KEYS, runtimeConfig } from '../issuer/github/runtime.js';
import { targetScopeHash } from '../issuer/activation.js';
import { sealPackage, gitBinding } from '../executor/package.js';
import { permitRequest, assembleBundle } from '../executor/stub.js';
import { activationEvidence } from '../executor/receipt.js';
import { issuerClient } from '../executor/client.js';
import { trailerBlock } from '../executor/github-hook/trailers.js';
import { publishPermit, permitDigest } from '../executor/github-hook/permit-chain.js';
import { fetchTree, treeSha256 } from '../executor/github-hook/tree.js';
import { CHECK_NAME } from '../executor/github-hook/hosted-check.js';
import { approverRequest } from '../approver/approval.js';
import { rulesetsFor, requiredChecksOf } from '../issuer/github/preflight.js';
import { loginWriterStatus, readWriteCollaborators } from '../issuer/github/inventory.js';
import { pinnedRegistry } from '../xlt/pinned.js';
import { BUILTINS, descriptorOf } from '../xlt/registry.js';
import { TestAuthenticator } from '../ui/test-authenticator.js';
import { verifyBundle } from '../verifier/index.js';
import { loadSoftwareAuthenticator, softwareAssertion, SOFTWARE_MARKER } from '../provision/software-authenticator.js';
import { approverConfig, ApproverConfigError } from '../approver/config.js';
import { approverAgentClient, approverPageClient } from '../approver/client.js';
import { probeWebhook } from '../executor/github-hook/probe.js';
import { LEEWAY } from '../issuer/constants.js';

export const TOKEN_ENV = 'RIFTSEAL_SELFTEST_GITHUB_TOKEN';
// live-6: the merge queue built the group 12 minutes after the enqueue once (coderifts/demo); 600 s was shorter than that
export const DEFAULT_TIMEOUT_S = 1800;
export const DEFAULT_POLL_S = 3;
/** The Permit request waits for the issuer's own GitHub fetch (MIP-XLT-10): at most 120 s and never more than --timeout. */
export const PERMIT_TIMEOUT_S = 120;
const CANARY_FILE = 'riftseal-selftest.txt';
const GIT = descriptorOf(BUILTINS.find((t) => t.kind === 'git'));
const M = (e) => new Map(e);
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

/**
 * agent-auth-1: the agent's GitHub credential, behind one interface, so that the kind of credential changes without touching the
 * calls. `authorization()` gives the Authorization header of one call (a token that renews, such as an App installation token,
 * fits); `kind` is `user` (a personal or OAuth token of an account: GET /user names it) or `app` (an installation token:
 * `identity()` gives { installationId, slug }).
 */
export function envTokenCredential(processEnv) {
  const token = processEnv[TOKEN_ENV];
  if (!token) throw new SelftestError(`${TOKEN_ENV} is not set: the agent pushes the canary tree and opens the PR with its own GitHub access`);
  return { kind: 'user', source: TOKEN_ENV, authorization: async () => `token ${token}` };
}

/**
 * agent-auth-2a (D4): the executor's PR App as the agent's credential: an installation token of one hour from the GithubApp client
 * (renewed before it expires); the App's private key stays on the deployment's side. The identity is the installation and the
 * App's slug as GitHub names it.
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

/** The agent's GitHub client: every agent-side call of the self-test goes through it, with the credential's header. */
export function agentClient(rest, credential) {
  return { call: async (method, path, o = {}) => rest.call(method, path, { ...o, auth: await credential.authorization() }) };
}

/**
 * agent-auth-1: who the agent is on GitHub, and where it stands in the inventory's writer count (the inventory's own rule,
 * loginWriterStatus, over the collaborators the inventory App reads). The line informs; it never fails the step.
 * @param d { credential, agentGh, clients: { inventory }, config: { scope } }
 */
export async function agentIdentity(d) {
  if (d.credential.kind === 'app') {
    const who = await d.credential.identity();
    return `agent identity: the App installation ${who.installationId} (${who.slug}), an installation token, not an account's`;
  }
  const u = await d.agentGh.call('GET', '/user');
  const login = u.status === 200 && typeof u.body?.login === 'string' ? u.body.login : null;
  if (!login) return `agent identity: not measured (GET /user answered ${u.status || 'nothing'})`;
  const collab = await readWriteCollaborators(d.clients.inventory, d.config.scope);
  if (!collab.ok) return `agent identity: ${login}; its place in the writer count is not measured (${collab.reason})`;
  const status = loginWriterStatus(login, { collaborators: collab.collaborators, ownerLogin: d.config.scope.ownerLogin });
  if (status === 'owner') return `agent identity: ${login}, the installation's owner login (exempt from the writer count)`;
  if (status === 'counted') return `agent identity: ${login}, a collaborator with write access (counted as a writer outside the executor)`;
  return `agent identity: ${login}, not a collaborator with write access (not counted as a writer)`;
}

export class SelftestError extends Error {
  constructor(message) { super(message); this.name = 'SelftestError'; }
}

/** The environment file of the provisioning (KEY=value lines, `#` comments). */
export function readEnvFile(path) {
  let text;
  try { text = readFileSync(path, 'utf8'); } catch { throw new SelftestError(`the environment file ${path} cannot be read`); }
  return Object.fromEntries(text.split('\n').filter((l) => l && !l.startsWith('#') && l.includes('=')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
}

/** The deployment as the agent and the executor on this machine see it. */
function deployment({ envFile, baseDir, agentDir, authenticatorPath, processEnv, transport, now, credential: given = null }) {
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
  const executorKey = createPrivateKey(read(join(baseDir, RUNTIME_KEYS.executor)));
  const issuerPublic = createPublicKey(createPrivateKey(read(join(baseDir, RUNTIME_KEYS.issuer))));
  const cert = read(join(agentDir, 'agent.cert.pem'));
  const workloadId = /URI:(spiffe:\/\/[^,\s]+)/.exec(new X509Certificate(cert).subjectAltName ?? '')?.[1];
  if (!workloadId) throw new SelftestError('the agent certificate has no SPIFFE URI SAN');
  const listen = /^(.*):(\d+)$/.exec(env.RIFTSEAL_ISSUER_LISTEN);
  const rest = restClient({ baseUrl: transport?.baseUrl ?? config.baseUrl, ca: transport?.ca ?? config.ca });
  const clients = appClients(config, { baseDir, now, transport });
  // agent-auth-2a: a configured PR App is the agent's credential; without it the token of an account (the default, unchanged)
  const credential = given ?? (clients.pr ? appCredential(clients.pr) : envTokenCredential(processEnv));
  const agentGh = agentClient(rest, credential);
  return {
    env, config, rc, policy, mandate, executorKey, issuerPublic, workloadId, agentGh, credential, baseDir,
    agentTls: { key: read(join(agentDir, 'agent.key.pem')), cert },
    clients,
    issuer: issuerClient({ host: listen[1], port: Number(listen[2]), tls: { key: read(join(agentDir, 'agent.key.pem')), cert, ca: read(join(agentDir, 'issuer-ca.pem')) } }),
    creds: loadSoftwareAuthenticator(authenticatorPath),
    ownerPin: { kid: thumbprint(coseKeyFromKeyObject(ownerKey)), coseKey: coseKeyFromKeyObject(ownerKey) },
    issuerPin: { kid: thumbprint(coseKeyFromKeyObject(issuerPublic)), coseKey: coseKeyFromKeyObject(issuerPublic) },
    historyBytes: new Uint8Array(read(join(rc.dir, RUNTIME_FILES.mandateHistory))),
  };
}

/**
 * One deadline for every wait; `until` polls `probe` until it returns a value (not undefined) or the deadline passes (fail closed).
 * live-7: a wait may also end at `notAfter` (seconds on the self-test clock `now`), with the `expired` text: the Permit's
 * activation window (measured 2026-11-21: a wait that outlived it ended in "expired Permit" at the issuer).
 */
function clock({ timeoutS, pollS, sleep, now }) {
  const deadline = Date.now() + timeoutS * 1000;
  return async function until(what, probe, { notAfter = null, expired = null } = {}) {
    for (;;) {
      const v = await probe();
      if (v !== undefined) return v;
      if (notAfter !== null && now() > notAfter) throw new SelftestError(expired);
      if (Date.now() >= deadline) throw new SelftestError(`timeout waiting for ${what} (the self-test waits at most ${timeoutS} s in all)`);
      await sleep(pollS * 1000);
    }
  };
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

/** An issuer refusal as the response gives it: the HTTP status, and the MIP-PROTO-8 code, field_path and hint when the body has them. */
function refusal(what, r) {
  const g = (k) => (r.body instanceof Map ? r.body.get(k) : undefined);
  const parts = [`HTTP ${r.status}`, g('code'), g('field_path') !== undefined ? `field_path ${g('field_path') || '(empty)'}` : null].filter(Boolean);
  return `${what} refused: ${parts.join(' ')}${g('hint') ? `: ${g('hint')}` : ''}`;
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
    const run = r.status === 200 ? (r.body.check_runs ?? []).find((x) => x.status === 'completed') : null;
    return run ?? undefined;
  }, window);
}

/** Whether `sha` carries any check run of the hosted check (queued, in progress or completed). */
async function anyHostedRun(d, sha) {
  const { owner, repo } = d.config.scope;
  const path = `/repos/${owner}/${repo}/commits/${sha}/check-runs`;
  const r = await d.agentGh.call('GET', path, { query: { check_name: CHECK_NAME } });
  finalRead(r, path);
  return r.status === 200 && (r.body.check_runs ?? []).length > 0;
}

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

/** The required checks of the protected branch, from the work repo's rulesets (the preflight's source), read with the agent token. */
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
    const good = done.find((x) => CHECK_PASSED.includes(x.conclusion));
    if (good) { out.push({ name: c.context, conclusion: good.conclusion }); continue; }
    const status = c.integration_id == null ? (st.body.statuses ?? []).find((x) => x.context === c.context) : null;
    if (status && ['failure', 'error'].includes(status.state)) throw new SelftestError(`the required check "${c.context}" (commit status) is ${status.state} on ${sha}`);
    if (status?.state === 'success') { out.push({ name: c.context, conclusion: 'success (status)' }); continue; }
    waiting = true; // not yet closed: wait
  }
  return waiting ? undefined : out;
}

const checkList = (l) => l.map((c) => `${c.name} ${c.conclusion}`).join(', ');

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

/**
 * approver-2: the approvals through the approver service: the agent puts down the binding over the service's mTLS API, the
 * software authenticator plays the browser on the page API (the options, the assertion), the agent takes the records.
 */
async function approveViaService(d, pkg, material) {
  let cfg;
  try { cfg = approverConfig(d.env); } catch (e) {
    if (e instanceof ApproverConfigError) throw new SelftestError(`approver service: ${e.message}`);
    throw e;
  }
  let ca;
  try { ca = readFileSync(resolve(d.baseDir, cfg.tlsCert)); } catch { throw new SelftestError(`approver service: ${cfg.tlsCert} cannot be read`); }
  const agent = approverAgentClient({ port: cfg.agentPort, rpId: cfg.rpId, ca, ...d.agentTls });
  const page = approverPageClient({ port: cfg.port, rpId: cfg.rpId, origin: cfg.origin, ca });
  const said = (what, r) => `approver service: ${what}: HTTP ${r.status}${r.json?.error ? `: ${r.json.error}` : ''}`;
  let put;
  try { put = await agent.submit({ package_hex: Buffer.from(encode(pkg)).toString('hex'), binding_index: 0, material, count: 2 }); } catch (e) { throw new SelftestError(`approver service: the agent API on port ${cfg.agentPort} does not answer (${e.message}); is riftseal-approver serve running?`); }
  if (put.status !== 201) throw new SelftestError(said('the approval request', put));
  for (const who of ['approver1', 'approver2']) {
    const o = await page.options(put.json.id);
    if (o.status !== 200) throw new SelftestError(said('the approval options', o));
    const a = await page.assertion(put.json.id, softwareAssertion(d.creds[who], o.json.publicKey, { origin: cfg.origin, rpId: cfg.rpId }));
    if (a.status !== 200) throw new SelftestError(said(`the approval of ${who}`, a));
  }
  const done = await agent.take(put.json.id);
  if (done.status !== 200 || done.json?.state !== 'ready') throw new SelftestError(said('the approval records', done));
  const recs = done.json.records_hex.map((h) => decode(new Uint8Array(Buffer.from(h, 'hex'))));
  return { recs, shown: recs[0].get('content')[2] };
}

/** Closes the unmerged self-test PRs and deletes the self-test branches; never throws. @returns the cleanup line */
async function cleanUp(d, base, ctx) {
  const done = [];
  const call = async (what, method, path, body) => {
    try {
      const r = await d.agentGh.call(method, path, body ? { body } : {});
      done.push(`${what} ${r.status >= 200 && r.status < 300 ? 'ok' : `HTTP ${r.status}`}`);
    } catch (e) { done.push(`${what} failed (${e.message})`); }
  };
  if (ctx.pr) {
    const p = await d.agentGh.call('GET', `${base}/pulls/${ctx.pr.number}`).catch(() => null);
    if (p?.status === 200 && p.body.merged) done.push(`PR #${ctx.pr.number} merged, left as is`);
    else await call(`PR #${ctx.pr.number} closed`, 'PATCH', `${base}/pulls/${ctx.pr.number}`, { state: 'closed' });
  }
  if (ctx.replay) await call(`replay PR #${ctx.replay.pr.number} closed`, 'PATCH', `${base}/pulls/${ctx.replay.pr.number}`, { state: 'closed' });
  for (const b of [ctx.branch, ctx.replay && `${ctx.branch}-replay`].filter(Boolean)) await call(`branch ${b} deleted`, 'DELETE', `${base}/git/refs/heads/${b}`);
  // live-7: a Permit issued and never consumed by a merge stays behind at the issuer until it expires; the cleanup names it
  if (ctx.permit && !ctx.mergeSha) done.push(`Permit jti ${hex(ctx.permit.get(7))} abandoned (issued, not consumed; it expires with its activation window)`);
  return done.length ? done.join(', ') : 'nothing to clean up';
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
 * @param o { envFile, baseDir, agentDir, authenticatorPath, yes, ask, out, processEnv, now () => s, transport (tests only),
 *   timeoutS, pollS, sleep (ms) => Promise, credential (the agent's GitHub credential; default: envTokenCredential(processEnv)) }
 * @returns { rows, exitCode }
 */
export async function runSelftest(o) {
  const rows = [];
  const row = (step, pass, detail) => { rows.push({ step, pass, detail }); o.out(`${pass ? 'PASS' : 'FAIL'} ${step}: ${detail}\n`); };
  const until = clock({ timeoutS: o.timeoutS ?? DEFAULT_TIMEOUT_S, pollS: o.pollS ?? DEFAULT_POLL_S, sleep: o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))), now: o.now });
  const d = deployment(o);
  const { owner, repo, ref, repositoryId } = d.config.scope;
  const base = `/repos/${owner}/${repo}`;
  o.out(`The self-test performs a real merge into ${owner}/${repo} ${ref}: a canary file ${CANARY_FILE}, a PR and a merge queue entry, approved by the ${SOFTWARE_MARKER}.\n`);
  if (!o.yes && (await o.ask('Type "yes" to run it: ')).trim() !== 'yes') { o.out('not run: the answer was not "yes"\n'); return { rows, exitCode: 1 }; }
  const stamp = `${o.now()}-${randomBytes(3).toString('hex')}`;
  const ctx = {};
  const steps = [
    ['(a) canary tree in the work repo', async () => {
      const head = ok(await d.agentGh.call('GET', `${base}/git/ref/${ref.replace(/^refs\//, '')}`), 'protected ref');
      ctx.parent = head.object.sha;
      const parentCommit = ok(await d.agentGh.call('GET', `${base}/git/commits/${ctx.parent}`), 'base commit');
      const blob = ok(await d.agentGh.call('POST', `${base}/git/blobs`, { body: { content: Buffer.from(`riftseal selftest ${stamp}\n`).toString('base64'), encoding: 'base64' } }), 'blob');
      ctx.treeOid = ok(await d.agentGh.call('POST', `${base}/git/trees`, { body: { base_tree: parentCommit.tree.sha, tree: [{ path: CANARY_FILE, mode: '100644', type: 'blob', sha: blob.sha }] } }), 'tree').sha;
      ctx.treeSha256 = treeSha256(await fetchTree(d.agentGh, { owner, repo }, ctx.treeOid));
      // agent-auth-1: who pushed it, measured (the line informs, it does not fail the step)
      return `tree ${ctx.treeOid} on ${ctx.parent}; ${await agentIdentity(d).catch((e) => `agent identity: not measured (${e.message})`)}`;
    }],
    ['(b) approvals and the Permit over mTLS', async () => {
      const targetScope = M([['repository_id', repositoryId], ['installation_id', d.config.apps.check.installationId], ['ref', ref], ['repository_full_name', `${owner}/${repo}`]]);
      ctx.targetScope = targetScope;
      ctx.sealed = sealPackage({
        bindings: [gitBinding({ repositoryId, ref, parentOid: raw(ctx.parent), treeSha256: ctx.treeSha256, domain: `github:${owner}/${repo}#selftest-${stamp}` })],
        policyDigest: digest('policy-digest', d.policy.raw), mandateDigest: digest('mandate-digest', d.mandate.raw), workloadId: d.workloadId, executorId: 'riftseal-selftest',
        expiresAt: o.now() + 3600, commitments: [{ path: ['base_versions', ref], value: ctx.parent }], translators: [GIT],
      });
      const material = { kind: 'git', body: { repository_id: repositoryId, ref, parent_oid: ctx.parent, tree_sha256: hex(ctx.treeSha256) } };
      const registry = pinnedRegistry({ policy: d.policy.payload, mandate: d.mandate.payload });
      let recs = []; let shown = null;
      // approver-2: through the approver service when the deployment configures it (its agent API), else the direct path
      if (d.env.RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT !== undefined) {
        ({ recs, shown } = await approveViaService(d, ctx.sealed.pkg, material));
        ctx.approvalPath = `the approver service ${d.env.RIFTSEAL_RUNTIME_APPROVAL_ORIGIN}`;
      } else ctx.approvalPath = 'direct, the software authenticator signing (no approver service configured)';
      if (!recs.length) for (const who of ['approver1', 'approver2']) {
        const n = await d.issuer.call('POST', '/v1/approval', M([['mip_version', 'riftseal-mip/1.0'], ['kind', 'nonce']]));
        if (n.status !== 200) throw new SelftestError(refusal('approval nonce', n));
        const a = approverRequest({ pkg: ctx.sealed.pkg, bindingIndex: 0, material, policy: d.policy.payload, mandate: d.mandate.payload, nonce: n.body.get('nonce') });
        const device = new TestAuthenticator({ cred: d.creds[who], registry, schemas: {}, now: o.now, rpId: d.env.RIFTSEAL_RUNTIME_RP_ID, origin: d.env.RIFTSEAL_RUNTIME_APPROVAL_ORIGIN });
        recs.push(device.sign(a.request, { pkg: ctx.sealed.pkg, material }));
        shown = a.displayDigest;
      }
      const req = permitRequest({ pkg: ctx.sealed.pkg, aud: `${d.config.apps.check.appId}:${d.config.apps.check.installationId}`, executorKid: thumbprint(coseKeyFromKeyObject(createPublicKey(d.executorKey))), targetScope, approvals: recs, displayDigest: shown, taskId: `selftest-${stamp}`, gitTreeOid: raw(ctx.treeOid) });
      const r = await d.issuer.call('POST', '/v1/permit', req, { timeoutMs: Math.min(PERMIT_TIMEOUT_S, o.timeoutS ?? DEFAULT_TIMEOUT_S) * 1000 });
      if (r.status !== 200) throw new SelftestError(refusal('Permit request', r));
      ctx.permitBytes = r.body.get('permit');
      ctx.permit = decode(coseVerify(ctx.permitBytes, d.issuerPublic).payload);
      // live-7: the waits that need the activation still to come end with the Permit's activation window
      const w = activationWindow(ctx.permit);
      ctx.window = { notAfter: w.notAfter, expired: `the Permit's activation window has passed (${w.text})` };
      return `jti ${hex(ctx.permit.get(7))}, display_digest ${hex(shown)}, ${w.text}`;
    }],
    ['(c) PR, the hosted check on the PR head', async () => {
      const proof = activationEvidence({ jti: ctx.permit.get(7), aud: ctx.permit.get(3), iat: o.now(), packageDigest: ctx.sealed.digest, consumptionPointId: CONSUMPTION_POINT_ID, targetScopeHash: targetScopeHash(ctx.targetScope), nonce: new Uint8Array(Buffer.concat([raw(ctx.parent), raw(ctx.treeOid)])) }, d.executorKey);
      await publishPermit(d.clients.executor, d.config.scope.chain, { permitBytes: ctx.permitBytes, packagePayload: ctx.sealed.pkg });
      ctx.trailers = trailerBlock({ jti: hex(ctx.permit.get(7)), packageDigest: hex(ctx.sealed.digest), permitDigest: hex(permitDigest(ctx.permitBytes)), proof });
      ctx.branch = `riftseal-selftest-${stamp}`;
      const p = await pullRequest(d, { parent: ctx.parent, treeOid: ctx.treeOid, trailers: ctx.trailers, branch: ctx.branch, title: `riftseal selftest ${stamp}` });
      ctx.pr = p.pr;
      const run = await prHeadCheck(d, until, o, ctx, p.head);
      ctx.prCheckUrl = run.html_url;
      hostedConclusion(run, 'the hosted check');
      // live 2026-11-19: the enqueue right after the hosted check was refused while the ruleset's other required checks were still
      // running ("2 of 3 required status checks have not succeeded"); every required check of the PR head is closed first
      ctx.required = await requiredChecks(d);
      const closed = await requiredChecksClosed(d, until, p.head, ctx.required, 'the required checks on the PR head', ctx.window);
      return `PR ${p.pr.html_url}, check run ${run.html_url}; required checks: ${checkList(closed)}`;
    }],
    ['(c) merge queue and merge', async () => {
      const q = ok(await d.agentGh.call('POST', '/graphql', { body: { query: 'mutation($pullRequestId: ID!) { enqueuePullRequest(input: { pullRequestId: $pullRequestId }) { mergeQueueEntry { id } } }', variables: { pullRequestId: ctx.pr.node_id } } }), 'enqueue');
      if (q.errors?.length) throw new SelftestError(`enqueue: ${q.errors.map((e) => e.message).join('; ')}`);
      const merged = await until('the merge (GitHub may build the merge group minutes after the enqueue; measured once 12 minutes)', async () => {
        const p = ok(await d.agentGh.call('GET', `${base}/pulls/${ctx.pr.number}`), 'pull request');
        return p.merged ? p : undefined;
      });
      ctx.mergeSha = merged.merge_commit_sha;
      const run = await checkRun(d, until, ctx.mergeSha, 'the hosted check on the merge group');
      ctx.mergeCheckUrl = run.html_url;
      hostedConclusion(run, 'the merge group check');
      ctx.checkCompletedAt = run.completed_at ?? null;
      const closed = await requiredChecksClosed(d, until, ctx.mergeSha, ctx.required, 'the required checks on the merge group');
      return `merged as ${ctx.mergeSha}, check run ${run.html_url}; required checks: ${checkList(closed)}; jti ${hex(ctx.permit.get(7))}: riftseal check completed ${isoUtc(ctx.checkCompletedAt)}`;
    }],
    ['(d) receipt verified', async () => {
      const dir = d.rc.receiptDir;
      const found = await until('the receipt of the Permit', async () => {
        if (!existsSync(dir)) return undefined;
        const hit = readdirSync(dir).sort().reverse().find((n) => { try { return Buffer.compare(readFileSync(join(dir, n, 'permit.cose')), Buffer.from(ctx.permitBytes)) === 0; } catch { return false; } });
        return hit ?? undefined;
      });
      const at = (f) => join(dir, found, f);
      const receipt = new Uint8Array(readFileSync(at('receipt.cose')));
      const snap = async (kind) => {
        const r = await d.issuer.call('GET', `/v1/snapshots/${kind}`);
        if (r.status !== 200) throw new SelftestError(`snapshot ${kind}: HTTP ${r.status}`);
        return r.body.get('object');
      };
      const bundle = assembleBundle({
        receipt, permit: ctx.permitBytes, mandateBytes: d.mandate.bytes, policyBytes: d.policy.bytes, register: await snap('register'), revocation: await snap('revocation'),
        keyStatus: [await snap('key-status')], countersignature: existsSync(at('countersignature.cose')) ? new Uint8Array(readFileSync(at('countersignature.cose'))) : null,
        owner: d.ownerPin, issuer: d.issuerPin, mandateHistory: [d.historyBytes], asOf: { value: o.now(), source: 'nts' },
      });
      const v = verifyBundle(bundle);
      ctx.receiptDigest = createHash('sha256').update(receipt).digest('hex');
      if (v.exitCode !== 0) throw new SelftestError(`verifier exit ${v.exitCode} (${v.output?.receipt_verdict ?? 'no verdict'}) for receipt ${ctx.receiptDigest}`);
      const enforcement = decode(decode(receipt)[2]).get('enforcement') ?? '—';
      return `receipt sha256 ${ctx.receiptDigest}, verifier exit 0, proves ${v.output.proves}, enforcement ${enforcement}, countersign ${v.output.countersign}; ${timeline(ctx, readObservation(at(OBSERVATION_FILE)))}; approvals: ${ctx.approvalPath}`;
    }],
    ['(e) replay of the same Permit refused', async () => {
      // the same Permit and evidence on a new commit with the same parent and tree (only the message differs), so the hosted check's
      // commit-shape check (MIP-GIT-11) passes and the second activation itself is what is refused
      const p = await pullRequest(d, { parent: ctx.parent, treeOid: ctx.treeOid, trailers: ctx.trailers, branch: `${ctx.branch}-replay`, title: `riftseal selftest ${stamp} replay` });
      ctx.replay = p;
      const run = await checkRun(d, until, p.head, 'the hosted check on the replay PR');
      if (run.conclusion === 'success') throw new SelftestError(`the second use of the Permit was accepted (check run ${run.html_url})`);
      return `refused (${run.conclusion}): ${run.output?.summary ?? run.output?.title ?? 'no reason given'}; check run ${run.html_url}`;
    }],
  ];
  for (const [name, fn] of steps) {
    // fail closed: any error of a step is its FAIL line (a SelftestError carries the measured reason, anything else its message)
    try { row(name, true, await fn()); } catch (e) {
      row(name, false, e instanceof SelftestError ? e.message : `${e?.name ?? 'Error'}: ${e?.message ?? e}`);
      break; // the later steps need the earlier ones
    }
  }
  // cleanup on every branch, the FAIL and timeout ones too (live-6: #41 stayed open after a timeout): an unmerged PR and the replay
  // PR are closed (closing also takes an entry out of the merge queue), the self-test branches deleted; the merge stays in history
  const cleanup = await cleanUp(d, base, ctx);
  o.out(`cleanup: ${cleanup}\n`);
  const all = rows.length === steps.length && rows.every((r) => r.pass);
  o.out(['', 'SUMMARY', ...steps.map(([name]) => { const r = rows.find((x) => x.step === name); return `${r ? (r.pass ? 'PASS' : 'FAIL') : 'SKIP'} ${name}`; }),
    `PR: ${ctx.pr?.html_url ?? '—'}`, `check runs: ${[ctx.prCheckUrl, ctx.mergeCheckUrl].filter(Boolean).join(', ') || '—'}`, `receipt: ${ctx.receiptDigest ?? '—'}`,
    `approver credentials: ${SOFTWARE_MARKER}`, all ? 'selftest: PASS' : 'selftest: FAIL', ''].join('\n'));
  return { rows, exitCode: all ? 0 : 1 };
}
