// agent-auth-3 (D6 b, MIP-GIT-15): `riftseal-agent request`, the agent's own command. The agent runs with its enrolled key and
// certificate only (the agent directory: agent.key.pem, agent.cert.pem, issuer-ca.pem, agent.json); it holds no standing GitHub
// credential. Every GitHub call uses a one-hour installation token of the executor PR App that the executor issues to the enrolled
// workload over mTLS (POST /v1/executor/pr-token); the token lives in this process only, is never printed or written, and is
// revoked at the end of the run (DELETE /installation/token), after the PR and on every failure.
//   1. the deployment over mTLS (POST /v1/executor/deployment): the work repo and its ref (they must be the ones agent.json names),
//      the aud, the executor's key ID, the policy and the mandate, the approver service's agent API, the executor's clock
//   2. a PR token; the head of the protected ref is the parent; the tree is the directory given (its full content, without .git):
//      its tree_sha256 is computed here from the files (the selftest canary's code, MIP-GIT-9); the blobs GitHub does not have yet
//      and the tree are pushed, and GitHub's tree is read back and must give the same tree_sha256
//   3. the package sealed over the git binding (repository_id, ref, parent_oid, tree_sha256), the approvals through the approver
//      service (it waits for the approvers' touches), the Permit over mTLS (with git_tree_oid: the issuer fetches the tree itself)
//   4. the executor publishes the Permit on the chain and signs the activation evidence (POST /v1/executor/prepare); the commit with
//      the four trailers, the branch and the PR. No enqueue, no merge.
// Exit: 0 the PR is open, 1 a refusal or a failure (named on stderr), 2 usage or an unreadable agent directory, 130 / 143 SIGINT /
// SIGTERM (the tokens revoked first, "request: interrupted (<signal>); tokens revoked").
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync, readlinkSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { decode, encode } from '../cbor.js';
import { digest } from '../digest.js';
import { issuerClient } from '../executor/client.js';
import { sealPackage, gitBinding } from '../executor/package.js';
import { permitRequest } from '../executor/stub.js';
import { trailerBlock } from '../executor/github-hook/trailers.js';
import { changedPaths, fetchTree, fetchTreeListing, treeSha256 } from '../executor/github-hook/tree.js';
import { pathScopeRefusal } from '../issuer/path-scope.js';
import { restClient, GITHUB_CALL_TIMEOUT_MS } from '../issuer/github/rest.js';
import { approverAgentClient } from '../approver/client.js';
import { REQUEST_TTL_S } from '../approver/service.js';
import { descriptorOf, newestBuiltin } from '../xlt/registry.js';
import { isOid, oidBytes, OID_REASON } from '../git-oid.js';
import { LEEWAY } from '../issuer/constants.js';
import { DEFAULT_CONFIG } from '../issuer/issuer.js';

export const AGENT_CONFIG_FILE = 'agent.json';
export const AGENT_CONFIG_FORMAT = 'riftseal-agent-config/1';
/**
 * The GitHub API the agent pushes to: agent.json's `github_api` (and `github_ca_pem`, a CA in PEM, only where the provisioning wrote
 * one: the tests' mock); without the field https://api.github.com with the system CAs. agent-auth-3: it comes from the configuration
 * the provisioning wrote, never from the environment (an environment variable could send the token elsewhere).
 */
export const LIVE_GITHUB_API = 'https://api.github.com';
export const PERMIT_TIMEOUT_S = 120;
/**
 * ci-flake-1: the agent's deadline for an issuer call that names none of its own (/v1/executor/deployment and the other short routes),
 * the issuer client's default; `o.issuerTimeoutMs` is a test's shorter deadline, the function's option only (as o.prepareTimeoutS).
 */
export const ISSUER_TIMEOUT_MS = 5000;
/**
 * live-8: /v1/executor/prepare publishes the Permit on the chain (the issuer walks the whole chain for it, then the chain CAS: GitHub
 * calls), and it may publish while this client waits; measured live 20 s against a 5 s client timeout (the Permit abandoned). The
 * client waits for the Permit's activation window: the issuer's Permit TTL and its leeway, after which the Permit is useless anyway.
 * The deployment (answered from memory) and the PR token (one GitHub access_tokens call) keep the issuer client's 5 s.
 */
export const PREPARE_TIMEOUT_S = DEFAULT_CONFIG.permitTtl + LEEWAY;
/** live-8: a line while the preparation runs. */
export const PREPARE_PROGRESS_S = 10;
/** A token closer than this to its expiry is replaced before the pushes. */
const TOKEN_MARGIN_S = 300;
// render-hardening-1: the newest git translator (version 3), the one the issuer renders with under a mandate that pins it
const GIT = descriptorOf(newestBuiltin('git'));
const M = (e) => new Map(e);
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
/** audit-7-f1 (U-217): an OID GitHub answered, only as 40 lowercase hex characters (a 20-byte SHA-1 OID); another form is refused. */
const oidOf = (what, h) => { if (!isOid(h)) throw new AgentError(`${what}: ${OID_REASON}: ${JSON.stringify(String(h)).slice(0, 80)}`); return h; };
const iso = (t) => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');

/** installer-2: the issuer endpoint's certificate does not name the address agent.json gives (checked against the pinned CA). */
export const E_ISSUER_SAN = 'E_ISSUER_SAN';

export class AgentError extends Error {
  /** @param exit 1 (a refusal or a failure) or 2 (usage, an unreadable agent directory) */
  constructor(message, exit = 1) { super(message); this.name = 'AgentError'; this.exit = exit; }
}

/** The same refusal for the deployment call and for /v1/executor/prepare. */
function issuerSanRefusal(host, e) {
  return new AgentError(`${E_ISSUER_SAN}: the issuer endpoint's certificate does not name ${host} (${e.message}); agent.json's issuer address must be one of its names (on the deployment's machine: RIFTSEAL_ISSUER_SAN, then riftseal-provision env issues the certificate again, and riftseal-provision agent config --out <this directory>)`);
}

/** The agent directory: the key, the certificate (its SPIFFE ID), the issuer CA and agent.json. */
export function readAgentDir(dir) {
  const read = (f) => { try { return readFileSync(join(dir, f)); } catch { throw new AgentError(`${join(dir, f)} cannot be read`, 2); } };
  const key = read('agent.key.pem'); const cert = read('agent.cert.pem'); const ca = read('issuer-ca.pem');
  let config;
  try { config = JSON.parse(read(AGENT_CONFIG_FILE).toString('utf8')); } catch (e) { if (e instanceof AgentError) throw new AgentError(`${e.message}: run riftseal-provision agent config --out <this directory> on the deployment's machine`, 2); throw new AgentError(`${join(dir, AGENT_CONFIG_FILE)} is not JSON`, 2); }
  const listen = /^(.+):(\d+)$/.exec(config?.issuer ?? '');
  if (config?.format !== AGENT_CONFIG_FORMAT || !listen || typeof config.repository !== 'string' || !Number.isSafeInteger(config.repository_id) || !/^refs\/heads\/\S+$/.test(config.ref ?? '')) {
    throw new AgentError(`${join(dir, AGENT_CONFIG_FILE)} is not a ${AGENT_CONFIG_FORMAT} object with issuer, repository, repository_id and ref`, 2);
  }
  let api;
  try { api = new URL(config.github_api ?? LIVE_GITHUB_API); } catch { api = null; }
  if (!api || api.protocol !== 'https:' || (config.github_ca_pem !== undefined && typeof config.github_ca_pem !== 'string')) {
    throw new AgentError(`${join(dir, AGENT_CONFIG_FILE)}: github_api is an https:// URL and github_ca_pem, when present, a PEM string`, 2);
  }
  const workloadId = /URI:(spiffe:\/\/[^,\s]+)/.exec(new X509Certificate(cert).subjectAltName ?? '')?.[1];
  if (!workloadId) throw new AgentError('the agent certificate has no SPIFFE URI SAN', 2);
  return { key, cert, ca, config, workloadId, issuer: { host: listen[1], port: Number(listen[2]) }, github: { baseUrl: api.href.replace(/\/$/, ''), ca: config.github_ca_pem } };
}

/** The git blob OID of the bytes (SHA-1 over "blob <length>\0" and the bytes), as GitHub computes it. */
export const blobOid = (bytes) => createHash('sha1').update(Buffer.concat([Buffer.from(`blob ${bytes.length}\0`), Buffer.from(bytes)])).digest('hex');

/**
 * The tree of a directory, as the PR's full tree: every file below it except `.git` (100644, or 100755 when executable), every
 * symlink (120000, its target); a directory is not an entry. Anything else (a device, a socket) is refused.
 * @returns [{ path, mode, content | target }] in byte order of path
 */
export function directoryTree(root) {
  const out = [];
  const walk = (rel) => {
    for (const name of readdirSync(join(root, rel)).sort()) {
      if (rel === '' && name === '.git') continue;
      const path = rel ? `${rel}/${name}` : name;
      const st = lstatSync(join(root, path));
      if (st.isSymbolicLink()) out.push({ path, mode: '120000', target: readlinkSync(join(root, path)) });
      else if (st.isDirectory()) walk(path);
      else if (st.isFile()) out.push({ path, mode: st.mode & 0o111 ? '100755' : '100644', content: new Uint8Array(readFileSync(join(root, path))) });
      else throw new AgentError(`${join(root, path)} is neither a file, a directory nor a symlink`);
    }
  };
  walk('');
  if (!out.length) throw new AgentError(`${root} holds no file: the tree would be empty`);
  return out.sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
}

/** The issuer endpoint's answer: the body, or the refusal named (E_EXECUTOR_REFUSED or a 2.3 rejection). */
export function answer(what, r) {
  if (r.status === 200) return r.body;
  const g = (k) => (r.body instanceof Map ? r.body.get(k) : undefined);
  throw new AgentError(`${what} refused: HTTP ${r.status}${g('code') ? ` ${g('code')}` : ''}${g('field_path') !== undefined ? ` field_path ${g('field_path') || '(empty)'}` : ''}${g('hint') ? `: ${g('hint')}` : ''}`);
}

/**
 * @param o { agentDir, treeDir, message, branch, out, err, pollS (approval poll, default 2), sleep, signals (the process: SIGINT
 *   and SIGTERM revoke the tokens and exit), exit (code) => void }
 * @returns the summary { pr, jti, windowEnd, treeOid, parent }
 */
export async function agentRequest(o) {
  const a = readAgentDir(o.agentDir);
  // the tokens of this run: `held` (issued, not yet revoked), `inflight` (a pr-token request whose answer is still to come),
  // `stopping` (after a signal or at the end: no new token is requested)
  const state = { held: [], inflight: null, stopping: false, signalled: null, prepare: null, approval: null, aborted: null };
  // agent-auth-3: SIGINT / SIGTERM (when the caller passes the process): the pending token request is awaited, every token is
  // revoked, one line, then exit 130 / 143
  const handlers = Object.fromEntries(Object.entries(SIGNAL_EXIT).map(([sig, code]) => [sig, () => {
    // live-8c, live-8d: during the approval wait or /v1/executor/prepare the open call is aborted and the run ends through its own
    // try / finally (the tokens revoked there, once), then the line and the exit; no process exit while the call is open
    const open = state.prepare ?? state.approval;
    if (open) { state.aborted = { sig, code }; open.abort(sig); return; }
    state.signalled = drainTokens(o, a, state).then(
      (r) => { o.err(`request: interrupted (${sig}); ${r.failed || r.unsettled ? `${r.failed} token(s) could not be revoked${r.unsettled ? ', a token request was still unanswered' : ''} (see above)` : 'tokens revoked'}\n`); o.exit(code); },
      (e) => { o.err(`request: interrupted (${sig}); the revocation failed (${e.message})\n`); o.exit(code); },
    );
  }]));
  for (const [sig, fn] of Object.entries(handlers)) o.signals?.once(sig, fn);
  let failure = null;
  try { return await requestWith(o, a, state); } catch (e) { failure = e; throw e; } finally {
    for (const [sig, fn] of Object.entries(handlers)) o.signals?.removeListener(sig, fn);
    const r = await drainTokens(o, a, state);
    // live-8c: the /prepare interruption: its line names the Permit (the failure's message), then exit 130 / 143; the error is
    // thrown on (a process exit has already ended the process; a caller with its own exit sees the error)
    if (state.aborted) {
      o.err(`request: ${failure?.message ?? `interrupted (${state.aborted.sig})`}; ${r.failed || r.unsettled ? `${r.failed} token(s) could not be revoked (see above)` : 'tokens revoked'}\n`);
      o.exit(state.aborted.code);
    }
    // after a signal the handler owns the exit (130 / 143): the main path, which fails on "interrupted", does not exit before it.
    // live-8d: an exit that returns (a caller in this process) gets the run's error, not a promise that never settles
    if (state.signalled) { await state.signalled; throw failure ?? new AgentError('interrupted'); }
  }
}

/** live-9: the margin of the agent's waits over the issuer's own GitHub deadlines (its local work, the mTLS round trip). */
export const ISSUER_MARGIN_MS = 1000;

/**
 * live-9 (measured 2026-11-24: the client gave up after 5000 ms, the serve refused 15 s later): the agent's wait for
 * /v1/executor/pr-token exceeds the issuer's own: the route makes at most two GitHub calls, each with the whole deadline
 * GITHUB_CALL_TIMEOUT_MS (the installation token, and the revocation of a token that is not narrowed), and ISSUER_MARGIN_MS.
 */
export const PR_TOKEN_TIMEOUT_MS = 2 * GITHUB_CALL_TIMEOUT_MS + ISSUER_MARGIN_MS;

/** How long a drain waits for a pr-token request in flight: the pr-token call's own timeout (PR_TOKEN_TIMEOUT_MS) and a margin. */
export const INFLIGHT_WAIT_MS = PR_TOKEN_TIMEOUT_MS + 500;

/**
 * agent-auth-3: the end of the run's tokens, the same on a signal and at the end: no new token is requested any more; a pr-token
 * request in flight is awaited (at most INFLIGHT_WAIT_MS, the issuer call's own timeout), and the revocation is repeated until
 * `held` is empty, so that a token whose answer arrives meanwhile (a renewal included) is revoked too.
 * @returns { revoked, failed, unsettled (a request still unanswered after the wait) }
 */
async function drainTokens(o, a, state) {
  state.stopping = true;
  const deadline = Date.now() + INFLIGHT_WAIT_MS;
  const total = { revoked: 0, failed: 0, unsettled: false };
  for (;;) {
    if (state.inflight) {
      const left = Math.max(0, deadline - Date.now());
      await Promise.race([state.inflight.catch(() => null), new Promise((r) => { setTimeout(r, left).unref?.(); })]);
    }
    const r = await revokeTokens(o, a, state.held);
    total.revoked += r.revoked; total.failed += r.failed;
    if (!state.held.length && !state.inflight) return total;
    if (Date.now() >= deadline && !state.held.length) {
      o.out(`github: a PR token request was still unanswered after ${INFLIGHT_WAIT_MS} ms; a token it returns later is not revoked by this run (it expires within one hour)\n`);
      return { ...total, unsettled: true };
    }
  }
}

/** The exit codes of an interrupted request (128 + the signal number). */
export const SIGNAL_EXIT = Object.freeze({ SIGINT: 130, SIGTERM: 143 });

/**
 * agent-auth-3: every PR token this run got is revoked at its end, after the PR and on every failure (DELETE /installation/token
 * with the token itself; documented: "Revokes the installation token you're using to authenticate as an installation and access
 * this endpoint. Once an installation token is revoked, the token is invalidated and cannot be used.", 204). A revocation that
 * fails is said in the output; the exit code stays the run's.
 */
async function revokeTokens(o, a, held) {
  // each token is taken out of `held` before its call: a signal during the run's own revocation does not revoke it twice
  const pending = held.splice(0, held.length);
  if (!pending.length) return { revoked: 0, failed: 0 };
  const rest = restClient({ baseUrl: a.github.baseUrl, ca: a.github.ca });
  let revoked = 0; let failed = 0;
  for (const t of pending) {
    const r = await rest.call('DELETE', '/installation/token', { auth: `token ${t.token}` });
    if (r.status === 204) revoked += 1;
    else {
      failed += 1;
      o.out(`github: PR App token not revoked: a token of installation ${t.installationId} (DELETE /installation/token answered ${r.status ? `HTTP ${r.status}` : `nothing: ${r.error ?? 'no answer'}`}); it stays valid until ${iso(t.expiresAt)}\n`);
    }
  }
  // live-8: the revocation goes to GitHub directly with the token itself (not through the issuer), so this client writes the line
  if (revoked) o.out(`github: PR App token revoked (${revoked} installation token(s), DELETE /installation/token, 204)\n`);
  return { revoked, failed };
}

/** live-8c: a not_after as text; a value that is not a number is said as missing (no RangeError from a Date of it). */
const notAfterText = (t) => (Number.isSafeInteger(t) ? `not_after ${iso(t)}` : 'the Permit names no not_after');

/**
 * live-8d: the most the client waits for /v1/executor/prepare: the issuer's Permit TTL the deployment names plus the leeway;
 * PREPARE_TIMEOUT_S (the default TTL and the leeway) when the deployment names none.
 */
export const prepareCeiling = (permitTtl) => (Number.isSafeInteger(permitTtl) && permitTtl > 0 ? permitTtl + LEEWAY : PREPARE_TIMEOUT_S);

/** receipt-ref-1c: the shape of a permit_ttl that is not a positive integer (its kind, not its value). */
function ttlShape(v) {
  if (v === null) return 'null';
  if (typeof v === 'number') {
    if (!Number.isInteger(v)) return 'a number that is not an integer';
    return v > 0 ? 'an integer outside the safe range' : 'an integer not above 0';
  }
  if (typeof v === 'bigint') return 'an integer outside the safe range';
  if (typeof v === 'string') return 'a text string';
  if (typeof v === 'boolean') return 'a boolean';
  if (v instanceof Uint8Array) return 'a byte string';
  return Array.isArray(v) ? 'an array' : 'a map';
}

/**
 * receipt-ref-1c: the deployment's permit_ttl as the activation-window line says it. One that is not a positive integer is ignored
 * (prepareCeiling keeps PREPARE_TIMEOUT_S), and the line says so with the shape of what it got.
 */
export function ttlText(permitTtl) {
  if (permitTtl === undefined) return 'Permit TTL not given by the deployment';
  if (Number.isSafeInteger(permitTtl) && permitTtl > 0) return `Permit TTL ${permitTtl} s`;
  return `the deployment's permit_ttl ignored: ${ttlShape(permitTtl)}, not a positive integer, so the wait for /v1/executor/prepare is at most the default ${PREPARE_TIMEOUT_S} s`;
}

/**
 * live-8c: the wait for /v1/executor/prepare: the Permit's remaining window (its not_after and the issuer's leeway, on the executor's
 * clock), at most PREPARE_TIMEOUT_S (or the caller's `maxS`), at least 1 s. A Permit whose window has already passed, or that names
 * no not_after, is not sent: an AgentError with its jti, before any call.
 * @returns the limit in seconds
 */
export function prepareWait({ jti, notAfter, now, maxS = PREPARE_TIMEOUT_S }) {
  if (!Number.isSafeInteger(notAfter)) throw new AgentError(`Permit ${jti}: ${notAfterText(notAfter)}; /v1/executor/prepare is not called`);
  const left = notAfter + LEEWAY - now;
  if (left <= 0) throw new AgentError(`Permit ${jti}: its activation window has passed (${notAfterText(notAfter)}, leeway ${LEEWAY} s, ${-left} s ago); /v1/executor/prepare is not called`);
  return Math.min(maxS, Math.max(1, left));
}

/**
 * live-8, live-8c: POST /v1/executor/prepare, waiting the Permit's remaining window (prepareWait; o.prepareTimeoutS: a test's shorter
 * maximum, the function's option only), a line every PREPARE_PROGRESS_S (o.progressS). The call is abortable (`state.prepare`, the
 * SIGINT / SIGTERM handler). Every failure names the Permit: the issuer may have published it meanwhile.
 */
export async function prepareCall(o, a, issuer, say, body, { jti, notAfter, now, state = {}, maxS = PREPARE_TIMEOUT_S }) {
  const limitS = prepareWait({ jti, notAfter, now: now(), maxS: o.prepareTimeoutS ?? maxS });
  const started = Date.now();
  const tick = setInterval(() => say(`waiting for the issuer: the preparation publishes a Permit on the chain, ${Math.round((Date.now() - started) / 1000)} s so far`), (o.progressS ?? PREPARE_PROGRESS_S) * 1000);
  tick.unref?.();
  const abort = new AbortController();
  state.prepare = abort;
  const permit = `Permit ${jti} (${notAfterText(notAfter)}, leeway ${LEEWAY} s)`;
  try { return await issuer.call('POST', '/v1/executor/prepare', body, { timeoutMs: limitS * 1000, signal: abort.signal }); } catch (e) {
    if (abort.signal.aborted) {
      throw new AgentError(`interrupted (${abort.signal.reason}) while waiting for /v1/executor/prepare: the issuer may finish the preparation after this client exits and publish ${permit} on the chain; this client does not take it over, and it expires in its own window`);
    }
    if (/^timeout:/.test(e.message)) {
      throw new AgentError(`the issuer endpoint ${a.issuer.host}:${a.issuer.port} gave no answer to /v1/executor/prepare within ${limitS} s (${e.message}): the issuer may have published ${permit} on the chain meanwhile; this client did not take it over, and it expires in its own window`);
    }
    if (e?.code === 'ERR_TLS_CERT_ALTNAME_INVALID') throw issuerSanRefusal(a.issuer.host, e);
    throw new AgentError(`the issuer endpoint ${a.issuer.host}:${a.issuer.port} does not answer /v1/executor/prepare (${e.message}); is riftseal-github serve running? The issuer may have published ${permit} on the chain meanwhile; this client did not take it over, and it expires in its own window`);
  } finally { clearInterval(tick); state.prepare = null; }
}

/**
 * path-scope-1b (MIP-PROTO-48): the agent's early check of the changed paths against the deployment's mandate, before the
 * approvals: the issuer's own check (pathScopeRefusal: the scope's syntax first, then the coverage), with its code and its text.
 * @returns the scope list @throws AgentError `E_MANDATE_SCOPE: <the issuer's hint>`
 */
export function checkMandatePaths(mandateBytes, changes) {
  const visible = decode(decode(mandateBytes)[2]).get('scope')?.get('visible_paths');
  const refusal = pathScopeRefusal(visible, changes);
  if (refusal) throw new AgentError(`E_MANDATE_SCOPE: ${refusal}`);
  return visible;
}

/** The request body of the executor surface: a CBOR map with mip_version and the given entries. */
export const ask = (extra = []) => M([['mip_version', 'riftseal-mip/1.0'], ...extra]);

/**
 * The issuer endpoint over mTLS with the agent directory's key and certificate. installer-2: the endpoint certificate's SAN is
 * checked against the address agent.json names (with the deployment CA it holds). @returns { issuer, call (path, body, opts) }
 */
export function issuerCaller(o, a) {
  const issuer = issuerClient({ host: a.issuer.host, port: a.issuer.port, tls: { key: a.key, cert: a.cert, ca: a.ca }, servername: a.issuer.host, timeoutMs: o.issuerTimeoutMs ?? ISSUER_TIMEOUT_MS });
  const call = async (path, body, opts) => {
    try { return await issuer.call('POST', path, body, opts); } catch (e) {
      if (e?.code === 'ERR_TLS_CERT_ALTNAME_INVALID') throw issuerSanRefusal(a.issuer.host, e);
      // live-9: a call that timed out reached a listening issuer that did not answer in time; only a refused connection asks for serve
      if (/^timeout: /.test(e.message)) throw new AgentError(`the issuer endpoint ${a.issuer.host}:${a.issuer.port} did not answer ${path} within the client's deadline (${e.message}): the issuer did not answer in time and may still be working on it`);
      throw new AgentError(`the issuer endpoint ${a.issuer.host}:${a.issuer.port} does not answer ${path} (${e.message}); is riftseal-github serve running?`);
    }
  };
  return { issuer, call };
}

/**
 * Step 1 of a request: the deployment (POST /v1/executor/deployment), checked against agent.json, and the executor's clock (the
 * package and the waits are on it). `approver: false` (deploy-gate-2: the list and the decline ask no approver) skips the check that
 * the deployment has the approver service. @returns { dep, work, ref, repositoryId, now }
 */
export async function deploymentOf(a, call, { approver = true } = {}) {
  const dep = answer('the deployment', await call('/v1/executor/deployment', ask()));
  const work = dep.get('repository_full_name'); const ref = dep.get('ref'); const repositoryId = dep.get('repository_id');
  if (work !== a.config.repository || ref !== a.config.ref || repositoryId !== a.config.repository_id) {
    throw new AgentError(`the deployment serves ${work} ${ref} (repository ${repositoryId}), the agent directory names ${a.config.repository} ${a.config.ref} (repository ${a.config.repository_id})`);
  }
  if (approver && !dep.get('approver')) throw new AgentError('the deployment has no approver service (RIFTSEAL_RUNTIME_APPROVER_*): the agent asks for the approvals only through it');
  const skew = dep.get('now') - Math.floor(Date.now() / 1000);
  return { dep, work, ref, repositoryId, now: () => Math.floor(Date.now() / 1000) + skew };
}

/**
 * Step 3 of a request: the approvals through the approver service (it waits for the approvers' touches). live-8d: the wait is
 * abortable (SIGINT / SIGTERM, `state.approval`): the open call and the pause end, the request stays at the approver.
 * @param x { dep (the deployment), sealed, material, state, now, say, expired (id, expiresAt) => text (the expiry's sentence) }
 * @returns the approval records
 */
export async function approvalsOf(o, a, { dep, sealed, material, state, now, say, expired = null }) {
  const ap = dep.get('approver');
  const approverApi = approverAgentClient({ port: ap.get('agent_port'), rpId: ap.get('rp_id'), ca: ap.get('ca'), key: a.key, cert: a.cert });
  let put;
  try { put = await approverApi.submit({ package_hex: Buffer.from(encode(sealed.pkg)).toString('hex'), binding_index: 0, material }); } catch (e) { throw new AgentError(`the approver service's agent API on port ${ap.get('agent_port')} does not answer (${e.message}); is riftseal-approver serve running?`); }
  if (put.status !== 201) throw new AgentError(`the approval request: HTTP ${put.status}${put.json?.error ? `: ${put.json.error}` : ''}`);
  say(`approval request ${put.json.id}: waiting for the approvers on ${ap.get('origin')} (until ${iso(put.json.expires_at)})`);
  const sleep = o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  const approval = new AbortController();
  state.approval = approval;
  const stopped = () => new AgentError(`interrupted (${approval.signal.reason}) while waiting for the approvals: the approval request ${put.json.id} stays open at the approver service until its own expiry (${iso(put.json.expires_at)}, ${REQUEST_TTL_S} s after it was put down); no Permit was issued`);
  let records = null;
  try {
    while (!records) {
      let done;
      try { done = await approverApi.take(put.json.id, { signal: approval.signal }); } catch (e) { if (approval.signal.aborted) throw stopped(); throw e; }
      if (done.status === 200 && done.json?.state === 'ready') records = done.json.records_hex.map((h) => decode(raw(h)));
      else if (done.status !== 200) throw new AgentError(`the approval records: HTTP ${done.status}${done.json?.error ? `: ${done.json.error}` : ''}`);
      else if (now() > put.json.expires_at) throw new AgentError(`the approval request ${put.json.id} expired at ${iso(put.json.expires_at)} without the approvals${expired ? `; ${expired}` : ''}`);
      else {
        await Promise.race([sleep((o.pollS ?? 2) * 1000), new Promise((r) => approval.signal.addEventListener('abort', r, { once: true }))]);
        if (approval.signal.aborted) throw stopped();
      }
    }
  } finally { state.approval = null; }
  return records;
}

async function requestWith(o, a, state) {
  const say = (t) => o.out(`${t}\n`);
  const { issuer, call } = issuerCaller(o, a);

  // 1. the deployment, and the executor's clock (the package and the waits are on it)
  const { dep, work, ref, repositoryId, now } = await deploymentOf(a, call);
  const [owner, repo] = work.split('/');
  const base = `/repos/${owner}/${repo}`;
  say(`deployment: ${work} ${ref} (repository ${repositoryId}), workload ${a.workloadId}, issuer ${a.issuer.host}:${a.issuer.port}`);

  // 2. the PR token (memory only), the parent, the tree
  const rest = restClient({ baseUrl: a.github.baseUrl, ca: a.github.ca });
  let lease = null;
  // one pr-token request at a time (`state.inflight`, the drain awaits it); after a signal or at the end no new one starts
  const token = async () => {
    if (lease && now() < lease.expiresAt - TOKEN_MARGIN_S) return lease.token;
    if (state.stopping) throw new AgentError('interrupted: no new PR token is requested');
    if (!state.inflight) {
      state.inflight = (async () => {
        try {
          const t = answer('the PR token', await call('/v1/executor/pr-token', ask(), { timeoutMs: PR_TOKEN_TIMEOUT_MS }));
          const got = { token: t.get('token'), expiresAt: t.get('expires_at'), installationId: t.get('installation_id') };
          state.held.push(got);
          lease = got;
          say(`github: an installation token of the executor PR App (installation ${t.get('installation_id')}, ${t.get('repository_full_name')} only), expires ${iso(got.expiresAt)}; held in this process only`);
          return got;
        } finally { state.inflight = null; }
      })();
    }
    return (await state.inflight).token;
  };
  const gh = { call: async (method, path, opts = {}) => rest.call(method, path, { ...opts, auth: `token ${await token()}` }) };
  const ok = (r, what) => { if (r.status < 200 || r.status > 299) throw new AgentError(`${what}: HTTP ${r.status}${r.body?.message ? ` (${r.body.message})` : ''}`); return r.body; };
  const parent = oidOf('the protected ref', ok(await gh.call('GET', `${base}/git/ref/${ref.replace(/^refs\//, '')}`), 'the protected ref').object.sha);
  const baseTree = ok(await gh.call('GET', `${base}/git/commits/${parent}`), 'the parent commit').tree.sha;
  const known = new Set((ok(await gh.call('GET', `${base}/git/trees/${baseTree}`, { query: { recursive: 1 } }), 'the parent tree').tree ?? []).filter((e) => e.type === 'blob').map((e) => e.sha));
  const entries = directoryTree(resolve(o.treeDir));
  const local = treeSha256(entries);
  const rows = [];
  for (const e of entries) {
    const bytes = e.mode === '120000' ? new Uint8Array(Buffer.from(e.target, 'utf8')) : e.content;
    const sha = blobOid(bytes);
    if (!known.has(sha)) { ok(await gh.call('POST', `${base}/git/blobs`, { body: { content: Buffer.from(bytes).toString('base64'), encoding: 'base64' } }), `blob ${e.path}`); known.add(sha); }
    rows.push({ path: e.path, mode: e.mode, type: 'blob', sha });
  }
  const treeOid = oidOf('the tree GitHub created', ok(await gh.call('POST', `${base}/git/trees`, { body: { tree: rows } }), 'tree').sha);
  const remote = treeSha256(await fetchTree(gh, { owner, repo }, treeOid));
  if (Buffer.compare(Buffer.from(remote), Buffer.from(local)) !== 0) throw new AgentError(`GitHub's tree ${treeOid} does not give the directory's tree_sha256 (${hex(local)})`);
  say(`tree: ${treeOid} on ${parent} (${entries.length} files, tree_sha256 ${hex(local)})`);
  // path-scope-1 (MIP-PROTO-48): the changed paths the approvers see (git translator version 2) and the issuer computes itself from
  // the same two listings; the mandate's path scope is checked here first, so a change outside it stops before the approvals
  let changes;
  try { changes = changedPaths(await fetchTreeListing(gh, { owner, repo }, baseTree), rows.map((r) => ({ path: r.path, mode: r.mode, oid: r.sha }))); } catch (e) {
    throw new AgentError(`the changed paths cannot be listed (${e.message})`);
  }
  const visible = checkMandatePaths(dep.get('mandate'), changes);
  say(`changed paths: ${changes.length} (inside the mandate's scope.visible_paths ${visible.join(', ')})`);

  // 3. the package, the approvals, the Permit
  const stamp = `${now()}-${randomBytes(3).toString('hex')}`;
  const policy = dep.get('policy'); const mandate = dep.get('mandate');
  const sealed = sealPackage({
    bindings: [gitBinding({ repositoryId, ref, parentOid: oidBytes(parent), treeSha256: local, domain: `github:${work}#agent-${stamp}` })],
    policyDigest: digest('policy-digest', decode(policy)[2]), mandateDigest: digest('mandate-digest', decode(mandate)[2]), workloadId: a.workloadId, executorId: 'riftseal-agent',
    expiresAt: now() + 3600, commitments: [{ path: ['base_versions', ref], value: parent }], translators: [GIT],
  });
  const material = { kind: 'git', body: { repository_id: repositoryId, ref, parent_oid: parent, tree_sha256: hex(local), changes } };
  const records = await approvalsOf(o, a, { dep, sealed, material, state, now, say });
  const shown = records[0].get('content')[2];
  const checkInstallationId = Number(dep.get('aud').split(':')[1]); // aud is "<check App ID>:<its installation ID>"
  const targetScope = M([['repository_id', repositoryId], ['installation_id', checkInstallationId], ['ref', ref], ['repository_full_name', work]]);
  const req = permitRequest({ pkg: sealed.pkg, aud: dep.get('aud'), executorKid: dep.get('executor_kid'), targetScope, approvals: records, displayDigest: shown, taskId: `agent-${stamp}`, gitTreeOid: oidBytes(treeOid) });
  const permitBytes = answer('the Permit request', await call('/v1/permit', req, { timeoutMs: PERMIT_TIMEOUT_S * 1000 })).get('permit');
  const permit = decode(decode(permitBytes)[2]);
  const jti = hex(permit.get(7));
  say(`permit: jti ${jti}, display_digest ${hex(shown)}, ${records.length} approval(s)`);
  // live-8c: the deployment names the issuer's Permit TTL (said here); the wait for /v1/executor/prepare comes from this not_after
  const ttl = dep.get('permit_ttl');
  say(`activation window ends: ${Number.isSafeInteger(permit.get(4)) ? iso(permit.get(4)) : 'not named (the Permit has no not_after)'} (the Permit's not_after; the issuer's leeway ${LEEWAY} s, ${ttlText(ttl)})`);

  // 4. the executor publishes the Permit and signs the evidence; the commit, the branch, the PR. live-8: the wait is the Permit's window
  const prep = answer('the executor\'s preparation', await prepareCall(o, a, issuer, say, ask([['permit', permitBytes], ['package', sealed.pkg], ['parent_oid', oidBytes(parent)], ['tree_oid', oidBytes(treeOid)]]), { jti, notAfter: permit.get(4), now, state, maxS: prepareCeiling(ttl) }));
  say(`chain: the Permit published by the executor (${prep.get('chain_oid')})`);
  const trailers = trailerBlock({ jti, packageDigest: hex(sealed.digest), permitDigest: hex(prep.get('permit_digest')), proof: prep.get('proof') });
  const message = o.message ?? `riftseal agent request ${stamp}`;
  const title = message.split('\n')[0];
  const branch = o.branch ?? `riftseal-agent-${stamp}`;
  const commit = ok(await gh.call('POST', `${base}/git/commits`, { body: { message: `${message}\n\n${trailers}\n`, tree: treeOid, parents: [parent] } }), 'commit');
  ok(await gh.call('POST', `${base}/git/refs`, { body: { ref: `refs/heads/${branch}`, sha: commit.sha } }), 'branch');
  const pr = ok(await gh.call('POST', `${base}/pulls`, { body: { title, head: branch, base: ref.replace(/^refs\/heads\//, '') } }), 'pull request');
  say(`pr: ${pr.html_url} (#${pr.number}, branch ${branch}, head ${commit.sha})`);
  lease = null; // revoked by agentRequest; nothing of it was written
  return { pr: pr.html_url, number: pr.number, jti, windowEnd: iso(permit.get(4)), treeOid, parent, head: commit.sha, branch };
}
