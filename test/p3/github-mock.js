// The P3 mock GitHub: a local HTTPS server with the server certificate of the test CA (conformance/keys/ca/), with the REST subset
// needed by MIP section 6 GIT and fixed-shape responses: App JWT → installation access token, installation and repo lookup,
// git refs read / write, git commit / tree / blob, compare (with pagination and the 250 ceiling), Commit List API, the PRs of a
// commit, rulesets (with inherited organization rulesets, history and the visibility of `bypass_actors`), collaborators,
// teams, deploy keys, the installations of the organization, the GHEC audit log, check runs (the merge queue merges the
// merge_group head after every required check, in a separate step after the check-run response, then sends `push` and
// `merge_group` `destroyed` with `automation`), GET ref with an ETag (304 on If-None-Match), and webhook delivery with HMAC-SHA256
// X-Hub-Signature-256. Every call goes
// to `log`; the tests measure on it. Nothing connects to the real GitHub.
import { createServer, request } from 'node:https';
import { createHash, createHmac, generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { URLSearchParams } from 'node:url';
import { verifyAppJwt } from '../../src/issuer/github/jwt.js';
import { makeTree, commitOid, blobOid, treeOid } from './git-objects.js';
import { trackServer } from '../bounded-after.js';

const CA_DIR = new URL('../../conformance/keys/ca/', import.meta.url);
export const pem = (f) => readFileSync(new URL(f, CA_DIR));

/** The ceiling of the unpaginated compare (GitHub REST "Compare two commits"). */
export const COMPARE_UNPAGINATED_MAX = 250;
const LEVEL = { none: 0, read: 1, write: 2 };
const iso = (t) => new Date(t * 1000).toISOString().replace('.000Z', 'Z');

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

/** Endpoint → required installation permission (permissions-required-for-github-apps, measured in the MIP GIT-19/28 references). */
const ROUTES = [
  ['POST', /^\/app\/installations\/(\d+)\/access_tokens$/, 'jwt', null, 'accessToken'],
  // agent-auth-3: the token revokes itself (docs: DELETE /installation/token, 204)
  ['DELETE', /^\/installation\/token$/, 'token', null, 'revokeToken'],
  ['GET', /^\/app\/installations\/(\d+)$/, 'jwt', null, 'getInstallation'],
  // live-7: the App's webhook configuration (docs: GET /app/hook/config, JWT; url, content_type, secret, insecure_ssl)
  ['GET', /^\/app\/hook\/config$/, 'jwt', null, 'hookConfig'],
  // installer-1: the App's webhook configuration written (docs: PATCH /app/hook/config, JWT; url, content_type, secret, insecure_ssl)
  ['PATCH', /^\/app\/hook\/config$/, 'jwt', null, 'patchHookConfig'],
  // installer-1: the installations of the calling App (docs: GET /app/installations, JWT; account, permissions, events)
  ['GET', /^\/app\/installations$/, 'jwt', null, 'appInstallations'],
  // installer-1: the GitHub App Manifest flow's code exchanged for the App (docs: POST /app-manifests/{code}/conversions, no auth;
  // id, slug, pem, webhook_secret, client_id, client_secret, permissions, events)
  ['POST', /^\/app-manifests\/([^/]+)\/conversions$/, 'none', null, 'manifestConversion'],
  // installer-1: a repository ruleset created and updated (docs: Administration repository permission, write)
  ['POST', /^\/repos\/([^/]+)\/([^/]+)\/rulesets$/, 'token', ['administration', 'write'], 'createRuleset'],
  ['PUT', /^\/repos\/([^/]+)\/([^/]+)\/rulesets\/(\d+)$/, 'token', ['administration', 'write'], 'updateRuleset'],
  // live-7: the open PRs of a repository (the poll fallback, U-189), with an ETag (304 on If-None-Match)
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/pulls$/, 'token', ['pull_requests', 'read'], 'listPulls'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/installation$/, 'jwt', null, 'repoInstallation'],
  ['GET', /^\/installation\/repositories$/, 'token', ['metadata', 'read'], 'installationRepos'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)$/, 'token', ['metadata', 'read'], 'getRepo'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/git\/(?:ref|refs)\/(.+)$/, 'token', ['contents', 'read'], 'getRef'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/git\/matching-refs\/(.+)$/, 'token', ['contents', 'read'], 'matchingRefs'],
  ['POST', /^\/repos\/([^/]+)\/([^/]+)\/git\/refs$/, 'token', ['contents', 'write'], 'createRef'],
  ['POST', /^\/repos\/([^/]+)\/([^/]+)\/git\/blobs$/, 'token', ['contents', 'write'], 'createBlob'],
  ['POST', /^\/repos\/([^/]+)\/([^/]+)\/git\/trees$/, 'token', ['contents', 'write'], 'createTree'],
  ['POST', /^\/repos\/([^/]+)\/([^/]+)\/git\/commits$/, 'token', ['contents', 'write'], 'createCommit'],
  ['PATCH', /^\/repos\/([^/]+)\/([^/]+)\/git\/refs\/(.+)$/, 'token', ['contents', 'write'], 'patchRef'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/git\/commits\/([0-9a-f]{40})$/, 'token', ['contents', 'read'], 'getCommit'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/git\/trees\/([0-9a-f]{40})$/, 'token', ['contents', 'read'], 'getTree'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/git\/blobs\/([0-9a-f]{40})$/, 'token', ['contents', 'read'], 'getBlob'],
  // receipt-ref-1: a file's content at a commit (docs: GET /repos/{owner}/{repo}/contents/{path}?ref=, base64 content of a file)
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/contents\/(.+)$/, 'token', ['contents', 'read'], 'getContents'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/compare\/([0-9a-f]{40})\.\.\.([0-9a-f]{40})$/, 'token', ['contents', 'read'], 'compare'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/commits$/, 'token', ['contents', 'read'], 'listCommits'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/commits\/([0-9a-f]{40})\/pulls$/, 'token', ['pull_requests', 'read'], 'commitPulls'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/pulls\/(\d+)$/, 'token', ['pull_requests', 'read'], 'getPull'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/rulesets$/, 'token', ['metadata', 'read'], 'listRulesets'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/rulesets\/(\d+)$/, 'token', ['metadata', 'read'], 'getRuleset'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/rulesets\/(\d+)\/history$/, 'token', ['administration', 'write'], 'rulesetHistory'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/rulesets\/(\d+)\/history\/(\d+)$/, 'token', ['administration', 'write'], 'rulesetVersion'],
  ['GET', /^\/orgs\/([^/]+)\/rulesets\/(\d+)\/history$/, 'token', ['organization_administration', 'write'], 'orgRulesetHistory'],
  ['GET', /^\/orgs\/([^/]+)\/rulesets\/(\d+)\/history\/(\d+)$/, 'token', ['organization_administration', 'write'], 'orgRulesetVersion'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/collaborators$/, 'token', ['metadata', 'read'], 'collaborators'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/collaborators\/([^/]+)\/permission$/, 'token', ['metadata', 'read'], 'collaboratorPermission'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/keys$/, 'token', ['administration', 'read'], 'deployKeys'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/teams$/, 'token', ['administration', 'read'], 'teams'],
  ['GET', /^\/orgs\/([^/]+)\/installations$/, 'token', ['organization_administration', 'read'], 'orgInstallations'],
  ['GET', /^\/orgs\/([^/]+)\/audit-log$/, 'token', ['organization_administration', 'read'], 'auditLog'],
  ['POST', /^\/repos\/([^/]+)\/([^/]+)\/check-runs$/, 'token', ['checks', 'write'], 'createCheckRun'],
  // P5c (the self-test as the agent, with the agent's own token): open and close a PR, list the check runs of a commit, delete a
  // branch, and the merge queue (GraphQL enqueuePullRequest)
  ['POST', /^\/repos\/([^/]+)\/([^/]+)\/pulls$/, 'token', ['pull_requests', 'write'], 'createPull'],
  ['PATCH', /^\/repos\/([^/]+)\/([^/]+)\/pulls\/(\d+)$/, 'token', ['pull_requests', 'write'], 'patchPull'],
  // agent-auth-2a: both are documented as usable "without authentication or the aforementioned permissions if only public resources
  // are requested" (docs.github.com, read 2026-11-22): on a repo the test marks `public`, no permission is required (the sixth field)
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/commits\/([0-9a-f]{40})\/check-runs$/, 'token', ['checks', 'read'], 'listCheckRuns', 'public-read'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/commits\/([0-9a-f]{40})\/status$/, 'token', ['statuses', 'read'], 'combinedStatus', 'public-read'],
  ['DELETE', /^\/repos\/([^/]+)\/([^/]+)\/git\/refs\/(.+)$/, 'token', ['contents', 'write'], 'deleteRef'],
  ['POST', /^\/graphql$/, 'token', ['pull_requests', 'write'], 'graphql'],
  // U-188: the repositories of an installation, readable only with a user token (an App installation token gets 403)
  ['GET', /^\/user\/installations\/(\d+)\/repositories$/, 'token', null, 'userInstallationRepos'],
  // agent-auth-1: the authenticated account (a user token); an installation token gets 403, as on GitHub
  ['GET', /^\/user$/, 'token', null, 'authenticatedUser'],
  ['PATCH', /^\/repos\/([^/]+)\/([^/]+)\/check-runs\/(\d+)$/, 'token', ['checks', 'write'], 'updateCheckRun'],
  // deploy-gate-1 (hook-apis-get-1, docs.github.com, measured 2026-12-27): the custom deployment protection rule's callback, the run,
  // the deployments of an environment and their statuses
  ['POST', /^\/repos\/([^/]+)\/([^/]+)\/actions\/runs\/(\d+)\/deployment_protection_rule$/, 'token', ['deployments', 'write'], 'deploymentProtectionCallback'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/actions\/runs\/(\d+)$/, 'token', ['actions', 'read'], 'getRun'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/deployments$/, 'token', ['deployments', 'read'], 'listDeployments'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/deployments\/(\d+)\/statuses$/, 'token', ['deployments', 'read'], 'deploymentStatuses'],
  // deploy-gate-2 (the self-test's deploy step): the environments of a repository, the custom deployment protection rules of one,
  // and a workflow's dispatch (docs: GET …/environments, GET …/environments/{name}/deployment_protection_rules, Actions read;
  // POST …/actions/workflows/{workflow_id}/dispatches, Actions write, 204)
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/environments$/, 'token', ['actions', 'read'], 'listEnvironments'],
  // fix-050: Get an environment (docs: GET …/environments/{environment_name}, Actions read)
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/environments\/([^/]+)$/, 'token', ['actions', 'read'], 'getEnvironment'],
  ['GET', /^\/repos\/([^/]+)\/([^/]+)\/environments\/([^/]+)\/deployment_protection_rules$/, 'token', ['actions', 'read'], 'environmentRules'],
  ['POST', /^\/repos\/([^/]+)\/([^/]+)\/actions\/workflows\/([^/]+)\/dispatches$/, 'token', ['actions', 'write'], 'dispatchWorkflow'],
];

/** The default enforce-capable ruleset (MIP-GIT-18): force push and deletion ban, merge queue 1/1/MERGE, required check. */
export function protectedRuleset({ id = 1, checkAppId, enforcement = 'active', sourceType = 'Repository', source = 'o/r' } = {}) {
  return {
    id, name: `protect-main-${id}`, target: 'branch', source_type: sourceType, source, enforcement,
    conditions: { ref_name: { include: ['refs/heads/main'], exclude: [] } },
    rules: [
      { type: 'non_fast_forward' }, { type: 'deletion' },
      { type: 'merge_queue', parameters: { max_entries_to_merge: 1, max_entries_to_build: 1, merge_method: 'MERGE', grouping_strategy: 'ALLGREEN', min_entries_to_merge: 1, min_entries_to_merge_wait_minutes: 0, check_response_timeout_minutes: 60 } },
      { type: 'required_status_checks', parameters: { strict_required_status_checks_policy: false, required_status_checks: [{ context: 'riftseal', integration_id: checkAppId }] } },
    ],
    bypass_actors: [],
  };
}

/** The same instant in another time zone (offset in minutes; 0 is `Z`), in GitHub's millisecond form; an unparseable value as given. */
export function inZone(v, offset) {
  const t = typeof v === 'string' ? Date.parse(v) : NaN;
  if (!Number.isFinite(t)) return v;
  const local = new Date(t + offset * 60000).toISOString().slice(0, 23);
  if (offset === 0) return `${local}Z`;
  const h = String(Math.floor(Math.abs(offset) / 60)).padStart(2, '0'); const mm = String(Math.abs(offset) % 60).padStart(2, '0');
  return `${local}${offset < 0 ? '-' : '+'}${h}:${mm}`;
}

export class GithubMock {
  /**
   * @param o { now, apps: { name: { appId, installationId, publicKey, permissions, slug } }, org, repo, repoId, ghec, owner (admin login) }
   */
  constructor({ now, apps, org = 'o', repo = 'r', repoId = 424242, ghec = false, owner = 'owner-admin' }) {
    Object.assign(this, { now, org, repoName: repo, ghec });
    this.log = [];
    this.tokens = new Map();
    this.installations = new Map();
    this.apps = new Map();
    for (const [name, a] of Object.entries(apps)) this.addApp(name, a);
    this.owner = owner;
    this.repo = this.#newRepo(`${org}/${repo}`, repoId);
    this.repos = new Map([[this.repo.full_name, this.repo]]);
    this.otherInstallations = []; // installations of other Apps in the organization (GET /orgs/{org}/installations)
    this.audit = [];
    this.webhook = null; // { url, secret, ca }
    this.mergeGroups = new Map(); // fej-OID → { base, prs, ref }
    this.compareCap = Infinity; // the upper bound of commits the paginated compare can return (MIP-CONF-628)
    this.delivered = [];
    this.lostDeliveries = 0;
    this.timeCounter = 1767225600;
  }

  /**
   * One App and its installation. `repos`: the repo selection of the installation (null: every repo of the organization); 404 for
   * another repo, as on GitHub. `events`: the webhook events the App is subscribed to (GitHub's App settings, Subscribe to events;
   * live-6). agent-auth-1: the tests add an App of their own this way (an agent App with an installation token).
   */
  addApp(name, a) {
    this.apps.set(String(a.appId), { name, ...a });
    this.installations.set(a.installationId, { id: a.installationId, appId: a.appId, slug: a.slug, name, permissions: { ...a.permissions }, events: [...(a.events ?? [])], repos: a.repos ?? null, down: false });
  }

  #newRepo(fullName, id) {
    return {
      id, full_name: fullName, refs: new Map(), commits: new Map(), trees: new Map(), blobs: new Map(), order: [],
      rulesets: new Map(), history: new Map(), collaborators: [{ login: this.owner, role_name: 'admin', permissions: { admin: true, maintain: true, push: true, triage: true, pull: true } }],
      teams: [], keys: [], pulls: new Map(), checkRuns: new Map(),
    };
  }

  /** Second repo in the organization (P3b: the separate repo of the Permit chain, MIP-GIT-8). */
  addRepo(name, id) {
    const r = this.#newRepo(`${this.org}/${name}`, id);
    this.repos.set(r.full_name, r);
    return r;
  }

  // ---- szerver ----

  async start() {
    this.srv = createServer({ key: pem('server.key.pem'), cert: pem('server.cert.pem') }, (req, res) => this.#handle(req, res));
    // audit-6: an idle keep-alive socket stays open 30 s, not node's 5 s: a test process that waits on a synchronous fsync (the durable
    // writes, src/durable-file.js) closed the client's reused socket under it (read ECONNRESET on the next call)
    this.srv.keepAliveTimeout = 30_000;
    await new Promise((r) => this.srv.listen(0, '127.0.0.1', r));
    trackServer(this.srv); // ci-flake-1: closed by the file's bounded after hook if a test leaves it open
    this.port = this.srv.address().port;
    this.baseUrl = `https://127.0.0.1:${this.port}/`;
    this.ca = pem('ca.cert.pem');
    return this;
  }

  async close() {
    await this.idle();
    // ci-flake-1: a kept-alive connection does not hold the close (the close of a server waits for its open connections)
    this.srv.closeAllConnections?.();
    return new Promise((r) => this.srv.close(r));
  }

  /** P5c: a user token (the agent's own GitHub access, e.g. a fine-grained token) with these repository permissions. */
  addUserToken(token, { login, permissions, repos = null, kind = 'pat' }) {
    // live-pr-app-1: `kind` is 'pat' (a personal access token, classic), 'app-user' (a GitHub App user access token) or 'oauth' (an
    // OAuth app token, as `gh auth token` gives: gho_)
    this.userTokens = new Map([...(this.userTokens ?? []), [token, { login, permissions, repos, kind }]]);
  }

  #handle(req, res) {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'https://localhost');
      const entry = { method: req.method, path: url.pathname, query: Object.fromEntries(url.searchParams), status: 0, auth: 'none', installationId: null };
      let status = 200; let body; let extraHeaders = {};
      try {
        const route = ROUTES.find(([m, re]) => m === req.method && re.test(url.pathname));
        if (!route) throw new HttpError(404, 'Not Found');
        const [, re, authKind, perm, fn, publicRead] = route;
        const who = this.#auth(req.headers.authorization, authKind, entry);
        // live-pr-app-1: a request refused by status for a test (`faults.refuse(entry)` → an HTTP status, or null), after the auth
        // fix-050: the request's JSON body is the second argument (a test may refuse one callback state and not another)
        const input = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null;
        const refused = this.faults?.refuse?.(entry, input) ?? null;
        if (refused) throw new HttpError(refused, 'mock: refused (faults.refuse)');
        const m0 = url.pathname.match(re).slice(1);
        const isPublic = publicRead === 'public-read' && this.repos.get(`${m0[0]}/${m0[1]}`)?.public === true;
        if (perm && !isPublic) this.#require(who, perm);
        this.current = who;
        [status, body, extraHeaders] = this[fn]({ m: url.pathname.match(re).slice(1), query: entry.query, body: input, who, headers: req.headers, path: url.pathname });
      } catch (e) {
        status = e instanceof HttpError ? e.status : 500;
        body = { message: e.message };
      }
      entry.status = status;
      this.log.push(entry);
      // 304 Not Modified (a conditional GET whose ETag matched, U-190): no body, as on GitHub
      const out = status === 304 || status === 204 ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body ?? null));
      const send = () => { res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': out.length, ...(extraHeaders ?? {}) }); res.end(out); };
      // agent-auth-3: a test may hold an answer back (`faults.delay(entry)` → milliseconds; the request is already served and logged)
      const delay = this.faults?.delay?.(entry) ?? 0;
      if (delay > 0) setTimeout(send, delay); else send();
    });
  }

  #auth(header, kind, entry) {
    if (kind === 'none') return {};
    if (kind === 'jwt') {
      const jwt = /^Bearer (.+)$/.exec(header ?? '')?.[1];
      if (!jwt) throw new HttpError(401, 'A JSON web token could not be decoded');
      const iss = (() => { try { return JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8')).iss; } catch { return null; } })();
      const app = this.apps.get(String(iss));
      if (!app || !verifyAppJwt(jwt, { publicKey: app.publicKey, appId: app.appId, now: this.now() }).ok) throw new HttpError(401, "'Issued at' claim or signature invalid");
      entry.auth = 'jwt';
      return { app };
    }
    const tok = /^token (.+)$/.exec(header ?? '')?.[1];
    const u = tok && this.userTokens?.get(tok);
    if (u) { entry.auth = 'user'; return { inst: { permissions: u.permissions, repos: u.repos ?? null }, user: u.login, userKind: u.kind }; }
    const t = tok && this.tokens.get(tok);
    if (!t || this.now() >= t.expiresAt) throw new HttpError(401, 'Bad credentials');
    entry.auth = 'token'; entry.installationId = t.installationId;
    const inst = this.installations.get(t.installationId);
    if (inst.down) throw new HttpError(503, 'Service unavailable');
    return { inst: t.repos ? { ...inst, repos: t.repos } : inst };
  }

  #require(who, [perm, level]) {
    const have = who.inst?.permissions?.[perm] ?? 'none';
    if (LEVEL[have] < LEVEL[level]) throw new HttpError(403, 'Resource not accessible by integration');
  }

  #repoOf(m) {
    const r = this.repos.get(`${m[0]}/${m[1]}`);
    const allowed = this.current?.inst?.repos;
    if (!r || (allowed && !allowed.includes(r.full_name))) throw new HttpError(404, 'Not Found');
    return r;
  }

  // ---- App and installation ----

  accessToken({ m, who, body }) {
    const inst = this.installations.get(Number(m[0]));
    if (!inst || inst.appId !== who.app.appId) throw new HttpError(404, 'Not Found');
    if (inst.down) throw new HttpError(503, 'Service unavailable');
    // agent-auth-3: `repository_ids` narrows the token (documented: not beyond the repositories the installation was granted)
    let repos = null;
    if (Array.isArray(body?.repository_ids)) {
      repos = body.repository_ids.map((id) => [...this.repos.values()].find((r) => r.id === id)?.full_name);
      if (repos.some((n) => !n || (inst.repos && !inst.repos.includes(n)))) throw new HttpError(422, 'There is at least one repository that does not exist or is not accessible to the parent installation.');
    }
    const token = `ghs_${randomBytes(18).toString('hex')}`;
    const expiresAt = this.now() + 3600;
    this.tokens.set(token, { installationId: inst.id, expiresAt, repos });
    this.tokensIssued = [...(this.tokensIssued ?? []), token];
    // kept after a revocation too (the tests read what a revoked token was)
    this.tokenInstallation = new Map([...(this.tokenInstallation ?? []), [token, inst.id]]);
    this.tokenRepos = new Map([...(this.tokenRepos ?? []), [token, repos]]);
    const answer = { token, expires_at: iso(expiresAt), permissions: inst.permissions, repository_selection: 'selected', ...(repos ? { repositories: repos.map((n) => ({ full_name: n, id: this.repos.get(n).id })) } : {}) };
    // agent-auth-3: a test may change the answer's shape (`faults.tokenResponse(answer, inst)` → the answer to send)
    return [201, this.faults?.tokenResponse ? this.faults.tokenResponse(answer, inst) : answer];
  }

  /** DELETE /installation/token: the token of this request is invalidated (a later call with it is 401 Bad credentials). */
  revokeToken({ headers }) {
    const tok = /^token (.+)$/.exec(headers.authorization ?? '')?.[1];
    this.tokens.delete(tok);
    this.tokensRevoked = [...(this.tokensRevoked ?? []), tok];
    return [204, null];
  }

  getInstallation({ m, who }) {
    const inst = this.installations.get(Number(m[0]));
    if (!inst || inst.appId !== who.app.appId) throw new HttpError(404, 'Not Found');
    return [200, { id: inst.id, app_id: inst.appId, app_slug: inst.slug, account: { login: this.org, type: 'Organization' }, permissions: inst.permissions, events: inst.events }];
  }

  /** The calling App's own installation on the repo (another App's cannot be queried, MIP-GIT-18). */
  repoInstallation({ m, who }) {
    this.#repoOf(m);
    const inst = [...this.installations.values()].find((i) => i.appId === who.app.appId);
    return [200, { id: inst.id, app_id: inst.appId, app_slug: inst.slug, permissions: inst.permissions }];
  }

  /** The repositories the calling installation reaches (GET /installation/repositories): its selection, or every repo (null). */
  installationRepos({ who, query }) {
    const all = [...this.repos.values()].filter((r) => !who.inst.repos || who.inst.repos.includes(r.full_name)).sort((a, b) => a.full_name.localeCompare(b.full_name));
    const per = Number(query.per_page ?? 30); const page = Number(query.page ?? 1);
    const repositories = all.slice((page - 1) * per, page * per).map((r) => ({ id: r.id, full_name: r.full_name }));
    return [200, { total_count: all.length, repository_selection: who.inst.repos ? 'selected' : 'all', repositories }];
  }

  getRepo({ m }) {
    const r = this.#repoOf(m);
    return [200, { id: r.id, full_name: r.full_name, default_branch: 'main', owner: { login: this.org, type: 'Organization' } }];
  }

  // ---- git ----

  /** New commit in the mock (flat tree). @returns oid */
  addCommit({ parents = [], files, message = 'commit' }, r = this.repo) {
    const tree = makeTree(files);
    for (const e of tree.entries) if (e.content) r.blobs.set(e.sha, e.content);
    r.trees.set(tree.oid, tree.entries);
    return this.#storeCommit(r, { tree: tree.oid, parents, message });
  }

  /** P4e (U-180): the git objects of a tree without a commit (the candidate tree the agent pushes before the Permit request). @returns oid */
  addTree(files, r = this.repo) {
    const tree = makeTree(files);
    for (const e of tree.entries) if (e.content) r.blobs.set(e.sha, e.content);
    r.trees.set(tree.oid, tree.entries);
    return tree.oid;
  }

  #storeCommit(r, { tree, parents, message }) {
    this.timeCounter += 1;
    const sha = commitOid({ tree, parents, message, time: this.timeCounter });
    r.commits.set(sha, { sha, parents, tree, message, time: this.timeCounter });
    r.order.push(sha);
    return sha;
  }

  setRef(ref, sha, r = this.repo) { r.refs.set(ref, sha); }
  ref(ref, r = this.repo) { return r.refs.get(ref) ?? null; }

  matchingRefs({ m, headers = {} }) {
    const r = this.#repoOf(m);
    const prefix = `refs/${m[2]}`;
    return this.#conditional(headers, [...r.refs].filter(([k]) => k.startsWith(prefix)).map(([ref, sha]) => ({ ref, object: { type: 'commit', sha } })));
  }

  /** live-7: a list with an ETag of its content; If-None-Match with the current ETag → 304 without a body (a 304 is free on GitHub). */
  #conditional(headers, list) {
    const etag = `W/"${createHash('sha256').update(JSON.stringify(list)).digest('hex')}"`;
    if (headers['if-none-match'] === etag) { this.notModified = (this.notModified ?? 0) + 1; return [304, null, { etag }]; }
    return [200, list, { etag }];
  }

  /** live-7: the App's webhook configuration; `hookUrls` (App ID → URL), else the receiver URL of `webhook`; none → 404. */
  hookConfig({ who }) {
    const own = this.hooks?.get(who.app.appId);
    const url = this.hookUrls?.get(who.app.appId) ?? own?.url ?? this.webhook?.url ?? null;
    if (own) return [200, { content_type: own.content_type, insecure_ssl: own.insecure_ssl, secret: own.secret ? '********' : null, url }];
    if (!url) throw new HttpError(404, 'Not Found');
    return [200, { content_type: 'json', insecure_ssl: '0', secret: '********', url }];
  }

  /** installer-1: PATCH /app/hook/config: the given fields replace the App's (`hooks`: App ID → { url, content_type, secret, insecure_ssl }). */
  patchHookConfig({ who, body }) {
    const id = who.app.appId;
    const before = this.hooks?.get(id) ?? { url: this.hookUrls?.get(id) ?? null, content_type: 'form', secret: null, insecure_ssl: '0' };
    const next = { ...before, ...Object.fromEntries(['url', 'content_type', 'secret', 'insecure_ssl'].filter((k) => body?.[k] !== undefined).map((k) => [k, body[k]])) };
    this.hooks = new Map([...(this.hooks ?? []), [id, next]]);
    this.hookUrls = new Map([...(this.hookUrls ?? []), [id, next.url]]);
    return [200, { content_type: next.content_type, insecure_ssl: next.insecure_ssl, secret: next.secret ? '********' : null, url: next.url }];
  }

  /** installer-1: GET /app/installations: the calling App's installations, with the organization as the account. */
  appInstallations({ who }) {
    const own = [...this.installations.values()].filter((i) => i.appId === who.app.appId);
    return [200, own.map((i) => ({ id: i.id, app_id: i.appId, app_slug: i.slug, account: { login: this.org, type: 'Organization' }, permissions: i.permissions, events: i.events, repository_selection: i.repos ? 'selected' : 'all' }))];
  }

  /**
   * installer-1: what github.com does with the manifest form (the "browser" of a test): the App is registered from the manifest as
   * given and a one-time code names it (the code expires after an hour on GitHub; here after one conversion). @returns the code
   */
  registerManifest(manifest, { org = this.org } = {}) {
    if (org !== this.org) throw new Error(`mock: the manifest is for ${org}, not ${this.org}`);
    const code = `mc_${randomBytes(10).toString('hex')}`;
    this.manifests = new Map([...(this.manifests ?? []), [code, structuredClone(manifest)]]);
    return code;
  }

  /** installer-1: the conversion: a new App with a fresh RSA key, the manifest's permissions, events and webhook; the code is spent. */
  manifestConversion({ m }) {
    const manifest = this.manifests?.get(m[0]);
    if (!manifest) throw new HttpError(404, 'Not Found');
    this.manifests.delete(m[0]);
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    this.nextAppId = (this.nextAppId ?? 880000) + 1;
    const appId = this.nextAppId;
    const slug = manifest.name.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
    const webhookSecret = manifest.hook_attributes ? randomBytes(20).toString('hex') : null;
    this.apps.set(String(appId), { name: slug, appId, slug, publicKey, permissions: { ...manifest.default_permissions }, events: [...(manifest.default_events ?? [])], manifest });
    if (manifest.hook_attributes) this.hooks = new Map([...(this.hooks ?? []), [appId, { url: manifest.hook_attributes.url, content_type: 'form', secret: webhookSecret, insecure_ssl: '0' }]]);
    const clientSecret = randomBytes(20).toString('hex');
    const pemText = privateKey.export({ type: 'pkcs1', format: 'pem' });
    // the answer's secrets are kept for the tests that look for them where they must not be
    this.converted = [...(this.converted ?? []), { appId, slug, webhookSecret, clientSecret, pem: pemText, publicKey }];
    return [201, {
      id: appId, slug, node_id: `A_${appId}`, name: manifest.name, owner: { login: this.org, type: 'Organization' },
      client_id: `Iv1.${randomBytes(8).toString('hex')}`, client_secret: clientSecret, webhook_secret: webhookSecret,
      pem: pemText, permissions: { ...manifest.default_permissions }, events: [...(manifest.default_events ?? [])],
    }];
  }

  /** installer-1: the operator's click on https://github.com/apps/<slug>/installations/new (the repository selection). @returns the installation ID */
  installApp(slug, repos) {
    const app = [...this.apps.values()].find((a) => a.slug === slug);
    if (!app) throw new Error(`mock: no App ${slug}`);
    this.nextInstallationId = (this.nextInstallationId ?? 870000) + 1;
    const id = this.nextInstallationId;
    this.installations.set(id, { id, appId: app.appId, slug, name: slug, permissions: { ...app.permissions }, events: [...app.events], repos, down: false });
    return id;
  }

  /** live-7: GET /repos/{o}/{r}/pulls: state (default open), base, newest first, paginated, with an ETag. */
  listPulls({ m, query, headers = {} }) {
    const r = this.#repoOf(m);
    const state = query.state ?? 'open';
    const all = [...r.pulls.values()].filter((p) => (state === 'all' || p.state === state) && (!query.base || p.base.ref === query.base)).sort((a, b) => b.number - a.number);
    const per = Math.min(Number(query.per_page ?? 30), 100); const page = Number(query.page ?? 1);
    return this.#conditional(headers, all.slice((page - 1) * per, page * per));
  }

  createRef({ m, body }) {
    const r = this.#repoOf(m);
    if (r.refs.has(body?.ref)) throw new HttpError(422, 'Reference already exists');
    if (!r.commits.has(body?.sha)) throw new HttpError(422, 'Object does not exist');
    r.refs.set(body.ref, body.sha);
    return [201, { ref: body.ref, object: { type: 'commit', sha: body.sha } }];
  }

  createBlob({ m, body }) {
    const r = this.#repoOf(m);
    const content = Buffer.from(body.content, body.encoding === 'base64' ? 'base64' : 'utf8');
    const sha = blobOid(content);
    r.blobs.set(sha, content);
    return [201, { sha }];
  }

  /** Tree from already uploaded blobs, kept flat (agent-auth-3: a path with slashes is one entry, as the recursive list gives it). */
  createTree({ m, body }) {
    const r = this.#repoOf(m);
    if (body.base_tree !== undefined && !r.trees.has(body.base_tree)) throw new HttpError(422, 'base_tree');
    const given = body.tree.map((e) => {
      if (!e.path || e.path.startsWith('/') || e.path.split('/').some((x) => x === '' || x === '.' || x === '..') || !r.blobs.has(e.sha)) throw new HttpError(422, 'tree entry');
      return { path: e.path, mode: e.mode, type: 'blob', sha: e.sha, content: r.blobs.get(e.sha) };
    });
    // P5c: `base_tree` keeps the entries of that tree that the request does not name
    const kept = body.base_tree !== undefined ? r.trees.get(body.base_tree).filter((e) => !given.some((g) => g.path === e.path)) : [];
    const entries = [...kept, ...given].sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
    const oid = treeOid(entries);
    r.trees.set(oid, entries);
    return [201, { sha: oid }];
  }

  createCommit({ m, body }) {
    const r = this.#repoOf(m);
    if (!r.trees.has(body.tree) || !(body.parents ?? []).every((p) => r.commits.has(p))) throw new HttpError(422, 'Object does not exist');
    const sha = this.#storeCommit(r, { tree: body.tree, parents: body.parents ?? [], message: body.message });
    return [201, { sha, tree: { sha: body.tree }, parents: (body.parents ?? []).map((p) => ({ sha: p })), message: body.message }];
  }

  /** GET ref with an ETag; If-None-Match with the current ETag → 304 without a body (the observer's poll, U-190). */
  getRef({ m, headers = {} }) {
    const r = this.#repoOf(m);
    const ref = m[2].startsWith('refs/') ? m[2] : `refs/${m[2]}`;
    if (!r.refs.has(ref)) throw new HttpError(404, 'Not Found');
    const etag = `W/"${createHash('sha256').update(`${ref}\0${r.refs.get(ref)}`).digest('hex')}"`;
    this.refReads = (this.refReads ?? 0) + 1;
    if (headers['if-none-match'] === etag) { this.notModified = (this.notModified ?? 0) + 1; return [304, null, { etag }]; }
    return [200, { ref, object: { type: 'commit', sha: r.refs.get(ref) } }, { etag }];
  }

  /** PATCH ref: with `force: false` only fast-forward (the old tip is an ancestor of the new); the ruleset `non_fast_forward` ban likewise. */
  patchRef({ m, body }) {
    const r = this.#repoOf(m);
    const ref = `refs/${m[2]}`;
    const old = r.refs.get(ref);
    if (!r.commits.has(body?.sha)) throw new HttpError(422, 'Object does not exist');
    const ff = !old || this.isAncestor(old, body.sha, r);
    if (!ff && (!body.force || this.blocksForcePush(ref, r))) throw new HttpError(422, 'Update is not a fast forward');
    r.refs.set(ref, body.sha);
    return [200, { ref, object: { type: 'commit', sha: body.sha } }];
  }

  blocksForcePush(ref, r = this.repo) {
    return [...r.rulesets.values()].some((s) => s.enforcement === 'active' && s.conditions.ref_name.include.includes(ref) && s.rules.some((x) => x.type === 'non_fast_forward'));
  }

  ancestors(sha, r = this.repo) {
    const seen = new Set(); const stack = [sha];
    while (stack.length) {
      const s = stack.pop();
      if (!s || seen.has(s)) continue;
      seen.add(s);
      stack.push(...(r.commits.get(s)?.parents ?? []));
    }
    return seen;
  }

  isAncestor(a, b, r = this.repo) { return this.ancestors(b, r).has(a); }

  /** The nearest common ancestor of two commits (breadth first from `b`), as compare's merge_base_commit. */
  mergeBase(a, b, r = this.repo) {
    const of = this.ancestors(a, r);
    const seen = new Set(); const queue = [b];
    while (queue.length) {
      const s = queue.shift();
      if (!s || seen.has(s)) continue;
      if (of.has(s)) return s;
      seen.add(s);
      queue.push(...(r.commits.get(s)?.parents ?? []));
    }
    return null;
  }

  #commitJson(c) {
    return { sha: c.sha, commit: { message: c.message, tree: { sha: c.tree } }, parents: c.parents.map((p) => ({ sha: p })) };
  }

  getCommit({ m }) {
    const c = this.#repoOf(m).commits.get(m[2]);
    if (!c) throw new HttpError(404, 'Not Found');
    return [200, { sha: c.sha, tree: { sha: c.tree }, parents: c.parents.map((p) => ({ sha: p })), message: c.message }];
  }

  getTree({ m }) {
    const t = this.#repoOf(m).trees.get(m[2]);
    if (!t) throw new HttpError(404, 'Not Found');
    // path-scope-1: a test may mark a tree as too large for one recursive listing (`truncatedTrees`, GitHub's `truncated: true`)
    return [200, { sha: m[2], truncated: this.truncatedTrees?.has(m[2]) ?? false, tree: t.map((e) => ({ path: e.path, mode: e.mode, type: e.type, sha: e.sha, ...(e.content ? { size: e.content.length } : {}) })) }];
  }

  /** receipt-ref-1: a file of the tree at `ref` (a commit OID or a ref); the trees are flat, so the path is one entry. 404 otherwise. */
  getContents({ m, query }) {
    const r = this.#repoOf(m);
    const ref = query.ref ?? r.default_branch ?? 'main';
    const sha = /^[0-9a-f]{40}$/.test(ref) ? ref : r.refs.get(ref.startsWith('refs/') ? ref : `refs/heads/${ref}`);
    const commit = sha && r.commits.get(sha);
    if (!commit) throw new HttpError(404, 'No commit found for the ref');
    const path = decodeURIComponent(m[2]);
    const e = (r.trees.get(commit.tree) ?? []).find((x) => x.path === path);
    if (!e) throw new HttpError(404, 'Not Found');
    const content = r.blobs.get(e.sha);
    // fix-041: a test may answer as GitHub does for a file over 1 MB (`faults.contentsNone(path)` → true: encoding "none", empty content)
    if (this.faults?.contentsNone?.(path)) return [200, { type: 'file', encoding: 'none', name: path.split('/').at(-1), path, sha: e.sha, size: content.length, content: '' }];
    return [200, { type: 'file', encoding: 'base64', name: path.split('/').at(-1), path, sha: e.sha, size: content.length, content: Buffer.from(content).toString('base64') }];
  }

  getBlob({ m }) {
    const b = this.#repoOf(m).blobs.get(m[2]);
    if (!b) throw new HttpError(404, 'Not Found');
    return [200, { sha: m[2], encoding: 'base64', content: b.toString('base64'), size: b.length }];
  }

  /** The commits of the base…head range in time order (without the ancestors of base). */
  range(base, head, r = this.repo) {
    const excl = this.ancestors(base, r);
    const inc = this.ancestors(head, r);
    return r.order.filter((s) => inc.has(s) && !excl.has(s));
  }

  compare({ m, query }) {
    const r = this.#repoOf(m);
    const [base, head] = [m[2], m[3]];
    if (!r.commits.has(base) || !r.commits.has(head)) throw new HttpError(404, 'Not Found');
    const ahead = this.range(base, head, r); const behind = this.range(head, base, r);
    const status = ahead.length && behind.length ? 'diverged' : ahead.length ? 'ahead' : behind.length ? 'behind' : 'identical';
    const paged = 'per_page' in query || 'page' in query;
    let list;
    if (!paged) list = ahead.slice(-COMPARE_UNPAGINATED_MAX);
    else {
      const per = Math.min(Number(query.per_page ?? 30), 100); const page = Number(query.page ?? 1);
      list = ahead.slice(0, Math.min(ahead.length, this.compareCap)).slice((page - 1) * per, page * per);
    }
    const body = { status, ahead_by: ahead.length, behind_by: behind.length, total_commits: ahead.length, merge_base_commit: { sha: this.mergeBase(base, head, r) }, commits: list.map((s) => this.#commitJson(r.commits.get(s))) };
    // hosted-sweep-1 (16): a test may give a lying compare (`faults.compare(body, query, { base, head })` → the body to send)
    return [200, this.faults?.compare ? this.faults.compare(body, query, { base, head }) : body];
  }

  /** Commit List API (backwards from `sha`, in reverse time order, every ancestor). */
  listCommits({ m, query }) {
    const r = this.#repoOf(m);
    const head = /^[0-9a-f]{40}$/.test(query.sha ?? '') ? query.sha : r.refs.get(`refs/heads/${query.sha ?? 'main'}`);
    if (!head) throw new HttpError(404, 'Not Found');
    const anc = this.ancestors(head, r);
    const all = r.order.filter((s) => anc.has(s)).reverse();
    const per = Math.min(Number(query.per_page ?? 30), 100); const page = Number(query.page ?? 1);
    return [200, all.slice((page - 1) * per, page * per).map((s) => this.#commitJson(r.commits.get(s)))];
  }

  addPull({ number, head, base = 'main', baseSha, user = 'agent' }) {
    // t6a-collect: the html_url GitHub's pull request objects carry (the evidence's pr_url)
    this.repo.pulls.set(number, { number, html_url: `https://github.example/${this.repo.full_name}/pull/${number}`, head: { sha: head, ref: `pr-${number}` }, base: { ref: base, sha: baseSha }, user: { login: user }, state: 'open' });
  }

  commitPulls({ m }) {
    const r = this.#repoOf(m);
    return [200, [...r.pulls.values()].filter((p) => this.isAncestor(p.head.sha, m[2], r) || p.head.sha === m[2])];
  }

  getPull({ m }) {
    const p = this.#repoOf(m).pulls.get(Number(m[2]));
    if (!p) throw new HttpError(404, 'Not Found');
    // live-9b: GitHub's mergeability fields (documented: true, false or null while a background job computes it); a test may set
    // them (`faults.mergeable(pr)` → { mergeable, mergeable_state }, or null for the default: true, clean)
    const merge = this.faults?.mergeable?.(p) ?? { mergeable: true, mergeable_state: 'clean' };
    return [200, { ...p, ...merge }];
  }

  // ---- rulesets, writers ----

  /**
   * Create or modify a ruleset on behalf of an actor: a new history version with the full state (GET …/history/{version_id}).
   * @param actor { id, type: 'User' | 'Integration' }
   */
  putRuleset(ruleset, actor = { id: 1, type: 'User' }, r = this.repo) {
    const prev = r.rulesets.get(ruleset.id);
    r.rulesets.set(ruleset.id, structuredClone(ruleset));
    const versions = r.history.get(ruleset.id) ?? [];
    versions.push({ version_id: versions.length + 1, actor: { ...actor }, updated_at: iso(this.now()), state: structuredClone(ruleset) });
    r.history.set(ruleset.id, versions);
    return prev ?? null;
  }

  ruleset(id, r = this.repo) { return structuredClone(r.rulesets.get(id)); }

  listRulesets({ m, query, path }) {
    const r = this.#repoOf(m);
    const all = [...r.rulesets.values()].filter((s) => s.source_type === 'Repository' || query.includes_parents === 'true');
    const [items, h] = this.#paged(all.map((s) => ({ id: s.id, name: s.name, target: s.target, source_type: s.source_type, source: s.source, enforcement: s.enforcement })), query, path);
    return [200, items, h];
  }

  /** `bypass_actors` is visible only with write access to the ruleset (MIP-GIT-19). */
  /** installer-1: POST /repos/{o}/{r}/rulesets: a repository ruleset written by the calling installation (an Integration actor). */
  createRuleset({ m, body, who }) {
    const r = this.#repoOf(m);
    const id = Math.max(100, ...r.rulesets.keys()) + 1;
    const ruleset = { id, ...structuredClone(body), source_type: 'Repository', source: r.full_name };
    this.putRuleset(ruleset, { id: who.inst.appId, type: 'Integration' }, r);
    return [201, structuredClone(ruleset)];
  }

  /** installer-1: PUT /repos/{o}/{r}/rulesets/{id}: the given fields replace the ruleset's (a repository ruleset only). */
  updateRuleset({ m, body, who }) {
    const r = this.#repoOf(m);
    const s = r.rulesets.get(Number(m[2]));
    if (!s || s.source_type !== 'Repository') throw new HttpError(404, 'Not Found');
    const ruleset = { ...structuredClone(s), ...structuredClone(body), id: s.id, source_type: s.source_type, source: s.source };
    this.putRuleset(ruleset, { id: who.inst.appId, type: 'Integration' }, r);
    return [200, structuredClone(ruleset)];
  }

  getRuleset({ m, who }) {
    const s = this.#repoOf(m).rulesets.get(Number(m[2]));
    if (!s) throw new HttpError(404, 'Not Found');
    const out = structuredClone(s);
    if (LEVEL[who.inst.permissions.administration ?? 'none'] < LEVEL.write) delete out.bypass_actors;
    return [200, out];
  }

  #history(id, org, r = this.repo) {
    const s = r.rulesets.get(id);
    if (!s || (org ? s.source_type !== 'Organization' : s.source_type !== 'Repository')) throw new HttpError(404, 'Not Found');
    return r.history.get(id) ?? [];
  }

  rulesetHistory({ m, query, path }) { const r = this.#repoOf(m); const [items, h] = this.#paged(this.#history(Number(m[2]), false, r).map(({ state, ...v }) => v), query, path); return [200, items, h]; }
  rulesetVersion({ m }) { const r = this.#repoOf(m); return [200, this.#history(Number(m[2]), false, r).find((v) => v.version_id === Number(m[3]))]; }
  orgRulesetHistory({ m, query, path }) { const [items, h] = this.#paged(this.#history(Number(m[1]), true).map(({ state, ...v }) => v), query, path); return [200, items, h]; }
  orgRulesetVersion({ m }) { return [200, this.#history(Number(m[1]), true).find((v) => v.version_id === Number(m[2]))]; }

  /**
   * audit-2 (H8): a list page as GitHub gives it: `per_page` (default 30, at most 100) and `page`, and a Link header with rel="next"
   * and rel="last" while a next page exists; the repository the handler reads is #repoOf's (an unknown owner/repo is 404).
   * @returns [items, headers]
   */
  #paged(list, query, path) {
    const per = Math.min(Math.max(1, Number(query.per_page ?? 30)), 100); const page = Math.max(1, Number(query.page ?? 1));
    const last = Math.max(1, Math.ceil(list.length / per));
    const at = (n) => `<${this.baseUrl}${path.slice(1)}?${new URLSearchParams({ ...query, per_page: String(per), page: String(n) })}>`;
    const link = page < last ? { link: `${at(page + 1)}; rel="next", ${at(last)}; rel="last"` } : {};
    return [list.slice((page - 1) * per, page * per), link];
  }

  collaborators({ m, query, path }) { const [items, h] = this.#paged(structuredClone(this.#repoOf(m).collaborators), query, path); return [200, items, h]; }

  collaboratorPermission({ m }) {
    const c = this.#repoOf(m).collaborators.find((x) => x.login === m[2]);
    const permission = c ? (c.permissions.admin ? 'admin' : c.permissions.push ? 'write' : 'read') : 'none';
    return [200, { permission, role_name: c?.role_name ?? 'none', user: { login: m[2] } }];
  }

  deployKeys({ m, query, path }) { const [items, h] = this.#paged(structuredClone(this.#repoOf(m).keys), query, path); return [200, items, h]; }
  teams({ m, query, path }) { const [items, h] = this.#paged(structuredClone(this.#repoOf(m).teams), query, path); return [200, items, h]; }

  orgInstallations({ m, who, query, path }) {
    if (m[0] !== this.org) throw new HttpError(404, 'Not Found');
    const own = [...this.installations.values()].map((i) => ({ id: i.id, app_id: i.appId, app_slug: i.slug, permissions: i.permissions, repository_selection: 'selected', updated_at: i.updatedAt ?? '2026-11-01T00:00:00Z' }));
    const all = [...own, ...structuredClone(this.otherInstallations)];
    // GitHub's behaviour (measured 2026-11-19): a user token gets updated_at in the user's time zone (here +01:00), an App token in UTC
    for (const i of all) i.updated_at = who.user ? inZone(i.updated_at, 60) : inZone(i.updated_at, 0);
    const [items, h] = this.#paged(all, query, path);
    return [200, { total_count: all.length, installations: items }, h];
  }

  /** U-188: the repository selection of another App's installation changes, and with it its `updated_at` (GitHub's behaviour). */
  setInstallationRepos(id, repos, updatedAt) {
    const i = this.otherInstallations.find((x) => x.id === id);
    Object.assign(i, { repository_selection: repos === 'all' ? 'all' : 'selected', repos: repos === 'all' ? undefined : repos, updated_at: updatedAt });
  }

  /**
   * GET /user/installations/{id}/repositories: the installation's repositories, paginated; user token only (App token: 403). An OAuth
   * app token gets 403 with GitHub's message, measured live 2026-11-22 (live-pr-app-1, l10) with the `gh auth token` token.
   */
  userInstallationRepos({ m, query, who }) {
    if (!who.user) throw new HttpError(403, 'Resource not accessible by integration');
    if (who.userKind === 'oauth') throw new HttpError(403, 'You must authenticate with an access token authorized to a GitHub App, a personal access token, or basic auth in order to list repositories for an installation.');
    const id = Number(m[0]);
    const other = this.otherInstallations.find((x) => x.id === id);
    const ownInst = this.installations.get(id);
    if (!other && !ownInst) throw new HttpError(404, 'Not Found');
    const names = other ? (other.repository_selection === 'selected' ? other.repos ?? [] : [...this.repos.keys()]) : (ownInst.repos ?? [...this.repos.keys()]);
    const list = names.map((n) => this.repos.get(n)).filter(Boolean).map((r) => ({ id: r.id, full_name: r.full_name }));
    const per = Math.min(Number(query.per_page ?? 30), 100); const page = Number(query.page ?? 1);
    return [200, { total_count: list.length, repositories: list.slice((page - 1) * per, page * per) }];
  }

  /** GET /user: the account of a user token; an installation token is not a user (403 "Resource not accessible by integration"). */
  authenticatedUser({ who }) {
    if (!who.user) throw new HttpError(403, 'Resource not accessible by integration');
    return [200, { login: who.user, type: 'User' }];
  }

  /** GET /orgs/{org}/audit-log: only on a GitHub Enterprise Cloud organization (MIP-GIT-29). */
  auditLog({ m, query }) {
    if (m[0] !== this.org || !this.ghec) throw new HttpError(404, 'Not Found');
    return [200, this.audit.filter((e) => query.include === 'git' || !e.action.startsWith('git.'))];
  }

  // ---- check runs and merge queue ----

  /** A single-PR (or multi-PR) group of the merge queue: the mock builds the head commit (parents: [base, PR head …]). */
  addMergeGroup({ headSha, baseSha, prs }) {
    const ref = `refs/heads/gh-readonly-queue/main/pr-${prs[0]}-${headSha}`;
    this.mergeGroups.set(headSha, { headSha, baseSha, prs, ref });
    // live-7: the group branch exists while the group does (the poll fallback lists them with matching-refs)
    this.repo.refs.set(ref, headSha);
  }

  // ---- deploy-gate-1: the deployment protection rule ----

  /**
   * A workflow run whose job references `environment`, held by the environment's custom deployment protection rule: the run, its
   * pending rule, and the deployment_protection_rule event to the App (docs: payload environment, event, sha, ref,
   * deployment_callback_url, deployment or null, pull_requests, installation). @returns { runId, payload }
   */
  deploymentRun({ environment = 'production', sha, ref = 'refs/heads/main', event = 'workflow_dispatch', deployment = null, pullRequests = [], runId = null, r = this.repo }) {
    r.runs ??= new Map();
    const id = runId ?? 7000 + r.runs.size + 1;
    const run = r.runs.get(id) ?? { id, head_sha: sha, head_branch: ref.replace(/^refs\/heads\//, ''), event, status: 'waiting', conclusion: null, run_attempt: 0, rules: new Map() };
    // a new run, or a new environment of a run: a pending rule; the same event again (a redelivery) keeps the rule as it is
    if (!r.runs.has(id)) run.run_attempt += 1;
    if (!run.rules.has(environment)) run.rules.set(environment, { state: null, comment: null, posts: [] });
    r.runs.set(id, run);
    const callback = `${this.baseUrl}repos/${r.full_name}/actions/runs/${id}/deployment_protection_rule`;
    const payload = { action: 'requested', environment, event, sha, ref, deployment_callback_url: callback, deployment, pull_requests: pullRequests.map((n) => ({ number: n })),
      repository: { id: r.id, full_name: r.full_name }, installation: { id: this.installationOf('check') } };
    return { runId: id, payload };
  }

  installationOf(name) { return [...this.installations.values()].find((i) => i.name === name)?.id ?? null; }

  /**
   * POST …/actions/runs/{run_id}/deployment_protection_rule (docs: environment_name required; state approved | rejected, or no state:
   * a status report, at most 10 per rule, a comment of at most 1024 characters; 204). A decided rule takes no second decision.
   */
  deploymentProtectionCallback({ m, body }) {
    const r = this.#repoOf(m);
    const run = r.runs?.get(Number(m[2]));
    if (!run) throw new HttpError(404, 'Not Found');
    const rule = typeof body?.environment_name === 'string' ? run.rules.get(body.environment_name) : null;
    if (!rule) throw new HttpError(422, 'environment_name is not a pending protection rule of this run');
    if (body.comment !== undefined && (typeof body.comment !== 'string' || body.comment.length > 1024)) throw new HttpError(422, 'comment is at most 1024 characters');
    if (body.state === undefined) {
      if (rule.posts.filter((x) => x.state === undefined).length >= 10) throw new HttpError(422, 'at most 10 status reports per protection rule');
    } else {
      if (!['approved', 'rejected'].includes(body.state)) throw new HttpError(422, 'state is approved or rejected');
      if (rule.state) throw new HttpError(422, 'the protection rule is decided');
      rule.state = body.state; rule.comment = body.comment ?? null;
      run.status = body.state === 'approved' ? 'in_progress' : 'completed';
      if (body.state === 'rejected') run.conclusion = 'failure';
    }
    rule.posts.push({ state: body.state, comment: body.comment ?? null, at: this.now() });
    return [204, null];
  }

  getRun({ m }) {
    const run = this.#repoOf(m).runs?.get(Number(m[2]));
    if (!run) throw new HttpError(404, 'Not Found');
    return [200, { id: run.id, head_sha: run.head_sha, head_branch: run.head_branch, event: run.event, status: run.status, conclusion: run.conclusion, run_attempt: run.run_attempt }];
  }

  /** A deployment of `environment` at `sha` with its statuses (the base of the deploy translator's difference). */
  addDeployment({ environment, sha, states = ['success'], r = this.repo }) {
    r.deployments ??= [];
    const id = 9000 + r.deployments.length + 1;
    const at = this.now() * 1000 + r.deployments.length * 10;
    r.deployments.push({ id, sha, environment, ref: 'main', created_at: new Date(at).toISOString(), statuses: states.map((s, i) => ({ id: id * 10 + i, state: s, created_at: new Date(at + i + 1).toISOString() })) });
    return id;
  }

  /**
   * deploy-gate-2: an environment of the repository: the custom deployment protection rule of the App `ruleAppId` (enabled or not),
   * the administrators' bypass, and a workflow file whose job references the environment (its dispatch makes the deployment run).
   */
  addEnvironment({ name = 'production', ruleAppId = null, enabled = true, canAdminsBypass = false, bypassIn = 'none', workflow = 'riftseal-deploy.yml', r = this.repo }) {
    const id = 7700 + (r.environments?.size ?? 0) + 1;
    r.environments = new Map([...(r.environments ?? []), [name, { id, name, can_admins_bypass: canAdminsBypass, bypassIn, rules: ruleAppId ? [{ id: id * 10, node_id: `CDPR_${id}`, enabled, app: { id: ruleAppId, slug: 'riftseal-check', node_id: `A_${ruleAppId}`, integration_url: `https://api.github.com/apps/riftseal-check` } }] : [] }]]);
    if (workflow) r.workflows = new Map([...(r.workflows ?? []), [workflow, { environment: name }]]);
    return id;
  }

  /**
   * fix-050: the docs' example of the list carries no can_admins_bypass (`bypassIn` 'list' puts it there, 'get' and 'none' do not).
   * fix-050-f1: neither the list's nor Get an environment's schema carries it (docs.github.com, 2026-12-27): 'none' is the default.
   */
  listEnvironments({ m }) {
    const list = [...(this.#repoOf(m).environments?.values() ?? [])];
    return [200, { total_count: list.length, environments: list.map((e) => ({ id: e.id, name: e.name, ...(e.bypassIn === 'list' ? { can_admins_bypass: e.can_admins_bypass } : {}), protection_rules: [] })) }];
  }

  getEnvironment({ m }) {
    const e = this.#repoOf(m).environments?.get(decodeURIComponent(m[2]));
    if (!e) throw new HttpError(404, 'Not Found');
    return [200, { id: e.id, name: e.name, ...(e.bypassIn === 'none' ? {} : { can_admins_bypass: e.can_admins_bypass }), protection_rules: [] }];
  }

  /** docs: the custom deployment protection rules that are enabled for the environment. */
  environmentRules({ m }) {
    const env = this.#repoOf(m).environments?.get(decodeURIComponent(m[2]));
    if (!env) throw new HttpError(404, 'Not Found');
    const rules = env.rules.filter((x) => x.enabled);
    return [200, { total_count: rules.length, custom_deployment_protection_rules: rules }];
  }

  /** A workflow_dispatch: the workflow's run on the ref's head waits on its environment; the event goes to the rule's App. */
  dispatchWorkflow({ m, body }) {
    const r = this.#repoOf(m);
    const wf = r.workflows?.get(decodeURIComponent(m[2]));
    if (!wf) throw new HttpError(404, 'Not Found');
    if (typeof body?.ref !== 'string') throw new HttpError(422, 'ref is required');
    const ref = body.ref.startsWith('refs/') ? body.ref : `refs/heads/${body.ref}`;
    const sha = this.ref(ref);
    if (!sha) throw new HttpError(422, `No ref found for: ${body.ref}`);
    const run = this.deploymentRun({ environment: wf.environment, sha, ref, event: 'workflow_dispatch', r });
    this.dispatched = [...(this.dispatched ?? []), run.runId];
    this.#later(() => this.deliver('deployment_protection_rule', run.payload));
    // fix-050: the docs' status table of the dispatch is 200, "Response including the workflow run ID and URLs" (`dispatchStatus` 204
    // for the answer the self-test of 0.5.0 expected); the body's field names are not part of the mock
    return this.dispatchStatus === 204 ? [204, null] : [200, {}];
  }

  /** docs: per_page (default 30, at most 100) and page; fix-050: the pages of the list, newest first. */
  listDeployments({ m, query }) {
    const r = this.#repoOf(m);
    const list = (r.deployments ?? []).filter((d) => !query.environment || d.environment === query.environment).slice().reverse();
    const per = Math.min(Number(query.per_page ?? 30), 100); const page = Number(query.page ?? 1);
    return [200, list.slice((page - 1) * per, page * per).map(({ statuses, ...d }) => d)];
  }

  /**
   * fix-050: newest first, or `statusOrder` 'oldest-first' (the docs name no order; the gate sorts by created_at). hook-gate-1
   * (review-051): the pages of the list (per_page, default 30, at most 100, and page), as listDeployments.
   */
  deploymentStatuses({ m, query }) {
    const d = (this.#repoOf(m).deployments ?? []).find((x) => x.id === Number(m[2]));
    if (!d) throw new HttpError(404, 'Not Found');
    const list = this.statusOrder === 'oldest-first' ? d.statuses.slice() : d.statuses.slice().reverse();
    const per = Math.min(Number(query.per_page ?? 30), 100); const page = Number(query.page ?? 1);
    return [200, list.slice((page - 1) * per, page * per)];
  }

  createCheckRun({ m, body, who }) {
    const r = this.#repoOf(m);
    const id = r.checkRuns.size + 1;
    const run = { id, name: body.name, head_sha: body.head_sha, status: body.status ?? 'queued', conclusion: body.conclusion ?? null, output: body.output ?? null, app: { id: who.inst.appId }, html_url: `https://github.example/${r.full_name}/runs/${id}`, completed_at: body.status === 'completed' ? iso(this.now()) : null };
    this.#fault(run);
    r.checkRuns.set(id, run);
    this.#maybeMerge(run);
    return [201, run];
  }

  updateCheckRun({ m, body, who }) {
    const run = this.#repoOf(m).checkRuns.get(Number(m[2]));
    if (!run || run.app.id !== who.inst.appId) throw new HttpError(404, 'Not Found');
    Object.assign(run, Object.fromEntries(Object.entries(body).filter(([k]) => ['status', 'conclusion', 'output'].includes(k))));
    if (run.status === 'completed' && !run.completed_at) run.completed_at = iso(this.now());
    this.#fault(run);
    this.#maybeMerge(run);
    return [200, run];
  }

  /** The required status checks of the protected branch's rulesets: [{ context, integration_id }]. */
  #requiredChecks() {
    return [...this.repo.rulesets.values()].flatMap((s) => s.rules.filter((x) => x.type === 'required_status_checks').flatMap((x) => x.parameters.required_status_checks));
  }

  /**
   * Whether every required check is satisfied on a commit: a completed run of that name (from the ruleset's `integration_id`, when
   * set) that #satisfies it. @returns { satisfied, notSucceeded, expected } (the counts of GitHub's enqueue message)
   */
  #requiredState(sha) {
    const req = this.#requiredChecks();
    const runs = [...this.repo.checkRuns.values()].filter((x) => x.head_sha === sha);
    let notSucceeded = 0; let expected = 0;
    for (const c of req) {
      const mine = runs.filter((x) => x.name === c.context && (c.integration_id == null || x.app.id === c.integration_id));
      if (!mine.length) { expected += 1; notSucceeded += 1; continue; }
      if (!mine.some((x) => this.#satisfies(x))) notSucceeded += 1;
    }
    return { satisfied: notSucceeded === 0, notSucceeded, expected, total: req.length };
  }

  /**
   * A completed run that satisfies its required check, the way GitHub counts it: `success`, `skipped` (measured 2026-11-19) and,
   * for another App's check, `neutral` (measured 2026-11-20, PR #39 mergeStateStatus CLEAN). The hosted check's own `neutral` does
   * not (MIP-GIT-16 binds the hosted check's conclusion; the deployment's check never passes on neutral).
   */
  #satisfies(run) {
    if (run.status !== 'completed') return false;
    if (['success', 'skipped'].includes(run.conclusion)) return true;
    const hosted = run.name === 'riftseal' && [...this.apps.values()].some((a) => a.name === 'check' && a.appId === run.app.id);
    return run.conclusion === 'neutral' && !hosted;
  }

  /**
   * The merge queue: every required check (from the App with the ruleset `integration_id`) satisfied on the merge_group head → the
   * group is ready (#satisfies). The merge is a separate step after the check-run response (live-3, measured
   * 2026-11-19: GitHub merges asynchronously): after the webhook delivery in flight returns, or on the next tick when none is.
   */
  #maybeMerge(run) {
    const g = this.mergeGroups.get(run.head_sha);
    if (!g || g.merged || g.ready || g.destroyed || !this.#satisfies(run)) return;
    if (!this.#requiredChecks().some((c) => c.context === run.name && c.integration_id === run.app.id)) return;
    if (!this.#requiredState(g.headSha).satisfied) return;
    g.ready = true;
    this.readyGroups = [...(this.readyGroups ?? []), g];
    if (!this.deliveriesInFlight) this.#later(() => this.#flushMerges());
  }

  /** Background work tracked for close() and idle(). */
  #later(fn, ms = 0) {
    const done = new Promise((resolve) => setTimeout(resolve, ms)).then(fn).catch(() => {});
    this.pendingDeliveries = [...(this.pendingDeliveries ?? []), done];
    return done;
  }

  /** Every background step (merges, foreign checks, automated webhooks), including the ones they start, has run. */
  async idle() {
    for (let seen = -1; seen !== (this.pendingDeliveries ?? []).length;) {
      seen = (this.pendingDeliveries ?? []).length;
      await Promise.all(this.pendingDeliveries ?? []);
    }
  }

  #flushMerges() {
    const ready = this.readyGroups ?? [];
    this.readyGroups = [];
    for (const g of ready) this.#merge(g);
  }

  /**
   * The merge step: the protected branch moves to the group head if the group base is still the tip; with `automation`, GitHub's
   * `push` (after = group head) and `merge_group` `destroyed` (reason `merged`) follow. Faults (U-190 controls): `destroyReason` (the
   * group is destroyed with that reason, no merge), `neverMerge` (no merge, no event), `dropEvents` (the merge without the events).
   */
  #merge(g) {
    if (g.merged || g.destroyed) return;
    const repository = { id: this.repo.id, full_name: this.repo.full_name };
    const group = { head_sha: g.headSha, head_ref: g.ref, base_sha: g.baseSha, base_ref: 'refs/heads/main' };
    if (this.faults?.neverMerge) return;
    if (this.faults?.destroyReason) {
      g.destroyed = true;
      this.repo.refs.delete(g.ref);
      this.#automate('merge_group', { action: 'destroyed', reason: this.faults.destroyReason, merge_group: group, repository });
      return;
    }
    if (this.repo.refs.get('refs/heads/main') !== g.baseSha) return;
    this.repo.refs.set('refs/heads/main', g.headSha);
    g.merged = true;
    this.repo.refs.delete(g.ref); // GitHub removes the group branch once the group is done
    for (const n of g.prs) { const pr = this.repo.pulls.get(n); if (pr) Object.assign(pr, { merged: true, state: 'closed', merge_commit_sha: g.headSha }); }
    this.afterMerge?.(g); // P9 (MIP-CONF-716): the test can simulate the ref moving on after the merge
    if (this.faults?.dropEvents) return;
    // in this order, one after the other (the order and the timing of GitHub's deliveries are not measured live)
    this.#automate([['push', { ref: 'refs/heads/main', before: g.baseSha, after: g.headSha, repository, sender: { login: 'github-merge-queue[bot]' } }],
      ['merge_group', { action: 'destroyed', reason: 'merged', merge_group: group, repository }]]);
  }

  /**
   * P5c negative control: a misconfigured mock that turns every failed check run into a success (`faults.failureAsSuccess`);
   * live-4 control: the hosted check's own success reported as neutral (`faults.hostedNeutral`).
   * hygiene-1 (3): the hosted check's output replaced (`faults.output(run)` → { title, summary } or undefined: another refusal reason).
   */
  #fault(run) {
    const output = this.faults?.output?.(run);
    if (output) Object.assign(run, { output });
    if (this.faults?.hostedNeutral && run.name === 'riftseal' && run.conclusion === 'success') Object.assign(run, { conclusion: 'neutral' });
    if (this.faults?.failureAsSuccess && run.conclusion === 'failure') Object.assign(run, { conclusion: 'success', output: { title: 'mock: failure reported as success', summary: '' } });
  }

  // ---- P5c: the agent's PR and merge queue calls; with `automation` set, the mock sends the webhooks GitHub would send ----

  createPull({ m, body, who }) {
    const r = this.#repoOf(m);
    const head = r.refs.get(`refs/heads/${body?.head}`);
    const base = r.refs.get(`refs/heads/${body?.base}`);
    if (!head || !base) throw new HttpError(422, 'Validation Failed');
    const number = Math.max(0, ...r.pulls.keys()) + 1;
    const pr = { number, node_id: `PR_mock_${number}`, html_url: `https://github.example/${r.full_name}/pull/${number}`, head: { sha: head, ref: body.head }, base: { ref: body.base, sha: base }, user: { login: who.user ?? (who.inst?.slug ? `${who.inst.slug}[bot]` : 'agent') }, state: 'open', merged: false, title: body.title ?? '' };
    r.pulls.set(number, pr);
    if (this.automation) this.#foreignChecks(head);
    this.#automate('pull_request', { action: 'opened', number, pull_request: { number, html_url: pr.html_url, head: pr.head, base: pr.base }, repository: { id: r.id, full_name: r.full_name }, sender: { login: pr.user.login } });
    return [201, pr];
  }

  patchPull({ m, body }) {
    const pr = this.#repoOf(m).pulls.get(Number(m[2]));
    if (!pr) throw new HttpError(404, 'Not Found');
    if (body?.state === 'closed' && !pr.merged) pr.state = 'closed';
    return [200, pr];
  }

  listCheckRuns({ m, query }) {
    const runs = [...this.#repoOf(m).checkRuns.values()].filter((x) => x.head_sha === m[2] && (!query.check_name || x.name === query.check_name) && (!query.app_id || x.app?.id === Number(query.app_id)));
    const per = Math.min(Number(query.per_page ?? 30), 100); const page = Number(query.page ?? 1);
    return [200, { total_count: runs.length, check_runs: runs.slice((page - 1) * per, page * per) }];
  }

  /**
   * GET …/commits/{sha}/status: the combined commit status (the mock's checks are check runs; the statuses list is empty, unless a
   * test gives commit statuses: live-9b `faults.statuses(sha)` → [{ context, state }])
   */
  combinedStatus({ m }) {
    this.#repoOf(m);
    const statuses = this.faults?.statuses?.(m[2]) ?? [];
    const state = statuses.some((x) => ['failure', 'error'].includes(x.state)) ? 'failure' : statuses.length && statuses.every((x) => x.state === 'success') ? 'success' : 'pending';
    return [200, { state, sha: m[2], total_count: statuses.length, statuses }];
  }

  /**
   * P5c live 2: the other required checks of the ruleset (an Actions workflow, another App) run on a PR head and on a merge group
   * head too, independent of the hosted check. `foreignChecks`: [{ name, appId, conclusion, delayMs, mergeGroupDelayMs }]; the run is
   * in progress at once and completes after the delay (on a merge group head after `mergeGroupDelayMs`, default `delayMs`; 0 there
   * completes it at once, before the hosted check runs: the case where the hosted check is the last required check to finish).
   * hygiene-1 (3): `onlyIf(sha, repo)` → false leaves that head without the run (another App's check run on chosen heads only).
   */
  #foreignChecks(sha, { mergeGroup = false } = {}) {
    for (const f of this.foreignChecks ?? []) {
      if (f.onlyIf && !f.onlyIf(sha, this.repo)) continue;
      const r = this.repo;
      const id = r.checkRuns.size + 1;
      const run = { id, name: f.name, head_sha: sha, status: 'in_progress', conclusion: null, output: null, app: { id: f.appId }, html_url: `https://github.example/${r.full_name}/runs/${id}` };
      r.checkRuns.set(id, run);
      const complete = () => { Object.assign(run, { status: 'completed', conclusion: f.conclusion }); this.#maybeMerge(run); };
      const delay = mergeGroup ? (f.mergeGroupDelayMs ?? f.delayMs ?? 0) : (f.delayMs ?? 0);
      if (mergeGroup && delay === 0) { complete(); continue; }
      this.#later(complete, delay);
    }
  }

  deleteRef({ m }) {
    const r = this.#repoOf(m);
    const ref = m[2].startsWith('refs/') ? m[2] : `refs/${m[2]}`;
    if (!r.refs.delete(ref)) throw new HttpError(422, 'Reference does not exist');
    return [204, null];
  }

  /**
   * GraphQL: `enqueuePullRequest(input: { pullRequestId })`, the group is the merge of the PR head onto the base tip; hygiene-2 (3):
   * and the PR's queue state, `node(id) { ... on PullRequest { state merged isInMergeQueue } }` (in the queue while a group of it is
   * neither merged nor destroyed).
   */
  graphql({ body }) {
    const id = body?.variables?.pullRequestId;
    if (/isInMergeQueue/.test(body?.query ?? '') && typeof id === 'string') {
      const pr = [...this.repo.pulls.values()].find((x) => x.node_id === id);
      if (!pr) return [200, { errors: [{ message: 'Could not resolve to a PullRequest' }] }];
      const queued = [...this.mergeGroups.values()].some((g) => g.prs.includes(pr.number) && !g.merged && !g.destroyed);
      return [200, { data: { node: { state: pr.merged ? 'MERGED' : pr.state.toUpperCase(), merged: Boolean(pr.merged), isInMergeQueue: queued } } }];
    }
    if (!/enqueuePullRequest/.test(body?.query ?? '') || typeof id !== 'string') return [200, { errors: [{ message: 'mock: only enqueuePullRequest' }] }];
    const r = this.repo;
    const pr = [...r.pulls.values()].find((x) => x.node_id === id);
    if (!pr || pr.state !== 'open') return [200, { errors: [{ message: 'Could not resolve to a PullRequest' }] }];
    // live-9b: `expectedHeadOid` (documented: "The expected head OID of the pull request."); the mock's own refusal text, not GitHub's
    const expected = body?.variables?.expectedHeadOid;
    if (expected !== undefined && expected !== pr.head.sha) return [200, { errors: [{ message: `mock: the head of the pull request is ${pr.head.sha}, not the expected head OID ${expected}` }] }];
    // live-9: a test may refuse the enqueue with GitHub's lagging text (`faults.enqueueRefusal(pr)` → the message, or null), measured
    // 2026-11-24 with every required check of the head completed on the check-run API
    const lag = this.faults?.enqueueRefusal?.(pr) ?? null;
    if (lag) return [200, { errors: [{ message: lag }] }];
    // GitHub refuses the enqueue while a required check of the PR head has not succeeded (measured 2026-11-19, the message form)
    const st = this.#requiredState(pr.head.sha);
    if (!st.satisfied) return [200, { errors: [{ message: `Pull request ${st.notSucceeded} of ${st.total} required status checks have not succeeded: ${st.expected} expected` }] }];
    const base = r.refs.get(`refs/heads/${pr.base.ref}`);
    const tree = r.commits.get(pr.head.sha).tree;
    const head = this.#storeCommit(r, { tree, parents: [base, pr.head.sha], message: `Merge pull request #${pr.number}` });
    this.addMergeGroup({ headSha: head, baseSha: base, prs: [pr.number] });
    if (this.automation) this.#foreignChecks(head, { mergeGroup: true });
    this.#automate('merge_group', { action: 'checks_requested', merge_group: { head_sha: head, head_ref: `refs/heads/gh-readonly-queue/${pr.base.ref}/pr-${pr.number}-${head}`, base_sha: base, base_ref: `refs/heads/${pr.base.ref}` }, repository: { id: r.id, full_name: r.full_name } });
    return [200, { data: { enqueuePullRequest: { mergeQueueEntry: { id: `MQE_mock_${pr.number}` } } } }];
  }

  /**
   * After the response, the webhook GitHub would send to the check App installation (`automation` { installationId }); a list of
   * [event, payload] pairs is delivered in order, each after the previous one's response.
   */
  #automate(event, payload) {
    if (!this.automation) return;
    const list = Array.isArray(event) ? event : [[event, payload]];
    const inst = { id: this.automation.installationId };
    this.#later(async () => { for (const [e, p] of list) await this.deliver(e, { ...p, installation: inst }); });
  }

  // ---- webhook ----

  /** Webhook delivery: POST to the receiver URL, X-Hub-Signature-256 = "sha256=" ‖ hex(HMAC-SHA256(secret, body)). */
  async deliver(event, payload, { lose = false, signWith = null } = {}) {
    if (lose) { this.lostDeliveries += 1; return { lost: true }; }
    // GitHub sends an event only to an App subscribed to it (live-6: merge_group missing from the check App's list, nothing arrived);
    // the mock withholds the events the deployment requires (`requiredEvents` per App name) when the installation lacks them, and
    // passes the others through (the service's own ignore path stays testable)
    const target = this.installations.get(payload?.installation?.id);
    if (target && (this.requiredEvents?.[target.name] ?? []).includes(event) && !target.events.includes(event)) {
      this.undelivered = [...(this.undelivered ?? []), { event, action: payload?.action ?? null, reason: 'the installation is not subscribed to the event' }];
      return { status: 0, body: '', undelivered: true };
    }
    // GitHub sends merge_group only to an App with read access to Merge queues (docs, measured live 2026-11-20 on PR #40)
    const perms = target?.permissions ?? {};
    if (event === 'merge_group' && !['read', 'write'].includes(perms.merge_queues)) {
      this.undelivered = [...(this.undelivered ?? []), { event, action: payload?.action ?? null, reason: 'the installation has no merge_queues permission' }];
      return { status: 0, body: '', undelivered: true };
    }
    const { url, secret, ca } = this.webhook;
    const body = Buffer.from(JSON.stringify(payload));
    const sig = `sha256=${createHmac('sha256', signWith ?? secret).update(body).digest('hex')}`;
    const id = randomBytes(8).toString('hex');
    const u = new URL(url);
    this.deliveriesInFlight = (this.deliveriesInFlight ?? 0) + 1;
    const res = await new Promise((resolve, reject) => {
      const req = request({ host: u.hostname, port: u.port, path: u.pathname, method: 'POST', ca, servername: 'localhost', headers: { 'content-type': 'application/json', 'content-length': body.length, 'x-github-event': event, 'x-github-delivery': id, 'x-hub-signature-256': sig } }, (r) => {
        const c = []; r.on('data', (x) => c.push(x)); r.on('end', () => resolve({ status: r.statusCode, body: Buffer.concat(c).toString('utf8') }));
      });
      req.on('error', reject);
      req.end(body);
    }).finally(() => {
      // the merge queue merges after the check-run response, in a separate step: the groups made ready during this delivery
      this.deliveriesInFlight -= 1;
      if (!this.deliveriesInFlight && this.readyGroups?.length) this.#later(() => this.#flushMerges());
    });
    this.delivered.push({ event, id, status: res.status });
    return res;
  }

  /** The call log of the mock, filtered (method, path pattern). */
  calls(method, pathRe) { return this.log.filter((e) => e.method === method && pathRe.test(e.path)); }
}
