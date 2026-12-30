// gitea-gate-1 (MIP 1.2bd): a Gitea server in this process, on the GitHub mock's pattern (test/p3/github-mock.js), behind the gate
// client's transport (src/forge/gitea/client.js: { method, path, headers, body } → { status, headers, text }). The routes and field
// names are those of the Gitea swagger 29.0.0+dev-661 (gitea.com/swagger.v1.json, grok-gitea-api-get-1, 2026-12-29): repoGet,
// repoGetPullRequest, repoCreateStatus (201), repoGetCombinedStatusByRef, repoGetBranchProtection, repoListCollaborators and
// repoGetRepoPermissions, repoListTeams, repoListKeys, repoListHooks and repoCreateHook (CreateHookOption: type and config required),
// repoListGitRefs, repoGetSingleCommit, GetTree (recursive, page, truncated), GetBlob (base64). Lists are paged by `page`; the page
// sizes are the mock's own (Gitea's are not measured). A status's creator is the token's user. The webhook is sent signed
// (X-Gitea-Signature, the hex HMAC-SHA256 of the body, and X-Gitea-Event; X-Forgejo-* beside them on request).
import { createHash } from 'node:crypto';
import { signBody } from '../../src/forge/gitea/webhook.js';

const sha1 = (s) => createHash('sha1').update(s).digest('hex');
const json = (status, body) => ({ status, headers: { 'content-type': 'application/json' }, text: body === undefined ? '' : JSON.stringify(body) });

export class GiteaMock {
  /** @param o { host, owner, repo, branch, tokens { token: login }, repositoryId, listPage (the list page size), treePage (the tree's) } */
  constructor(o = {}) {
    this.host = o.host ?? 'gitea.test';
    this.owner = o.owner ?? 'o';
    this.repoName = o.repo ?? 'r';
    this.branch = o.branch ?? 'main';
    this.tokens = o.tokens ?? { 'bot-token-0123456789': 'riftseal-bot', 'dev-token-0123456789': 'dev' };
    this.repositoryId = o.repositoryId ?? 4242;
    this.listPage = o.listPage ?? 2;
    this.treePage = o.treePage ?? 1000;
    this.statusPage = o.statusPage ?? 30; // the combined status's page; samePage: a server that does not read `page`
    this.samePage = o.samePage ?? false;
    this.blobs = new Map(); this.trees = new Map(); this.commits = new Map(); this.refs = new Map();
    this.pulls = new Map(); this.statuses = new Map(); this.protections = new Map(); this.hooks = [];
    this.collaborators = [{ login: 'riftseal-bot', permission: 'write' }];
    this.teams = []; this.keys = []; this.calls = []; this.faults = [];
    this.nextId = 1;
    const root = this.commit({ 'README.md': 'hello\n' }, []);
    this.refs.set(this.branch, root);
    this.protections.set(this.branch, {
      branch_name: this.branch, rule_name: this.branch, enable_status_check: true, status_check_contexts: ['riftseal'], block_admin_merge_override: true,
      enable_push: false, enable_push_whitelist: false, push_whitelist_usernames: [], push_whitelist_teams: [], enable_bypass_allowlist: false,
      bypass_allowlist_usernames: [], bypass_allowlist_teams: [], required_approvals: 0,
    });
  }

  get url() { return `https://${this.host}`; }

  get repoJson() {
    return { id: this.repositoryId, full_name: `${this.owner}/${this.repoName}`, clone_url: `${this.url}/${this.owner}/${this.repoName}.git`, html_url: `${this.url}/${this.owner}/${this.repoName}`, default_branch: this.branch, name: this.repoName, owner: { login: this.owner } };
  }

  /** A commit of `files` ({ path: text }) on `parents`; its tree and blobs. @returns the commit OID */
  commit(files, parents) {
    const entries = Object.entries(files).sort(([a], [b]) => (a < b ? -1 : 1)).map(([path, text]) => {
      const sha = sha1(`blob ${text}`);
      this.blobs.set(sha, Buffer.from(text, 'utf8'));
      return { path, mode: '100644', type: 'blob', sha, size: Buffer.byteLength(text) };
    });
    const tree = sha1(`tree ${JSON.stringify(entries)}`);
    this.trees.set(tree, entries);
    const sha = sha1(`commit ${tree} ${parents.join(',')} ${this.nextId++}`);
    this.commits.set(sha, { tree, parents });
    return sha;
  }

  /** A PR from a new head branch with `files` on the protected branch's head. */
  openPull(number, files, { headRef = `feature-${number}` } = {}) {
    const head = this.commit(files, [this.refs.get(this.branch)]);
    this.refs.set(headRef, head);
    this.pulls.set(number, { number, state: 'open', merged: false, merge_commit_sha: null, head: { ref: headRef, sha: head }, base: { ref: this.branch, sha: this.refs.get(this.branch) } });
    return head;
  }

  /** A new head on the PR's branch. */
  pushHead(number, files) {
    const pr = this.pulls.get(number);
    const head = this.commit(files, [pr.head.sha]);
    this.refs.set(pr.head.ref, head);
    this.pulls.set(number, { ...pr, head: { ...pr.head, sha: head } });
    return head;
  }

  /** The PR merged: a merge commit on the protected branch. @returns the merge commit OID */
  merge(number) {
    const pr = this.pulls.get(number);
    const c = this.commits.get(pr.head.sha);
    const files = Object.fromEntries(this.trees.get(c.tree).map((e) => [e.path, this.blobs.get(e.sha).toString('utf8')]));
    const m = this.commit(files, [this.refs.get(this.branch), pr.head.sha]);
    this.refs.set(this.branch, m);
    this.pulls.set(number, { ...pr, state: 'closed', merged: true, merge_commit_sha: m });
    return m;
  }

  /** A status written by another token (a foreign creator of the context). */
  foreignStatus(sha, login = 'dev', context = 'riftseal') {
    const list = this.statuses.get(sha) ?? [];
    this.statuses.set(sha, [...list, { id: this.nextId++, context, status: 'success', description: 'x', creator: { login } }]);
  }

  /** The webhook delivery's headers and body. */
  delivery(event, payload, secret, { forgejo = null } = {}) {
    const raw = Buffer.from(JSON.stringify(payload), 'utf8');
    const sig = signBody(raw, secret);
    const headers = { 'content-type': 'application/json', 'x-gitea-event': event, 'x-gitea-signature': sig, 'x-gitea-delivery': `d-${this.nextId++}` };
    if (forgejo) Object.assign(headers, { 'x-forgejo-event': forgejo.event ?? event, 'x-forgejo-signature': forgejo.signature ?? sig });
    return { headers, raw };
  }

  /** The payload of a pull_request event (the PR object without head.sha: the gate reads it with GET). */
  pullEvent(number, action) {
    return { action, number, pull_request: { number, title: `PR ${number}` }, repository: this.repoJson, sender: { login: 'dev' } };
  }

  pushEvent(ref, before, after) {
    return { ref, before, after, commits: [], total_commits: 0, repository: this.repoJson, pusher: { login: 'dev' }, sender: { login: 'dev' } };
  }

  /** The client's transport. */
  transport() {
    return async ({ method, path, headers, body }) => this.handle({ method, path, headers, body });
  }

  handle({ method, path, headers, body }) {
    const url = new URL(`https://${this.host}${path}`);
    const p = url.pathname.replace(/^\/api\/v1/, '');
    this.calls.push(`${method} ${p}`);
    const f = this.faults.find((x) => (x.method ?? 'GET') === method && x.path.test(p));
    if (f) { if (f.once) this.faults = this.faults.filter((x) => x !== f); return json(f.status, { message: 'injected' }); }
    const login = this.tokens[String(headers?.authorization ?? '').replace(/^token /, '')];
    if (!login) return json(401, { message: 'token is required' });
    const page = Number(url.searchParams.get('page') ?? 1);
    const paged = (list, size = this.listPage) => json(200, list.slice((page - 1) * size, page * size));
    const base = `/repos/${this.owner}/${this.repoName}`;
    if (method === 'GET' && p === '/user') return json(200, { id: 1, login, type: 'User' });
    if (!p.startsWith(base)) return json(404, { message: 'not found' });
    const r = p.slice(base.length);
    let m;
    if (method === 'GET' && r === '') return json(200, this.repoJson);
    if (method === 'GET' && (m = /^\/pulls\/(\d+)$/.exec(r))) { const pr = this.pulls.get(Number(m[1])); return pr ? json(200, pr) : json(404, { message: 'pull not found' }); }
    if (method === 'POST' && (m = /^\/statuses\/([0-9a-f]{40})$/.exec(r))) {
      const b = JSON.parse(body ?? '{}');
      const s = { id: this.nextId++, context: b.context, status: b.state, description: b.description, target_url: b.target_url ?? '', creator: { login } };
      this.statuses.set(m[1], [...(this.statuses.get(m[1]) ?? []), s]);
      return json(201, s);
    }
    if (method === 'GET' && (m = /^\/commits\/([^/]+)\/status$/.exec(r))) {
      const list = this.statuses.get(m[1]) ?? [];
      const at = this.samePage ? 0 : (page - 1) * this.statusPage;
      return json(200, { sha: m[1], state: list.at(-1)?.status ?? 'pending', statuses: list.slice(at, at + this.statusPage), total_count: list.length });
    }
    if (method === 'GET' && (m = /^\/branch_protections\/([^/]+)$/.exec(r))) { const bp = this.protections.get(decodeURIComponent(m[1])); return bp ? json(200, bp) : json(404, { message: 'protection not found' }); }
    if (method === 'GET' && r === '/collaborators') return paged(this.collaborators.map((c) => ({ login: c.login, id: 1 })));
    if (method === 'GET' && (m = /^\/collaborators\/([^/]+)\/permission$/.exec(r))) { const c = this.collaborators.find((x) => x.login === decodeURIComponent(m[1])); return c ? json(200, { permission: c.permission, role_name: c.permission, user: { login: c.login } }) : json(404, { message: 'not a collaborator' }); }
    if (method === 'GET' && r === '/teams') return json(200, this.teams);
    if (method === 'GET' && r === '/keys') return paged(this.keys);
    if (method === 'GET' && r === '/hooks') return paged(this.hooks);
    if (method === 'POST' && r === '/hooks') {
      const b = JSON.parse(body ?? '{}');
      if (!b.type || !b.config) return json(422, { message: 'type and config are required' });
      const h = { id: this.nextId++, type: b.type, config: b.config, events: b.events ?? [], active: b.active ?? false };
      this.hooks.push(h);
      return json(201, h);
    }
    if (method === 'GET' && (m = /^\/git\/refs\/heads\/(.+)$/.exec(r))) { const sha = this.refs.get(m[1]); return sha ? json(200, [{ ref: `refs/heads/${m[1]}`, object: { sha, type: 'commit' } }]) : json(404, { message: 'ref not found' }); }
    if (method === 'GET' && (m = /^\/git\/commits\/([0-9a-f]{40})$/.exec(r))) { const c = this.commits.get(m[1]); return c ? json(200, { sha: m[1], commit: { tree: { sha: c.tree } }, parents: c.parents.map((x) => ({ sha: x })) }) : json(404, { message: 'commit not found' }); }
    if (method === 'GET' && (m = /^\/git\/trees\/([0-9a-f]{40})$/.exec(r))) {
      const t = this.trees.get(m[1]);
      if (!t) return json(404, { message: 'tree not found' });
      const items = t.slice((page - 1) * this.treePage, page * this.treePage);
      return json(200, { sha: m[1], tree: items, truncated: this.truncateAlways === true || page * this.treePage < t.length, page, total_count: t.length });
    }
    if (method === 'GET' && (m = /^\/git\/blobs\/([0-9a-f]{40})$/.exec(r))) { const b = this.blobs.get(m[1]); return b ? json(200, { sha: m[1], content: b.toString('base64'), encoding: 'base64', size: b.length }) : json(404, { message: 'blob not found' }); }
    return json(404, { message: `no route ${method} ${r}` });
  }
}
