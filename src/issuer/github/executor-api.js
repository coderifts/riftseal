// agent-auth-3 (D6 b, MIP-GIT-15, MIP 1.2as U-195): the executor's surface for the enrolled agent, on the issuer endpoint of the
// hosted runtime (mTLS with the agent's client certificate; the workload identity is its SPIFFE URI SAN, MIP-PROTO-7). The agent holds
// no standing GitHub credential and no executor key: everything that needs one is done here, on the deployment's machine.
//   POST /v1/executor/deployment  what the agent seals against: the work repo and its ref, the aud, the executor's key ID, the
//                                 owner-signed policy and mandate, the approver service's agent API, the executor clock
//   POST /v1/executor/pr-token    a one-hour installation token of the executor PR App, narrowed to the work repository
//   POST /v1/executor/prepare     the issued Permit published on the chain with the executor's publishing App, and the activation
//                                 evidence (Permit-Proof) signed with the executor key for the PR head, only for the parent and the
//                                 tree of the Permit's own binding (the tree read through the check App, its action_digest); its
//                                 phases are steps (live-8): executor.prepare_started, prepare_tree, prepare_chain_searched,
//                                 prepare_found (already on the chain) or prepare_published (a new publication), prepared
// Every route refuses (HTTP 403, E_EXECUTOR_REFUSED, naming the workload) a workload that is not in the mandate's scope.workloads, and
// the token route a deployment without the PR App. Each token issued is a log line (workload, installation, repository, expiry) and an
// audit record; the token itself is never logged, never stored, and only sent in the response body.
import { decode, encode } from '../../cbor.js';
import { verify as coseVerify } from '../../cose.js';
import { digest } from '../../digest.js';
import { thumbprint } from '../../thumbprint.js';
import { MIP_VERSION } from '../constants.js';
import { targetScopeHash } from '../activation.js';
import { activationEvidence } from '../../executor/receipt.js';
import { findPermit, permitDigest, publishPermit } from '../../executor/github-hook/permit-chain.js';
import { fetchTree, treeSha256 } from '../../executor/github-hook/tree.js';
import { gitActionDigest } from '../../executor/package.js';

export const E_EXECUTOR_REFUSED = 'E_EXECUTOR_REFUSED';
// deploy-gate-1 (MIP 1.2az): the deployment gate's three routes for the enrolled workload: the pending deployments (what to seal), the
// Permit for one of them (the gate consumes it and answers the callback), and the approvers' refusal (state rejected)
export const EXECUTOR_ROUTES = Object.freeze(['/v1/executor/deployment', '/v1/executor/pr-token', '/v1/executor/prepare', '/v1/executor/deploys', '/v1/executor/deploy-permit', '/v1/executor/deploy-decline']);

/** A refusal of the executor surface: HTTP 403 with a CBOR { code, hint, mip_version } body (not a 2.3 Permit rejection). */
export class ExecutorRefusal extends Error {
  constructor(hint) {
    super(`${E_EXECUTOR_REFUSED}: ${hint}`);
    this.name = 'ExecutorRefusal'; this.code = E_EXECUTOR_REFUSED; this.hint = hint; this.status = 403;
    this.body = encode(new Map([['code', E_EXECUTOR_REFUSED], ['hint', hint], ['mip_version', MIP_VERSION]]));
  }
}

const hex = (b) => Buffer.from(b).toString('hex');
const iso = (t) => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
const bytes20 = (v) => v instanceof Uint8Array && v.length === 20;

/**
 * @param o { iss, config, clients { pr?, executor }, executorKey (the executor's private KeyObject), executorCoseKey, targetScope,
 *   consumptionPointId, policyBytes, mandateBytes, approver (null or { agent_port, rp_id, origin, ca }), now, log, step,
 *   cachedTree? (packageDigest, bindingIndex, treeOidHex) => tree_sha256 | null (the issuance read, hygiene-1), deploys () => the
 *   deployment gate or null, deployMaterial (record) => { material } | { error } (deploy-gate-2) }
 * @returns { [path]: async ({ workloadId, body }) => response bytes }
 */
export function executorRoutes(o) {
  const { iss, config, clients } = o;
  const work = `${config.scope.owner}/${config.scope.repo}`;
  const refuse = (path, workloadId, hint) => {
    o.log(`executor: ${path} refused to ${workloadId ?? 'a client without a SPIFFE ID'}: ${hint}`);
    o.step('executor.refused');
    iss.addAudit({ kind: 'executor_refused', route: path, workload: workloadId, hint, at: o.now() });
    throw new ExecutorRefusal(hint);
  };
  /** The workload must be one of the mandate's (MIP-DEF-21); the mandate is the installed one, read at every request. */
  const enrolled = (path, workloadId, body) => {
    if (!workloadId) refuse(path, null, 'the client certificate carries no single SPIFFE ID (MIP-PROTO-7)');
    const workloads = iss.mandate.payload.get('scope')?.get('workloads') ?? [];
    if (!workloads.includes(workloadId)) refuse(path, workloadId, `the workload ${workloadId} is not in the mandate's scope.workloads (MIP-DEF-21): enroll it and sign the mandate again`);
    if (!(body instanceof Map) || body.get('mip_version') !== MIP_VERSION) refuse(path, workloadId, `the request is a CBOR map with mip_version ${MIP_VERSION}`);
  };

  return {
    '/v1/executor/deployment': async ({ workloadId, body }) => {
      enrolled('/v1/executor/deployment', workloadId, body);
      const approver = o.approver ? new Map([['agent_port', o.approver.agent_port], ['rp_id', o.approver.rp_id], ['origin', o.approver.origin], ['ca', o.approver.ca]]) : null;
      return encode(new Map([
        ['repository_full_name', work], ['repository_id', config.scope.repositoryId], ['ref', config.scope.ref],
        ['aud', `${config.apps.check.appId}:${config.apps.check.installationId}`], ['executor_kid', thumbprint(o.executorCoseKey)],
        ['policy', o.policyBytes], ['mandate', o.mandateBytes], ['approver', approver], ['pr_app', Boolean(clients.pr)],
        ['now', o.now()], ['permit_ttl', iss.config.permitTtl], ['mip_version', MIP_VERSION], // live-8c: the issuer's Permit TTL, said by the agent
      ]));
    },

    '/v1/executor/pr-token': async ({ workloadId, body }) => {
      const path = '/v1/executor/pr-token';
      enrolled(path, workloadId, body);
      if (!clients.pr) refuse(path, workloadId, 'no executor PR App is configured at the deployment (RIFTSEAL_GITHUB_PR_APP_ID, RIFTSEAL_GITHUB_PR_INSTALLATION_ID): the agent has no other GitHub credential');
      const t = await clients.pr.repositoryToken({ repositoryIds: [config.scope.repositoryId] });
      if (t.error) refuse(path, workloadId, `the executor PR App gave no installation token: ${t.error}`);
      // the token reaches exactly the work repository: GitHub's answer must say so (documented response schema: repository_selection
      // "all" | "selected", repositories an array of repositories; only token and expires_at are required, so a missing list is not
      // taken as narrowed). Anything else: the token is revoked here and not handed out
      const narrowed = t.repositorySelection === 'selected' && Array.isArray(t.repositories) && t.repositories.length === 1 && typeof t.repositories[0]?.full_name === 'string' && t.repositories[0].full_name === work;
      if (!narrowed) {
        const seen = Array.isArray(t.repositories) ? `[${t.repositories.map((x) => (typeof x?.full_name === 'string' ? x.full_name : '<no full_name>')).join(', ')}]` : 'missing';
        const r = await clients.pr.rest.call('DELETE', '/installation/token', { auth: `token ${t.token}` });
        const fate = r.status === 204 ? 'it was revoked' : `its revocation failed (${r.status ? `HTTP ${r.status}` : r.cause ?? r.error ?? 'no answer'}), it expires at ${iso(t.expiresAt)}`;
        refuse(path, workloadId, `the PR App token GitHub issued is not narrowed to ${work} only (repository_selection ${t.repositorySelection ?? 'missing'}, repositories ${seen}); it is not handed out and ${fate} (MIP-GIT-8)`);
      }
      o.log(`executor: PR App token issued to ${workloadId}: installation ${clients.pr.installationId}, repository ${work}, expires ${iso(t.expiresAt)}`);
      o.step('executor.pr_token_issued');
      iss.addAudit({ kind: 'executor_pr_token', workload: workloadId, installation_id: clients.pr.installationId, repository: work, expires_at: t.expiresAt, at: o.now() });
      return encode(new Map([['token', t.token], ['expires_at', t.expiresAt], ['installation_id', clients.pr.installationId], ['repository_full_name', work], ['mip_version', MIP_VERSION]]));
    },

    '/v1/executor/deploys': async ({ workloadId, body }) => {
      enrolled('/v1/executor/deploys', workloadId, body);
      const gate = o.deploys?.();
      if (!gate) refuse('/v1/executor/deploys', workloadId, 'this runtime has no deployment gate');
      const entry = (r) => new Map([['run_id', r.run_id], ['environment', r.environment], ['sha', r.sha], ['ref', r.ref], ['tree_oid', r.tree_oid],
        ['tree_sha256', r.tree_sha256], ['repository_id', r.repository_id], ['deadline', r.deadline], ['message', r.message ?? '']]);
      // deploy-gate-2: a request that names one run and environment gets that pending deployment with the material the issuer reads
      // for it (what the approvers are shown; the issuer reads it again at the Permit request and renders its own)
      const runId = body.get('run_id'); const environment = body.get('environment');
      if (runId === undefined && environment === undefined) return encode(new Map([['deploys', gate.pending().map(entry)], ['mip_version', MIP_VERSION]]));
      if (typeof runId !== 'string' || typeof environment !== 'string') refuse('/v1/executor/deploys', workloadId, 'a request for one deployment carries run_id and environment (tstr)');
      const rec = gate.pending().find((r) => r.run_id === runId && r.environment === environment);
      if (!rec) {
        const known = gate.record(runId, environment);
        refuse('/v1/executor/deploys', workloadId, known ? `the deployment of run ${runId} on ${environment} is ${known.state}${known.jti ? ` (jti ${known.jti})` : ''}, not pending` : `no pending deployment of run ${runId} on ${environment}`);
      }
      const m = await o.deployMaterial(rec);
      if (m.error) refuse('/v1/executor/deploys', workloadId, `the material of run ${runId} on ${environment}: ${m.error}`);
      return encode(new Map([['deploys', [new Map([...entry(rec), ['material', m.material]])]], ['mip_version', MIP_VERSION]]));
    },
    '/v1/executor/deploy-permit': async ({ workloadId, body }) => {
      const path = '/v1/executor/deploy-permit';
      enrolled(path, workloadId, body);
      const gate = o.deploys?.();
      if (!gate) refuse(path, workloadId, 'this runtime has no deployment gate');
      const permitBytes = body.get('permit'); const pkg = body.get('package');
      if (!(permitBytes instanceof Uint8Array) || !(pkg instanceof Map) || typeof body.get('run_id') !== 'string' || typeof body.get('environment') !== 'string') refuse(path, workloadId, 'the request carries permit (bstr), package (map), run_id and environment (tstr)');
      let permit;
      try { permit = decode(coseVerify(permitBytes, iss.signer.publicKey).payload); } catch { refuse(path, workloadId, 'the permit is not a Permit signed by this issuer'); }
      if (Buffer.compare(Buffer.from(permit.get('package_digest')), Buffer.from(digest('package-hash', encode(pkg)))) !== 0) refuse(path, workloadId, 'the package is not the Permit\'s package (package_digest)');
      if (pkg.get('workload_id') !== workloadId) refuse(path, workloadId, `the Permit's package is sealed for ${pkg.get('workload_id')}, not for ${workloadId}`);
      // the Permit on the chain with the executor's publishing App (MIP-GIT-7, MIP-GIT-8), as for a merge
      const pd = hex(permitDigest(permitBytes));
      let found;
      try { found = await findPermit(clients.executor, config.scope.chain, pd, { strict: true, jti: hex(permit.get(7)) }); } catch (e) { refuse(path, workloadId, `the Permit chain could not be read (${e.message}); nothing is published`); }
      if (!found) {
        try { await publishPermit(clients.executor, config.scope.chain, { permitBytes, packagePayload: pkg }); } catch (e) { refuse(path, workloadId, `the Permit could not be published on the chain: ${e.message}`); }
      }
      const r = await gate.offer({ runId: body.get('run_id'), environment: body.get('environment'), permitBytes, packagePayload: pkg });
      if (r.refused) refuse(path, workloadId, r.refused);
      o.log(`executor: deployment of run ${body.get('run_id')} (${body.get('environment')}) under Permit ${hex(permit.get(7))}: ${r.state}`);
      // deploy-gate-2: the bundle's URL on the receipt ref when it was published (the agent's last line)
      return encode(new Map([['state', String(r.state)], ['jti', r.jti ?? null], ['bundle_url', r.refs?.bundle ?? null], ['mip_version', MIP_VERSION]]));
    },
    '/v1/executor/deploy-decline': async ({ workloadId, body }) => {
      const path = '/v1/executor/deploy-decline';
      enrolled(path, workloadId, body);
      const gate = o.deploys?.();
      if (!gate) refuse(path, workloadId, 'this runtime has no deployment gate');
      if (typeof body.get('run_id') !== 'string' || typeof body.get('environment') !== 'string') refuse(path, workloadId, 'the request carries run_id and environment (tstr)');
      // deploy-gate-2: only a pending deployment is declined; another state is refused by name (a second decline included)
      const before = gate.record(body.get('run_id'), body.get('environment'));
      if (before?.state !== 'pending') refuse(path, workloadId, before ? `the deployment of run ${body.get('run_id')} on ${body.get('environment')} is ${before.state}, not pending: nothing was declined` : `no pending deployment of run ${body.get('run_id')} on ${body.get('environment')}`);
      const r = await gate.decline(body.get('run_id'), body.get('environment'));
      return encode(new Map([['state', String(r.state)], ['mip_version', MIP_VERSION]]));
    },
    '/v1/executor/prepare': async ({ workloadId, body }) => {
      const path = '/v1/executor/prepare';
      enrolled(path, workloadId, body);
      // live-8: a step at each phase (timestamped by serve), so a live run shows where the time goes: the tree (the issuance read or a
      // read through the check App), the chain search (findPermit walks the whole chain for a new Permit: four GitHub reads per
      // element), the publication (the chain CAS). No approval and no Permit issuance happen here: they are /v1/permit's
      // (permit.issued) and the approver service's, before this request
      o.step('executor.prepare_started');
      const permitBytes = body.get('permit'); const pkg = body.get('package');
      const parent = body.get('parent_oid'); const tree = body.get('tree_oid');
      if (!(permitBytes instanceof Uint8Array) || !(pkg instanceof Map) || !bytes20(parent) || !bytes20(tree)) refuse(path, workloadId, 'the request carries permit (bstr), package (map), parent_oid and tree_oid (20 bytes each)');
      let permit;
      try { permit = decode(coseVerify(permitBytes, iss.signer.publicKey).payload); } catch { refuse(path, workloadId, 'the permit is not a Permit signed by this issuer'); }
      const packageDigest = digest('package-hash', encode(pkg));
      if (Buffer.compare(Buffer.from(permit.get('package_digest')), Buffer.from(packageDigest)) !== 0) refuse(path, workloadId, 'the package is not the Permit\'s package (package_digest)');
      if (pkg.get('workload_id') !== workloadId) refuse(path, workloadId, `the Permit's package is sealed for ${pkg.get('workload_id')}, not for ${workloadId}`);
      if (permit.get(3) !== `${config.apps.check.appId}:${config.apps.check.installationId}`) refuse(path, workloadId, 'the Permit is for another consumption point (aud)');
      if (o.now() > permit.get(4)) refuse(path, workloadId, `the Permit expired at ${iso(permit.get(4))}`);
      // agent-auth-3: the evidence is signed only for the binding's own parent and tree. The git binding carries no parent_oid or
      // tree_sha256 field, only their action_digest (MIP-GIT-9: over repository_id, ref, parent_oid, tree_sha256), so the two are
      // checked together: the tree is read through the check App (the issuer's own fetch, as at issuance) and the digest recomputed
      const binding = (pkg.get('bindings') ?? [])[permit.get('binding_index')];
      if (!(binding instanceof Map) || !(binding.get('action_digest') instanceof Uint8Array)) refuse(path, workloadId, 'the Permit\'s package has no binding at its binding_index');
      // hygiene-1: the issuer's read at this Permit's issuance, when this process still holds it (same package, binding and tree
      // OID, within the Permit's window); else the tree is read through the check App
      let sha = o.cachedTree?.(packageDigest, permit.get('binding_index'), hex(tree)) ?? null;
      const treeSource = sha ? 'the issuance read' : 'a read through the check App';
      if (!sha) {
        try { sha = treeSha256(await fetchTree(clients.check, { owner: config.scope.owner, repo: config.scope.repo }, hex(tree))); } catch (e) {
          refuse(path, workloadId, `tree_oid ${hex(tree)}: the tree cannot be read through the check App (${e.message})`);
        }
      }
      o.step('executor.prepare_tree');
      const want = gitActionDigest({ repositoryId: config.scope.repositoryId, ref: config.scope.ref, parentOid: parent, treeSha256: sha });
      if (Buffer.compare(Buffer.from(want), Buffer.from(binding.get('action_digest'))) !== 0) {
        refuse(path, workloadId, `parent_oid ${hex(parent)} and tree_oid ${hex(tree)} (tree_sha256 ${hex(sha)}) are not the Permit's binding (its action_digest over repository_id, ref, parent_oid and tree_sha256, MIP-GIT-9): the activation evidence is signed only for the binding's own parent and tree`);
      }
      // the Permit on the chain with the executor's publishing App (MIP-GIT-8), once: a retry of the same request finds it there
      const pd = hex(permitDigest(permitBytes));
      let chainOid;
      // agent-auth-3: an unreadable chain, or a walk that reaches its limit, is not "not on the chain": nothing is published then
      let found;
      try { found = await findPermit(clients.executor, config.scope.chain, pd, { strict: true, jti: hex(permit.get(7)) }); } catch (e) { // receipt-ref-1: by the jti index
        refuse(path, workloadId, `the Permit chain could not be read (${e.message}); nothing is published`);
      }
      o.step('executor.prepare_chain_searched');
      // live-8c: the Permit already on the chain (a retry) and a new publication are separate steps
      if (found) { chainOid = found.oid; o.step('executor.prepare_found'); } else {
        try { chainOid = (await publishPermit(clients.executor, config.scope.chain, { permitBytes, packagePayload: pkg })).oid; } catch (e) { refuse(path, workloadId, `the Permit could not be published on the chain: ${e.message}`); }
        o.step('executor.prepare_published');
      }
      const proof = activationEvidence({
        jti: permit.get(7), aud: permit.get(3), iat: o.now(), packageDigest, consumptionPointId: o.consumptionPointId,
        targetScopeHash: targetScopeHash(o.targetScope), nonce: new Uint8Array(Buffer.concat([Buffer.from(parent), Buffer.from(tree)])),
      }, o.executorKey);
      o.log(`executor: Permit ${hex(permit.get(7))} of ${workloadId} ${found ? 'already' : 'published'} on the chain (${chainOid}); activation evidence for parent ${hex(parent)} and tree ${hex(tree)} (tree_sha256 from ${treeSource})`);
      o.step('executor.prepared');
      return encode(new Map([['proof', proof], ['permit_digest', permitDigest(permitBytes)], ['chain_oid', String(chainOid)], ['mip_version', MIP_VERSION]]));
    },
  };
}
