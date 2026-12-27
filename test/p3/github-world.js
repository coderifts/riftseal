// The world of the P3 tests: the mock GitHub (test/p3/github-mock.js) with the three test Apps (check, issuer App, inventory App), the
// issuer for the hosted target (aud = "app_id:installation_id", MIP-PROTO-24; target_scope {repository_id, installation_id, ref},
// MIP-OBJ-40), the installation mandate (the owner is the repo admin, scope.workloads is the hook SPIFFE ID), the GitHub integration
// (inventory, reconciliation), the hosted check with the soft or the TPM store, the webhook receiver, and the executor (agent) steps:
// Permit (on the executor SPIFFE ID, the lease domain is the PR, MIP 1.2ao), the PR head commit with the trailers, the merge group.
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { encode } from '../../src/cbor.js';
import { decode } from '../../src/cbor.js';
import { verify as coseVerify } from '../../src/cose.js';
import { digest } from '../../src/digest.js';
import { loadGithubApp } from '../../src/fixtures/github-keys.js';
import { restClient } from '../../src/issuer/github/rest.js';
import { GithubApp } from '../../src/issuer/github/app.js';
import { GithubIntegration, installationMandate } from '../../src/issuer/github/integration.js';
import { targetScopeHash } from '../../src/issuer/activation.js';
import { sealPackage, gitBinding } from '../../src/executor/package.js';
import { permitRequest, assembleBundle } from '../../src/executor/stub.js';
import { activationEvidence, signReceipt } from '../../src/executor/receipt.js';
import { HostedCheck } from '../../src/executor/github-hook/hosted-check.js';
import { createWebhookServer } from '../../src/executor/github-hook/webhook.js';
import { trailerBlock } from '../../src/executor/github-hook/trailers.js';
import { publishPermit, permitDigest, CHAIN_REF } from '../../src/executor/github-hook/permit-chain.js';
import { changedPaths, treeSha256 } from '../../src/executor/github-hook/tree.js';
import { trackCloser, trackServer } from '../bounded-after.js';
import { hostedReceiptPayload } from '../../src/executor/github-hook/receipt.js';
import { anchorReceipt } from '../../src/issuer/anchor-tsa.js';
import { signObject } from '../../src/fixtures/bundle-build.js';
import { verifyBundle } from '../../src/verifier/index.js';
import { GithubMock, protectedRuleset, pem } from './github-mock.js';
import { makeTree, MODES } from './git-objects.js';
import { makeWorld, consumptionPoint, approvals, anchor, signAs, DISPLAY, M, SPIFFE } from '../p2a/world.js';
import { tpmWorld } from '../p2a/tpm-world.js';

export const HOOK_SPIFFE = 'spiffe://riftseal.test/github-hook/riftseal-check';
/** P3b: the separate repo of the Permit chain (MIP-GIT-8); the executor publishing App reaches only this one. */
export const CHAIN = Object.freeze({ owner: 'o', repo: 'r-permits', repositoryId: 424243 });
export const SCOPE = Object.freeze({ org: 'o', owner: 'o', repo: 'r', ref: 'refs/heads/main', repositoryId: 424242, chain: CHAIN });
export const WEBHOOK_SECRET = 'riftseal-test-webhook-secret';
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

/** The permissions of the Apps (MIP-GIT-19, MIP-GIT-28); tests may override them. */
export const PERMISSIONS = Object.freeze({
  check: { metadata: 'read', contents: 'read', checks: 'write', pull_requests: 'read', merge_queues: 'read', actions: 'read', deployments: 'write' },
  issuer: { metadata: 'read', contents: 'read', administration: 'write', organization_administration: 'write', pull_requests: 'read' },
  inventory: { metadata: 'read', contents: 'read', administration: 'write', organization_administration: 'write' },
  executor: { metadata: 'read', contents: 'write' },
});
/** The webhook events of the installations (the deployment's REQUIRED_EVENTS); tests may override them (`events`). */
export const EVENTS = Object.freeze({ check: ['merge_group', 'pull_request', 'push', 'deployment_protection_rule'], issuer: [], inventory: ['branch_protection_rule', 'repository_ruleset'], executor: [] });
/** The repo selection of the installations (null: every repo). The executor may write only the chain repo (MIP-GIT-8). */
export const REPOS = Object.freeze({ check: ['o/r', 'o/r-permits'], issuer: null, inventory: null, executor: ['o/r-permits'] });

/** The ruleset of the chain ref in the chain repo: force push and deletion are forbidden (MIP-GIT-7, MIP-GIT-8). */
export const chainRuleset = (o = {}) => ({
  id: 11, name: 'protect-permit-chain', target: 'branch', source_type: 'Repository', source: 'o/r-permits', enforcement: 'active',
  // receipt-ref-2 (MIP-GIT-30): the receipt ref of the Permit repository by its exact name too
  conditions: { ref_name: { include: [CHAIN_REF, 'refs/heads/coderifts/receipts'], exclude: [] } }, rules: [{ type: 'non_fast_forward' }, { type: 'deletion' }], bypass_actors: [], ...o,
});

export const hostedScope = (checkApp) => M([['repository_id', SCOPE.repositoryId], ['installation_id', checkApp.installationId], ['ref', SCOPE.ref], ['repository_full_name', 'o/r']]);

/**
 * @param o { store: 'soft' | 'tpm', permissions, repos (the repo selection per App, overrides REPOS), policy ((p) => p, the owner policy), ghec, faults, limit, setup(mock) }
 */
export async function githubWorld(o = {}) {
  const apps = { check: loadGithubApp('check'), issuer: loadGithubApp('issuer'), inventory: loadGithubApp('inventory'), executor: loadGithubApp('executor') };
  const clockHolder = { now: () => 0 };
  const mock = new GithubMock({
    now: () => clockHolder.now(), ghec: o.ghec ?? false,
    apps: Object.fromEntries(Object.entries(apps).map(([n, a]) => [n, { appId: a.appId, installationId: a.installationId, publicKey: a.publicKey, slug: a.slug, repos: o.repos?.[n] !== undefined ? o.repos[n] : REPOS[n], permissions: { ...PERMISSIONS[n], ...(o.permissions?.[n] ?? {}) }, events: o.events?.[n] ?? EVENTS[n] }])),
  });
  mock.requiredEvents = EVENTS;
  await mock.start();
  const cps = { 'cp-hosted-1': { kind: 'hosted_check', storeId: o.store === 'tpm' ? 'tpm-store-1' : 'exec-store-1' } };
  const config = { aud: `${apps.check.appId}:${apps.check.installationId}`, enforcement: o.store === 'tpm' ? 'required_check_post' : 'observe', consumptionPoints: cps };
  let w; let store; let lease; let tw = null;
  if (o.store === 'tpm') {
    tw = await tpmWorld({ world: { config } });
    w = tw; store = tw.tpmStore; lease = () => tw.tpmLease;
  } else {
    w = makeWorld({ config, policy: o.policy });
    store = w.store; lease = () => w.lease;
  }
  clockHolder.now = w.now;
  const rest = restClient({ baseUrl: mock.baseUrl, ca: mock.ca });
  const gh = Object.fromEntries(Object.entries(apps).map(([n, a]) => [n, new GithubApp({ name: n, slug: a.slug, appId: a.appId, installationId: a.installationId, privateKey: a.privateKey, rest, now: w.now })]));
  // the initial state of the repo: one commit on main, the ruleset of the protected branch (written by the owner)
  // path-scope-1: `rootFiles` the protected ref's first tree (default: README.md)
  const root = mock.addCommit({ files: o.rootFiles ?? [{ path: 'README.md', content: 'riftseal\n' }], message: 'init' });
  mock.setRef('refs/heads/main', root);
  mock.putRuleset(protectedRuleset({ checkAppId: apps.check.appId }), { id: 1, type: 'User' });
  const chainRepo = mock.addRepo(CHAIN.repo, CHAIN.repositoryId);
  if (o.chainRuleset !== false) mock.putRuleset(chainRuleset(o.chainRuleset ?? {}), { id: 1, type: 'User' }, chainRepo);
  o.setup?.(mock, apps);
  // the installation mandate: the owner is the repo admin, the hook SPIFFE ID is in scope.workloads
  const base = new Map(w.iss.mandate.payload);
  base.set('mandate_version', base.get('mandate_version') + 1);
  // path-scope-1 (MIP-PROTO-48): `visiblePaths` the mandate's path scope (default: the whole tree `/` of the test world)
  if (o.visiblePaths) base.set('scope', new Map([...base.get('scope'), ['visible_paths', [...o.visiblePaths]]]));
  // MIP 1.2ao (MIP-GIT-27): the executor requests the Permit on its own SPIFFE ID; scope.workloads holds the executor and the check
  const mandate = await installationMandate(gh.issuer, { scope: SCOPE, adminLogin: 'owner-admin', workloads: [SPIFFE, HOOK_SPIFFE], base });
  const mandateBytes = signAs(w.K.owner, 'mandate', mandate);
  w.iss.installMandate(mandateBytes);
  w.mandateBytes = mandateBytes;
  const integ = new GithubIntegration({ iss: w.iss, issuerApp: gh.issuer, inventoryApp: gh.inventory, checkApp: apps.check, scope: SCOPE, limit: o.limit ?? 1000, ghec: o.ghec ?? false, faults: o.faults ?? {}, ownerLogin: 'owner-admin', executorAppIds: [apps.executor.appId] });
  await integ.baseline();
  await integ.inventory.refresh();
  const targetScope = hostedScope(apps.check);
  const cp = consumptionPoint(w, store, lease, { id: 'cp-hosted-1', targetScope });
  const permits = new Map(); const packages = new Map();
  const gw = { ...w, w, tw, mock, apps, gh, integ, store, lease, cp, targetScope, permits, packages, results: [], kind: o.store ?? 'soft', chainRepo, pending: new Set() };
  // the check takes the Permit and the package from the chain; `hookFaults` (permitSource / packageSource) is for fault injection only
  gw.hook = new HostedCheck({
    app: gh.check, scope: SCOPE, chain: CHAIN, cp, executorKey: w.K.executor.privateKey, reportFailure: (b) => integ.recordFailureReport(b),
    refreshInventory: () => integ.inventory.refresh(), enforceAllowed: () => integ.enforceAllowed(), attesting: o.store === 'tpm',
    writersAtConsumption: () => integ.writersAtConsumption(), observeAllowed: () => integ.observeAllowed(),
    writeReceipt: (x) => writeHostedReceipt(gw, x), onPush: (p) => integ.onEvent('push', p), faults: o.hookFaults ?? null,
    observe: { pollS: o.observe?.pollS ?? 3600, windowS: o.observe?.windowS ?? 1800, file: o.observe?.file ?? null, log: (l) => gw.observeLog.push(l), step: (x) => gw.observeSteps.push(x), publishReceipt: o.observe?.publishReceipt ?? null,
      // hosted-sweep-1: the receipt directory's jtis (none in this world) and the observer's fault injection
      receiptJtis: o.observe?.receiptJtis ?? null, faults: o.observe?.faults ?? null },
  });
  gw.observeLog = []; gw.observeSteps = [];
  if (o.observe?.start) gw.hook.observer.start();
  const srv = createWebhookServer({
    key: pem('server.key.pem'), cert: pem('server.cert.pem'), secret: WEBHOOK_SECRET,
    onEvent: async (event, payload) => {
      if (['repository_ruleset', 'branch_protection_rule'].includes(event)) { await integ.onEvent(event, payload); return { ok: true }; }
      const r = await gw.hook.handle(event, payload);
      gw.results.push({ event, r });
      return { ok: r?.ok ?? null, state: r?.state ?? null };
    },
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  mock.webhook = { url: `https://127.0.0.1:${srv.address().port}/webhook`, secret: WEBHOOK_SECRET, ca: pem('ca.cert.pem') };
  trackServer(srv);
  // ci-flake-1: the world's close, also run by the file's bounded after hook when a test does not reach its own close; a kept-alive
  // webhook connection does not hold it
  const close = async () => { untrack(); await settled(gw).catch(() => {}); await gw.hook.observer.stop(); srv.closeAllConnections?.(); await new Promise((r) => srv.close(r)); await mock.close(); if (tw) await tw.close(); };
  const untrack = trackCloser('the GitHub world', close);
  gw.close = close;
  return gw;
}

/**
 * agent-auth-2a: the executor's PR App in the world: an App with a fresh key and its installation in the mock (by default exactly
 * the required permissions on the work repo only), and `gw.apps.pr`, so the deployment helpers write its key and its IDs. A test
 * may give other permissions or repos (the negative controls).
 */
export function addPrApp(gw, { appId = 990101, installationId = 990111, slug = 'riftseal-pr-test', permissions = { metadata: 'read', contents: 'write', pull_requests: 'write', checks: 'read', statuses: 'read' }, repos = ['o/r'] } = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  gw.mock.addApp('pr', { appId, installationId, publicKey, slug, permissions, events: [], repos });
  gw.apps.pr = { appId, installationId, privateKey, publicKey, slug };
  // the world's own integration counts it as the deployment's App too, as the service does (executorAppIds)
  gw.integ.inventory.executorAppIds = [...gw.integ.inventory.executorAppIds, appId];
  return gw.apps.pr;
}

/** The receipt (soft: observe; TPM: required_check_post, with an RFC 3161 anchor), the countersignature with its own fetch, and the verifier. */
export async function writeHostedReceipt(gw, { permit, outcome, newTipOid, observedVia = null, enforcement, prCount, inventory, writers = null }) {
  const { iss, K } = gw;
  const kss = iss.latestKeyStatus();
  const kssId = decode(coseVerify(kss, K.issuer.publicKey).payload).get('snapshot_id');
  const tpm = enforcement === 'required_check_post';
  let attestationDigest = null;
  if (gw.kind === 'tpm') {
    const a = anchor(gw.w, gw.store);
    if (!a.accepted) throw new Error(`anchoring of the TPM store failed: ${a.reason}`);
    attestationDigest = digest('input', gw.store.lastHead.tpm.chain.attest);
  }
  const payload = hostedReceiptPayload({
    permit: permit.payload, outcome, iat: gw.now(), displayDigest: DISPLAY, workloadId: HOOK_SPIFFE, keyStatusSnapshotId: kssId,
    storeId: gw.store.storeId, writerEpoch: gw.lease().epoch, timeErrorBound: 120, maxTimeErrorBound: iss.policy.payload.get('max_time_error_bound'),
    inventoryAtConsumption: inventory, writersOutsideExecutor: writers, receiptSeq: 0, previousCoreDigest: null, decision: 'approve', attestationDigest, enforcement, newTipOid, observedVia, prCount,
  });
  let bytes = signReceipt(payload, K.executor.privateKey);
  if (tpm) { gw.clock.t += 60; bytes = anchorReceipt(gw.tw.tsa, bytes, gw.now()).bytes; gw.clock.t += 10; }
  const { bundle, cs } = await hostedBundle(gw, permit, bytes, { kss, anchored: tpm });
  const v = verifyBundle(bundle);
  return { bytes, payload, countersignature: cs.countersignature, issuerVerified: cs.issuerVerified, paired: cs.paired, verifier: { exitCode: v.exitCode, output: v.output, reason: v.detail.reasons[0] ?? null } };
}

/**
 * ci-hang-1: the world's owner objects in a runtime directory as the runtime reads them (owner-public.pem, mandate.cose, the
 * mandate history element of the world's mandate), for a hand-built deployment whose preflight judges the mandate history line.
 */
export function writeOwnerObjects(gw, runtimeDir) {
  mkdirSync(runtimeDir, { recursive: true, mode: 0o700 });
  const m = gw.iss.mandate.payload;
  writeFileSync(join(runtimeDir, 'owner-public.pem'), gw.K.owner.publicKey.export({ type: 'spki', format: 'pem' }));
  writeFileSync(join(runtimeDir, 'mandate.cose'), gw.mandateBytes);
  writeFileSync(join(runtimeDir, 'mandate-history.cose'), signObject(gw.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', gw.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]])));
}

/** The verifier bundle of the hosted receipt: the countersignature with the issuer's own fetch, the mandate history, the snapshots. */
export async function hostedBundle(gw, permit, bytes, { kss = gw.iss.latestKeyStatus(), anchored = false } = {}) {
  const { iss, K } = gw;
  const cs = await gw.integ.countersignVerified(bytes);
  const m = iss.mandate.payload;
  const hist = signObject(K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  const bundle = assembleBundle({ receipt: bytes, permit: permit.bytes, mandateBytes: gw.mandateBytes, policyBytes: gw.policyBytes, register: iss.keyRegisterObject(), revocation: iss.revocationSnapshot(), keyStatus: [kss], countersignature: cs.countersignature, owner: K.owner, issuer: K.issuer, mandateHistory: [hist], asOf: anchored ? { value: gw.now() - 10, source: 'anchored' } : { value: gw.now(), source: 'nts' } });
  return { bundle, cs };
}

export const FILES = Object.freeze([{ path: 'README.md', content: 'riftseal\n' }, { path: 'app.js', content: 'export const x = 1;\n' }]);

/** The input of the tree encoding from the executor's own files (MIP-GIT-9). */
export function treeEntries(files) {
  return files.map((f) => ({ path: f.path, mode: f.mode ?? MODES.blob, ...(f.mode === MODES.symlink ? { target: f.target } : { content: new TextEncoder().encode(f.content) }) }));
}

/**
 * The executor (agent) steps: Permit for the base OID and the tree, activation evidence (nonce parent_oid ‖ tree_oid), the PR
 * head commit with the trailers, the PR. @returns { permit, sealed, prHead, parent, treeOid, number }
 */
export function openPr(gw, o = {}) {
  const prep = preparePr(gw, o);
  let bytes;
  try { bytes = gw.iss.requestPermit(prep.req, { workloadId: prep.workloadId }); } catch (e) { return { rejection: e }; }
  return finishPr(gw, prep, bytes);
}

/** The executor steps before the Permit request: the sealed package for the base OID and the tree, and the Permit request. */
export function preparePr(gw, { files = FILES, number = 1, parent = gw.mock.ref('refs/heads/main'), proofOverride, workloadId = SPIFFE, domain = `github:o/r#pr${number}`, publish = true, translators } = {}) {
  const { iss } = gw;
  const treeOid = makeTree(files).oid;
  const sealed = sealPackage({
    bindings: [gitBinding({ repositoryId: SCOPE.repositoryId, ref: SCOPE.ref, parentOid: raw(parent), treeSha256: treeSha256(treeEntries(files)), domain })],
    policyDigest: iss.policy.digest, mandateDigest: iss.mandate.digest, workloadId, executorId: 'exec-test-1', expiresAt: gw.now() + 3600,
    commitments: [{ path: ['base_versions', 'refs/heads/main'], value: parent }], translators,
  });
  // P4e (U-180): the agent pushes the candidate tree to the work repo before the request and names it (a pointer for the issuer's fetch)
  gw.mock.addTree(files);
  // P4d: the canonical material of the git binding (the action_digest preimage, MIP-GIT-9), for the approver's rendering
  // path-scope-1: the changed paths of the git translator version 2, as the issuer computes them (parent tree against this tree)
  const parentTree = gw.mock.repo.trees.get(gw.mock.repo.commits.get(parent)?.tree) ?? [];
  const changes = changedPaths(parentTree.map((e) => ({ path: e.path, mode: e.mode, oid: e.sha })), makeTree(files).entries.map((e) => ({ path: e.path, mode: e.mode, oid: e.sha })));
  const material = { kind: 'git', body: { repository_id: SCOPE.repositoryId, ref: SCOPE.ref, parent_oid: parent, tree_sha256: hex(treeSha256(treeEntries(files))), changes } };
  const req = permitRequest({ pkg: sealed.pkg, aud: iss.config.aud, executorKid: gw.K.executor.kid, targetScope: gw.targetScope, approvals: approvals(gw, sealed.digest), displayDigest: DISPLAY, taskId: `task-${randomBytes(4).toString('hex')}`, gitTreeOid: raw(treeOid) });
  return { files, number, parent, proofOverride, workloadId, publish, treeOid, sealed, req, material };
}

/** The executor steps after the Permit: activation evidence, the chain publication, the PR head commit with the trailers, the PR. */
export function finishPr(gw, { files, number, parent, proofOverride, publish, treeOid, sealed }, bytes) {
  const { K } = gw;
  const permit = { bytes, payload: decode(coseVerify(bytes, K.issuer.publicKey).payload) };
  const jti = hex(permit.payload.get(7));
  gw.permits.set(jti, permit); gw.packages.set(hex(sealed.digest), sealed.pkg);
  const proof = proofOverride ?? activationEvidence({ jti: permit.payload.get(7), aud: permit.payload.get(3), iat: gw.now(), packageDigest: sealed.digest, consumptionPointId: 'cp-hosted-1', targetScopeHash: targetScopeHash(gw.targetScope), nonce: new Uint8Array(Buffer.concat([raw(parent), raw(treeOid)])) }, K.executor.privateKey);
  // P3b: the executor publishes the Permit and the package to the chain ref (its publishing App writes only the chain repo)
  if (publish) track(gw, publishPermit(gw.gh.executor, CHAIN, { permitBytes: bytes, packagePayload: sealed.pkg }));
  const message = `change ${number}\n\n${trailerBlock({ jti, packageDigest: hex(sealed.digest), permitDigest: hex(permitDigest(bytes)), proof })}\n`;
  const prHead = gw.mock.addCommit({ parents: [parent], files, message });
  gw.mock.addPull({ number, head: prHead, baseSha: parent });
  return { permit, sealed, prHead, parent, treeOid, number, jti };
}

/** A single-PR group of the merge queue: the merge result commit with parents [parent_oid, PR head] and the PR tree (MERGE). */
export function mergeGroup(gw, pr, { base = pr.parent, files = FILES, extraPrs = [] } = {}) {
  const head = gw.mock.addCommit({ parents: [base, pr.prHead], files, message: `Merge pull request #${pr.number}` });
  gw.mock.addMergeGroup({ headSha: head, baseSha: base, prs: [pr.number, ...extraPrs] });
  return head;
}

const repository = () => ({ id: SCOPE.repositoryId, full_name: 'o/r' });

/** The publishing running in the background; awaited before deliveries (the check reads from the chain). */
function track(gw, promise) {
  const p = promise.finally(() => gw.pending.delete(p));
  gw.pending.add(p);
}
export const settled = (gw) => Promise.all([...gw.pending]);

export async function deliverPr(gw, pr, action = 'opened') {
  await settled(gw);
  return gw.mock.deliver('pull_request', { action, number: pr.number, pull_request: { number: pr.number, html_url: `https://github.example/o/r/pull/${pr.number}`, head: { sha: pr.prHead, ref: `pr-${pr.number}` }, base: { sha: pr.parent, ref: 'main' } }, repository: repository(), installation: { id: gw.apps.check.installationId }, sender: { login: 'agent' } });
}

/**
 * The consuming check's delivery, then (U-190) the observation to the end: the queue's merge step after the check-run response, the
 * events GitHub sends after it (with `automation`), and one poll of the observer (`gw.observer`, else the world hook's) when no event
 * decided. The response body and `gw.results` carry the final result; `pending` is the first response (ATTEMPTED). With
 * `{ observe: false }` the first response is returned as is.
 */
export async function deliverMergeGroup(gw, head, base, { observe = true } = {}) {
  await settled(gw);
  const res = await gw.mock.deliver('merge_group', { action: 'checks_requested', merge_group: { head_sha: head, head_ref: `refs/heads/gh-readonly-queue/main/pr-1-${head}`, base_sha: base, base_ref: SCOPE.ref }, repository: repository(), installation: { id: gw.apps.check.installationId } });
  const obs = gw.observer ?? gw.hook?.observer;
  let body = null;
  try { body = JSON.parse(res.body); } catch { return res; }
  if (!observe || !obs || body?.result?.state !== 'ATTEMPTED') return res;
  await gw.mock.idle();
  if (!obs.resultOfHead(head)) await obs.poll();
  const final = obs.resultOfHead(head);
  if (!final) return res;
  const entry = gw.results?.find((x) => x.event === 'merge_group' && x.r?.pending && x.r.checkRunId === final.checkRunId);
  if (entry) entry.r = final;
  return { ...res, pending: body.result, body: JSON.stringify({ ...body, result: { ok: final.ok, state: final.state } }) };
}

export function deliverPush(gw, before, after, o = {}) {
  return gw.mock.deliver('push', { ref: SCOPE.ref, before, after, repository: repository(), installation: { id: gw.apps.check.installationId }, sender: { login: 'owner-admin' } }, o);
}

export const lastResult = (gw, event) => gw.results.filter((x) => x.event === event).at(-1)?.r;
export { encode, hex, raw };
