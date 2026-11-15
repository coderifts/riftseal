// A P3-tesztek világa: a mock GitHub (test/p3/github-mock.js) a három teszt-App-pal (check, kibocsátó-App, leltár-App), a
// kibocsátó a hosztolt célra (aud = „app_id:installation_id”, MIP-PROTO-24; target_scope {repository_id, installation_id, ref},
// MIP-OBJ-40), az installációs mandátum (a tulajdonos a repó adminja, scope.workloads a hook SPIFFE ID-je), a GitHub-integráció
// (leltár, egyeztetés), a hosztolt check a soft vagy a TPM-tárral, a webhook-fogadó, és a végrehajtó (az ügynök) lépései:
// Permit (a végrehajtó SPIFFE ID-jén, a lease-domén a PR, MIP 1.2ao), a PR fej-commitja a trailerekkel, a merge group.
import { randomBytes } from 'node:crypto';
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
import { treeSha256 } from '../../src/executor/github-hook/tree.js';
import { hostedReceiptPayload } from '../../src/executor/github-hook/receipt.js';
import { anchorReceipt } from '../../src/issuer/anchor-tsa.js';
import { signObject } from '../../src/fixtures/bundle-build.js';
import { verifyBundle } from '../../src/verifier/index.js';
import { GithubMock, protectedRuleset, pem } from './github-mock.js';
import { makeTree, MODES } from './git-objects.js';
import { makeWorld, consumptionPoint, approvals, anchor, signAs, DISPLAY, M, SPIFFE } from '../p2a/world.js';
import { tpmWorld } from '../p2a/tpm-world.js';

export const HOOK_SPIFFE = 'spiffe://riftseal.test/github-hook/riftseal-check';
/** P3b: a Permit-lánc külön repója (MIP-GIT-8); a végrehajtó publikáló Appja csak ezt éri el. */
export const CHAIN = Object.freeze({ owner: 'o', repo: 'r-permits', repositoryId: 424243 });
export const SCOPE = Object.freeze({ org: 'o', owner: 'o', repo: 'r', ref: 'refs/heads/main', repositoryId: 424242, chain: CHAIN });
export const WEBHOOK_SECRET = 'riftseal-test-webhook-secret';
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

/** Az Appok jogai (MIP-GIT-19, MIP-GIT-28); a tesztek felülírhatják. */
export const PERMISSIONS = Object.freeze({
  check: { metadata: 'read', contents: 'read', checks: 'write', pull_requests: 'read' },
  issuer: { metadata: 'read', contents: 'read', administration: 'write', organization_administration: 'write', pull_requests: 'read' },
  inventory: { metadata: 'read', contents: 'read', administration: 'write', organization_administration: 'write' },
  executor: { metadata: 'read', contents: 'write' },
});
/** A telepítések repó-kiválasztása (null: minden repó). A végrehajtó csak a lánc repóját írhatja (MIP-GIT-8). */
export const REPOS = Object.freeze({ check: ['o/r', 'o/r-permits'], issuer: null, inventory: null, executor: ['o/r-permits'] });

/** A lánc-ref rulesetje a lánc repójában: force push- és törlés-tiltás (MIP-GIT-7, MIP-GIT-8). */
export const chainRuleset = (o = {}) => ({
  id: 11, name: 'protect-permit-chain', target: 'branch', source_type: 'Repository', source: 'o/r-permits', enforcement: 'active',
  conditions: { ref_name: { include: [CHAIN_REF], exclude: [] } }, rules: [{ type: 'non_fast_forward' }, { type: 'deletion' }], bypass_actors: [], ...o,
});

export const hostedScope = (checkApp) => M([['repository_id', SCOPE.repositoryId], ['installation_id', checkApp.installationId], ['ref', SCOPE.ref], ['repository_full_name', 'o/r']]);

/**
 * @param o { store: 'soft' | 'tpm', permissions, ghec, faults, limit, setup(mock) }
 */
export async function githubWorld(o = {}) {
  const apps = { check: loadGithubApp('check'), issuer: loadGithubApp('issuer'), inventory: loadGithubApp('inventory'), executor: loadGithubApp('executor') };
  const clockHolder = { now: () => 0 };
  const mock = new GithubMock({
    now: () => clockHolder.now(), ghec: o.ghec ?? false,
    apps: Object.fromEntries(Object.entries(apps).map(([n, a]) => [n, { appId: a.appId, installationId: a.installationId, publicKey: a.publicKey, slug: a.slug, repos: REPOS[n], permissions: { ...PERMISSIONS[n], ...(o.permissions?.[n] ?? {}) } }])),
  });
  await mock.start();
  const cps = { 'cp-hosted-1': { kind: 'hosted_check', storeId: o.store === 'tpm' ? 'tpm-store-1' : 'exec-store-1' } };
  const config = { aud: `${apps.check.appId}:${apps.check.installationId}`, enforcement: o.store === 'tpm' ? 'required_check_post' : 'observe', consumptionPoints: cps };
  let w; let store; let lease; let tw = null;
  if (o.store === 'tpm') {
    tw = await tpmWorld({ world: { config } });
    w = tw; store = tw.tpmStore; lease = () => tw.tpmLease;
  } else {
    w = makeWorld({ config });
    store = w.store; lease = () => w.lease;
  }
  clockHolder.now = w.now;
  const rest = restClient({ baseUrl: mock.baseUrl, ca: mock.ca });
  const gh = Object.fromEntries(Object.entries(apps).map(([n, a]) => [n, new GithubApp({ name: n, slug: a.slug, appId: a.appId, installationId: a.installationId, privateKey: a.privateKey, rest, now: w.now })]));
  // a repó kiinduló állapota: egy commit a main-en, a védett ág rulesetje (a tulajdonos írja)
  const root = mock.addCommit({ files: [{ path: 'README.md', content: 'riftseal\n' }], message: 'init' });
  mock.setRef('refs/heads/main', root);
  mock.putRuleset(protectedRuleset({ checkAppId: apps.check.appId }), { id: 1, type: 'User' });
  const chainRepo = mock.addRepo(CHAIN.repo, CHAIN.repositoryId);
  if (o.chainRuleset !== false) mock.putRuleset(chainRuleset(o.chainRuleset ?? {}), { id: 1, type: 'User' }, chainRepo);
  o.setup?.(mock, apps);
  // az installációs mandátum: a tulajdonos a repó adminja, a hook SPIFFE ID-je a scope.workloads
  const base = new Map(w.iss.mandate.payload);
  base.set('mandate_version', base.get('mandate_version') + 1);
  // MIP 1.2ao (MIP-GIT-27): a Permitet a végrehajtó kéri a saját SPIFFE ID-jén; a scope.workloads a végrehajtóé és a checké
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
  // a check a Permitet és a csomagot a láncról veszi; a `hookFaults` (permitSource / packageSource) csak hibainjektáláshoz
  gw.hook = new HostedCheck({
    app: gh.check, scope: SCOPE, chain: CHAIN, cp, executorKey: w.K.executor.privateKey, reportFailure: (b) => integ.recordFailureReport(b),
    refreshInventory: () => integ.inventory.refresh(), enforceAllowed: () => integ.enforceAllowed(), attesting: o.store === 'tpm',
    writeReceipt: (x) => writeHostedReceipt(gw, x), onPush: (p) => integ.onEvent('push', p), faults: o.hookFaults ?? null,
  });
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
  gw.close = async () => { await settled(gw).catch(() => {}); await new Promise((r) => srv.close(r)); await mock.close(); if (tw) await tw.close(); };
  return gw;
}

/** A receipt (soft: observe; TPM: required_check_post, RFC 3161-horgonnyal), az ellenjegyzés saját lekéréssel és a verifier. */
async function writeHostedReceipt(gw, { permit, outcome, newTipOid, enforcement, prCount, inventory }) {
  const { iss, K } = gw;
  const kss = iss.latestKeyStatus();
  const kssId = decode(coseVerify(kss, K.issuer.publicKey).payload).get('snapshot_id');
  const tpm = enforcement === 'required_check_post';
  let attestationDigest = null;
  if (gw.kind === 'tpm') {
    const a = anchor(gw.w, gw.store);
    if (!a.accepted) throw new Error(`a TPM-tár horgonyzása bukott: ${a.reason}`);
    attestationDigest = digest('input', gw.store.lastHead.tpm.chain.attest);
  }
  const payload = hostedReceiptPayload({
    permit: permit.payload, outcome, iat: gw.now(), displayDigest: DISPLAY, workloadId: HOOK_SPIFFE, keyStatusSnapshotId: kssId,
    storeId: gw.store.storeId, writerEpoch: gw.lease().epoch, timeErrorBound: 120, maxTimeErrorBound: iss.policy.payload.get('max_time_error_bound'),
    inventoryAtConsumption: inventory, receiptSeq: 0, previousCoreDigest: null, decision: 'approve', attestationDigest, enforcement, newTipOid, prCount,
  });
  let bytes = signReceipt(payload, K.executor.privateKey);
  if (tpm) { gw.clock.t += 60; bytes = anchorReceipt(gw.tw.tsa, bytes, gw.now()).bytes; gw.clock.t += 10; }
  const { bundle, cs } = await hostedBundle(gw, permit, bytes, { kss, anchored: tpm });
  const v = verifyBundle(bundle);
  return { bytes, payload, countersignature: cs.countersignature, issuerVerified: cs.issuerVerified, paired: cs.paired, verifier: { exitCode: v.exitCode, output: v.output } };
}

/** A hosztolt receipt verifier-bundle-je: az ellenjegyzés a kibocsátó saját lekérésével, a mandátum-történet, a pillanatképek. */
export async function hostedBundle(gw, permit, bytes, { kss = gw.iss.latestKeyStatus(), anchored = false } = {}) {
  const { iss, K } = gw;
  const cs = await gw.integ.countersignVerified(bytes);
  const m = iss.mandate.payload;
  const hist = signObject(K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  const bundle = assembleBundle({ receipt: bytes, permit: permit.bytes, mandateBytes: gw.mandateBytes, policyBytes: gw.policyBytes, register: iss.keyRegisterObject(), revocation: iss.revocationSnapshot(), keyStatus: [kss], countersignature: cs.countersignature, owner: K.owner, issuer: K.issuer, mandateHistory: [hist], asOf: anchored ? { value: gw.now() - 10, source: 'anchored' } : { value: gw.now(), source: 'nts' } });
  return { bundle, cs };
}

export const FILES = Object.freeze([{ path: 'README.md', content: 'riftseal\n' }, { path: 'app.js', content: 'export const x = 1;\n' }]);

/** A fakódolás bemenete a végrehajtó saját fájljaiból (MIP-GIT-9). */
export function treeEntries(files) {
  return files.map((f) => ({ path: f.path, mode: f.mode ?? MODES.blob, ...(f.mode === MODES.symlink ? { target: f.target } : { content: new TextEncoder().encode(f.content) }) }));
}

/**
 * A végrehajtó (az ügynök) lépései: Permit a kiinduló OID-ra és a fára, aktiválási bizonyíték (nonce parent_oid ‖ tree_oid), a PR
 * fej-commitja a trailerekkel, a PR. @returns { permit, sealed, prHead, parent, treeOid, number }
 */
export function openPr(gw, { files = FILES, number = 1, parent = gw.mock.ref('refs/heads/main'), proofOverride, workloadId = SPIFFE, domain = `github:o/r#pr${number}`, publish = true } = {}) {
  const { iss, K } = gw;
  const treeOid = makeTree(files).oid;
  const sealed = sealPackage({
    bindings: [gitBinding({ repositoryId: SCOPE.repositoryId, ref: SCOPE.ref, parentOid: raw(parent), treeSha256: treeSha256(treeEntries(files)), domain })],
    policyDigest: iss.policy.digest, mandateDigest: iss.mandate.digest, workloadId, executorId: 'exec-test-1', expiresAt: gw.now() + 3600,
    commitments: [{ path: ['base_versions', 'refs/heads/main'], value: parent }],
  });
  const req = permitRequest({ pkg: sealed.pkg, aud: iss.config.aud, executorKid: K.executor.kid, targetScope: gw.targetScope, approvals: approvals(gw, sealed.digest), displayDigest: DISPLAY, taskId: `task-${randomBytes(4).toString('hex')}` });
  let bytes;
  try { bytes = iss.requestPermit(req, { workloadId }); } catch (e) { return { rejection: e }; }
  const permit = { bytes, payload: decode(coseVerify(bytes, K.issuer.publicKey).payload) };
  const jti = hex(permit.payload.get(7));
  gw.permits.set(jti, permit); gw.packages.set(hex(sealed.digest), sealed.pkg);
  const proof = proofOverride ?? activationEvidence({ jti: permit.payload.get(7), aud: permit.payload.get(3), iat: gw.now(), packageDigest: sealed.digest, consumptionPointId: 'cp-hosted-1', targetScopeHash: targetScopeHash(gw.targetScope), nonce: new Uint8Array(Buffer.concat([raw(parent), raw(treeOid)])) }, K.executor.privateKey);
  // P3b: a végrehajtó a Permitet és a csomagot a lánc-refre publikálja (a publikáló Appja csak a lánc repóját írja)
  if (publish) track(gw, publishPermit(gw.gh.executor, CHAIN, { permitBytes: bytes, packagePayload: sealed.pkg }));
  const message = `change ${number}\n\n${trailerBlock({ jti, packageDigest: hex(sealed.digest), permitDigest: hex(permitDigest(bytes)), proof })}\n`;
  const prHead = gw.mock.addCommit({ parents: [parent], files, message });
  gw.mock.addPull({ number, head: prHead, baseSha: parent });
  return { permit, sealed, prHead, parent, treeOid, number, jti };
}

/** A merge queue egy-PR-es groupja: a merge-eredmény commit [parent_oid, PR-fej] szülőkkel és a PR fájával (MERGE). */
export function mergeGroup(gw, pr, { base = pr.parent, files = FILES, extraPrs = [] } = {}) {
  const head = gw.mock.addCommit({ parents: [base, pr.prHead], files, message: `Merge pull request #${pr.number}` });
  gw.mock.addMergeGroup({ headSha: head, baseSha: base, prs: [pr.number, ...extraPrs] });
  return head;
}

const repository = () => ({ id: SCOPE.repositoryId, full_name: 'o/r' });

/** A háttérben futó publikálás; a kézbesítések előtt megvárjuk (a check a láncról olvas). */
function track(gw, promise) {
  const p = promise.finally(() => gw.pending.delete(p));
  gw.pending.add(p);
}
export const settled = (gw) => Promise.all([...gw.pending]);

export async function deliverPr(gw, pr, action = 'opened') {
  await settled(gw);
  return gw.mock.deliver('pull_request', { action, number: pr.number, pull_request: { number: pr.number, head: { sha: pr.prHead, ref: `pr-${pr.number}` }, base: { sha: pr.parent, ref: 'main' } }, repository: repository(), installation: { id: gw.apps.check.installationId }, sender: { login: 'agent' } });
}

export async function deliverMergeGroup(gw, head, base) {
  await settled(gw);
  return gw.mock.deliver('merge_group', { action: 'checks_requested', merge_group: { head_sha: head, head_ref: `refs/heads/gh-readonly-queue/main/pr-1-${head}`, base_sha: base, base_ref: SCOPE.ref }, repository: repository(), installation: { id: gw.apps.check.installationId } });
}

export function deliverPush(gw, before, after, o = {}) {
  return gw.mock.deliver('push', { ref: SCOPE.ref, before, after, repository: repository(), installation: { id: gw.apps.check.installationId }, sender: { login: 'owner-admin' } }, o);
}

export const lastResult = (gw, event) => gw.results.filter((x) => x.event === event).at(-1)?.r;
export { encode, hex, raw };
