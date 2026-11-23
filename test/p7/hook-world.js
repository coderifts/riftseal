// The world of the P7 tests: temporary bare repos under os.tmpdir() (the work repo and the separate Permit repo, MIP-GIT-8), a working copy
// (the executor), the P2a/P2b world (issuer with the `cp-git-1` git_hook consumption point, soft or TPM store), the hook service
// (src/git-hook/service.js) on a unix socket, and the real hook files written into the bare repo by the installer. git runs with an argv
// array, without shell, without the user global and system configuration; the tests measure with a real `git push`.
import { execFile, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { randomBytes, createHash } from 'node:crypto';
import { encode, decode } from '../../src/cbor.js';
import { verify as coseVerify } from '../../src/cose.js';
import { digest } from '../../src/digest.js';
import { targetScopeHash } from '../../src/issuer/activation.js';
import { sealPackage, gitBinding } from '../../src/executor/package.js';
import { permitRequest, assembleBundle } from '../../src/executor/stub.js';
import { activationEvidence, signReceipt, observeReceiptPayload, enforcedReceiptPayload } from '../../src/executor/receipt.js';
import { CHAIN_REF, CHAIN_FILES } from '../../src/executor/github-hook/permit-chain.js';
import { treeSha256 } from '../../src/executor/github-hook/tree.js';
import { anchorReceipt } from '../../src/issuer/anchor-tsa.js';
import { signObject } from '../../src/fixtures/bundle-build.js';
import { verifyBundle } from '../../src/verifier/index.js';
import { HookService } from '../../src/git-hook/service.js';
import { serveHooks } from '../../src/git-hook/ipc.js';
import { installHooks, configurePermitRepo } from '../../src/git-hook/install.js';
import { gitReader } from '../../src/git-hook/git.js';
import { PROOF_OPTION } from '../../src/git-hook/receive.js';
import { makeWorld, consumptionPoint, approvals, anchor, DISPLAY, M, SPIFFE, scopeMandate } from '../p2a/world.js';
import { repoUrlHash } from '../../src/git-hook/scope.js';
import { tpmWorld } from '../p2a/tpm-world.js';

export const REF = 'refs/heads/main';
export const CP_ID = 'cp-git-1';
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const sha256 = (s) => new Uint8Array(createHash('sha256').update(s).digest());

/** The test git environment: without the user global/system configuration (e.g. core.hooksPath, signing). */
export function gitEnv(home, extra = {}) {
  return {
    PATH: process.env.PATH, HOME: home, LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: join(home, '.gitconfig'),
    GIT_AUTHOR_NAME: 'RiftSeal Executor', GIT_AUTHOR_EMAIL: 'executor@riftseal.test', GIT_COMMITTER_NAME: 'RiftSeal Executor',
    GIT_COMMITTER_EMAIL: 'executor@riftseal.test', GIT_AUTHOR_DATE: '1767225600 +0000', GIT_COMMITTER_DATE: '1767225600 +0000', ...extra,
  };
}

/** Synchronous git (argv) with the test environment. */
export function git(hw, args, { cwd = hw.wc, input, env = {} } = {}) {
  return execFileSync('git', args, { cwd, env: gitEnv(hw.home, env), input, stdio: ['pipe', 'pipe', 'pipe'] }).toString('utf8').trim();
}

/** Asynchronous git (during push the hook calls the socket of the test process, so it must not block): { code, stdout, stderr }. */
export function gitAsync(hw, args, { cwd = hw.wc, env = {} } = {}) {
  return new Promise((ok) => {
    execFile('git', args, { cwd, env: gitEnv(hw.home, env) }, (err, stdout, stderr) => ok({ code: err ? (err.code ?? 1) : 0, stdout, stderr }));
  });
}

/**
 * @param o { store: 'soft' | 'tpm', hooks, advertisePushOptions, signedPush, certNonceSeed, faults, mode }
 */
export async function hookWorld(o = {}) {
  const home = mkdtempSync(join(tmpdir(), 'rsh-'));
  writeFileSync(join(home, '.gitconfig'), '');
  const work = join(home, 'work.git'); const permits = join(home, 'permits.git'); const wc = join(home, 'wc');
  const hw0 = { home, work, permits, wc };
  for (const d of [work, permits]) git(hw0, ['init', '--bare', '--quiet', '--initial-branch=main', d], { cwd: home });
  configurePermitRepo(permits);
  git(hw0, ['clone', '--quiet', work, wc], { cwd: home });
  writeFileSync(join(wc, 'README.md'), 'riftseal\n');
  git(hw0, ['add', 'README.md']);
  git(hw0, ['commit', '--quiet', '-m', 'init']);
  git(hw0, ['push', '--quiet', 'origin', `HEAD:${REF}`]);
  const storeId = o.store === 'tpm' ? 'tpm-store-1' : 'exec-store-1';
  const config = { enforcement: o.store === 'tpm' ? 'server_hook' : 'observe', consumptionPoints: { [CP_ID]: { kind: 'git_hook', storeId } } };
  let w; let store; let lease; let tw = null;
  // MIP 1.2ap U-115: the mandate scope.repo is the work repo URL (the issuer checks repo_url_hash against its canonical form)
  const mandate = scopeMandate({ repo: `file://${work}` });
  if (o.store === 'tpm') { tw = await tpmWorld({ world: { config, mandate } }); w = tw; store = tw.tpmStore; lease = () => tw.tpmLease; } else { w = makeWorld({ config, mandate }); store = w.store; lease = () => w.lease; }
  const targetScope = M([['repo_url_hash', repoUrlHash(`file://${work}`)], ['server_identity_hash', sha256('riftseal-test-ssh-host-key')], ['ref', REF], ['repository_full_name', 'o/work']]);
  const cp = consumptionPoint(w, store, lease, { id: CP_ID, targetScope });
  const hw = { ...hw0, ...w, w, tw, store, lease, cp, targetScope, kind: o.store ?? 'soft', repositoryId: hex(targetScope.get('repo_url_hash')), permitsByJti: new Map() };
  hw.service = new HookService({
    repo: work, permitRepo: permits, cp, aud: w.iss.config.aud, repositoryId: hw.repositoryId, attesting: o.store === 'tpm',
    ownerKeys: [w.K.owner.publicKey], mode: o.mode, signedPush: o.signedPush ?? false, faults: o.faults ?? null, writeReceipt: (x) => writeHookReceipt(hw, x),
  });
  // P8: the full mandate installed by the owner (MIP-DEF-21); not installed with `o.mandate: false`
  // MIP 1.2ap U-110: the hook also holds the owner signed policy
  hw.service.installPolicy(w.policyBytes);
  if (o.mandate !== false) hw.service.installMandate(w.mandateBytes);
  hw.socket = join(home, 'h.sock');
  hw.server = await serveHooks(hw.service, hw.socket);
  installHooks(work, { socketPath: hw.socket, hooks: o.hooks, advertisePushOptions: o.advertisePushOptions ?? true, certNonceSeed: o.certNonceSeed ?? null, receiveDenies: o.receiveDenies ?? true });
  hw.close = async () => { await new Promise((r) => hw.server.close(r)); if (tw) await tw.close(); rmSync(home, { recursive: true, force: true }); };
  return hw;
}

/** Appends one entry to the Permit chain in the bare Permit repo (executor publishing, MIP-GIT-7; git plumbing, argv). */
export function publishLocal(hw, { permitBytes, packagePayload }) {
  const g = (args, input) => git(hw, args, { cwd: hw.permits, input });
  let previous = '';
  try { previous = g(['rev-parse', '--verify', '--quiet', CHAIN_REF]); } catch { previous = ''; }
  const blob = (bytes) => g(['hash-object', '-w', '--stdin'], Buffer.from(bytes));
  const entries = [[CHAIN_FILES.permit, blob(permitBytes)], [CHAIN_FILES.package, blob(encode(packagePayload))], [CHAIN_FILES.previous, blob(Buffer.from(previous))]];
  const tree = g(['mktree'], entries.map(([p, oid]) => `100644 blob ${oid}\t${p}\n`).join(''));
  const commit = g(['commit-tree', tree, ...(previous ? ['-p', previous] : []), '-m', 'permit']);
  g(['update-ref', CHAIN_REF, commit, ...(previous ? [previous] : [])]);
  return commit;
}

/** The files in the working copy: { path: content } (old ones deleted), the tree OID and the tree encoding. */
export function stageFiles(hw, files) {
  for (const f of git(hw, ['ls-files']).split('\n').filter(Boolean)) rmSync(join(hw.wc, f), { force: true });
  for (const [p, content] of Object.entries(files)) { mkdirSync(dirname(join(hw.wc, p)), { recursive: true }); writeFileSync(join(hw.wc, p), content); }
  git(hw, ['add', '-A']);
  const tree = git(hw, ['write-tree']);
  return { tree, treeSha256: treeSha256(gitReader(join(hw.wc, '.git')).treeEntries(tree)) };
}

export const FILES = Object.freeze({ 'README.md': 'riftseal\n', 'src/app.js': 'export const x = 1;\n' });

/**
 * The executor steps: the package for the base OID and the tree, the Permit, chain publishing, the commit with the trailers, the evidence
 * (nonce parent_oid ‖ new_tip_oid). @returns { permit, sealed, parent, tip, tree, proofB64, jti }
 */
export function preparePush(hw, o = {}) {
  const { iss, K } = hw;
  const parent = o.parent ?? git(hw, ['rev-parse', 'origin/main']);
  const staged = stageFiles(hw, o.files ?? FILES);
  const sealed = sealPackage({
    bindings: [gitBinding({ repositoryId: hw.repositoryId, ref: REF, parentOid: raw(o.boundParent ?? parent), treeSha256: o.boundTreeSha256 ?? staged.treeSha256, domain: o.domain ?? `git:work#${randomBytes(3).toString('hex')}` })],
    policyDigest: iss.policy.digest, mandateDigest: iss.mandate.digest, workloadId: SPIFFE, executorId: 'exec-test-1', expiresAt: hw.now() + 3600,
    commitments: [{ path: ['base_versions', REF], value: parent }],
  });
  const req = permitRequest({ pkg: sealed.pkg, aud: iss.config.aud, executorKid: K.executor.kid, targetScope: o.targetScope ?? hw.targetScope, approvals: approvals(hw, sealed.digest), displayDigest: DISPLAY, taskId: `task-${randomBytes(4).toString('hex')}` });
  const bytes = iss.requestPermit(req, { workloadId: SPIFFE });
  const permit = { bytes, payload: decode(coseVerify(bytes, K.issuer.publicKey).payload) };
  const jti = hex(permit.payload.get(7));
  hw.permitsByJti.set(jti, permit);
  if (o.publish !== false) publishLocal(hw, { permitBytes: o.publishBytes ?? bytes, packagePayload: sealed.pkg });
  const trailers = o.trailers ?? `CodeRifts-Permit: ${jti}\nCodeRifts-Package: ${hex(sealed.digest)}`;
  const parents = o.parents ?? [parent];
  const tip = git(hw, ['commit-tree', staged.tree, ...parents.flatMap((p) => ['-p', p]), '-m', `change\n\n${trailers}`]);
  const proof = activationEvidence({
    jti: permit.payload.get(7), aud: permit.payload.get(3), iat: hw.now(), packageDigest: sealed.digest, consumptionPointId: CP_ID,
    targetScopeHash: targetScopeHash(o.evidenceScope ?? hw.targetScope), nonce: new Uint8Array(Buffer.concat([raw(o.nonceParent ?? parent), raw(o.nonceTip ?? tip)])),
  }, o.evidenceKey ?? K.executor.privateKey);
  return { permit, sealed, parent, tip, tree: staged.tree, treeSha256: staged.treeSha256, jti, proofB64: Buffer.from(proof).toString('base64') };
}

/** A real `git push` from the working copy; the evidence in a push option (MIP-GIT-2). */
export function push(hw, p, { options, refspec, extra = [], env = {} } = {}) {
  const opts = options ?? [`${PROOF_OPTION}=${p.proofB64}`];
  return gitAsync(hw, ['push', '--porcelain', ...opts.map((x) => `--push-option=${x}`), ...extra, 'origin', ...(refspec ?? [`${p.tip}:${REF}`])], { env });
}

export const refOf = (hw, ref = REF) => git(hw, ['rev-parse', ref], { cwd: hw.work });

/** The hook receipt (soft: observe; TPM: server_hook with new_tip_oid and an RFC 3161 anchor), the countersignature and the verifier. */
async function writeHookReceipt(hw, { permit, outcome, newTipOid, observedVia = null, enforcement }) {
  const { iss, K } = hw;
  const kss = iss.latestKeyStatus();
  const kssId = decode(coseVerify(kss, K.issuer.publicKey).payload).get('snapshot_id');
  const enforced = enforcement === 'server_hook';
  let attestationDigest = null;
  if (hw.kind === 'tpm') {
    const a = anchor(hw.w, hw.store);
    if (!a.accepted) throw new Error(`anchoring the TPM store failed: ${a.reason}`);
    attestationDigest = digest('input', hw.store.lastHead.tpm.chain.attest);
  }
  const base = {
    permit: permit.payload, outcome, iat: hw.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: kssId, storeId: hw.store.storeId,
    writerEpoch: hw.lease().epoch, timeErrorBound: 120, maxTimeErrorBound: iss.policy.payload.get('max_time_error_bound'), inventoryAtConsumption: 'clean',
    receiptSeq: 0, previousCoreDigest: null, decision: 'approve', attestationDigest,
    // schema-3 (1.2as U-198): the post-receive observed the push; the hook does not count writers (null)
    observedTipOid: outcome === 'TRANSITION_OBSERVED' ? newTipOid : null, observedVia: outcome === 'TRANSITION_OBSERVED' ? observedVia : null,
  };
  const payload = enforced ? new Map([...enforcedReceiptPayload(base), ['new_tip_oid', newTipOid]]) : observeReceiptPayload(base);
  let bytes = signReceipt(payload, K.executor.privateKey);
  if (enforced) { hw.clock.t += 60; bytes = anchorReceipt(hw.tw.tsa, bytes, hw.now()).bytes; hw.clock.t += 10; }
  // MIP-GIT-25: the issuer reads back the ref itself; on match new_tip_oid is issuer_verified
  const verified = enforced && refOf(hw) === hex(newTipOid);
  const countersignature = iss.countersign(new Map([['mip_version', payload.get('mip_version')], ['receipt', bytes]]), { issuerVerified: verified ? ['new_tip_oid'] : [] });
  const m = iss.mandate.payload;
  const hist = signObject(K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  const bundle = assembleBundle({ receipt: bytes, permit: permit.bytes, mandateBytes: hw.mandateBytes, policyBytes: hw.policyBytes, register: iss.keyRegisterObject(), revocation: iss.revocationSnapshot(), keyStatus: [kss], countersignature, owner: K.owner, issuer: K.issuer, mandateHistory: [hist], asOf: enforced ? { value: hw.now() - 10, source: 'anchored' } : { value: hw.now(), source: 'nts' } });
  const v = verifyBundle(bundle);
  return { bytes, payload, verified, verifier: { exitCode: v.exitCode, output: v.output } };
}
