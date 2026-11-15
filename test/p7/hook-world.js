// A P7-tesztek világa: ideiglenes bare repók az os.tmpdir() alatt (a munkarepó és a külön Permit-repó, MIP-GIT-8), egy munkamásolat
// (a végrehajtó), a P2a/P2b-világ (kibocsátó a `cp-git-1` git_hook fogyasztási ponttal, soft vagy TPM tár), a hook-szolgáltatás
// (src/git-hook/service.js) egy unix socketen, és a telepítő által a bare repóba írt valódi hook-fájlok. A git argv-tömbbel, shell
// nélkül fut, a felhasználó globális és rendszer-konfigurációja nélkül; a tesztek valódi `git push`-sal mérnek.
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

/** A teszt git-környezete: a felhasználó globális/rendszer-konfigurációja (pl. core.hooksPath, aláírás) nélkül. */
export function gitEnv(home, extra = {}) {
  return {
    PATH: process.env.PATH, HOME: home, LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: join(home, '.gitconfig'),
    GIT_AUTHOR_NAME: 'RiftSeal Executor', GIT_AUTHOR_EMAIL: 'executor@riftseal.test', GIT_COMMITTER_NAME: 'RiftSeal Executor',
    GIT_COMMITTER_EMAIL: 'executor@riftseal.test', GIT_AUTHOR_DATE: '1767225600 +0000', GIT_COMMITTER_DATE: '1767225600 +0000', ...extra,
  };
}

/** Szinkron git (argv) a teszt környezetével. */
export function git(hw, args, { cwd = hw.wc, input, env = {} } = {}) {
  return execFileSync('git', args, { cwd, env: gitEnv(hw.home, env), input, stdio: ['pipe', 'pipe', 'pipe'] }).toString('utf8').trim();
}

/** Aszinkron git (a push alatt a hook a teszt-folyamat socketjét hívja, ezért nem blokkolhat): { code, stdout, stderr }. */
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
  // MIP 1.2ap U-115: a mandátum scope.repo-ja a munkarepó URL-je (a kibocsátó a repo_url_hash-t ennek kanonikus alakjához méri)
  const mandate = scopeMandate({ repo: `file://${work}` });
  if (o.store === 'tpm') { tw = await tpmWorld({ world: { config, mandate } }); w = tw; store = tw.tpmStore; lease = () => tw.tpmLease; } else { w = makeWorld({ config, mandate }); store = w.store; lease = () => w.lease; }
  const targetScope = M([['repo_url_hash', repoUrlHash(`file://${work}`)], ['server_identity_hash', sha256('riftseal-test-ssh-host-key')], ['ref', REF], ['repository_full_name', 'o/work']]);
  const cp = consumptionPoint(w, store, lease, { id: CP_ID, targetScope });
  const hw = { ...hw0, ...w, w, tw, store, lease, cp, targetScope, kind: o.store ?? 'soft', repositoryId: hex(targetScope.get('repo_url_hash')), permitsByJti: new Map() };
  hw.service = new HookService({
    repo: work, permitRepo: permits, cp, aud: w.iss.config.aud, repositoryId: hw.repositoryId, attesting: o.store === 'tpm',
    ownerKeys: [w.K.owner.publicKey], mode: o.mode, signedPush: o.signedPush ?? false, faults: o.faults ?? null, writeReceipt: (x) => writeHookReceipt(hw, x),
  });
  // P8: a tulajdonos által telepített teljes mandátum (MIP-DEF-21); `o.mandate: false` mellett nincs telepítve
  // MIP 1.2ap U-110: a hook a tulajdonos aláírt policyját is tartja
  hw.service.installPolicy(w.policyBytes);
  if (o.mandate !== false) hw.service.installMandate(w.mandateBytes);
  hw.socket = join(home, 'h.sock');
  hw.server = await serveHooks(hw.service, hw.socket);
  installHooks(work, { socketPath: hw.socket, hooks: o.hooks, advertisePushOptions: o.advertisePushOptions ?? true, certNonceSeed: o.certNonceSeed ?? null, receiveDenies: o.receiveDenies ?? true });
  hw.close = async () => { await new Promise((r) => hw.server.close(r)); if (tw) await tw.close(); rmSync(home, { recursive: true, force: true }); };
  return hw;
}

/** Egy elem hozzáfűzése a Permit-lánchoz a bare Permit-repóban (a végrehajtó publikálása, MIP-GIT-7; git plumbing, argv). */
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

/** A fájlok a munkamásolatban: { path: tartalom } (a régiek törölve), a fa OID-ja és a fakódolás. */
export function stageFiles(hw, files) {
  for (const f of git(hw, ['ls-files']).split('\n').filter(Boolean)) rmSync(join(hw.wc, f), { force: true });
  for (const [p, content] of Object.entries(files)) { mkdirSync(dirname(join(hw.wc, p)), { recursive: true }); writeFileSync(join(hw.wc, p), content); }
  git(hw, ['add', '-A']);
  const tree = git(hw, ['write-tree']);
  return { tree, treeSha256: treeSha256(gitReader(join(hw.wc, '.git')).treeEntries(tree)) };
}

export const FILES = Object.freeze({ 'README.md': 'riftseal\n', 'src/app.js': 'export const x = 1;\n' });

/**
 * A végrehajtó lépései: a csomag a kiinduló OID-ra és a fára, a Permit, a lánc-publikálás, a commit a trailerekkel, a bizonyíték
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

/** Valódi `git push` a munkamásolatból; a bizonyíték push optionben (MIP-GIT-2). */
export function push(hw, p, { options, refspec, extra = [], env = {} } = {}) {
  const opts = options ?? [`${PROOF_OPTION}=${p.proofB64}`];
  return gitAsync(hw, ['push', '--porcelain', ...opts.map((x) => `--push-option=${x}`), ...extra, 'origin', ...(refspec ?? [`${p.tip}:${REF}`])], { env });
}

export const refOf = (hw, ref = REF) => git(hw, ['rev-parse', ref], { cwd: hw.work });

/** A hook receiptje (soft: observe; TPM: server_hook a new_tip_oid-dal, RFC 3161-horgonnyal), az ellenjegyzés és a verifier. */
async function writeHookReceipt(hw, { permit, outcome, newTipOid, enforcement }) {
  const { iss, K } = hw;
  const kss = iss.latestKeyStatus();
  const kssId = decode(coseVerify(kss, K.issuer.publicKey).payload).get('snapshot_id');
  const enforced = enforcement === 'server_hook';
  let attestationDigest = null;
  if (hw.kind === 'tpm') {
    const a = anchor(hw.w, hw.store);
    if (!a.accepted) throw new Error(`a TPM-tár horgonyzása bukott: ${a.reason}`);
    attestationDigest = digest('input', hw.store.lastHead.tpm.chain.attest);
  }
  const base = {
    permit: permit.payload, outcome, iat: hw.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: kssId, storeId: hw.store.storeId,
    writerEpoch: hw.lease().epoch, timeErrorBound: 120, maxTimeErrorBound: iss.policy.payload.get('max_time_error_bound'), inventoryAtConsumption: 'clean',
    receiptSeq: 0, previousCoreDigest: null, decision: 'approve', attestationDigest,
  };
  const payload = enforced ? new Map([...enforcedReceiptPayload(base), ['new_tip_oid', newTipOid]]) : observeReceiptPayload(base);
  let bytes = signReceipt(payload, K.executor.privateKey);
  if (enforced) { hw.clock.t += 60; bytes = anchorReceipt(hw.tw.tsa, bytes, hw.now()).bytes; hw.clock.t += 10; }
  // MIP-GIT-25: a kibocsátó maga olvassa vissza a refet; egyezésnél a new_tip_oid issuer_verified
  const verified = enforced && refOf(hw) === hex(newTipOid);
  const countersignature = iss.countersign(new Map([['mip_version', payload.get('mip_version')], ['receipt', bytes]]), { issuerVerified: verified ? ['new_tip_oid'] : [] });
  const m = iss.mandate.payload;
  const hist = signObject(K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  const bundle = assembleBundle({ receipt: bytes, permit: permit.bytes, mandateBytes: hw.mandateBytes, policyBytes: hw.policyBytes, register: iss.keyRegisterObject(), revocation: iss.revocationSnapshot(), keyStatus: [kss], countersignature, owner: K.owner, issuer: K.issuer, mandateHistory: [hist], asOf: enforced ? { value: hw.now() - 10, source: 'anchored' } : { value: hw.now(), source: 'nts' } });
  const v = verifyBundle(bundle);
  return { bytes, payload, verified, verifier: { exitCode: v.exitCode, output: v.output } };
}
