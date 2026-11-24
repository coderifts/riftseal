// schema-4 (MIP 1.2at U-200, MIP-DEF-22, MIP-OBJ-46): `riftseal-provision owner-key rotate --reason planned|compromise --out <dir>`.
// The owner signing key is replaced by a key change object: a new Ed25519 owner key is generated into <dir> (0600, outside the
// runtime directory and the runtime key directory, as the keys step places the first one), and the key change that introduces it is
// signed with the current owner key (`planned`) or with the recovery key alone (`compromise`: its seed, printed once by the keys
// step, is asked for and checked against the pinned recovery key; it is never written). The key change goes into the runtime
// directory (key-change.<generation>.cose, the root owner key kept as owner-root-public.pem), the runtime's owner key becomes the
// new one, and the owner objects are signed again with it: the policy, the store re-attestation and the writer baseline with the
// same payload (the policy_digest stays), the mandate as a new version with a new mandate history element (previous: the old
// mandate digest). The journal records the generation, the 2.2 input digest of the key change and the new key file. No secret is
// printed or written beyond the new key file.
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { decode, encode } from '../cbor.js';
import { digest } from '../digest.js';
import { LIVE_KEY_DIR } from '../issuer/github/config.js';
import { secretFileIssues } from '../issuer/github/live.js';
import { RUNTIME_FILES, signerOf } from '../issuer/github/runtime.js';
import { WRITER_BASELINE_FILE } from '../issuer/github/writer-baseline.js';
import { OWNER_ROOT_PUBLIC, RECOVERY_PIN, historyArchiveFile, keyChangeFile, readHistoryArchive, readKeyChanges } from '../issuer/github/owner-chain.js';
import { coseKeyFromKeyObject, thumbprint } from '../thumbprint.js';
import { ProvisionError, writeAtomic } from './journal.js';
import { ed25519, fingerprint, privatePem, publicPem } from './material.js';
import { MANDATE_VALIDITY, mandateDigestOf, signObject } from './objects.js';

export const KEY_CHANGE_REASONS = Object.freeze(['planned', 'compromise']);
export { RECOVERY_PIN, OWNER_ROOT_PUBLIC, keyChangeFile };
export const OWNER_KEY_FILE = 'owner-signing.key.pem';
// RFC 8410: the PKCS #8 prefix of an Ed25519 private key around its 32-byte seed
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

const hex = (b) => Buffer.from(b).toString('hex');
const inside = (path, dir) => { const r = relative(resolve(dir), resolve(path)); return r === '' || (!r.startsWith(`..${sep}`) && r !== '..' && !isAbsolute(r)); };
const put = (path, data, mode) => { mkdirSync(dirname(path), { recursive: true, mode: 0o700 }); writeAtomic(path, data, mode); };
const M = (pairs) => new Map(pairs);

/** The pin entry of a public key (hex kid and COSE_Key), the form of pin.json. */
export const pinEntry = (publicKey) => { const c = coseKeyFromKeyObject(publicKey); return { kid: hex(thumbprint(c)), cose_key: hex(encode(c)) }; };

/** The key changes of the runtime directory in generation order; a gap is an error (the chain is only appended to). */
export function runtimeKeyChanges(runtimeDir) {
  try { return readKeyChanges(runtimeDir); } catch (e) { throw new ProvisionError('E_KEY_CHANGE_CHAIN', e.message); }
}

/** The recovery signer from the seed the keys step printed, checked against the pinned recovery key. */
function recoverySigner(seedHex, pin) {
  if (!/^[0-9a-f]{64}$/.test(seedHex)) throw new ProvisionError('E_RECOVERY_KEY', 'the recovery key is the 64-character lowercase hex seed the keys step printed');
  const key = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seedHex, 'hex')]), format: 'der', type: 'pkcs8' });
  if (pinEntry(createPublicKey(key)).kid !== pin.kid) throw new ProvisionError('E_RECOVERY_KEY', `the given recovery key is not the pinned one (${RECOVERY_PIN}, kid ${pin.kid})`);
  return signerOf(key);
}

/** The outgoing signer: the current owner key (planned) or the recovery key (compromise). */
async function outgoingSigner(ctx, reason, currentPublic, currentSigner) {
  if (reason === 'planned') {
    const signer = currentSigner();
    if (pinEntry(signer.publicKey).kid !== pinEntry(currentPublic).kid) throw new ProvisionError('E_OWNER_KEY', `the owner signing key the journal names is not the runtime's current owner key (${RUNTIME_FILES.ownerKey})`);
    return signer;
  }
  const pinPath = join(ctx.runtimeDir, RECOVERY_PIN);
  if (!existsSync(pinPath)) {
    throw new ProvisionError('E_RECOVERY_NOT_PINNED', `${RECOVERY_PIN} is missing: this deployment's recovery key comes from a keys step before MIP 1.2at and is not pinned (its seed was printed in the clear), so a compromise key change cannot be verified; run the keys step for a new key set`);
  }
  const seed = (ctx.env.RIFTSEAL_RECOVERY_SEED ?? await ctx.ask('Recovery key (the hex seed the keys step printed once; it is not written): ')).trim();
  return recoverySigner(seed, JSON.parse(readFileSync(pinPath, 'utf8')));
}

const payloadOf = (bytes) => decode(decode(bytes)[2]);

/** The owner objects of the runtime directory signed again with `owner` (the same payload; the mandate as its next version). */
function resignOwnerObjects(ctx, owner, now) {
  const at = (f) => join(ctx.runtimeDir, f);
  const read = (f) => new Uint8Array(readFileSync(at(f)));
  put(at(RUNTIME_FILES.policy), signObject(owner, 'policy', payloadOf(read(RUNTIME_FILES.policy))), 0o644);
  for (const [f, slug] of [[RUNTIME_FILES.reattestation, 'owner-reattestation'], [WRITER_BASELINE_FILE, 'writer-baseline']]) {
    if (existsSync(at(f))) put(at(f), signObject(owner, slug, payloadOf(read(f))), 0o644);
  }
  // schema-4b (MIP-OBJ-46): the current history element is kept, so that the bundle pin carries the history up to every head
  put(at(historyArchiveFile(readHistoryArchive(ctx.runtimeDir).length)), read(RUNTIME_FILES.mandateHistory), 0o644);
  const old = payloadOf(read(RUNTIME_FILES.mandate));
  const mandate = new Map(old);
  mandate.set(6, now).set(5, now).set(4, now + MANDATE_VALIDITY).set('mandate_version', old.get('mandate_version') + 1);
  const mandateDigest = mandateDigestOf(mandate);
  const history = M([[6, now], ['mandate_version', mandate.get('mandate_version')], ['mandate_digest', mandateDigest], ['valid_from', now], ['previous_mandate_digest', mandateDigestOf(old)]]);
  put(at(RUNTIME_FILES.mandate), signObject(owner, 'mandate', mandate), 0o644);
  put(at(RUNTIME_FILES.mandateHistory), signObject(owner, 'mandate-history', history), 0o644);
  return { mandateDigest, mandateVersion: mandate.get('mandate_version'), policyDigest: old.get('policy_digest') };
}

/**
 * @param ctx the provisioning context (journal, runtimeDir, baseDir, env, ask, now, out, uid) @param o { reason, outDir, currentSigner
 *   () → the signer of the journal's current owner key } @returns the journal entry
 */
export async function ownerKeyRotate(ctx, { reason, outDir, currentSigner, workdirs = [] }) {
  const { journal } = ctx;
  if (!journal.done('keys') || !journal.done('sign')) throw new ProvisionError('E_STEP_ORDER', 'owner-key rotate needs keys and sign done first (the owner objects it signs again)');
  const out = resolve(ctx.baseDir, outDir);
  if (inside(out, ctx.runtimeDir) || inside(out, join(ctx.baseDir, LIVE_KEY_DIR))) throw new ProvisionError('E_KEY_PLACEMENT', `the new owner signing key is not kept in the runtime directory or with the runtime keys (MIP-DIV-21): ${out}`);
  // schema-4b: the placement before the key is written (the agent and executor working directories, as the keys step measures them)
  // a path that does not exist yet is resolved through its nearest existing ancestor (symlinked temporary directories included)
  const real = (p) => { try { return realpathSync(p); } catch { const up = dirname(p); return up === p ? p : join(real(up), basename(p)); } };
  const inWorkdir = workdirs.find((w) => inside(real(out), real(w)));
  if (inWorkdir) throw new ProvisionError('E_KEY_PLACEMENT', `the new owner signing key is not kept inside the agent or executor working directory ${inWorkdir} (MIP-DIV-21): ${out}`);
  const keyPath = join(out, OWNER_KEY_FILE);
  if (existsSync(keyPath)) throw new ProvisionError('E_OWNER_KEY_EXISTS', `${keyPath} exists; this provisioning does not overwrite a key it did not write (choose another --out)`);
  const changes = runtimeKeyChanges(ctx.runtimeDir);
  const generation = changes.length;
  const currentPublic = createPublicKey(readFileSync(join(ctx.runtimeDir, RUNTIME_FILES.ownerKey)));
  const signer = await outgoingSigner(ctx, reason, currentPublic, currentSigner);
  const now = ctx.now();
  const head = payloadOf(new Uint8Array(readFileSync(join(ctx.runtimeDir, RUNTIME_FILES.mandateHistory)))).get('mandate_digest');
  const successor = ed25519();
  put(keyPath, privatePem(successor.privateKey), 0o600);
  // the written file measured (mode, owner, placement); a failure removes it, so that no unused owner key stays behind
  const placement = secretFileIssues(keyPath, { baseDir: ctx.baseDir, uid: ctx.uid, workdirs });
  if (placement.length) {
    rmSync(keyPath, { force: true });
    throw new ProvisionError('E_KEY_PLACEMENT', `${placement.join('; ')}; the new owner signing key file ${keyPath} was removed, nothing else was written`);
  }
  const payload = M([
    [6, now], ['generation', generation], ['previous_change_digest', generation === 0 ? null : digest('input', changes[generation - 1])],
    ['successor_public_key', coseKeyFromKeyObject(successor.publicKey)], ['reason', reason], ['mandate_history_head', head],
  ]);
  const bytes = signObject(signer, 'key-change', payload);
  if (generation === 0) put(join(ctx.runtimeDir, OWNER_ROOT_PUBLIC), publicPem(currentPublic), 0o644);
  put(join(ctx.runtimeDir, keyChangeFile(generation)), bytes, 0o644);
  put(join(ctx.runtimeDir, RUNTIME_FILES.ownerKey), publicPem(successor.publicKey), 0o644);
  const resigned = resignOwnerObjects(ctx, signerOf(successor.privateKey), now);
  const entry = {
    generation, reason, key_change_digest: hex(digest('input', bytes)), owner_key_path: keyPath, owner_fingerprint: fingerprint(successor.publicKey),
    previous_fingerprint: fingerprint(currentPublic), mandate_digest: hex(resigned.mandateDigest), mandate_version: resigned.mandateVersion, at: now,
  };
  journal.recordOwnerKeyRotation(entry);
  ctx.out(`owner key change ${generation} (${reason}): signed with the ${reason === 'planned' ? `outgoing owner key ${entry.previous_fingerprint}` : 'recovery key'}; `
    + `the new owner signing key ${keyPath} (0600), fingerprint ${entry.owner_fingerprint}; input digest ${entry.key_change_digest} (${keyChangeFile(generation)})\n`);
  ctx.out(`signed again with the new key: the policy (the same payload, policy_digest ${hex(resigned.policyDigest)}), the store re-attestation and the writer baseline (the same payload, when present), the mandate version ${entry.mandate_version} (${entry.mandate_digest}) and its mandate history element\n`);
  ctx.out(`the new owner signing key stays on this machine until riftseal-provision owner-key removed records its removal (MIP-DIV-21)\n`);
  return entry;
}
