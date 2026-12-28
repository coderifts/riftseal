// semakor-a-4 (T4b, MIP-PROTO-50, MIP-OBJ-28): `riftseal-provision anchor-sources show | set-tsa <url> <key file>`. The policy's
// anchor_sources names the RFC 3161 TSA by its key (the tsa element { kind, name, public_key }, 2.1; the verifier pins the key, MIP-DEF-23);
// the deployment's environment file names its address (RIFTSEAL_RUNTIME_TSA_URL; the element carries no URL). `set-tsa` signs the policy
// with that element in place of any tsa element before (a log element stays) and nothing else changed but its iat, and with it the next
// mandate_version and its history element, as nts-sources set does (src/provision/nts-sources.js); the changed lines are starred and
// signed after an explicit "yes"; then the URL line goes into riftseal.env. The key file is a PEM public key (SPKI) or its DER, Ed25519
// or P-256, and since semakor-b-2 P-384 (the token signers the verifier reads, src/anchor-tsa.js). No TSA is asked here (no network).
import { createPublicKey } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { writeDurable } from '../durable-file.js';
import { TYP } from '../issuer/constants.js';
import { historyArchiveFile, readHistoryArchive } from '../issuer/github/owner-chain.js';
import { RUNTIME_FILES, SERVE_PID_FILE, TSA_AUTH_VAR } from '../issuer/github/runtime.js';
import { hasUserinfo, userinfoText, withoutUserinfo } from '../issuer/github/tsa-client.js';
import { openMandate } from '../issuer/mandate.js';
import { holdPidFile, releasePidFile } from '../store-lock.js';
import { E_LEASE_HELD } from '../store/soft/controller.js';
import { coseKeyFromKeyObject, thumbprint } from '../thumbprint.js';
import { checkPayload } from '../verifier/schema.js';
import { SCHEMA21 } from '../verifier/schema21.js';
import { envValueIssue, EnvFileError, keptEnvVars } from './env-file.js';
import { ProvisionError } from './journal.js';
import { describeDiff, historyPayload, MANDATE_VALIDITY, mandateDigestOf, policyDigestOf, signObject } from './objects.js';
import { E_OWNER_KEY, E_STEP_ORDER } from './rotate.js';
import { writeSignStaged } from './sign-staged.js';
import { E_MANDATE, E_NOT_CONFIRMED, ENV_FILE, ownerSigner, put } from './steps.js';

/** The environment variable of the TSA's address (src/issuer/github/runtime.js runtimeConfig). */
export const TSA_URL_VAR = 'RIFTSEAL_RUNTIME_TSA_URL';
export const TSA_URL = /^https?:\/\/[^\s/]+(\/\S*)?$/;
const hex = (b) => Buffer.from(b).toString('hex');
const spki = (k) => hex(k.export({ type: 'spki', format: 'der' }));

function openOwn(ctx, file, slug, ownerKey) {
  try { return decode(coseVerify(new Uint8Array(readFileSync(join(ctx.runtimeDir, file))), ownerKey, { expectedTyp: TYP[slug] ?? SCHEMA21[slug].typ }).payload); } catch (e) {
    throw new ProvisionError(E_MANDATE, `${file} of the runtime directory cannot be opened with ${RUNTIME_FILES.ownerKey} (${e.code === 'ENOENT' ? 'missing' : e.message}); nothing was written`);
  }
}
const ownerPublic = (ctx) => createPublicKey(readFileSync(join(ctx.runtimeDir, RUNTIME_FILES.ownerKey)));

/** The lines that name an anchor source: kind, name and the RFC 9679 thumbprint of its key. */
export function anchorSourceLines(sources) {
  if (!Array.isArray(sources) || !sources.length) return ['anchor_sources: none (the receipts are not anchored; riftseal-provision anchor-sources set-tsa names a TSA)'];
  return sources.map((s) => {
    let kid = 'no readable key';
    try { kid = hex(thumbprint(s.get('public_key'))); } catch { /* shown as such */ }
    return `anchor_sources: ${s.get('kind')} ${s.get('name')} (key ${kid})`;
  });
}

/** The TSA URL line of the environment file, as serve would read it. */
function tsaUrlOf(ctx) {
  try { return keptEnvVars(join(ctx.runtimeDir, ENV_FILE), [TSA_URL_VAR])[0]?.[1] ?? null; } catch (e) {
    if (e instanceof EnvFileError) throw new ProvisionError(e.code, e.message);
    throw e;
  }
}

/**
 * tsa-basic-auth: whether the environment file sets RIFTSEAL_RUNTIME_TSA_AUTH (a non-empty value), read as serve reads it; the value
 * itself is never returned to a caller that prints.
 */
export function tsaAuthSet(envPath) {
  const v = keptEnvVars(envPath, [TSA_AUTH_VAR])[0]?.[1];
  return typeof v === 'string' && v.length > 0;
}
/**
 * fix-041: the TSA URL as `show` and `status` print it: without a user name or password (the form serve's refusal names), with a note
 * when the environment file's URL carries one.
 */
export const tsaUrlShown = (url) => (hasUserinfo(url) ? `${withoutUserinfo(url)} (the URL in ${ENV_FILE} carries ${userinfoText(url)}: serve refuses it; the TSA credentials belong in ${TSA_AUTH_VAR})` : url);

/** tsa-basic-auth: the status line of the TSA's credentials: set or unset, never the value. */
export const tsaAuthLine = (set) => `TSA auth: ${set ? 'set' : 'unset'}`;

/** `anchor-sources show`. @returns { sources, url } */
export function anchorSourcesShow(ctx) {
  if (!ctx.journal.done('sign')) throw new ProvisionError(E_STEP_ORDER, 'anchor-sources needs sign done first: there is no signed policy (riftseal-provision status)');
  const sources = openOwn(ctx, RUNTIME_FILES.policy, 'policy', ownerPublic(ctx)).get('anchor_sources') ?? [];
  const url = tsaUrlOf(ctx);
  const tsa = sources.some((s) => s.get('kind') === 'tsa');
  let auth;
  try { auth = tsaAuthSet(join(ctx.runtimeDir, ENV_FILE)); } catch (e) {
    if (e instanceof EnvFileError) throw new ProvisionError(e.code, e.message);
    throw e;
  }
  ctx.out(`${[...anchorSourceLines(sources), `${TSA_URL_VAR}: ${url === null ? 'not set' : tsaUrlShown(url)}`, tsaAuthLine(auth), ...(tsa && !url ? [`warning: the policy names a tsa source, but ${ENV_FILE} names no ${TSA_URL_VAR}: no receipt gets a token`] : [])].join('\n')}\n`);
  return { sources, url };
}

/**
 * fix-041: the largest TSA public key file set-tsa reads, 16 KiB. Measured: a SubjectPublicKeyInfo PEM is 113 bytes (Ed25519), 178
 * (P-256) and 215 (P-384), its DER 44, 91 and 120; an RSA-4096 key, which set-tsa does not take, 800 bytes as PEM. A larger file is
 * refused before it is read in full.
 */
export const TSA_KEY_FILE_MAX = 16 * 1024;

/** The TSA key of a PEM or DER public key file: Ed25519, P-256 or (semakor-b-2) P-384. */
function tsaKey(ctx, file) {
  const path = resolve(ctx.baseDir, file);
  let size = null;
  try { size = statSync(path).size; } catch { size = null; }
  if (size !== null && size > TSA_KEY_FILE_MAX) throw new ProvisionError(null, `anchor-sources set-tsa: ${path} is ${size} bytes, larger than a public key file (at most ${TSA_KEY_FILE_MAX} bytes); nothing was written`);
  let key;
  try {
    const bytes = readFileSync(path);
    if (bytes.length > TSA_KEY_FILE_MAX) throw new Error(`larger than ${TSA_KEY_FILE_MAX} bytes`);
    key = /-----BEGIN [A-Z ]*PUBLIC KEY-----/.test(bytes.toString('latin1')) ? createPublicKey(bytes) : createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  } catch (e) { throw new ProvisionError(null, `anchor-sources set-tsa: ${path} is not a public key (PEM or DER SubjectPublicKeyInfo: ${e.code ?? e.message}); nothing was written`); }
  const ec = key.asymmetricKeyType === 'ec' && ['prime256v1', 'secp384r1'].includes(key.asymmetricKeyDetails?.namedCurve);
  if (key.asymmetricKeyType !== 'ed25519' && !ec) throw new ProvisionError(null, `anchor-sources set-tsa: the key of ${path} is ${key.asymmetricKeyType}${key.asymmetricKeyDetails?.namedCurve ? ` ${key.asymmetricKeyDetails.namedCurve}` : ''}, not Ed25519, P-256 or P-384 (the TSA signers the verifier reads); nothing was written`);
  return key;
}

/** `anchor-sources set-tsa <url> <key file>`. @returns the journal's new sign record */
export async function anchorSourcesSetTsa(ctx, [url, keyFile]) {
  const { journal } = ctx;
  if (!journal.done('sign')) throw new ProvisionError(E_STEP_ORDER, 'anchor-sources set-tsa needs sign done first: there is no signed policy (riftseal-provision status)');
  if (journal.signInProgress()) throw new ProvisionError(E_STEP_ORDER, 'a sign is open in the provisioning journal: riftseal-provision sign rolls it back first; nothing was written');
  if (journal.ownerKeyRotationInProgress()) throw new ProvisionError(E_STEP_ORDER, 'an owner key rotate is open in the provisioning journal: riftseal-provision owner-key rotate completes it or rolls it back first; nothing was written');
  // fix-041: a URL with a user name or password is refused with the same error, named without them
  if (hasUserinfo(url)) throw new ProvisionError(null, `anchor-sources set-tsa: ${withoutUserinfo(url)} is not an http:// or https:// URL the environment file can carry: it carries ${userinfoText(url)} (the TSA credentials belong in ${TSA_AUTH_VAR}); nothing was written`);
  if (!TSA_URL.test(url ?? '') || envValueIssue(url)) throw new ProvisionError(null, `anchor-sources set-tsa: ${url} is not an http:// or https:// URL the environment file can carry; nothing was written`);
  const key = tsaKey(ctx, keyFile);
  const storeDir = join(ctx.runtimeDir, 'store');
  if (!existsSync(storeDir)) return signTsa(ctx, url, key);
  const lock = holdPidFile(storeDir, {
    name: SERVE_PID_FILE,
    held: (p, f) => new ProvisionError(E_LEASE_HELD, `a serve or another owner step runs on ${storeDir} (process ${p}, ${f}): serve reads the policy only at its start; stop it, then run anchor-sources set-tsa again (nothing was written)`),
  });
  try { return await signTsa(ctx, url, key); } finally { releasePidFile(lock.file); }
}

async function signTsa(ctx, url, key) {
  const ownerKey = ownerPublic(ctx);
  const policy = openOwn(ctx, RUNTIME_FILES.policy, 'policy', ownerKey);
  const mandate = openOwn(ctx, RUNTIME_FILES.mandate, 'mandate', ownerKey);
  const headDigest = openOwn(ctx, RUNTIME_FILES.mandateHistory, 'mandate-history', ownerKey).get('mandate_digest');
  if (hex(headDigest) !== hex(mandateDigestOf(mandate))) throw new ProvisionError(E_MANDATE, 'the current mandate history element is not the current mandate\'s: a new element would not continue the chain; nothing was written');
  const owner = ownerSigner(ctx);
  if (spki(owner.publicKey) !== spki(ownerKey)) throw new ProvisionError(E_OWNER_KEY, `the owner signing key at ${ctx.journal.currentOwnerKey().path} is not the key of ${RUNTIME_FILES.ownerKey}; nothing was written`);
  const now = ctx.now();
  const element = new Map([['kind', 'tsa'], ['name', new URL(url).host], ['public_key', coseKeyFromKeyObject(key)]]);
  const sources = [...(policy.get('anchor_sources') ?? []).filter((s) => s.get('kind') !== 'tsa'), element];
  const nextPolicy = new Map([...policy, [6, now], ['anchor_sources', sources]]);
  const nextMandate = new Map([...mandate, [6, now], [5, now], [4, now + MANDATE_VALIDITY], ['mandate_version', mandate.get('mandate_version') + 1], ['policy_digest', policyDigestOf(nextPolicy)]]);
  const history = new Map([...historyPayload(nextMandate, mandateDigestOf(nextMandate)), ['previous_mandate_digest', headDigest]]);
  ctx.out(`${['The owner signs these three objects (MIP 2.1). A line that differs from the current object starts with a star; read them in full:', '',
    `the TSA: ${url} (${TSA_URL_VAR} in ${ENV_FILE}), ${anchorSourceLines([element])[0].replace('anchor_sources: ', '')}`, '',
    'POLICY', ...describeDiff(policy, nextPolicy), '', 'MANDATE', ...describeDiff(mandate, nextMandate), '',
    'MANDATE HISTORY (the next element, chained to the current one)', ...describeDiff(null, history), ''].join('\n')}\n`);
  const yes = (await ctx.ask('Type "yes" to sign the policy, the mandate and the mandate history with the owner signing key: ')).trim();
  if (yes !== 'yes') throw new ProvisionError(E_NOT_CONFIRMED, 'not signed: the answer was not "yes"; nothing was written');
  const policyBytes = signObject(owner, 'policy', nextPolicy);
  const mandateBytes = signObject(owner, 'mandate', nextMandate);
  checkPayload('policy', decode(coseVerify(policyBytes, owner.publicKey, { expectedTyp: TYP.policy }).payload));
  openMandate(mandateBytes, { ownerKey: owner.publicKey, policy: nextPolicy, profile: 'solo' });
  const version = nextMandate.get('mandate_version');
  const result = { ...ctx.journal.result('sign'), policy_digest: hex(policyDigestOf(nextPolicy)), mandate_digest: hex(mandateDigestOf(nextMandate)), mandate_version: version };
  const head = new Uint8Array(readFileSync(join(ctx.runtimeDir, RUNTIME_FILES.mandateHistory)));
  writeSignStaged(ctx, [
    [historyArchiveFile(readHistoryArchive(ctx.runtimeDir).length), head],
    [RUNTIME_FILES.policy, policyBytes], [RUNTIME_FILES.mandate, mandateBytes], [RUNTIME_FILES.mandateHistory, signObject(owner, 'mandate-history', history)],
  ], { mandateVersion: version, put, done: () => result });
  writeTsaUrl(ctx, url);
  ctx.out(`signed: policy ${result.policy_digest} (anchor_sources: tsa ${element.get('name')}), mandate ${result.mandate_digest} (mandate_version ${version}); ${TSA_URL_VAR}=${url} in ${ENV_FILE}\n`
    + 'next: riftseal-provision pin-extend and publish the new pin (a receipt under the new mandate is E_MANDATE_NOT_CURRENT under the old one); restart serve, which reads the policy and the environment file at its start\n');
  return result;
}

/** The URL line of the environment file: replaced, or added (the env step keeps it when it writes the file again). */
function writeTsaUrl(ctx, url) {
  const path = join(ctx.runtimeDir, ENV_FILE);
  const text = existsSync(path) ? readFileSync(path, 'utf8') : '';
  const lines = text.split('\n').filter((l, i, a) => !(l.startsWith(`${TSA_URL_VAR}=`) || (l === '' && i === a.length - 1)));
  writeDurable(path, `${[...lines, `${TSA_URL_VAR}=${url}`].join('\n')}\n`, { mode: 0o600 });
}
