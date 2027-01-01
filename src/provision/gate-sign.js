// gate-provision-1 (MIP 1.2bj, U-245): `riftseal-provision sign` for gates without GitHub, and the delivery of the owner's objects
// into a gate's directory (the hook gate's and the tool gate's, src/gate-dir.js).
//   sign [--gates | --hosted]   the mode. Without either, sign is the gates' one in a base where neither the apps nor the writers
//     step was begun, no GitHub value is given and at least one agent is approved; in every other base it is the hosted one
//     (signStep), which refuses a base without apps and writers (E_STEP_ORDER), also with --hosted. --gates in a hosted deployment's
//     base, or without an approved agent, is E_SIGN_SCOPE.
//   The gates' mandate: scope.workloads are the approved agents' SPIFFE IDs, the one scope field that binds a hook or a tool target
//     (src/issuer/permit.js checkTargetScope); repo and branch are empty and hosts and visible_paths are empty lists, so no git, no
//     deploy and no HTTP target is in its scope. No GitHub call is made.
//   sign --dir <gate directory> [--dir …]   after the signature, or with the one there: policy.cose, mandate.cose, mandate-history.cose
//     and owner-public.pem are copied into each directory and its pin.json is completed. A mandate without the gate's workload is
//     E_SIGN_SCOPE, and nothing is written there.
import { existsSync, readFileSync } from 'node:fs';
import { createPublicKey } from 'node:crypto';
import { join, resolve } from 'node:path';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { TYP } from '../issuer/constants.js';
import { SCHEMA21 } from '../verifier/schema21.js';
import { completeGatePin, GATE_PIN_FILE, readGatePin } from '../gate-dir.js';
import { RUNTIME_FILES } from '../issuer/github/runtime.js';
import { readHistoryArchive, readRecoveryPin } from '../issuer/github/owner-chain.js';
import { coseKeyFromKeyObject, thumbprint } from '../thumbprint.js';
import { ProvisionError } from './journal.js';
import { credentialEntries, mandateBase, policyDigestOf, policyPayload } from './objects.js';
import { adopt, credentialList, credentialsDigest, E_MANDATE, given, GITHUB_KEYS, keptNtsSources, ownerSigner, PR_APP_KEYS, put, rollBackInterruptedSign, sameTranslators, signAndWrite, signedMandateVersion } from './steps.js';

/** The mandate names no workload the gate could request a Permit with, or the base is not one the gates' sign is for. */
export const E_SIGN_SCOPE = 'E_SIGN_SCOPE';
/** The gates' configuration files: each names the workload_id of its gate. */
const GATE_CONFIGS = Object.freeze(['hook-config.json', 'tool-config.json']);
// the keys step asks for the webhook listen address in every base, and the working directories are measured in every base: neither
// says that a GitHub deployment is meant
const GITHUB_HINTS = Object.freeze([...GITHUB_KEYS.map(([k]) => k), ...PR_APP_KEYS].filter((k) => !['RIFTSEAL_GITHUB_WEBHOOK_LISTEN', 'RIFTSEAL_GITHUB_WEBHOOK_SECRET_FILE', 'RIFTSEAL_GITHUB_AGENT_WORKDIRS'].includes(k)));
const hex = (b) => Buffer.from(b).toString('hex');

/** A gates' mandate that ends within this time (MANDATE_VALIDITY is 30 days) is signed again by the next sign. */
export const RENEW_BEFORE_S = 7 * 86400;

/** When the signed mandate of the runtime directory ends (its exp), in seconds. */
const mandateEnd = (ctx) => decode(decode(new Uint8Array(readFileSync(join(ctx.runtimeDir, RUNTIME_FILES.mandate))))[2]).get(4);

/** Why this base is a hosted deployment's, or null. */
function hostedBase(ctx) {
  const begun = ['apps', 'writers'].filter((s) => ctx.journal.state(s) !== 'pending');
  if (begun.length) return `its ${begun.join(' and ')} step${begun.length === 1 ? ' is' : 's are'} there`;
  const named = GITHUB_HINTS.filter((k) => (given(ctx, k) ?? '') !== '');
  return named.length ? `${named.join(', ')} ${named.length === 1 ? 'is' : 'are'} given` : null;
}

/** Whether this sign is the gates' one. @param mode 'gates', 'hosted' or undefined @throws ProvisionError E_SIGN_SCOPE */
export function signsForGates(ctx, mode) {
  if (mode === 'hosted') return false;
  const hosted = hostedBase(ctx);
  const agents = ctx.journal.agents().length;
  if (mode !== 'gates') return !hosted && agents > 0 && ctx.journal.done('keys');
  if (hosted) throw new ProvisionError(E_SIGN_SCOPE, `sign --gates is for a base without GitHub, and this one is a hosted deployment's (${hosted}): sign without --gates puts the approved agents into scope.workloads too`);
  if (!agents) throw new ProvisionError(E_SIGN_SCOPE, 'no agent is approved, so scope.workloads would be empty (MIP-DEF-21): riftseal-provision agent invite --spiffe <the gate\'s workload>, the enrollment and agent approve come first');
  return true;
}

export async function gateSignStep(ctx, { credentialsPath: givenPath, m } = {}) {
  const { journal } = ctx;
  let credentialsPath = givenPath;
  rollBackInterruptedSign(ctx);
  if (!journal.done('keys')) throw new ProvisionError('E_STEP_ORDER', 'sign needs keys done first (riftseal-provision status)');
  const given256 = credentialsPath ? credentialsDigest(ctx, credentialsPath) : null;
  if (journal.done('sign')) {
    const otherFile = given256 !== null && given256 !== journal.result('sign').credentials_sha256;
    const translators = !sameTranslators(ctx);
    const end = mandateEnd(ctx);
    const ends = end - ctx.now() < RENEW_BEFORE_S;
    if (!otherFile && !translators && !ends) return adopt(ctx, 'sign');
    // signed with a credentials file: the next signature takes that file too, not the software authenticator of the credentials step
    if (!credentialsPath && journal.result('sign').credentials === 'credentials file') credentialsPath = journal.answer('credentials_path');
    ctx.out(`sign: ${otherFile ? `${credentialsPath} is not the credentials file signed before` : translators ? 'the signed mandate pins other translator digests than this code\'s translators' : `the signed mandate ${end <= ctx.now() ? 'ended' : 'ends'} at ${new Date(end * 1000).toISOString().replace('.000Z', 'Z')}`}; the policy and the mandate are signed again with the next mandate_version\n`);
  }
  const { software, list, rpId } = await credentialList(ctx, credentialsPath);
  const now = ctx.now();
  const owner = ownerSigner(ctx);
  const policy = policyPayload({ now, ntsSources: keptNtsSources(ctx, owner), anchorSources: keptNtsSources(ctx, owner, 'anchor_sources') });
  const mandate = mandateBase({ now, policyDigest: policyDigestOf(policy), credentials: credentialEntries(list, now), m, visiblePaths: [], mandateId: `gates-${hex(thumbprint(coseKeyFromKeyObject(owner.publicKey))).slice(0, 16)}` });
  mandate.set('mandate_version', signedMandateVersion(ctx) + 1);
  const workloads = journal.agents().map((a) => a.spiffe_id);
  mandate.set('scope', new Map([...mandate.get('scope'), ['hosts', []], ['workloads', workloads]]));
  const result = await signAndWrite(ctx, {
    owner, policy, mandate, profile: 'team', note: 'note: a mandate for gates without GitHub: no repository, branch, host or path is in its scope, and no GitHub call was made\n',
    record: { credentials: software ? software.marker : 'credentials file', credentials_sha256: given256 ?? (software ? null : credentialsDigest(ctx, journal.answer('credentials_path'))), rp_id: rpId, visible_paths: [], gates: true },
  });
  ctx.out(`signed: policy ${result.policy_digest}, mandate ${result.mandate_digest} (scope.workloads: ${result.workloads.join(', ')}; without GitHub; mandate_version ${result.mandate_version})\n`);
  return result;
}

/** The mandate history the gate's pin carries: the elements this owner key signed, oldest first (a gate knows one owner key). */
function historyOf(ctx, ownerKey) {
  const all = [...readHistoryArchive(ctx.runtimeDir), new Uint8Array(readFileSync(join(ctx.runtimeDir, RUNTIME_FILES.mandateHistory)))];
  const own = (b) => { try { coseVerify(b, ownerKey, { expectedTyp: SCHEMA21['mandate-history'].typ }); return true; } catch { return false; } };
  return all.slice(all.findLastIndex((b) => !own(b)) + 1);
}

/** The workload_id of the gate's configuration in `dir`, or null (a directory that only carries pin.json to the owner's machine). */
function workloadOf(dir) {
  for (const f of GATE_CONFIGS) {
    if (!existsSync(join(dir, f))) continue;
    try { return JSON.parse(readFileSync(join(dir, f), 'utf8')).workload_id ?? null; } catch { return null; }
  }
  return null;
}

/** The owner's objects of the runtime directory into the gate directory `target`, and its pin.json completed. */
export function deliverToGate(ctx, target) {
  const dir = resolve(ctx.baseDir, target);
  const refuse = (why) => new ProvisionError(null, `sign --dir ${dir}: ${why}; nothing was written there`);
  try { readGatePin(dir); } catch (e) { throw refuse(`${e.message} (riftseal-hook init and riftseal-tool init write it, and a serve on a directory made before them)`); }
  const files = [RUNTIME_FILES.policy, RUNTIME_FILES.mandate, RUNTIME_FILES.mandateHistory, RUNTIME_FILES.ownerKey].map((f) => [f, readFileSync(join(ctx.runtimeDir, f))]);
  const bytes = Object.fromEntries(files);
  const ownerKey = createPublicKey(bytes[RUNTIME_FILES.ownerKey]);
  let workloads;
  try { workloads = decode(coseVerify(new Uint8Array(bytes[RUNTIME_FILES.mandate]), ownerKey, { expectedTyp: TYP.mandate }).payload).get('scope').get('workloads'); } catch (e) {
    throw new ProvisionError(E_MANDATE, `the signed mandate of ${ctx.runtimeDir} is not opened by ${RUNTIME_FILES.ownerKey} (${e.message}); nothing was written into ${dir}`);
  }
  const workload = workloadOf(dir);
  if (workload !== null && !workloads.includes(workload)) throw new ProvisionError(E_SIGN_SCOPE, `the signed mandate's scope.workloads (${workloads.join(', ')}) does not hold ${workload}, the workload of ${dir}; nothing was written there`);
  const history = historyOf(ctx, ownerKey);
  for (const [f, b] of files) put(join(dir, f), b, 0o644);
  const recovery = readRecoveryPin(ctx.runtimeDir);
  const { kept } = completeGatePin(dir, { ownerKey, recovery, history });
  if (kept) ctx.out(`gate: ${dir}: the pin of the owner key before is kept as ${kept}: the receipts made until now verify under it, not under the new ${GATE_PIN_FILE}\n`);
  ctx.out(`gate: ${dir}: ${files.map(([f]) => f).join(', ')} copied; ${GATE_PIN_FILE} holds the gate's issuer key, the owner's key, ${recovery ? 'the recovery key' : 'no recovery key'} and ${history.length} mandate history element(s)\n`);
  return { dir, workload, history: history.length };
}
