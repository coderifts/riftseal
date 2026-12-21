// provision-nts-1 (MIP-PROTO-41): `riftseal-provision nts-sources show | set <name> <name> ...`. The policy names the time sources
// (nts_sources); the source table (docs/operations.md) maps each name to a host, an operator and an ASN. `show` prints the names the
// signed policy carries as the table resolves them. `set` signs the policy with the given names and nothing else changed but its iat.
// The policy's digest stands in the mandate, so the same signature makes the next mandate_version (iat, valid_from, expiry and
// policy_digest new, every other field kept) and the next mandate history element, chained to the current one, which is archived. The
// four files are one recoverable change (src/provision/sign-staged.js), and the journal's sign record names the new digests.
// The names are judged by the runtime's own clock (src/time/nts-client.js liveClock, TrustedClock) over the table serve would use, so a
// list this step signs is one the runtime accepts; no source is asked here (no network). The step holds the store's pid file for its
// whole run (src/store-lock.js), so it does not run under a serve and a serve does not start while it signs. There is no switch that
// answers the question.
import { createPublicKey } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { TYP } from '../issuer/constants.js';
import { historyArchiveFile, readHistoryArchive } from '../issuer/github/owner-chain.js';
import { RUNTIME_FILES, SERVE_PID_FILE } from '../issuer/github/runtime.js';
import { openMandate } from '../issuer/mandate.js';
import { holdPidFile, releasePidFile } from '../store-lock.js';
import { E_LEASE_HELD } from '../store/soft/controller.js';
import { independent, TimeError } from '../time/nts.js';
import { liveClock, readSourceTable } from '../time/nts-client.js';
import { checkPayload } from '../verifier/schema.js';
import { SCHEMA21 } from '../verifier/schema21.js';
import { EnvFileError, readEnvPath } from './env-file.js';
import { ProvisionError } from './journal.js';
import { NTS_EMPTY } from './nts-policy.js';
import { describeDiff, historyPayload, MANDATE_VALIDITY, mandateDigestOf, policyDigestOf, signObject } from './objects.js';
import { E_OWNER_KEY, E_STEP_ORDER } from './rotate.js';
import { writeSignStaged } from './sign-staged.js';
import { E_MANDATE, E_NOT_CONFIRMED, ENV_FILE, ownerSigner, put } from './steps.js';

const TABLE_FILE = 'RIFTSEAL_RUNTIME_NTS_SOURCES_FILE';
const hex = (b) => Buffer.from(b).toString('hex');
const spki = (k) => hex(k.export({ type: 'spki', format: 'der' }));
/** A TimeError's text without its code (ProvisionError writes the code itself). */
const textOf = (e) => e.message.slice(e.code.length + 2);

/** The source table serve would use: the environment file over the environment, as its --env is read. @returns { table, from } */
function sourceTable(ctx) {
  const envPath = join(ctx.runtimeDir, ENV_FILE);
  let named; let table;
  try { named = { ...ctx.env, ...(existsSync(envPath) ? readEnvPath(envPath) : {}) }[TABLE_FILE] || null; } catch (e) {
    if (e instanceof EnvFileError) throw new ProvisionError(e.code, textOf(e));
    throw e;
  }
  try { table = readSourceTable(named === null ? null : resolve(ctx.baseDir, named)); } catch (e) {
    if (e instanceof TimeError) throw new ProvisionError(e.code, textOf(e));
    throw e;
  }
  return { table, from: named === null ? 'built in (src/time/nts-client.js)' : `${named} (${TABLE_FILE})` };
}

/** Why the runtime would not take its time from these names: its own refusal { code, text }, or null (two or more, independent). */
function sourcesIssue(names, table) {
  try {
    const { clock, sampler } = liveClock({ policy: new Map([['nts_sources', names]]), table });
    if (sampler.sources.length < 2 || !independent(sampler.sources)) clock.read(); // refuses by name before it asks for a sample
    return null;
  } catch (e) {
    if (e instanceof TimeError) return { code: e.code, text: textOf(e) };
    throw e;
  }
}

const sourceLine = (name, table) => {
  const s = table.find((x) => x.name === name);
  return s ? `  ${name}: operator ${s.operator}, ASN ${s.asn}` : `  ${name}: not in the source table`;
};

/** The owner object `file` opened with the runtime directory's owner key. */
function openOwn(ctx, file, slug, ownerKey) {
  try { return decode(coseVerify(new Uint8Array(readFileSync(join(ctx.runtimeDir, file))), ownerKey, { expectedTyp: TYP[slug] ?? SCHEMA21[slug].typ }).payload); } catch (e) {
    throw new ProvisionError(E_MANDATE, `${file} of the runtime directory cannot be opened with ${RUNTIME_FILES.ownerKey} (${e.code === 'ENOENT' ? 'missing' : e.message}); nothing was written`);
  }
}

const ownerPublic = (ctx) => createPublicKey(readFileSync(join(ctx.runtimeDir, RUNTIME_FILES.ownerKey)));

/** `nts-sources show`: the signed policy's names as the source table resolves them. @returns { names, from, issue } */
export function ntsSourcesShow(ctx) {
  if (!ctx.journal.done('sign')) throw new ProvisionError(E_STEP_ORDER, 'nts-sources needs sign done first: there is no signed policy (riftseal-provision status)');
  const { table, from } = sourceTable(ctx);
  const names = openOwn(ctx, RUNTIME_FILES.policy, 'policy', ownerPublic(ctx)).get('nts_sources');
  const issue = sourcesIssue(names, table);
  const verdict = names.length ? [issue ? `the runtime refuses these sources: ${issue.code}: ${issue.text}` : 'the runtime accepts these sources (two or more, independent by operator and ASN)'] : [`warning: ${NTS_EMPTY}`];
  ctx.out(`${[`nts_sources of the signed policy: ${names.length || 'none'}`, ...names.map((n) => sourceLine(n, table)), `source table: ${from}`, ...table.map((s) => sourceLine(s.name, table)), ...verdict].join('\n')}\n`);
  return { names, from, issue };
}

/** The names of `set` against the source table: refused with the runtime's own code. */
function checkNames(ctx, names) {
  const { table, from } = sourceTable(ctx);
  const issue = sourcesIssue(names, table);
  if (issue) throw new ProvisionError(issue.code, `${issue.text}; the source table is ${from} and has ${table.map((s) => s.name).join(', ')}; nothing was written`);
  if (new Set(names).size !== names.length) throw new ProvisionError(null, `nts-sources set: a name is given twice (${names.join(', ')}); nothing was written`);
  return { table, from };
}

/** `nts-sources set`. @returns the journal's new sign record */
export async function ntsSourcesSet(ctx, names) {
  const { journal } = ctx;
  if (!journal.done('sign')) throw new ProvisionError(E_STEP_ORDER, 'nts-sources set needs sign done first: there is no signed policy (riftseal-provision status)');
  if (journal.signInProgress()) throw new ProvisionError(E_STEP_ORDER, 'a sign is open in the provisioning journal: riftseal-provision sign rolls it back first; nothing was written');
  if (journal.ownerKeyRotationInProgress()) throw new ProvisionError(E_STEP_ORDER, 'an owner key rotate is open in the provisioning journal: riftseal-provision owner-key rotate completes it or rolls it back first; nothing was written');
  const sources = checkNames(ctx, names);
  // before the store step there is no store directory and no serve; holding the file there would create it, and that step refuses it
  const storeDir = join(ctx.runtimeDir, 'store');
  if (!existsSync(storeDir)) return signSources(ctx, names, sources);
  const lock = holdPidFile(storeDir, {
    name: SERVE_PID_FILE,
    held: (p, f) => new ProvisionError(E_LEASE_HELD, `a serve or another owner step runs on ${storeDir} (process ${p}, ${f}): serve reads the policy only at its start; stop it, then run nts-sources set again (nothing was written)`),
  });
  try { return await signSources(ctx, names, sources); } finally { releasePidFile(lock.file); }
}

/** The three payloads after the change, from the current ones. */
function nextObjects({ policy, mandate, headDigest, names, now }) {
  const nextPolicy = new Map([...policy, [6, now], ['nts_sources', [...names]]]);
  const nextMandate = new Map([...mandate, [6, now], [5, now], [4, now + MANDATE_VALIDITY], ['mandate_version', mandate.get('mandate_version') + 1], ['policy_digest', policyDigestOf(nextPolicy)]]);
  const history = new Map([...historyPayload(nextMandate, mandateDigestOf(nextMandate)), ['previous_mandate_digest', headDigest]]);
  return { policy: nextPolicy, mandate: nextMandate, history };
}

async function signSources(ctx, names, { table, from }) {
  const ownerKey = ownerPublic(ctx);
  const policy = openOwn(ctx, RUNTIME_FILES.policy, 'policy', ownerKey);
  const mandate = openOwn(ctx, RUNTIME_FILES.mandate, 'mandate', ownerKey);
  const headDigest = openOwn(ctx, RUNTIME_FILES.mandateHistory, 'mandate-history', ownerKey).get('mandate_digest');
  if (hex(headDigest) !== hex(mandateDigestOf(mandate))) throw new ProvisionError(E_MANDATE, 'the current mandate history element is not the current mandate\'s: a new element would not continue the chain; nothing was written');
  const owner = ownerSigner(ctx);
  if (spki(owner.publicKey) !== spki(ownerKey)) throw new ProvisionError(E_OWNER_KEY, `the owner signing key at ${ctx.journal.currentOwnerKey().path} is not the key of ${RUNTIME_FILES.ownerKey}; nothing was written`);
  const now = ctx.now();
  const next = nextObjects({ policy, mandate, headDigest, names, now });
  ctx.out(`${['The owner signs these three objects (MIP 2.1). A line that differs from the current object starts with a star; read them in full:', '',
    `the sources, from the source table ${from}:`, ...names.map((n) => sourceLine(n, table)), '', 'POLICY', ...describeDiff(policy, next.policy), '', 'MANDATE', ...describeDiff(mandate, next.mandate), '',
    'MANDATE HISTORY (the next element, chained to the current one)', ...describeDiff(null, next.history), ''].join('\n')}\n`);
  const yes = (await ctx.ask('Type "yes" to sign the policy, the mandate and the mandate history with the owner signing key: ')).trim();
  if (yes !== 'yes') throw new ProvisionError(E_NOT_CONFIRMED, 'not signed: the answer was not "yes"; nothing was written');
  return writeSources(ctx, { owner, next, names });
}

function writeSources(ctx, { owner, next, names }) {
  const { journal, runtimeDir } = ctx;
  const policyBytes = signObject(owner, 'policy', next.policy);
  const mandateBytes = signObject(owner, 'mandate', next.mandate);
  // the objects as the runtime opens them, before anything is written (as the sign step does)
  checkPayload('policy', decode(coseVerify(policyBytes, owner.publicKey, { expectedTyp: TYP.policy }).payload));
  openMandate(mandateBytes, { ownerKey: owner.publicKey, policy: next.policy, profile: 'solo' });
  const version = next.mandate.get('mandate_version');
  const result = { ...journal.result('sign'), policy_digest: hex(policyDigestOf(next.policy)), mandate_digest: hex(mandateDigestOf(next.mandate)), mandate_version: version };
  const head = new Uint8Array(readFileSync(join(runtimeDir, RUNTIME_FILES.mandateHistory)));
  writeSignStaged(ctx, [
    [historyArchiveFile(readHistoryArchive(runtimeDir).length), head],
    [RUNTIME_FILES.policy, policyBytes], [RUNTIME_FILES.mandate, mandateBytes], [RUNTIME_FILES.mandateHistory, signObject(owner, 'mandate-history', next.history)],
  ], { mandateVersion: version, put, done: () => result });
  ctx.out(`signed: policy ${result.policy_digest} (nts_sources: ${names.join(', ')}), mandate ${result.mandate_digest} (mandate_version ${version}, valid until ${new Date(next.mandate.get(4) * 1000).toISOString().replace('.000Z', 'Z')})\n`
    + 'next: riftseal-provision owner-key removed once the key is off this machine; riftseal-provision pin-extend and publish the new pin (a receipt under the new mandate is E_MANDATE_NOT_CURRENT under the old one); start serve and the approver service again (both read the policy at their start)\n');
  return result;
}
