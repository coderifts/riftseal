// The commands of bin/riftseal-provision.js as a function (the tests run the same code). The operator's local steps of the hosted solo
// profile, journaled in the runtime directory; every step is a subcommand, `run` runs keys, apps, sign, store, approver and env in order and
// adopts the done ones. Values come from an option, the environment, an earlier answer in the journal, or a question.
//   keys    [--owner-key <absolute path>]          owner + recovery key, runtime keys, deployment CA, issuer endpoint certificate
//   apps create                                   installer-1: the five GitHub Apps from the manifest flow (a one-shot page on
//                                                 127.0.0.1; the operator confirms each on GitHub and installs it), their keys in
//                                                 .coderifts/keys (0600), the installations measured, the webhook of the check and the
//                                                 inventory App written (PATCH /app/hook/config); Apps whose IDs are given are adopted
//   rulesets                                      installer-1: the work repo's and the Permit repo's ruleset written with the inventory
//                                                 App (a diff first; a ruleset riftseal did not write changes only after "yes"; a
//                                                 refused write prints the JSON for the operator), then measured
//   tunnel                                        installer-1: the Cloudflare Tunnel's config.yml (http2) in the runtime directory, the
//                                                 service install command printed (sudo, the operator's), the public URL probed;
//                                                 provision-fix-1: the config names the credentials file (~/.cloudflared/<UUID>.json, a
//                                                 name resolved with cloudflared tunnel list), on macOS the daemon plist's arguments
//   apps                                          adopt the four existing GitHub Apps and the executor PR App when its IDs are given
//                                                 (P4a environment names or questions); changed inputs measure them again
//   writers                                       measure the other Apps' installations with the owner's token (GH_TOKEN or gh auth
//                                                 token) and sign the writer baseline (U-188); run again after narrowing one; a
//                                                 `selected` installation's repositories need a GitHub App user access token or a
//                                                 personal access token (classic) of the owner in GH_TOKEN (not the gh OAuth token)
//   agent invite --spiffe <id> --out <file>       audit-3 (H10): an invitation for one SPIFFE ID (its key stays here, 0600; the file
//                                                 goes to the agent machine; one hour, three pairing attempts)
//   agent approve --request <file> --out <dir> [--code <6 digits>]   check the pairing code against the request's invitation (online
//                                                 here, three attempts, then refused for good), issue the agent client certificate
//                                                 and write the agent's configuration (agent.json: the issuer address, the work repo)
//   agent config --out <dir>                      agent-auth-3: agent.json for an agent approved earlier (its certificate in <dir>)
//   owner-key removed                             hygiene-1 (MIP-DIV-21): measures that the owner signing key file is no longer on this
//                                                 machine and records it in the journal (path, fingerprint, time); the preflight's
//                                                 owner-key line fails until then
//   owner-key rotate --reason planned|compromise --out <dir>   schema-4 (MIP 1.2at U-200): a new owner signing key in <dir>, the key
//                                                 change object (planned: signed with the current owner key; compromise: with the
//                                                 recovery key, its seed asked for or RIFTSEAL_RECOVERY_SEED), and the owner objects
//                                                 signed again with the new key (the policy payload unchanged, the mandate's next version)
//   book sign --runtime <dir>                     audit-6 follow-up 1 (MIP 1.2at U-216): signs an issued-Permit book of the earlier,
//                                                 unsigned form with the issuer key (src/provision/sign-book.js); not while a serve runs
//   credentials --software-authenticator [--state <path>]   two approvers and the owner credential from the software authenticator
//                                                 (key_class B, "software authenticator, not a passkey"); sign takes them without --credentials
//   sign    [--credentials <file>] [--m <n>]      policy, mandate, mandate history: shown in full, signed after an explicit "yes";
//                                                 signed again when the --credentials file differs from the one signed (approver-3)
//   sign    [--gates | --hosted] [--dir <gate directory>]...   gate-provision-1: in a base without GitHub (no apps, no writers, an
//                                                 approved agent) the mandate of the hook gate and the tool gate, without a GitHub
//                                                 call; --dir copies the owner's objects into the gate's directory and completes its
//                                                 pin.json (src/provision/gate-sign.js)
//   store-attest --dir <gate directory>           gate-provision-1: the owner's re-attestation of a gate's store, over the ids of its
//                                                 store-ids.json (MIP-PROTO-43; src/provision/store-attest.js)
//   nts-sources show                              provision-nts-1: the time sources the signed policy names, each with its operator and ASN
//                                                 in the source table serve would use, and where that table comes from
//   nts-sources set <name> <name> ...             the owner signs the policy with these nts_sources (nothing else in it changes but iat)
//                                                 and with it the next mandate_version and its history element; the changed lines are
//                                                 starred, signed after an explicit "yes"; not while a serve runs
//   anchor-sources show                           semakor-a-4: the policy's anchor sources and the TSA URL of the environment file
//   anchor-sources set-tsa <url> <key file>       the owner signs the policy with this RFC 3161 TSA (its key; any tsa element before is
//                                                 replaced), the next mandate_version and its history element (starred, "yes"); the URL
//                                                 goes into riftseal.env (RIFTSEAL_RUNTIME_TSA_URL); not while a serve runs
//   pin-extend <current pin.json> <new pin.json> [--receipt-chain-head]
//                                                 the published pin with the mandate history elements signed since (nothing else in it
//                                                 changes); an existing target is not overwritten; semakor-a-4: with --receipt-chain-head
//                                                 also the receipt_chain_head of the last signed receipt-chain checkpoint (MIP-VER-32)
//   store                                          provision the store and sign its re-attestation (MIP-PROTO-43)
//   approver                                       the approver service's hosts, page certificate, trust and client certificate,
//                                                 each measured first; the root or keychain commands are printed for the operator
//   env                                            the environment file of the runner and the runtime, written atomically
//   status                                         the journal and the manual steps left
//   run                                            keys, apps, writers, sign, store, approver, env
// Operator inputs (approver-3b): the operator gives RIFTSEAL_<NAME> (OPERATOR_NAMES); the runtime environment file carries
// RIFTSEAL_RUNTIME_<NAME> for the approval origin, the RP ID, the workload ID and the approver agent port; the runtime name in the
// operator's environment is an E_OPERATOR_INPUT naming the operator's name; provision-fix-1: run refuses every RIFTSEAL_RUNTIME_ name
// before its keys step.
// Common: --base <dir> (default: the working directory), --runtime-dir <dir> (relative to the base, default `runtime`).
// Exit: 0 done, 1 a provisioning check failed (ProvisionError), 2 usage.
import { resolve } from 'node:path';
import { Journal, ProvisionError } from './journal.js';
import { agentApprove, agentConfig, agentInvite, ownerKeyRemoved, ownerSigner, workdirsOf, approverStep, appsStep, credentialsStep, envStep, keysStep, OPERATOR_INPUTS, OPERATOR_NAMES, refuseRuntimeNames, signStep, status, storeStep, writersStep } from './steps.js';
import { ownerKeyRotate, KEY_CHANGE_REASONS } from './rotate.js';
import { appsCreate } from './apps-create.js';
import { rulesetsStep } from './rulesets.js';
import { tunnelStep } from './tunnel.js';
import { bookSign } from './sign-book.js';
import { ntsSourcesSet, ntsSourcesShow } from './nts-sources.js';
import { pinExtend } from './pin-extend.js';
import { anchorSourcesSetTsa, anchorSourcesShow } from './anchor-sources.js';
import { deliverToGate, gateSignStep, signsForGates } from './gate-sign.js';
import { storeAttest } from './store-attest.js';

export const USAGE = `usage: riftseal-provision.js [--base <dir>] [--runtime-dir <dir>] keys [--owner-key <path>] | apps create | apps | rulesets | tunnel | writers | agent invite --spiffe <spiffe://…> --out <file> | agent approve --request <file> --out <dir> [--code <digits>] | agent config --out <dir> | owner-key removed | owner-key rotate --reason planned|compromise --out <dir> | credentials --software-authenticator [--state <path>] | sign [--gates | --hosted] [--credentials <file>] [--m <n>] [--dir <gate directory>]... | store-attest --dir <gate directory> | nts-sources show | nts-sources set <name> <name> ... | anchor-sources show | anchor-sources set-tsa <url> <public key file> | pin-extend <current pin.json> <new pin.json> [--receipt-chain-head] | store | approver | env | status | run | book sign --runtime <dir>\nowner-key rotate --reason compromise asks for the recovery key without showing it; RIFTSEAL_RECOVERY_SEED instead lands in the shell history unless the command line starts with a space under HISTCONTROL=ignorespace or the variable is read from a file\n`
  + `operator inputs (an environment variable, else the question): ${OPERATOR_NAMES.join(', ')}; the runtime environment file carries the last ${Object.keys(OPERATOR_INPUTS).length} as ${Object.values(OPERATOR_INPUTS).join(', ')} (that name in the operator's environment is refused)\n`;

class UsageError extends Error {}

const SINGLE = { '--base': 'base', '--runtime-dir': 'runtimeDir', '--owner-key': 'owner_key_path', '--request': 'request', '--out': 'out', '--code': 'code', '--credentials': 'credentials', '--m': 'm', '--state': 'authenticator_state_path', '--reason': 'reason', '--spiffe': 'spiffe', '--runtime': 'bookRuntime' };
const FLAGS = { '--software-authenticator': 'softwareAuthenticator', '--receipt-chain-head': 'receiptChainHead', '--gates': 'gates', '--hosted': 'hosted' };

function parse(args) {
  const o = {}; const words = [];
  for (let i = 0; i < args.length; i += 1) {
    const k = SINGLE[args[i]];
    if (FLAGS[args[i]]) { o[FLAGS[args[i]]] = true; continue; }
    // gate-provision-1: sign takes one --dir for each gate
    if (args[i] === '--dir') {
      if (args[i + 1] === undefined) throw new UsageError('--dir needs one value');
      o.dirs = [...(o.dirs ?? []), args[i + 1]]; i += 1;
      continue;
    }
    if (k) {
      if (args[i + 1] === undefined || k in o) throw new UsageError(`${args[i]} needs one value`);
      o[k] = args[i + 1]; i += 1;
    } else if (args[i].startsWith('--')) throw new UsageError(`unknown option ${args[i]}`);
    else words.push(args[i]);
  }
  return { o, words };
}

/**
 * @param o { baseDir (default of --base), env, now () => seconds, uid, out, err, ask (question) => Promise<answer>, interactive (a
 *   terminal: the approver step waits for the operator's Enter; default true), transport (tests only: the GitHub mock), faults (tests
 *   only) } @returns the exit code
 */
export async function runProvisionCli(args, { baseDir, env, now, uid, out, err, ask, askSecret = undefined, transport = null, faults = null, hosts = undefined, platform = undefined, exec = undefined, interactive = true, ghTimeoutMs = undefined }) {
  let parsed;
  try { parsed = parse(args); } catch (e) { err(`${e.message}\n${USAGE}`); return 2; }
  const { o, words } = parsed;
  const base = resolve(baseDir, o.base ?? '.');
  const runtimeRel = o.runtimeDir ?? 'runtime';
  if (o.m !== undefined && !/^[1-9][0-9]*$/.test(o.m)) { err(`--m is a positive integer\n${USAGE}`); return 2; }
  // provision-nts-1: the two commands that take values as words: the names of nts-sources set, the two files of pin-extend
  const takes = [['nts-sources', 'set'], ['pin-extend'], ['anchor-sources', 'set-tsa']].find((c) => c.every((w, i) => words[i] === w)) ?? words;
  const cmd = takes.join(' '); const operands = words.slice(takes.length);
  const known = ['keys', 'apps create', 'apps', 'rulesets', 'tunnel', 'writers', 'agent invite', 'agent approve', 'agent config', 'credentials', 'sign', 'nts-sources show', 'nts-sources set', 'anchor-sources show', 'anchor-sources set-tsa', 'pin-extend', 'store', 'store-attest', 'approver', 'env', 'owner-key removed', 'owner-key rotate', 'status', 'run', 'book sign'];
  if (!known.includes(cmd)) { err(USAGE); return 2; }
  if (cmd === 'nts-sources set' && !operands.length) { err(`nts-sources set needs the names of the sources\n${USAGE}`); return 2; }
  if (cmd === 'anchor-sources set-tsa' && operands.length !== 2) { err(`anchor-sources set-tsa needs the TSA URL and its public key file\n${USAGE}`); return 2; }
  if (cmd === 'pin-extend' && operands.length !== 2) { err(`pin-extend needs the current pin.json and the new pin.json\n${USAGE}`); return 2; }
  if (cmd === 'agent invite' && (!o.spiffe || !o.out)) { err(`agent invite needs --spiffe and --out\n${USAGE}`); return 2; }
  if (cmd === 'agent approve' && (!o.request || !o.out)) { err(`agent approve needs --request and --out\n${USAGE}`); return 2; }
  if (cmd === 'agent config' && !o.out) { err(`agent config needs --out\n${USAGE}`); return 2; }
  if (cmd === 'owner-key rotate' && (!KEY_CHANGE_REASONS.includes(o.reason) || !o.out)) { err(`owner-key rotate needs --reason ${KEY_CHANGE_REASONS.join('|')} and --out\n${USAGE}`); return 2; }
  // audit-6 follow-up 1: book sign names its runtime directory (the serve's RIFTSEAL_RUNTIME_DIR), relative to --base
  if (cmd === 'book sign' && !o.bookRuntime) { err(`book sign needs --runtime <dir>\n${USAGE}`); return 2; }
  if (cmd !== 'book sign' && o.bookRuntime !== undefined) { err(`--runtime is an option of book sign\n${USAGE}`); return 2; }
  if (cmd !== 'pin-extend' && o.receiptChainHead) { err(`--receipt-chain-head is an option of pin-extend\n${USAGE}`); return 2; }
  if (cmd === 'store-attest' && o.dirs?.length !== 1) { err(`store-attest needs one --dir\n${USAGE}`); return 2; }
  if (!['sign', 'store-attest'].includes(cmd) && o.dirs) { err(`--dir is an option of sign and store-attest\n${USAGE}`); return 2; }
  if (cmd !== 'sign' && (o.gates || o.hosted)) { err(`--gates and --hosted are options of sign\n${USAGE}`); return 2; }
  if (o.gates && o.hosted) { err(`--gates and --hosted exclude each other\n${USAGE}`); return 2; }
  if (cmd === 'credentials' && !o.softwareAuthenticator) { err(`credentials needs --software-authenticator (the passkey enrollment is the approver side's)\n${USAGE}`); return 2; }
  try {
    const ctx = { baseDir: base, runtimeDir: resolve(base, runtimeRel), runtimeRel, journal: new Journal(resolve(base, runtimeRel)), env, now, uid, out, ask, askSecret: askSecret ?? ask, transport, faults, hosts, platform, exec, interactive, ghTimeoutMs, options: Object.fromEntries(['owner_key_path', 'authenticator_state_path'].filter((k) => o[k]).map((k) => [k, o[k]])) };
    const sign = () => signStep(ctx, { credentialsPath: o.credentials, m: o.m ? Number(o.m) : undefined });
    if (cmd === 'keys') await keysStep(ctx);
    else if (cmd === 'apps create') await appsCreate(ctx);
    else if (cmd === 'apps') await appsStep(ctx);
    else if (cmd === 'rulesets') await rulesetsStep(ctx);
    else if (cmd === 'tunnel') await tunnelStep(ctx);
    else if (cmd === 'agent invite') agentInvite(ctx, { spiffeId: o.spiffe, outPath: o.out });
    else if (cmd === 'agent approve') await agentApprove(ctx, { requestPath: o.request, code: o.code, outDir: o.out });
    else if (cmd === 'agent config') agentConfig(ctx, { outDir: o.out });
    else if (cmd === 'owner-key removed') ownerKeyRemoved(ctx);
    else if (cmd === 'owner-key rotate') await ownerKeyRotate(ctx, { reason: o.reason, outDir: o.out, currentSigner: () => ownerSigner(ctx), workdirs: workdirsOf(ctx) });
    else if (cmd === 'credentials') await credentialsStep(ctx);
    else if (cmd === 'writers') await writersStep(ctx);
    else if (cmd === 'sign') {
      if (signsForGates(ctx, o.gates ? 'gates' : o.hosted ? 'hosted' : undefined)) await gateSignStep(ctx, { credentialsPath: o.credentials, m: o.m ? Number(o.m) : undefined });
      else await sign();
      for (const d of o.dirs ?? []) deliverToGate(ctx, d);
    } else if (cmd === 'store-attest') await storeAttest(ctx, { dir: o.dirs[0] });
    else if (cmd === 'nts-sources show') ntsSourcesShow(ctx);
    else if (cmd === 'nts-sources set') await ntsSourcesSet(ctx, operands);
    else if (cmd === 'anchor-sources show') anchorSourcesShow(ctx);
    else if (cmd === 'anchor-sources set-tsa') await anchorSourcesSetTsa(ctx, operands);
    else if (cmd === 'pin-extend') pinExtend(ctx, { from: operands[0], to: operands[1], receiptChainHead: Boolean(o.receiptChainHead) });
    else if (cmd === 'store') await storeStep(ctx);
    else if (cmd === 'approver') await approverStep(ctx);
    else if (cmd === 'env') await envStep(ctx);
    else if (cmd === 'status') status(ctx);
    else if (cmd === 'book sign') bookSign(ctx, { runtimeDir: resolve(base, o.bookRuntime) });
    else {
      // provision-fix-1: every RIFTSEAL_RUNTIME_ name stops run before the keys step (the other commands refuse the four of given)
      refuseRuntimeNames(env);
      await keysStep(ctx); await appsStep(ctx); await writersStep(ctx); await sign(); await storeStep(ctx); await approverStep(ctx); await envStep(ctx);
      status(ctx);
    }
    return 0;
  } catch (e) {
    if (e instanceof ProvisionError) { err(`${e.message}\n`); return 1; }
    if (e?.code === 'ENOENT' || e?.code === 'EACCES') { err(`cannot read or write ${e.path}\n`); return 1; }
    throw e;
  }
}
