// The commands of bin/riftseal-approve.js as a function (the tests run the same code). Offline: no network call; the nonce comes
// from the issuer's POST /v1/approval (U-179), fetched by whoever relays the approval, and the assertion from the approver's
// authenticator (WebAuthn navigator.credentials.get with the printed challenge, rpId and allowCredentials).
//   challenge --package <pkg.cbor> --binding <n> --material <material.json> --policy <policy.cose> --mandate <mandate.cose>
//             --owner-key <owner-public.pem> --nonce <hex> [--decision approve|veto] [--translator <module>]...
//       renders the binding through the owner-pinned translator, prints { text, display_digest, package_digest, content, challenge }
//       as JSON; the approver reads `text` before the authenticator signs
//   record    --nonce <hex> --content <hex> --assertion <assertion.json> --origin <https://…> --rp-id <id> --profile team|solo --iat <s>
//       checks the assertion against the approval and prints { record } (hex of the deterministic CBOR of the MIP-DEF-20 record)
// assertion.json: { authenticatorData, clientDataJSON, signature, credentialId } in base64url, as the WebAuthn API returns them.
// Exit: 0 done, 1 an approver check failed (ApproverError), 2 usage or unreadable input.
import { createPublicKey } from 'node:crypto';
import { resolve } from 'node:path';
import { encode, decode } from '../cbor.js';
import { TranslatorRegistry } from '../xlt/registry.js';
import { ApproverError, ownerObjects, approverRequest, approvalRecord, DECISIONS } from './approval.js';

export const USAGE = 'usage: riftseal-approve.js challenge --package <file> --binding <n> --material <file> --policy <file> --mandate <file> --owner-key <file> --nonce <hex> [--decision approve|veto] [--translator <module>]...\n'
  + '       riftseal-approve.js record --nonce <hex> --content <hex> --assertion <file> --origin <origin> --rp-id <id> --profile team|solo --iat <seconds>\n';

class UsageError extends Error {}

function options(args, single, multi = []) {
  const o = Object.fromEntries(multi.map((k) => [k, []]));
  for (let i = 0; i < args.length; i += 2) {
    const k = args[i]?.replace(/^--/, '');
    if (!args[i]?.startsWith('--') || args[i + 1] === undefined) throw new UsageError(`expected --option value at ${args[i] ?? 'the end'}`);
    if (multi.includes(k)) o[k].push(args[i + 1]);
    else if (single.includes(k) && !(k in o)) o[k] = args[i + 1];
    else throw new UsageError(`unknown or repeated option --${k}`);
  }
  return o;
}

const hexBytes = (h, what) => {
  if (!/^([0-9a-f]{2})+$/.test(h ?? '')) throw new UsageError(`${what} is lowercase hex`);
  return new Uint8Array(Buffer.from(h, 'hex'));
};
const b64u = (s, what) => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) throw new UsageError(`assertion.${what} is base64url`);
  return new Uint8Array(Buffer.from(s, 'base64url'));
};
const hex = (b) => Buffer.from(b).toString('hex');

async function challengeCmd(args, { readFile, baseDir }) {
  const o = options(args, ['package', 'binding', 'material', 'policy', 'mandate', 'owner-key', 'nonce', 'decision'], ['translator']);
  for (const k of ['package', 'binding', 'material', 'policy', 'mandate', 'owner-key', 'nonce']) if (!(k in o)) throw new UsageError(`--${k} is required`);
  const decision = o.decision ?? 'approve';
  if (!DECISIONS.includes(decision)) throw new UsageError('--decision is approve or veto');
  if (!/^[0-9]+$/.test(o.binding)) throw new UsageError('--binding is a binding index');
  let pkg; let material; let ownerKey;
  try { pkg = decode(new Uint8Array(readFile(o.package))); } catch { throw new UsageError('--package is not a CBOR package'); }
  try { material = JSON.parse(readFile(o.material).toString('utf8')); } catch { throw new UsageError('--material is not JSON { kind, body }'); }
  try { ownerKey = createPublicKey(readFile(o['owner-key'])); } catch { throw new UsageError('--owner-key is not a public key'); }
  const { policy, mandate } = ownerObjects({ policyBytes: new Uint8Array(readFile(o.policy)), mandateBytes: new Uint8Array(readFile(o.mandate)), ownerKey });
  const translators = [];
  for (const m of o.translator) translators.push(await TranslatorRegistry.load(resolve(baseDir, m)));
  const a = approverRequest({ pkg, bindingIndex: Number(o.binding), material, policy, mandate, translators, nonce: hexBytes(o.nonce, '--nonce'), decision });
  return {
    text: a.text, level: a.level, translator: `${a.translator.kind}/${a.translator.version}`, display_digest: hex(a.displayDigest),
    package_digest: hex(a.request.get('package_digest')), decision, content: hex(encode(a.request.get('content'))), challenge: a.request.get('challenge'),
  };
}

function recordCmd(args, { readFile }) {
  const o = options(args, ['nonce', 'content', 'assertion', 'origin', 'rp-id', 'profile', 'iat']);
  for (const k of ['nonce', 'content', 'assertion', 'origin', 'rp-id', 'profile', 'iat']) if (!(k in o)) throw new UsageError(`--${k} is required`);
  if (!['team', 'solo'].includes(o.profile)) throw new UsageError('--profile is team or solo');
  if (!/^[0-9]+$/.test(o.iat)) throw new UsageError('--iat is seconds');
  let content; let a;
  try { content = decode(hexBytes(o.content, '--content')); } catch (e) { if (e instanceof UsageError) throw e; throw new UsageError('--content is the CBOR content array'); }
  if (!Array.isArray(content) || content.length !== 3) throw new UsageError('--content is [decision, package_digest, display_digest]');
  try { a = JSON.parse(readFile(o.assertion).toString('utf8')); } catch { throw new UsageError('--assertion is JSON'); }
  const assertion = { authenticatorData: b64u(a.authenticatorData, 'authenticatorData'), clientDataJSON: b64u(a.clientDataJSON, 'clientDataJSON'), signature: b64u(a.signature, 'signature'), credentialId: b64u(a.credentialId, 'credentialId') };
  const rec = approvalRecord({ nonce: hexBytes(o.nonce, '--nonce'), content, iat: Number(o.iat), assertion, origin: o.origin, rpId: o['rp-id'], profile: o.profile });
  return { record: hex(encode(rec)) };
}

/** @param o { readFile (path → Buffer), baseDir, out (text), err (text) } @returns the exit code */
export async function runApproveCli(args, { readFile, baseDir, out, err }) {
  const [cmd, ...rest] = args;
  try {
    if (cmd === 'challenge') { out(`${JSON.stringify(await challengeCmd(rest, { readFile, baseDir }))}\n`); return 0; }
    if (cmd === 'record') { out(`${JSON.stringify(recordCmd(rest, { readFile }))}\n`); return 0; }
    err(USAGE);
    return 2;
  } catch (e) {
    if (e instanceof UsageError) { err(`${e.message}\n${USAGE}`); return 2; }
    if (e instanceof ApproverError) { err(`${e.message}\n`); return 1; }
    if (e?.code === 'ENOENT' || e?.code === 'EACCES') { err(`cannot read ${e.path}\n`); return 2; }
    if (e?.name === 'XltError') { err(`${e.message}\n`); return 1; }
    throw e;
  }
}
