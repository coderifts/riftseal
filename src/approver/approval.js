// The approver side of a Permit (MIP-OBJ-17, MIP-DEF-20, MIP-SOLO-9): the library behind bin/riftseal-approve.js. It is not a
// browser UI and not a server. It builds on the approval protocol layer of src/ui/approval.js (the approval request, the content,
// the challenge and the CLI text), and adds what a real approver needs beyond that layer and its test authenticator: the
// translator registry pinned from the owner-signed policy and mandate, and the record built from a real WebAuthn assertion with
// the MIP-SOLO-9 checks. Three steps:
//   1. render: the binding of the sealed package rendered from its canonical material by the translator the owner pinned (the
//      registry from the owner-signed policy and mandate, MIP-XLT-9; a translator outside the built-ins only through
//      TranslatorRegistry.load from its measured module, MIP-XLT-15). The material is checked against the binding's action_digest
//      (MIP-XLT-10), so the shown text is of the sealed package, not of what the agent says. The display_digest is the 2.2
//      `display-digest` of that render; the text is its deterministic rendering (src/xlt/text.js).
//   2. challenge: the content [decision, package_digest, display_digest] and the WebAuthn challenge
//      SHA-256(nonce ‖ the deterministic CBOR of the content), on the issuer's single-use nonce (POST /v1/approval, U-179).
//   3. record: the authenticator's assertion checked before it leaves the approver (type, challenge, origin, RP ID hash, UV, and in the
//      solo profile BE = 0) and packed into the MIP-DEF-20 record the issuer expects. The issuer checks it again in full.
import { createHash } from 'node:crypto';
import { encode, decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { digest } from '../digest.js';
import { TYP } from '../issuer/constants.js';
import { BUILTINS, TranslatorRegistry } from '../xlt/registry.js';
import { renderBinding } from '../xlt/render.js';
import { approvalRequest, challengeOf, displayText } from '../ui/approval.js';

export const DECISIONS = Object.freeze(['approve', 'veto']);
const MIN_NONCE = 16;
const UV = 0x04;
const BE = 0x08;

export class ApproverError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'ApproverError'; this.code = code; }
}

const sha256 = (...parts) => new Uint8Array(createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest());
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

/** The owner-signed policy and mandate payloads, verified under the owner key (the pin of the translator hashes, MIP-XLT-9). */
export function ownerObjects({ policyBytes, mandateBytes, ownerKey }) {
  const open = (bytes, typ, what) => {
    try { return decode(coseVerify(bytes, ownerKey, { expectedTyp: typ }).payload); } catch (e) { throw new ApproverError('E_APPROVER_INPUT', `the ${what} is not signed by the owner key: ${e.message}`); }
  };
  return { policy: open(policyBytes, TYP.policy, 'policy'), mandate: open(mandateBytes, TYP.mandate, 'mandate') };
}

/**
 * Steps 1 and 2. @param o { pkg (the sealed EffectPackage Map), bindingIndex, material { kind, body }, policy, mandate (payloads),
 *   translators (TranslatorRegistry.load results, for translators outside the built-ins), nonce (the issuer nonce), decision,
 *   schemaPins, schemas } @returns { request (the src/ui/approval.js request: content, challenge, render), text, displayDigest }
 */
export function approverRequest({ pkg, bindingIndex, material, policy, mandate, translators = [], nonce, decision = 'approve', schemaPins = [], schemas = {} }) {
  if (!DECISIONS.includes(decision)) throw new ApproverError('E_APPROVER_INPUT', 'the decision is approve or veto (MIP-OBJ-17)');
  if (!(nonce instanceof Uint8Array) || nonce.length < MIN_NONCE) throw new ApproverError('E_APPROVAL_NONCE', 'the issuer nonce is at least 16 bytes (MIP-DEF-20)');
  const registry = new TranslatorRegistry({ signed: [policy, mandate], builtins: [...BUILTINS, ...translators], schemaPins });
  const rendered = renderBinding({ pkg, bindingIndex, material, registry, schemas });
  if (!rendered.approvable) throw new ApproverError('E_NOT_APPROVABLE', `the ${rendered.level} rendering cannot be approved (MIP-XLT-2)`);
  const request = approvalRequest({ packageDigest: digest('package-hash', encode(pkg)), bindingIndex, rendered, nonce, decision });
  return { request, text: Buffer.from(displayText(request)).toString('utf8'), displayDigest: rendered.displayDigest, translator: rendered.translator, level: rendered.level };
}

/**
 * Step 3. @param o { nonce, content, iat, assertion { authenticatorData, clientDataJSON, signature, credentialId } (bytes),
 *   origin (the approver app origin), rpId, profile ('team' | 'solo') } @returns the MIP-DEF-20 record (Map)
 */
export function approvalRecord({ nonce, content, iat, assertion, origin, rpId, profile }) {
  if (!(nonce instanceof Uint8Array) || nonce.length < MIN_NONCE) throw new ApproverError('E_APPROVAL_NONCE', 'the issuer nonce is at least 16 bytes (MIP-DEF-20)');
  if (!Array.isArray(content) || content.length !== 3 || !DECISIONS.includes(content[0]) || ![content[1], content[2]].every((x) => x instanceof Uint8Array && x.length === 32)) {
    throw new ApproverError('E_APPROVER_INPUT', 'the content is [decision, package_digest, display_digest] (MIP-OBJ-17)');
  }
  const challenge = challengeOf(nonce, content);
  for (const k of ['authenticatorData', 'clientDataJSON', 'signature', 'credentialId']) if (!(assertion?.[k] instanceof Uint8Array)) throw new ApproverError('E_APPROVER_INPUT', `assertion.${k} is bytes`);
  let cd = null;
  try { cd = JSON.parse(Buffer.from(assertion.clientDataJSON).toString('utf8')); } catch { cd = null; }
  if (!cd || cd.type !== 'webauthn.get') throw new ApproverError('E_ASSERTION_MISMATCH', 'the clientDataJSON is not webauthn.get');
  if (cd.challenge !== challenge) throw new ApproverError('E_ASSERTION_MISMATCH', 'the assertion signs another challenge than this approval (MIP-DEF-20)');
  if (cd.origin !== origin) throw new ApproverError('E_ASSERTION_MISMATCH', `the clientDataJSON.origin (${String(cd.origin)}) is not the approver app origin (MIP-SOLO-9)`);
  const ad = assertion.authenticatorData;
  if (ad.length < 37 || !same(ad.subarray(0, 32), sha256(new TextEncoder().encode(rpId)))) throw new ApproverError('E_ASSERTION_MISMATCH', 'the authenticator data is not for the approver RP ID (MIP-SOLO-9)');
  if ((ad[32] & UV) === 0) throw new ApproverError('E_ASSERTION_MISMATCH', 'the UV bit is not set (MIP-OBJ-18)');
  if (profile === 'solo' && (ad[32] & BE) !== 0) throw new ApproverError('E_ASSERTION_MISMATCH', 'in the solo profile a backup-eligible (BE = 1) credential does not approve (MIP-SOLO-9)');
  if (!Number.isSafeInteger(iat) || iat < 0) throw new ApproverError('E_APPROVER_INPUT', 'iat is a non-negative integer');
  return new Map([
    ['assertion', new Map([['authenticatorData', ad], ['clientDataJSON', assertion.clientDataJSON], ['signature', assertion.signature], ['credential_id', assertion.credentialId]])],
    ['nonce', nonce], ['content', content], ['iat', iat],
  ]);
}
