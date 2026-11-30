// MIP-VER-28 / MIP-DEF-20 / MIP-OBJ-17/18/19: checks the Permit `approvals` elements against the mandate
// credential list (the only source of approver public keys), and whether M-of-N is satisfied.
import { createHash, verify as cryptoVerify } from 'node:crypto';
import { encode } from '../cbor.js';
import { keyFromCose, sameBytes } from './keys.js';
import { parseJsonBytes } from './json-bytes.js';

const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const RECORD_KEYS = ['assertion', 'content', 'iat', 'nonce'];
const ASSERTION_KEYS = ['authenticatorData', 'clientDataJSON', 'credential_id', 'signature'];
const UV = 0x04;

const sameKeys = (m, keys) => m instanceof Map && m.size === keys.length && keys.every((k) => m.has(k));

function checkRecord(rec, i, { mandate, permit, receipt }) {
  const issue = (code, message) => ({ object: 'permit', code, message: `approvals[${i}]: ${message}` });
  if (!sameKeys(rec, RECORD_KEYS) || !sameKeys(rec.get('assertion'), ASSERTION_KEYS)) return { issue: issue('E_APPROVAL_FORMAT', 'not a MIP-DEF-20 assertion record') };
  const a = rec.get('assertion');
  const nonce = rec.get('nonce');
  const content = rec.get('content');
  const [ad, cdj, sig, cid] = ['authenticatorData', 'clientDataJSON', 'signature', 'credential_id'].map((k) => a.get(k));
  if (![ad, cdj, sig, cid].every((x) => x instanceof Uint8Array) || !Number.isSafeInteger(rec.get('iat'))) return { issue: issue('E_APPROVAL_FORMAT', 'field type') };
  if (!(nonce instanceof Uint8Array) || nonce.length < 16) return { issue: issue('E_APPROVAL_NONCE', 'nonce missing or shorter than 16 bytes (MIP-DEF-20)') };
  if (!Array.isArray(content) || content.length !== 3 || typeof content[0] !== 'string' || !(content[1] instanceof Uint8Array) || !(content[2] instanceof Uint8Array)) {
    return { issue: issue('E_APPROVAL_FORMAT', 'content must be [decision, package_digest, display_digest] (MIP-OBJ-17)') };
  }
  const cred = mandate.get('credentials').find((c) => sameBytes(c.get('credential_id'), cid));
  if (!cred) return { issue: issue('E_APPROVAL_CREDENTIAL', 'the credential_id is not in the owner-signed mandate (MIP-VER-28, MIP-OBJ-19)') };
  if (cred.get('role') !== 'approver') return { issue: issue('E_APPROVAL_ROLE', 'credential without the approver role (MIP-VER-28)') };
  if (!['A', 'B'].includes(cred.get('key_class'))) return { issue: issue('E_APPROVAL_KEY_CLASS', 'the credential key_class is missing or not A/B (MIP-OBJ-19)') };
  if (ad.length < 37 || (ad[32] & UV) === 0) return { issue: issue('E_APPROVAL_UV', 'the UV bit is not set (MIP-OBJ-18)') };
  let cd;
  try { cd = parseJsonBytes(cdj); } catch { cd = null; } // audit-5 (M19): strict UTF-8, no NaN, as the Python verifier
  const challenge = sha256(nonce, encode(content)).toString('base64url');
  if (!cd || cd.type !== 'webauthn.get' || cd.challenge !== challenge) {
    return { issue: issue('E_APPROVAL_CHALLENGE', 'the clientDataJSON challenge is not SHA-256(nonce ‖ content CBOR) (MIP-DEF-20)') };
  }
  const key = keyFromCose(cred.get('public_key'));
  const ok = key && key.asymmetricKeyType === 'ec' && cryptoVerify('sha256', Buffer.concat([Buffer.from(ad), sha256(cdj)]), key, sig);
  if (!ok) return { issue: issue('E_APPROVAL_SIGNATURE', 'the WebAuthn signature is invalid under the mandate public key') };
  if (content[0] !== 'approve') return { issue: issue('E_APPROVAL_DECISION', `decision ≠ approve (${content[0]})`) };
  if (!sameBytes(content[1], permit.get('package_digest'))) return { issue: issue('E_APPROVAL_PACKAGE', 'the content package_digest differs from the Permit (MIP-VER-28)') };
  if (receipt && !sameBytes(content[2], receipt.get('display_digest'))) return { issue: issue('E_APPROVAL_DISPLAY', 'the content display_digest differs from the receipt core (MIP-VER-28)') };
  return { credential: Buffer.from(cid).toString('hex') };
}

/** The approvals issues (empty list: OK). Any invalid element makes the Permit unacceptable (MIP-VER-28). */
export function checkApprovals({ mandate, permit, receipt, decision }) {
  const approvals = permit.get('approvals');
  const issues = [];
  if (decision === 'auto') {
    if (approvals.length) issues.push({ object: 'permit', code: 'E_APPROVAL_UNEXPECTED', message: 'an auto decision carries no assertion (MIP-OBJ-23)' });
    return issues;
  }
  if (decision !== 'approve') return issues;
  const ok = new Set();
  approvals.forEach((rec, i) => {
    const r = checkRecord(rec, i, { mandate, permit, receipt });
    if (r.issue) issues.push(r.issue);
    else ok.add(r.credential);
  });
  const mofn = mandate.get('m_of_n');
  const m = mofn instanceof Map ? mofn.get('m') : undefined;
  if (!Number.isSafeInteger(m) || ok.size < m) {
    issues.push({ object: 'permit', code: 'E_APPROVALS_THRESHOLD', message: `${ok.size} valid approvals, the threshold is m = ${m} (MIP-OBJ-3)` });
  } else if (permit.get('approvals_satisfied') !== true) {
    issues.push({ object: 'permit', code: 'E_APPROVALS_FLAG', message: 'approvals_satisfied ≠ true although the threshold is met' });
  }
  return issues;
}
