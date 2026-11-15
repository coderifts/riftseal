// A MIP-DEF-20 assertion-rekord ellenőrzése a kibocsátónál (a tulajdonosi objektumokhoz, MIP-OBJ-27, és a break-glass
// két tulajdonosi kulcsához, MIP-PROTO-35): a rekord alakja, a kibocsátó egyszer használatos nonce-a, a challenge
// (SHA-256(nonce ‖ a content determinisztikus CBOR-tömbje), base64url), az UV-bit (MIP-OBJ-18), a credential a mandátum
// credential-listájából (MIP-OBJ-19), és az ES256 aláírás.
import { createHash, verify as cryptoVerify, randomBytes } from 'node:crypto';
import { encode } from '../cbor.js';
import { keyFromCose, sameBytes } from '../verifier/keys.js';
import { MIN_NONCE } from './constants.js';

const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const RECORD_KEYS = ['assertion', 'content', 'iat', 'nonce'];
const ASSERTION_KEYS = ['authenticatorData', 'clientDataJSON', 'credential_id', 'signature'];
const UV = 0x04;
const BE = 0x08; // Backup Eligibility (authenticator data bit 3): szinkronizálható credential
const B64URL = /^[A-Za-z0-9_-]+$/;
/** MIP-SOLO-1 engedőlista: formátum és típus (a tulajdonosi objektum autentikátorára profiltól függetlenül). */
export const ALLOWED_FORMAT = 'packed';
export const ALLOWED_TYPES = Object.freeze(['basic_full', 'attca']);

export class AssertionError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'AssertionError';
    this.code = code;
  }
}

/** A kibocsátó egyszer használatos nonce-ai (MIP-DEF-20, MIP-OBJ-27). */
export class NonceBook {
  constructor() { this.issued = new Map(); }
  issue(purpose) {
    const n = new Uint8Array(randomBytes(16));
    this.issued.set(Buffer.from(n).toString('hex'), { purpose, used: false });
    return n;
  }
  /** A nonce elhasználása; ismeretlen vagy már elhasznált nonce mellett hamis. */
  consume(nonce, purpose) {
    const e = this.issued.get(Buffer.from(nonce).toString('hex'));
    if (!e || e.used || e.purpose !== purpose) return false;
    e.used = true;
    return true;
  }
}

const sameKeys = (m, keys) => m instanceof Map && m.size === keys.length && keys.every((k) => m.has(k));

function checkShape(rec) {
  if (!(rec instanceof Map)) throw new AssertionError('E_NOT_ASSERTION_RECORD', 'a tulajdonosi objektum a MIP-DEF-20 assertion-rekordja (COSE_Sign1 nem fogadható)');
  if (!sameKeys(rec, RECORD_KEYS) || !sameKeys(rec.get('assertion'), ASSERTION_KEYS)) throw new AssertionError('E_NOT_ASSERTION_RECORD', 'a rekord mezői: assertion, nonce, content, iat');
  const a = rec.get('assertion');
  for (const k of ASSERTION_KEYS) if (!(a.get(k) instanceof Uint8Array)) throw new AssertionError('E_RECORD_FORMAT', `az assertion.${k} bstr`);
  if (!Number.isSafeInteger(rec.get('iat')) || rec.get('iat') < 0) throw new AssertionError('E_RECORD_FORMAT', 'a rekord-szintű iat uint');
  if (!Array.isArray(rec.get('content'))) throw new AssertionError('E_CONTENT_FORMAT', 'a content CBOR-tömb');
}

function checkChallenge(rec, rpIdHash, forbidBackupEligible, origin) {
  const a = rec.get('assertion');
  const nonce = rec.get('nonce');
  if (!(nonce instanceof Uint8Array) || nonce.length < MIN_NONCE) throw new AssertionError('E_NONCE', 'nonce nélküli vagy 16 bájtnál rövidebb nonce (MIP-DEF-20)');
  let cd;
  try { cd = JSON.parse(Buffer.from(a.get('clientDataJSON')).toString('utf8')); } catch { cd = null; }
  if (!cd || cd.type !== 'webauthn.get' || typeof cd.challenge !== 'string') throw new AssertionError('E_CLIENT_DATA', 'a clientDataJSON nem webauthn.get');
  if (!B64URL.test(cd.challenge)) throw new AssertionError('E_CHALLENGE_ENCODING', 'a challenge base64url-ben áll (MIP-OBJ-27), nem base64-ben');
  const expected = sha256(nonce, encode(rec.get('content'))).toString('base64url');
  if (cd.challenge !== expected) throw new AssertionError('E_CHALLENGE', 'a challenge nem SHA-256(nonce ‖ a content determinisztikus CBOR-tömbje) (MIP-DEF-20)');
  // MIP 1.2aq U-147 (MIP-SOLO-9): telepítési `approval_origin` mellett a `clientDataJSON.origin` a jóváhagyó app saját originje
  if (origin && cd.origin !== origin) throw new AssertionError('E_ORIGIN', `a clientDataJSON.origin (${String(cd.origin)}) nem a jóváhagyó app originje (MIP-SOLO-9)`);
  const ad = a.get('authenticatorData');
  if (ad.length < 37) throw new AssertionError('E_AUTH_DATA', 'rövid authenticatorData');
  if (rpIdHash && !sameBytes(ad.subarray(0, 32), rpIdHash)) throw new AssertionError('E_RP_ID', 'az rpIdHash nem a kibocsátó RP-azonosítójáé');
  if ((ad[32] & UV) === 0) throw new AssertionError('E_UV', 'az UV-bit nincs beállítva (MIP-OBJ-18)');
  if (forbidBackupEligible && (ad[32] & BE) !== 0) throw new AssertionError('E_BACKUP_ELIGIBLE', 'szóló profilban mentésre jogosult (BE = 1, szinkronizálható) credential assertionje nem fogadható');
}

/**
 * A rekord ellenőrzése. @param o { mandate (payload Map), role ('owner' | 'approver'), requireKeyClassA, nonces: NonceBook,
 * purpose, rpIdHash } → a mandátum credential-bejegyzése.
 */
export function verifyAssertionRecord(rec, { mandate, role, requireKeyClassA = false, nonces, purpose, rpIdHash, forbidBackupEligible = false, origin = null }) {
  checkShape(rec);
  checkChallenge(rec, rpIdHash, forbidBackupEligible, origin);
  const a = rec.get('assertion');
  const cred = mandate.get('credentials').find((c) => sameBytes(c.get('credential_id'), a.get('credential_id')));
  if (!cred) throw new AssertionError('E_CREDENTIAL', 'a credential_id nincs a tulajdonos által aláírt mandátumban (MIP-OBJ-19)');
  if (cred.get('role') !== role) throw new AssertionError('E_ROLE', `nem ${role} szerepű credential (MIP-OBJ-19)`);
  if (requireKeyClassA && cred.get('key_class') !== 'A') throw new AssertionError('E_KEY_CLASS', 'a tulajdonosi objektum autentikátora key_class A (MIP-OBJ-27)');
  if (requireKeyClassA && (cred.get('attestation_format') !== ALLOWED_FORMAT || !ALLOWED_TYPES.includes(cred.get('attestation_type')))) {
    throw new AssertionError('E_ATTESTATION_FORMAT', 'a tulajdonosi objektum autentikátora a MIP-SOLO-1 engedőlistáján kívüli formátumú');
  }
  const key = keyFromCose(cred.get('public_key'));
  const ok = key && key.asymmetricKeyType === 'ec'
    && cryptoVerify('sha256', Buffer.concat([Buffer.from(a.get('authenticatorData')), sha256(a.get('clientDataJSON'))]), key, a.get('signature'));
  if (!ok) throw new AssertionError('E_SIGNATURE', 'a WebAuthn-aláírás érvénytelen a mandátum nyilvános kulcsával');
  if (nonces && !nonces.consume(rec.get('nonce'), purpose)) throw new AssertionError('E_NONCE_REUSED', 'a nonce-t nem a kibocsátó adta ki erre, vagy már elhasznált (MIP-OBJ-27)');
  return cred;
}
