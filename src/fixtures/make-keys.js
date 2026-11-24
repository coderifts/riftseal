// One-time generation of the test keys (TEST ONLY). Writes only missing key files: it never overwrites an existing key,
// because the fixture bytes are fixed to these keys.
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync, readdirSync } from 'node:fs';
import { thumbprint, coseKeyFromKeyObject } from '../thumbprint.js';

const DIR = new URL('../../conformance/keys/', import.meta.url);
export const WARNING = 'TEST ONLY: test key for the MIP fixtures; not for production use, the private part is public.';
export const SPEC = Object.freeze([
  { file: 'issuer-signing.ed25519.json', role: 'issuer signing key', type: 'ed25519', alg: -19 },
  { file: 'executor-signing.esp256.json', role: 'executor signing key', type: 'ec', alg: -9 },
  { file: 'owner-signing.ed25519.json', role: 'owner signing key (MIP-DEF-21)', type: 'ed25519', alg: -19 },
  { file: 'approver-1.webauthn-p256.json', role: 'approver WebAuthn credential', type: 'ec', alg: -7, webauthn: 'approver' },
  { file: 'approver-2.webauthn-p256.json', role: 'approver WebAuthn credential', type: 'ec', alg: -7, webauthn: 'approver' },
  { file: 'owner.webauthn-p256.json', role: 'owner WebAuthn credential', type: 'ec', alg: -7, webauthn: 'owner' },
  { file: 'def18-server.ed25519.json', role: 'MIP-DEF-18 trusted resource server key', type: 'ed25519', alg: -19 },
  // P1-3: for the verifier cases
  { file: 'anchor-log.ed25519.json', role: 'RFC 9942 log signing key (MIP-OBJ-28 anchor)', type: 'ed25519', alg: -19 },
  { file: 'issuer-signing-2.esp256.json', role: 'second issuer signing key (ESP256; revoked/retired cases)', type: 'ec', alg: -9 },
  { file: 'rogue-owner.ed25519.json', role: 'fake owner signing key (not the pinned one; MIP-CONF-770)', type: 'ed25519', alg: -19 },
  { file: 'rogue.webauthn-p256.json', role: 'WebAuthn credential not listed in the mandate (MIP-CONF-753, -757, -788)', type: 'ec', alg: -7, webauthn: 'approver' },
  // P1-4: for the RFC 3161 anchor
  { file: 'anchor-tsa.esp256.json', role: 'RFC 3161 TSA signing key (direct key pin, MIP-OBJ-28)', type: 'ec', alg: -9 },
  // schema-4 (MIP 1.2at U-200): the owner key rotation (MIP-DEF-22, MIP-OBJ-46)
  { file: 'owner-signing-2.ed25519.json', role: 'second owner signing key (the successor of the first key change, MIP-DEF-22)', type: 'ed25519', alg: -19 },
  { file: 'owner-signing-3.ed25519.json', role: 'third owner signing key (the successor of the second key change, MIP-DEF-22)', type: 'ed25519', alg: -19 },
  { file: 'owner-recovery.ed25519.json', role: 'owner recovery key (pin recovery_keys; signs a compromise key change, MIP-DEF-22)', type: 'ed25519', alg: -19 },
]);

// the generator runs only when invoked directly (src/fixtures/rewrite-key-text-2026-11-15.js imports WARNING and SPEC)
if (import.meta.url === `file://${process.argv[1]}`) {
  mkdirSync(DIR, { recursive: true });
  const present = new Set(readdirSync(DIR));
  const missing = SPEC.filter((s) => !present.has(s.file));
  if (missing.length === 0) {
    console.error('conformance/keys/ contains every key; make-keys does not overwrite.');
    process.exit(1);
  }
  for (const s of missing) {
    const { privateKey } = s.type === 'ec' ? generateKeyPairSync('ec', { namedCurve: 'P-256' }) : generateKeyPairSync('ed25519');
    const doc = {
      warning: WARNING,
      role: s.role,
      alg: s.alg,
      jwk: privateKey.export({ format: 'jwk' }),
      kid_hex: Buffer.from(thumbprint(coseKeyFromKeyObject(privateKey))).toString('hex'),
    };
    if (s.webauthn) {
      doc.webauthn = { role: s.webauthn, credential_id_hex: randomBytes(16).toString('hex'), aaguid_hex: '00000000000000000000000000000000' };
    }
    writeFileSync(new URL(s.file, DIR), JSON.stringify(doc, null, 2) + '\n');
  }
  console.log(`${missing.length} test keys written under conformance/keys/: ${missing.map((s) => s.file).join(', ')}`);
}
