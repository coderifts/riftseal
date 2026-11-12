// A tesztkulcsok egyszeri előállítása (TEST ONLY). Csak a hiányzó kulcsfájlt írja: a meglévő kulcsot soha nem
// írja felül, mert a fixture-ök bájtjai ezekre a kulcsokra rögzítettek.
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync, readdirSync } from 'node:fs';
import { thumbprint, coseKeyFromKeyObject } from '../thumbprint.js';

const DIR = new URL('../../conformance/keys/', import.meta.url);
const WARNING = 'TEST ONLY — tesztkulcs a MIP-fixture-ökhöz; éles rendszerben nem használható, a privát rész nyilvános.';
const SPEC = [
  { file: 'issuer-signing.ed25519.json', role: 'kibocsátói aláírókulcs', type: 'ed25519', alg: -19 },
  { file: 'executor-signing.esp256.json', role: 'végrehajtói aláírókulcs', type: 'ec', alg: -9 },
  { file: 'owner-signing.ed25519.json', role: 'tulajdonosi aláírókulcs (MIP-DEF-21)', type: 'ed25519', alg: -19 },
  { file: 'approver-1.webauthn-p256.json', role: 'jóváhagyói WebAuthn-credential', type: 'ec', alg: -7, webauthn: 'approver' },
  { file: 'approver-2.webauthn-p256.json', role: 'jóváhagyói WebAuthn-credential', type: 'ec', alg: -7, webauthn: 'approver' },
  { file: 'owner.webauthn-p256.json', role: 'tulajdonosi WebAuthn-credential', type: 'ec', alg: -7, webauthn: 'owner' },
  { file: 'def18-server.ed25519.json', role: 'MIP-DEF-18 megbízható erőforrás-szerver kulcsa', type: 'ed25519', alg: -19 },
  // P1-3: a verifier-esetekhez
  { file: 'anchor-log.ed25519.json', role: 'RFC 9942 napló aláírókulcsa (MIP-OBJ-28 horgony)', type: 'ed25519', alg: -19 },
  { file: 'issuer-signing-2.esp256.json', role: 'második kibocsátói aláírókulcs (ESP256; revoked/retired esetek)', type: 'ec', alg: -9 },
  { file: 'rogue-owner.ed25519.json', role: 'hamis tulajdonosi aláírókulcs (nem a pinelt; MIP-CONF-770)', type: 'ed25519', alg: -19 },
  { file: 'rogue.webauthn-p256.json', role: 'a mandátumban nem szereplő WebAuthn-credential (MIP-CONF-753, -757, -788)', type: 'ec', alg: -7, webauthn: 'approver' },
  // P1-4: az RFC 3161 horgonyhoz
  { file: 'anchor-tsa.esp256.json', role: 'RFC 3161 TSA aláírókulcsa (közvetlen kulcs-pin, MIP-OBJ-28)', type: 'ec', alg: -9 },
];

mkdirSync(DIR, { recursive: true });
const present = new Set(readdirSync(DIR));
const missing = SPEC.filter((s) => !present.has(s.file));
if (missing.length === 0) {
  console.error('conformance/keys/ minden kulcsot tartalmaz; a make-keys nem ír felül.');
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
console.log(`${missing.length} tesztkulcs írva a conformance/keys/ alá: ${missing.map((s) => s.file).join(', ')}`);
