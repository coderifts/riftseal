// A tesztkulcsok egyszeri előállítása (TEST ONLY). Csak akkor fut, ha a conformance/keys/ még üres: a meglévő
// kulcsot soha nem írja felül, mert a fixture-ök bájtjai ezekre a kulcsokra rögzítettek.
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync, readdirSync } from 'node:fs';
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
];

if (existsSync(DIR) && readdirSync(DIR).some((f) => f.endsWith('.json'))) {
  console.error('conformance/keys/ már tartalmaz kulcsot; a make-keys nem ír felül.');
  process.exit(1);
}
mkdirSync(DIR, { recursive: true });
for (const s of SPEC) {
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
console.log(`${SPEC.length} tesztkulcs írva a conformance/keys/ alá`);
