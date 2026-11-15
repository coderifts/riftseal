// A lezáró adapter-regiszterének (MIP-SEAL-28) ismert CONF-tesztjei generált modulban (src/sealer/known-conf-ids.js): a MIP 1.2aq
// 12.9 nyomkövetési táblájának (szabály → tesztek) minden CONF-azonosítója, a „Törölt tesztazonosítók” nélkül, numerikusan
// rendezve. A passport.js futásidőben nem olvas MIP-fájlt; a test/p11-mip-meta.test.js méri, hogy a generált modul a 12.9-cel és e
// generátor kimenetével azonos. `node src/fixtures/known-conf-ids.js` írja.
import { readFileSync, writeFileSync } from 'node:fs';
import { MIP_AQ_FILE, MIP_AQ_SHA256 } from './mip-pin.js';

const ROOT = new URL('../../', import.meta.url);
export const KNOWN_CONF_IDS_FILE = 'src/sealer/known-conf-ids.js';

/**
 * A 12.9 tesztek oszlopának CONF-azonosítói, a törölt azonosítók nélkül (ugyanúgy olvasva, mint a CONF-lefedettség,
 * src/fixtures/issuer-conf.js `componentsOf`; a szabály-azonosító, pl. MIP-CONF-9, nem teszt). @returns string[] rendezve
 */
export function mipConfIds(text) {
  const sec = text.slice(text.indexOf('### 12.9'), text.indexOf('## 13.'));
  const ids = new Set();
  for (const m of sec.matchAll(/^\| MIP-[A-Z]+-\d+ \| MUST(?: NOT)? \| (.*?) \|/gm)) for (const t of m[1].matchAll(/MIP-CONF-\d+/g)) ids.add(t[0]);
  const deleted = new Set((text.match(/Törölt tesztazonosítók[^\n]*/)?.[0] ?? '').match(/MIP-CONF-\d+/g) ?? []);
  return [...ids].filter((id) => !deleted.has(id)).sort((a, b) => Number(a.slice(9)) - Number(b.slice(9)));
}

/** A generált modul szövege (determinisztikus: soronként tíz azonosító). */
export function knownConfIdsModule() {
  const ids = mipConfIds(readFileSync(new URL(MIP_AQ_FILE, ROOT), 'utf8'));
  const rows = [];
  for (let i = 0; i < ids.length; i += 10) rows.push(`  ${ids.slice(i, i + 10).map((x) => `'${x}'`).join(', ')},`);
  return [
    '// GENERATED FILE (src/fixtures/known-conf-ids.js): every CONF id of the MIP 1.2aq 12.9 trace table, deleted ids excluded.',
    `// Source: ${MIP_AQ_FILE} (sha256 ${MIP_AQ_SHA256}). Do not edit by hand; run \`npm run fixtures\`.`,
    `export const KNOWN_CONF_IDS = Object.freeze([`,
    ...rows,
    ']);',
    '',
  ].join('\n');
}

if (import.meta.url === `file://${process.argv[1]}`) {
  writeFileSync(new URL(KNOWN_CONF_IDS_FILE, ROOT), knownConfIdsModule());
  console.log(`${KNOWN_CONF_IDS_FILE} írva`);
}
