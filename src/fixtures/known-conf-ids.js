// The known CONF tests of the sealer's adapter register (MIP-SEAL-28) as a generated module (src/sealer/known-conf-ids.js):
// every CONF id of the MIP 1.2as 12.9 trace table (rule → tests), without the deleted test ids, sorted numerically.
// passport.js reads no MIP file at runtime; test/p11-mip-meta.test.js checks that the generated module matches 12.9 and
// this generator's output. Written by `node src/fixtures/known-conf-ids.js`.
import { readFileSync, writeFileSync } from 'node:fs';
import { MIP_BJ_FILE as MIP_AZ_FILE, MIP_BJ_SHA256 as MIP_AZ_SHA256 } from './mip-pin.js'; // gate-provision-1: the current edition 1.2bj; fix-083, fix-084, release-084-prep: the current edition (MIP 1.2bi, MIP-CONF-1104…1129); fix-082: the current edition (MIP 1.2bh, MIP-CONF-1086…1103); fix-081: the current edition (MIP 1.2bg, MIP-CONF-1067…1085); fix-080: the current edition (MIP 1.2bf, MIP-CONF-1055…1066); tool-gate-1: the current edition (MIP 1.2be, MIP-CONF-1027…1054); gitea-gate-1: the current edition (MIP 1.2bd, MIP-CONF-1007…1026); fix-060: the current edition (MIP 1.2bc, MIP-CONF-995…1006); hook-gate-1: the current edition (MIP 1.2bb, MIP-CONF-968…994); fix-050: the current edition (MIP 1.2ba, MIP-CONF-957…967); deploy-gate-1: the current edition (MIP 1.2az, MIP-CONF-947…956); fix-041: the current edition (MIP 1.2ay, MIP-CONF-942…946); t6b-sidecar-f1: the current edition (MIP 1.2ax, MIP-CONF-927…931); release-030-prep: the current edition (MIP 1.2aw, MIP-CONF-915…926; semakor-a-2: 1.2av)

const ROOT = new URL('../../', import.meta.url);
export const KNOWN_CONF_IDS_FILE = 'src/sealer/known-conf-ids.js';

/**
 * CONF ids of the 12.9 tests column, deleted ids excluded (read the same way as CONF coverage,
 * src/fixtures/issuer-conf.js `componentsOf`; a rule id such as MIP-CONF-9 is not a test). @returns string[] sorted
 */
export function mipConfIds(text) {
  const sec = text.slice(text.indexOf('### 12.9'), text.indexOf('## 13.'));
  const ids = new Set();
  for (const m of sec.matchAll(/^\| MIP-[A-Z]+-\d+ \| MUST(?: NOT)? \| (.*?) \|/gm)) for (const t of m[1].matchAll(/MIP-CONF-\d+/g)) ids.add(t[0]);
  const deleted = new Set((text.match(/Retired test identifiers[^\n]*/)?.[0] ?? '').match(/MIP-CONF-\d+/g) ?? []);
  return [...ids].filter((id) => !deleted.has(id)).sort((a, b) => Number(a.slice(9)) - Number(b.slice(9)));
}

/** Text of the generated module (deterministic: ten ids per line). */
export function knownConfIdsModule() {
  const ids = mipConfIds(readFileSync(new URL(MIP_AZ_FILE, ROOT), 'utf8'));
  const rows = [];
  for (let i = 0; i < ids.length; i += 10) rows.push(`  ${ids.slice(i, i + 10).map((x) => `'${x}'`).join(', ')},`);
  return [
    '// GENERATED FILE (src/fixtures/known-conf-ids.js): every CONF id of the MIP 1.2as 12.9 trace table, deleted ids excluded.',
    `// Source: ${MIP_AZ_FILE} (sha256 ${MIP_AZ_SHA256}). Do not edit by hand; run \`npm run fixtures\`.`,
    `export const KNOWN_CONF_IDS = Object.freeze([`,
    ...rows,
    ']);',
    '',
  ].join('\n');
}

if (import.meta.url === `file://${process.argv[1]}`) {
  writeFileSync(new URL(KNOWN_CONF_IDS_FILE, ROOT), knownConfIdsModule());
  console.log(`${KNOWN_CONF_IDS_FILE} written`);
}
