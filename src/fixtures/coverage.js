// Coverage of the verifier CONF ids (conformance/verifier-conf.v1.json) (docs/reports/p1-3-coverage.md): covered (by test name) or
// pending (reason category and reason). The source is the `conf` field of the bundle cases and golden vectors plus the list of
// dynamic tests; `node src/fixtures/coverage.js` writes it, test/verifier.test.js compares the file with it.
import { readFileSync, readdirSync, writeFileSync, mkdirSync } from 'node:fs';
import { scenarios } from './scenarios.js';

const ROOT = new URL('../../', import.meta.url);
const readJson = (p) => JSON.parse(readFileSync(new URL(p, ROOT), 'utf8'));

/** The table-driven tests of test/verifier.test.js (neither bundle nor vector). */
export const DYNAMIC = {
  'MIP-CONF-330': ['verifier: MIP-CONF-330 one corrupted instance per receipt core field (38 fields) → MALFORMED'],
  'MIP-CONF-117': ['verifier: MIP-CONF-117 one corrupted instance per Permit field (26 fields) → rejected'],
  'MIP-CONF-796': [
    'verifier: MIP-CONF-796 the 5.1 output fields, JCS form, verdict names and the exit code for the four conditions',
    'cli: --bundle valid.v1 → exit 0, the output is verifier-output.v1.json',
  ],
  'MIP-CONF-379': ['verifier: the claims enum is exactly the eleven MIP-OBJ-41 codes (the enum contains no forbidden code)'],
  'MIP-CONF-114': ['verifier: the closed list and order of proves_ceiling follow 5.1'],
  'MIP-CONF-334': ['verifier: MIP-CONF-334 versioned check of a receipt with a registered old MIP version (not UNKNOWN_PROFILE_VERSION)'],
  'MIP-CONF-211': ['tsa: rejected: other imprint, other receipt, unlisted TSA, bad signature, the log key as TSA, garbage'],
};

/** Cases that cannot be run from the fixture in this phase (reason category per item 5). */
export const PENDING = {
  'MIP-CONF-768': ['deployment', 'the deployment location of the owner signing key (agent or executor machine, HSM, OS keystore) is not a signed object, so it cannot be measured from a bundle'],
  'MIP-CONF-212': ['other', 'the quote profile hash and the binary register (MIP-VER-24) object are not in 2.1, so the bundle cannot carry them'],
  'MIP-CONF-407': ['other', '"approved but not sent" is an executor observation (MIP-OBJ-39); with the receipt outcome REQUEST_DISPATCHED no bundle field shows that the send did not happen'],
};

/**
 * Ids pending in P1 and covered by the P2a issuer and store tests (marked separately): the test name starts with the 12.2 id
 * in test/issuer-p1-pending.test.js.
 */
export const P2A = {
  'MIP-CONF-648': ['p2a test/issuer-p1-pending.test.js: the positive case of head chain recomputation at anchoring (software store, MIP-PROTO-44)'],
  'MIP-CONF-758': ['p2a test/issuer-p1-pending.test.js: release_binding of a credential in the issuer register but outside the mandate or not owner has no effect'],
  'MIP-CONF-433': ['p2a test/issuer-p1-pending.test.js: registration without attestation (self / none) rejected (MIP-SOLO-1)'],
  'MIP-CONF-434': ['p2a test/issuer-p1-pending.test.js: in the solo profile the owner assertion of a BE = 1 credential is rejected'],
};


/** Partial coverage: the test measures part of the CONF; the reason for the rest. */
export const PARTIAL = {
  'MIP-CONF-118': 'the HMAC-based alg (5) case; there is no "alg: none" COSE id, the missing alg is in the P1-2 vectors',
  'MIP-CONF-211': 'anchor rejected, the receipt is judged as unanchored (proves at most decision); for both RFC 9942 and RFC 3161 anchors',
  'MIP-CONF-309': 'outcome outside the enum; "not the observed value" is not a verifier input',
  'MIP-CONF-398': 'empty outcome; the "send happened" observation is not a verifier input',
  'MIP-CONF-465': 'the unsigned bundle flag; the variant in the COSE unprotected header is a schema error per MIP-WIRE-16 (MALFORMED)',
  'MIP-CONF-743': 'missing and short nonce; a used nonce is issuer state',
  'MIP-CONF-770': 'the policy names no owner key (2.1); the fake key is in the issuer register',
};

export function coverage() {
  const { ids } = readJson('conformance/verifier-conf.v1.json');
  const tests = new Map(ids.map((id) => [id, []]));
  const push = (id, name) => { if (tests.has(id)) tests.get(id).push(name); };
  for (const s of scenarios()) for (const id of s.conf) push(id, `bundle ${s.name}`);
  for (const f of readdirSync(new URL('conformance/vectors/', ROOT)).sort()) {
    const d = readJson(`conformance/vectors/${f}`);
    for (const c of d.invalid ?? []) push(c.conf, `vector ${c.name} (${c.expect.layer})`);
  }
  for (const [id, names] of Object.entries(DYNAMIC)) for (const n of names) push(id, n);
  for (const [id, names] of Object.entries(P2A)) for (const n of names) push(id, n);
  return ids.map((id) => ({ id, tests: tests.get(id), pending: PENDING[id] ?? null, partial: PARTIAL[id] ?? null }));
}

export function coverageMarkdown() {
  const rows = coverage();
  const covered = rows.filter((r) => r.tests.length && !r.pending);
  const pending = rows.filter((r) => !r.tests.length || r.pending);
  const byCat = {};
  for (const r of pending) { const c = r.pending ? r.pending[0] : 'NO REASON'; byCat[c] = (byCat[c] ?? 0) + 1; }
  const lines = [
    `# P1-3 coverage: the ${rows.length} verifier CONF ids`,
    '',
    `- total: ${rows.length}`,
    `- covered: ${covered.length} (partial: ${covered.filter((r) => r.partial).length}; by the P2a issuer and store tests: ${covered.filter((r) => P2A[r.id]).length})`,
    `- pending: ${pending.length} (${Object.entries(byCat).map(([k, v]) => `${k}: ${v}`).join(', ')})`,
    '',
    'Source: `conformance/verifier-conf.v1.json` (derived from the MIP 1.2ao 12.9 component column: a test\'s component is the majority of the rules referencing it). Generated: `node src/fixtures/coverage.js`; `test/verifier.test.js` measures the file against the generator. Bundle tests are named `bundle <name>` (`conformance/bundles/<name>/`), vectors `vector <case> (<layer>)`.',
    '',
    '| Id | Status | Tests / reason |',
    '|---|---|---|',
  ];
  for (const r of rows) {
    if (r.pending || !r.tests.length) {
      const [cat, why] = r.pending ?? ['NO REASON', '—'];
      lines.push(`| ${r.id} | pending (${cat}) | ${why} |`);
    } else {
      const note = r.partial ? `<br>partial: ${r.partial}` : '';
      lines.push(`| ${r.id} | covered | ${r.tests.join('<br>')}${note} |`);
    }
  }
  return lines.join('\n') + '\n';
}

if (import.meta.url === `file://${process.argv[1]}`) {
  mkdirSync(new URL('docs/reports/', ROOT), { recursive: true });
  writeFileSync(new URL('docs/reports/p1-3-coverage.md', ROOT), coverageMarkdown());
  console.log('docs/reports/p1-3-coverage.md written');
}
