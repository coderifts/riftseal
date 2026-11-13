// A 142 verifier-CONF azonosító lefedettsége (docs/reports/p1-3-coverage.md): fedett (a tesztek neve szerint) vagy
// pending (ok-kategória és indok). A forrás a bundle-esetek és az arany vektorok `conf` mezője és a dinamikus
// tesztek listája; `node src/fixtures/coverage.js` kiírja, a test/verifier.test.js a fájlt ezzel egyezteti.
import { readFileSync, readdirSync, writeFileSync, mkdirSync } from 'node:fs';
import { scenarios } from './scenarios.js';

const ROOT = new URL('../../', import.meta.url);
const readJson = (p) => JSON.parse(readFileSync(new URL(p, ROOT), 'utf8'));

/** A test/verifier.test.js tábla-vezérelt tesztjei (nem bundle és nem vektor). */
export const DYNAMIC = {
  'MIP-CONF-330': ['verifier: MIP-CONF-330 receipt-mag mezőnként (37 mező) egy elrontott példány → MALFORMED'],
  'MIP-CONF-117': ['verifier: MIP-CONF-117 Permit-mezőnként (26 mező) egy elrontott példány → elutasítva'],
  'MIP-CONF-796': [
    'verifier: MIP-CONF-796 az 5.1 kimenet mezői, JCS-alak, verdikt-nevek és az exit kód a négy feltételre',
    'cli: --bundle valid.v1 → exit 0, a kimenet a verifier-output.v1.json',
  ],
  'MIP-CONF-379': ['verifier: a claims-enum pontosan a MIP-OBJ-41 tizenegy kódja (az enum tiltott kódot nem tartalmaz)'],
  'MIP-CONF-114': ['verifier: a proves_ceiling zárt listája és sorrendje az 5.1 szerinti'],
  'MIP-CONF-334': ['verifier: MIP-CONF-334 regisztrált régi MIP-verziójú receipt verziózott ellenőrzése (nem UNKNOWN_PROFILE_VERSION)'],
  'MIP-CONF-211': ['tsa: elutasítva: más imprint, más receipt, nem listázott TSA, rossz aláírás, a napló kulcsa TSA-ként, szemét'],
};

/** A fixture-ből ebben a fázisban nem futtatható esetek (ok-kategória az 5. pont szerint). */
export const PENDING = {
  'MIP-CONF-768': ['telepítési', 'a tulajdonosi aláírókulcs telepítési helye (ügynök vagy végrehajtó gépe, HSM, OS-kulcstár) nem aláírt objektum, ezért bundle-ből nem mérhető'],
  'MIP-CONF-212': ['egyéb', 'a quote profil-hashe és a bináris-regiszter (MIP-VER-24) objektuma nincs a 2.1-ben, ezért a bundle nem hordozhatja'],
  'MIP-CONF-407': ['egyéb', 'a „jóváhagyott, de ki nem küldött” a végrehajtó megfigyelése (MIP-OBJ-39); a receipt REQUEST_DISPATCHED outcome-ja mellett semmilyen bundle-mező nem mutatja, hogy a küldés elmaradt'],
};

/**
 * A P1-ben pending, a P2a kibocsátói és tár-tesztjeivel fedett azonosítók (külön jelölve): a tesztnév a 12.2 azonosítójával
 * kezdődik a test/issuer-p1-pending.test.js-ben.
 */
export const P2A = {
  'MIP-CONF-648': ['p2a test/issuer-p1-pending.test.js: a horgonyzáskori fejlánc-újraszámolás pozitív esete (szoftveres tár, MIP-PROTO-44)'],
  'MIP-CONF-758': ['p2a test/issuer-p1-pending.test.js: a kibocsátói regiszterben álló, de a mandátumon kívüli vagy nem owner credential release_binding-je nem hat'],
  'MIP-CONF-433': ['p2a test/issuer-p1-pending.test.js: attesztáció nélküli (self / none) regisztráció elutasítva (MIP-SOLO-1)'],
  'MIP-CONF-434': ['p2a test/issuer-p1-pending.test.js: szóló profilban a BE = 1 credential tulajdonosi assertionje elutasítva'],
};

/**
 * A P1-ben pending, a P3 GitHub-tesztjeivel (a mock GitHub ellen) fedett verifier-azonosítók: a mért oldal a hosztolt check és
 * a kibocsátó, mert a 2.1 objektumai a mért értéket (a merge group PR-száma, az issuer_verified jelölés) nem hordozzák.
 */
export const P3 = {
  'MIP-CONF-539': ['p3 test/github-hosted.test.js: MIP-CONF-539 (a receipt-író séma-hibája több PR-es group required_check_post-jára; a check a PR-számot a merge group first-parent láncából méri)'],
  'MIP-CONF-210': ['p3 test/github-hosted.test.js: MIP-CONF-210 (új projection_version a kibocsátó saját lekérésénél: E_PROJECTION_VERSION, MIP-VER-23)'],
  'MIP-CONF-250': ['p3 test/github-hosted.test.js: MIP-CONF-250 (vetületen kívüli mező issuer_verified-jelölése: E_NOT_PROJECTION)'],
};

/** Részleges lefedés: a teszt a CONF egy részét méri, a maradék oka. */
export const PARTIAL = {
  'MIP-CONF-118': 'a HMAC-alapú alg (5) esete; „alg: none” COSE-azonosító nincs, a hiányzó alg a P1-2 vektorokban',
  'MIP-CONF-211': 'a horgony elutasítva, a receipt horgonyozatlanként bírálva (a proves legfeljebb decision); RFC 9942 és RFC 3161 horgonyra is',
  'MIP-CONF-309': 'az enumon kívüli outcome; a „nem a megfigyelt érték” nem verifier-bemenet',
  'MIP-CONF-398': 'az üres outcome; a „küldés történt” megfigyelés nem verifier-bemenet',
  'MIP-CONF-465': 'a bundle aláíratlan jelzése; a COSE unprotected fejlécben álló változat a MIP-WIRE-16 szerint séma-hiba (MALFORMED)',
  'MIP-CONF-743': 'a hiányzó és a rövid nonce; az elhasznált nonce a kibocsátó állapota',
  'MIP-CONF-770': 'a policy tulajdonosi kulcsot nem nevez (2.1); a hamis kulcs a kibocsátói regiszterben áll',
  'MIP-CONF-539': 'a hosztolt check és a receipt-író oldalán; a merge group PR-száma nem 2.1-mező, ezért a verifier a bundle-ből nem méri',
  'MIP-CONF-210': 'a kibocsátó saját lekérésének oldalán; az issuer_verified jelölést egyetlen 2.1-objektum sem hordozza, ezért a verifier nem méri',
  'MIP-CONF-250': 'ugyanaz, mint a CONF-210: a jelölés a kibocsátó ellenjegyzési lépésében mérve, a verifier bemenetében nem mező',
};

export function coverage() {
  const { ids } = readJson('conformance/verifier-conf.v1.json');
  const tests = new Map(ids.map((id) => [id, []]));
  const push = (id, name) => { if (tests.has(id)) tests.get(id).push(name); };
  for (const s of scenarios()) for (const id of s.conf) push(id, `bundle ${s.name}`);
  for (const f of readdirSync(new URL('conformance/vectors/', ROOT)).sort()) {
    const d = readJson(`conformance/vectors/${f}`);
    for (const c of d.invalid ?? []) push(c.conf, `vektor ${c.name} (${c.expect.layer})`);
  }
  for (const [id, names] of Object.entries(DYNAMIC)) for (const n of names) push(id, n);
  for (const [id, names] of Object.entries(P2A)) for (const n of names) push(id, n);
  for (const [id, names] of Object.entries(P3)) for (const n of names) push(id, n);
  return ids.map((id) => ({ id, tests: tests.get(id), pending: PENDING[id] ?? null, partial: PARTIAL[id] ?? null }));
}

export function coverageMarkdown() {
  const rows = coverage();
  const covered = rows.filter((r) => r.tests.length && !r.pending);
  const pending = rows.filter((r) => !r.tests.length || r.pending);
  const byCat = {};
  for (const r of pending) { const c = r.pending ? r.pending[0] : 'NINCS OK'; byCat[c] = (byCat[c] ?? 0) + 1; }
  const lines = [
    '# P1-3 lefedettség: a 142 verifier-CONF azonosító',
    '',
    `- összesen: ${rows.length}`,
    `- fedett: ${covered.length} (ebből részleges: ${covered.filter((r) => r.partial).length}; ebből a P2a kibocsátói és tár-tesztjeivel: ${covered.filter((r) => P2A[r.id]).length}; ebből a P3 GitHub-tesztjeivel: ${covered.filter((r) => P3[r.id]).length})`,
    `- pending: ${pending.length} (${Object.entries(byCat).map(([k, v]) => `${k}: ${v}`).join(', ')})`,
    '',
    'Forrás: `conformance/verifier-conf.v1.json` (a MIP 1.2an 12.9 „Komponens” oszlopából származtatva: a teszt komponense a rá hivatkozó szabályok többsége). Generálva: `node src/fixtures/coverage.js`; a `test/verifier.test.js` a fájlt a generátorhoz méri. A bundle-tesztek neve `bundle <név>` (`conformance/bundles/<név>/`), a vektoroké `vektor <eset> (<réteg>)`.',
    '',
    '| Azonosító | Állapot | Tesztek / ok |',
    '|---|---|---|',
  ];
  for (const r of rows) {
    if (r.pending || !r.tests.length) {
      const [cat, why] = r.pending ?? ['NINCS OK', '—'];
      lines.push(`| ${r.id} | pending (${cat}) | ${why} |`);
    } else {
      const note = r.partial ? `<br>részleges: ${r.partial}` : '';
      lines.push(`| ${r.id} | fedett | ${r.tests.join('<br>')}${note} |`);
    }
  }
  return lines.join('\n') + '\n';
}

if (import.meta.url === `file://${process.argv[1]}`) {
  mkdirSync(new URL('docs/reports/', ROOT), { recursive: true });
  writeFileSync(new URL('docs/reports/p1-3-coverage.md', ROOT), coverageMarkdown());
  console.log('docs/reports/p1-3-coverage.md írva');
}
