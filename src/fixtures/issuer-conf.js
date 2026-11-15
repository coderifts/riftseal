// The CONF ids with issuer and store component (conformance/issuer-conf.v1.json), modelled on verifier-conf.v1.json: from the
// MIP 12.9 component column (a test's component is the majority of the components of the rules referencing it, integration
// on a tie), split per the P2 survey (2026-11-12, classification by title): the 170 ids run in P2a, the 20 that need real
// TPM semantics (P2b, measured on swtpm) and the 23 GitHub-dependent ones (P3, measured against the mock GitHub).
// `node src/fixtures/issuer-conf.js` writes it.
import { readFileSync, writeFileSync } from 'node:fs';
import { MIP_FILE, MIP_SHA256 } from './mip-pin.js';

const ROOT = new URL('../../', import.meta.url);
const ids = (s) => s.split(' ').map((n) => `MIP-CONF-${n}`);

/** Issuer tests that depend on hosted git / the GitHub API (MIP-GIT-19/25/28/29): the P3 GitHub integration measures them
 * against the mock GitHub (test/github-inventory.test.js, test/github-reconcile.test.js, test/github-hosted.test.js). */
export const GITHUB_P3 = ids('254 478 479 520 521 543 544 546 558 572 574 589 592 593 596 597 598 607 608 609 610 627 628 819 820');
/** Store tests that need real TPM semantics (NV attribute and Name, TPMS_ATTEST, EK / AK, ECDAA, clockInfo, TPM2_Clear): the P2b
 * TPM store (swtpm) measures them (test/store-tpm.test.js). */
export const STORE_TPM = ids('496 527 658 659 660 677 679 680 681 682 683 684 685 686 692 693 694 707 708 714 810 811 812');
/** Issuer tests that need the head leaf submitted at anchoring or store state (they run with the soft store). */
export const ISSUER_SOFT_STORE = ids('622 623 651 733 734 737 738 739 750 751 752 759 760 773 774');

/** The component of each 12.9 table test, from the MIP file. */
export function componentsOf(mipText) {
  const sec = mipText.slice(mipText.indexOf('### 12.9'), mipText.indexOf('## 13.'));
  const comp = new Map(); const byTest = new Map();
  for (const m of sec.matchAll(/^\| (MIP-[A-Z]+-\d+) \| MUST(?: NOT)? \| (.*?) \| .*? \| .*? \| .*? \| (.*?) \|$/gm)) {
    comp.set(m[1], m[3]);
    for (const t of m[2].match(/MIP-CONF-\d+/g) ?? []) byTest.set(t, [...(byTest.get(t) ?? []), m[1]]);
  }
  const out = new Map();
  for (const [t, rules] of byTest) {
    const counts = {};
    for (const r of rules) counts[comp.get(r)] = (counts[comp.get(r)] ?? 0) + 1;
    const top = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    out.set(t, top.length > 1 && top[0][1] === top[1][1] ? 'integration' : top[0][0]);
  }
  return out;
}

const byNum = (a, b) => Number(a.slice(9)) - Number(b.slice(9));

export function issuerConf() {
  const comp = componentsOf(readFileSync(new URL(MIP_FILE, ROOT), 'utf8'));
  const of = (c) => [...comp].filter(([, x]) => x === c).map(([t]) => t).sort(byNum);
  const issuer = of('issuer'); const store = of('store');
  const stub = issuer.filter((t) => !GITHUB_P3.includes(t) && !ISSUER_SOFT_STORE.includes(t));
  const soft = store.filter((t) => !STORE_TPM.includes(t));
  return {
    source: `MIP 1.2ao 12.9 component column (${MIP_FILE}): a test's component is the majority of the components of the rules referencing it, integration on a tie; the split is the P2 survey's (2026-11-12) classification by title`,
    mip_sha256: MIP_SHA256,
    counts: { issuer: issuer.length, store: store.length, p2a: stub.length + ISSUER_SOFT_STORE.length + soft.length, p2b: STORE_TPM.length, p3: GITHUB_P3.length },
    p2a: { issuer_stub: stub, issuer_soft_store: [...ISSUER_SOFT_STORE].sort(byNum), store_soft: soft },
    p2b: { store_tpm: STORE_TPM },
    p3: { github: GITHUB_P3 },
  };
}

export const issuerConfText = () => JSON.stringify(issuerConf(), null, 2) + '\n';

if (import.meta.url === `file://${process.argv[1]}`) {
  writeFileSync(new URL('conformance/issuer-conf.v1.json', ROOT), issuerConfText());
  console.log('conformance/issuer-conf.v1.json written');
}
