// Az arany fájlok (conformance/vectors/<objektum>.v1.json) előállítása. `node src/fixtures/generate.js` kiírja őket;
// a `generateVectors()` a fájlok tartalmát adja vissza (a teszt a kétszeri futás bájt-azonosságát ezzel méri).
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { loadKeys, KEY_FILES } from './keys.js';
import { buildValid, buildInvalid, TYP, MIP_SHA256 } from './build.js';
import { diag } from './diag.js';

const ROOT = new URL('../../', import.meta.url);
const hex = (b) => Buffer.from(b).toString('hex');

/** A MIP 4.1 táblájának érvénytelen-eset listája objektumonként (a sorban álló MIP-CONF-azonosítók). */
export function table41() {
  const mip = readFileSync(new URL('spec/mip/riftseal-mip-v1.2ak.md', ROOT), 'utf8');
  const sec = mip.slice(mip.indexOf('### 4.1'), mip.indexOf('## 5.'));
  const out = {};
  for (const line of sec.split('\n')) {
    const m = /^\| (.+?) \| `schemas\/([a-z-]+)\.v1\.cddl`/.exec(line);
    if (!m) continue;
    const cells = line.split('|').map((c) => c.trim());
    out[m[2]] = { valid: [...cells[4].matchAll(/MIP-CONF-\d+/g)].map((x) => x[0]), invalid: [...cells[5].matchAll(/MIP-CONF-\d+/g)].map((x) => x[0]) };
  }
  return out;
}

function objectDigests(slug, s, v) {
  const d = { input: hex(digest('input', s.bytes)) };
  if (slug === 'policy') d.policy_digest = hex(v.digests.policy);
  if (slug === 'mandate') d.mandate_digest = hex(v.digests.mandate);
  if (slug === 'permit') d.permit_digest = hex(digest('permit-digest', s.payloadBytes));
  if (slug === 'receipt') { d.receipt_core_digest = hex(v.digests.receipt_core); d.receipt_chain = hex(v.digests.receipt_chain); }
  return d;
}

export function generateVectors() {
  const keys = loadKeys();
  const v = buildValid(keys);
  const inv = buildInvalid(keys, v);
  const t41 = table41();
  const files = {};
  const source = { mip: 'spec/mip/riftseal-mip-v1.2ak.md', sha256: MIP_SHA256 };
  for (const [slug, s] of Object.entries(v.signed)) {
    const cases = (inv[slug] || []).map((c, i) => ({ name: `${slug}-invalid-${String(i + 1).padStart(2, '0')}`, conf: c.conf, mutation: c.mutation, hex: hex(c.bytes), expect: c.expect }));
    const covered = new Set(cases.map((c) => c.conf));
    const doc = {
      vector: slug, version: 1, source, typ: TYP[slug],
      signer: { key_file: `conformance/keys/${KEY_FILES[s.signer]}`, alg: s.alg },
      valid: { name: `${slug}-valid`, hex: hex(s.bytes), payload_hex: hex(s.payloadBytes), payload_diag: diag(s.payload), digests: objectDigests(slug, s, v) },
      ...(s.chainBytes ? { chain: s.chainBytes.map((b, i) => ({ name: `${slug}-chain-${i + 1}`, hex: hex(b), payload_diag: diag(s.chain[i]) })) } : {}),
      invalid: cases,
      not_generated: (t41[slug]?.invalid || []).filter((id) => !covered.has(id)),
    };
    files[`conformance/vectors/${slug}.v1.json`] = JSON.stringify(doc, null, 2) + '\n';
  }
  for (const [slug, u] of Object.entries(v.unsigned)) {
    const doc = { vector: slug, version: 1, source, signed: false, valid: { name: `${slug}-valid`, hex: hex(u.bytes), diag: diag(u.payload) } };
    if (slug === 'effect-package') doc.valid.digests = { package_digest: hex(v.digests.package) };
    if (slug === 'assertion-record') {
      const nonce = u.payload.get('nonce');
      doc.valid.digests = { challenge: hex(createHash('sha256').update(Buffer.concat([nonce, encode(u.content)])).digest()) };
      doc.valid.credential_key_file = `conformance/keys/${KEY_FILES.approver1}`;
      doc.not_generated = t41[slug]?.invalid || [];
      doc.note = 'Az assertion-rekord érvénytelen esetei a Permit `approvals` elemeként állnak a permit.v1.json-ban (MIP-CONF-746, -745, -132).';
    }
    files[`conformance/vectors/${slug}.v1.json`] = JSON.stringify(doc, null, 2) + '\n';
  }
  return files;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files = generateVectors();
  for (const [p, content] of Object.entries(files)) writeFileSync(new URL(p, ROOT), content);
  console.log(`${Object.keys(files).length} arany fájl írva`);
}
