// Generates the golden files (conformance/vectors/<object>.v1.json). `node src/fixtures/generate.js` writes them;
// `generateVectors()` returns the file contents (the test uses it to check that two runs are byte-identical).
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { loadKeys, KEY_FILES } from './keys.js';
import { buildValid, buildInvalid, TYP, MIP_SHA256, MIP_FILE, T0 } from './build.js';
import { mth as mthOf } from './merkle.js';

const T0_ANCHOR = T0 + 200; // the anchor time of the bundles (src/fixtures/bundle-build.js)
import { diag } from './diag.js';
import { decode } from '../cbor.js';
import { buildAnchor } from './bundle-build.js';

const ROOT = new URL('../../', import.meta.url);
const hex = (b) => Buffer.from(b).toString('hex');

/** The invalid-case list of the MIP 4.1 table per object (the MIP-CONF ids in the row). */
export function table41() {
  const mip = readFileSync(new URL(MIP_FILE, ROOT), 'utf8');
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
  const source = { mip: MIP_FILE, sha256: MIP_SHA256 };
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
  files['conformance/vectors/anchor.v1.json'] = JSON.stringify(anchorVector(keys, v, source), null, 2) + '\n';
  for (const [slug, u] of Object.entries(v.unsigned)) {
    const doc = { vector: slug, version: 1, source, signed: false, valid: { name: `${slug}-valid`, hex: hex(u.bytes), diag: diag(u.payload) } };
    if (slug === 'effect-package') doc.valid.digests = { package_digest: hex(v.digests.package) };
    if (slug === 'assertion-record') {
      const nonce = u.payload.get('nonce');
      doc.valid.digests = { challenge: hex(createHash('sha256').update(Buffer.concat([nonce, encode(u.content)])).digest()) };
      doc.valid.credential_key_file = `conformance/keys/${KEY_FILES.approver1}`;
      doc.not_generated = t41[slug]?.invalid || [];
      doc.note = 'The invalid cases of the assertion record are in permit.v1.json as elements of the Permit `approvals` (MIP-CONF-746, -745, -132).';
    }
    files[`conformance/vectors/${slug}.v1.json`] = JSON.stringify(doc, null, 2) + '\n';
  }
  return files;
}

/**
 * schema-3 (1.2as U-198): the MIP-OBJ-28 anchor (RFC 9942 Receipt_For_Inclusion, #6.18 COSE_Sign1 with a detached payload) of the valid
 * receipt, in the four-leaf log of the bundles; the verifier input is the anchor, the receipt signature field and the policy
 * `anchor_sources` entry of the log (`form: anchor`: not checked as a CWT, src/verifier/anchor.js, python/riftseal_verifier/anchor.py).
 */
function anchorVector(keys, v, source) {
  const receiptBytes = v.signed.receipt.bytes;
  const at = (o) => buildAnchor(keys, receiptBytes, { time: T0_ANCHOR, ...o });
  const valid = at({});
  const anchorCase = (conf, mutation, b, code) => ({ conf, mutation, hex: hex(b), expect: { layer: 'anchor', code } });
  const invalid = [
    anchorCase('MIP-CONF-211', 'inclusion proof with a leaf index outside the path (7)', at({ badIndex: 7 }).bytes, 'E_ANCHOR_PROOF'),
    anchorCase('MIP-CONF-211', 'the first node of the inclusion path changed (another root, so the log signature fails)', at({ tamperPath: true }).bytes, 'E_ANCHOR_SIGNATURE'),
    anchorCase('MIP-CONF-211', 'the log signature is over another root (forged)', at({ forgeRoot: true }).bytes, 'E_ANCHOR_SIGNATURE'),
    anchorCase('MIP-CONF-211', 'signed by a key that is not a log of the policy anchor_sources (the issuer key)', at({ signer: 'issuer' }).bytes, 'E_ANCHOR_SOURCE'),
    anchorCase('MIP-CONF-798', 'without the #6.18 tag', valid.bytes.subarray(1), 'E_ANCHOR_FORMAT'),
  ].map((c, i) => ({ name: `anchor-invalid-${String(i + 1).padStart(2, '0')}`, ...c }));
  return {
    vector: 'anchor', version: 1, source, form: 'anchor', typ: 'application/vnd.riftseal.anchor.v1+cbor',
    signer: { key_file: `conformance/keys/${KEY_FILES.anchorLog}`, alg: -19 },
    anchor_source: { kind: 'log', name: 'log-test', cose_key_hex: hex(encode(keys.anchorLog.coseKey)) },
    valid: {
      name: 'anchor-valid', hex: hex(valid.bytes), receipt_signature_hex: hex(decode(receiptBytes)[3]), time: valid.time,
      tree_size: valid.leaves.length, root_hex: hex(mthOf(valid.leaves)),
    },
    invalid,
    not_generated: [],
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files = generateVectors();
  for (const [p, content] of Object.entries(files)) writeFileSync(new URL(p, ROOT), content);
  console.log(`${Object.keys(files).length} golden files written`);
}
