// t6d-sidecar-verify (MIP 1.2ax MIP-VER-34, MIP-CONF-932…MIP-CONF-940): the evidence sidecar cases of both CLIs beside one bundle of
// the test world, conformance/bundles/valid-request.v1 (unchanged, its expected output unchanged): conformance/sidecar/<case>.sidecar.cose,
// signed deterministically (RFC 6979) with the fixture executor key (the receipt's signer) unless the case says otherwise, over the
// receipt of that bundle and a fixed evidence; and expected.json, the JS exit code, stderr line, 5.1 output and reasons of every run
// (--bundle with --trust-bundle-pin and --sidecar). The Python CLI gives the same bytes (python/tests/test_sidecar.py).
// `node src/fixtures/sidecar-vectors.js` writes them (after bundles.js).
import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { encode, decode } from '../cbor.js';
import { signWith } from '../cose.js';
import { digest } from '../digest.js';
import { loadKeys } from './keys.js';
import { loadWithPin, pinLine, judgeWithPin } from '../verifier/pin-source.js';
import { SIDECAR_TYP, SIDECAR_FORMAT, EVIDENCE_FIELDS } from '../verifier/sidecar.js';

const ROOT = new URL('../../', import.meta.url);
export const SIDECAR_BUNDLE = 'conformance/bundles/valid-request.v1';
/** The bundle whose receipt the other-receipt case is bound to. */
const OTHER_BUNDLE = 'conformance/bundles/valid.v1';
export const SIDECAR_DIR = 'conformance/sidecar';
const at = (p) => new URL(p, ROOT).pathname;
const oid = (c) => c.repeat(40);

/** A fixed evidence with every field (the shape of src/executor/github-hook/evidence.js plus the trusted reading). */
export function fixtureEvidence() {
  const run = (name, sha) => ({ name, app_id: 777001, status: 'completed', conclusion: 'success', completed_at: '2026-12-26T10:00:00.000Z', html_url: `https://github.example/o/r/runs/${sha.slice(0, 4)}` });
  const checks = (sha) => ({ check_runs: [run('ci/build', sha)], check_runs_reason: null, status: { state: 'success', contexts: [{ context: 'ci/status', state: 'success' }] }, status_reason: null });
  return {
    pr_number: 61, pr_url: 'https://github.example/o/r/pull/61', pr_source: 'pull_request', pr_reason: null, check_run_id: 7,
    head_oid: oid('a'), pr_head_oid: oid('b'), parent_oid: oid('c'), tree_oid: oid('d'),
    other_checks: { head: checks(oid('a')), pr_head: checks(oid('b')) }, writer_keys: [],
    observed_at_ms: 1767225600250, time_error_bound: 120,
  };
}

const receiptOf = (bundle) => decode(new Uint8Array(readFileSync(at(`${bundle}/receipt.cbor`))));

/** The payload of a case: the valid one, then the case's change. */
function payload(change = (p) => p) {
  const r = receiptOf(SIDECAR_BUNDLE);
  const receipt = decode(r[2]);
  const ev = fixtureEvidence();
  const p = new Map([['format', SIDECAR_FORMAT], ['jti', receipt.get('permit_ref').get('jti')], ['receipt_core_digest', digest('receipt-core', r[2])],
    ['receipt_seq', receipt.get('receipt_seq')], ...EVIDENCE_FIELDS.map((k) => [k, ev[k]])]);
  return change(p);
}

/** The sidecar files: name → { conf, bytes }. */
export function sidecarFiles() {
  const keys = loadKeys();
  const sign = (p, { key = keys.executor, typ = SIDECAR_TYP } = {}) => signWith({ alg: -9, kid: key.kid, typ, payload: encode(p) }, key.signRaw);
  const set = (k, v) => (p) => new Map([...p, [k, v]]);
  const other = receiptOf(OTHER_BUNDLE);
  return {
    valid: { conf: 'MIP-CONF-932', bytes: sign(payload()) },
    'other-key': { conf: 'MIP-CONF-934', bytes: sign(payload(), { key: keys.issuer2 }) },
    'other-receipt': { conf: 'MIP-CONF-935', bytes: sign(payload(set('receipt_core_digest', digest('receipt-core', other[2])))) },
    'wrong-typ': { conf: 'MIP-CONF-936', bytes: sign(payload(), { typ: 'application/vnd.riftseal.sidecar.v2+cbor' }) },
    'wrong-format': { conf: 'MIP-CONF-937', bytes: sign(payload(set('format', 'riftseal-sidecar/2'))) },
    'wrong-jti': { conf: 'MIP-CONF-938', bytes: sign(payload(set('jti', new Uint8Array(16).fill(0xee)))) },
    'missing-field': { conf: 'MIP-CONF-939', bytes: sign(payload((p) => new Map([...p].filter(([k]) => k !== 'tree_oid')))) },
  };
}

/** The runs: the bundle without a sidecar, then each sidecar file beside it; their arguments (relative to the repository root). */
export function sidecarCases() {
  const run = (name, conf, sidecar) => {
    const { bundle, source } = loadWithPin({ dir: at(SIDECAR_BUNDLE), trustBundlePin: true });
    if (sidecar) bundle.sidecar = new Uint8Array(readFileSync(at(sidecar)));
    const r = judgeWithPin(bundle, source);
    const args = ['--bundle', SIDECAR_BUNDLE, '--trust-bundle-pin', ...(sidecar ? ['--sidecar', sidecar] : [])];
    return { name, conf, args, exit_code: r.exitCode, stderr: `riftseal-verify: ${pinLine(source)}\n`, output_jcs: r.json, reasons: r.detail.reasons.map(({ object, code, message }) => ({ object, code, message })) };
  };
  const files = sidecarFiles();
  return [run('none', 'MIP-CONF-933', null), ...Object.entries(files).map(([n, f]) => run(n, f.conf, `${SIDECAR_DIR}/${n}.sidecar.cose`))];
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const base = new URL(`${SIDECAR_DIR}/`, ROOT);
  if (existsSync(base)) rmSync(base, { recursive: true });
  mkdirSync(base, { recursive: true });
  const files = sidecarFiles();
  for (const [n, f] of Object.entries(files)) writeFileSync(at(`${SIDECAR_DIR}/${n}.sidecar.cose`), f.bytes);
  const cases = sidecarCases();
  writeFileSync(at(`${SIDECAR_DIR}/expected.json`), `${JSON.stringify({ bundle: SIDECAR_BUNDLE, cases }, null, 2)}\n`);
  console.log(`${Object.keys(files).length} sidecar files and ${cases.length} cases written`);
}
