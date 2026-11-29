// Covers: no CONF row; sweep-1b (Grok 8 and 9): the takeover of a receipt directory written before for the jti
// (src/issuer/github/runtime.js earlierReceipt). A complete directory is taken over; a directory that cannot be read (a bundle.cbor
// that is not CBOR, a missing receipt.cose, an empty directory, so a permit.cose that cannot be read) or whose stored verifier output
// is not the verifier's current output (a planted exit code 9) is E_RECEIPT_DIR_DAMAGED, named, and the directory stays as it was.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { decode } from '../src/cbor.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { bundleFileBytes, bundleFiles, loadBundleFile } from '../src/verifier/bundle-file.js';
import { verifyBundle } from '../src/verifier/index.js';
import { earlierReceipt, RuntimeError, E_RECEIPT_DIR_DAMAGED, E_RECEIPT_DUPLICATE } from '../src/issuer/github/runtime.js';

const SRC = new URL('../conformance/bundles/valid-request.v1/', import.meta.url).pathname;
const bundle = loadBundleDir(SRC);
const permit = { bytes: bundle.permit, payload: decode(decode(bundle.permit)[2]) };
const jti = Buffer.from(permit.payload.get(7)).toString('hex');
const NAME = `00000000-${createHash('sha256').update(bundle.receipt).digest('hex')}`;

/** A receipt directory as writeReceipt writes it; `change(dir)` damages it. @returns { root, dir, snapshot () } */
function receiptDir(change = () => {}) {
  const root = mkdtempSync(join(tmpdir(), 'rs-takeover-'));
  const dir = join(root, NAME);
  mkdirSync(dir);
  const bundleBytes = bundleFileBytes(bundleFiles(bundle));
  writeFileSync(join(dir, 'receipt.cose'), bundle.receipt);
  writeFileSync(join(dir, 'permit.cose'), bundle.permit);
  writeFileSync(join(dir, 'countersignature.cose'), bundle.countersignature);
  writeFileSync(join(dir, 'verifier-output.json'), `${JSON.stringify(verifyBundle(loadBundleFile(bundleBytes)).output)}\n`);
  writeFileSync(join(dir, 'bundle.cbor'), bundleBytes);
  change(dir);
  const snapshot = () => Object.fromEntries(readdirSync(dir).sort().map((f) => [f, readFileSync(join(dir, f)).toString('hex')]));
  return { root, dir, snapshot };
}

const damagedFor = (re) => (e) => e instanceof RuntimeError && e.code === E_RECEIPT_DIR_DAMAGED && e.message.startsWith(`${E_RECEIPT_DIR_DAMAGED}: the receipt directory `) && re.test(e.message)
  && e.message.includes(`no second receipt is written for jti ${jti}`) && e.message.includes('(a decision of the operator)');

test('sweep-1b a complete receipt directory of the jti is taken over: the stored output is the verifier\'s current one', () => {
  const r = receiptDir();
  try {
    const t = earlierReceipt(r.root, permit);
    assert.equal(t.name, NAME);
    assert.equal(t.result.takenOver, true);
    assert.equal(t.result.verifier.exitCode, 0);
    assert.deepEqual(Buffer.from(t.result.bytes), Buffer.from(bundle.receipt));
  } finally { rmSync(r.root, { recursive: true, force: true }); }
});

for (const [label, change, re] of [
  ['a bundle.cbor that is not CBOR', (d) => writeFileSync(join(d, 'bundle.cbor'), 'not-cbor'), /is damaged \(bundle\.cbor is not deterministic CBOR/],
  ['a missing receipt.cose', (d) => unlinkSync(join(d, 'receipt.cose')), /is damaged \(missing receipt\.cose\)/],
  ['a planted exit code 9 in verifier-output.json', (d) => writeFileSync(join(d, 'verifier-output.json'), '{"exit_code":9,"note":"planted"}\n'), /is damaged \(its verifier-output\.json is not the verifier's current output of its bundle\.cbor; the verifier now gives exit 0\)/],
]) {
  test(`sweep-1b ${label}: E_RECEIPT_DIR_DAMAGED names the directory; it stays as it was`, () => {
    const r = receiptDir(change);
    const before = r.snapshot();
    try {
      assert.throws(() => earlierReceipt(r.root, permit), damagedFor(new RegExp(`${r.dir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} ${re.source}`)));
      assert.deepEqual(r.snapshot(), before, 'the directory is not changed');
      assert.deepEqual(readdirSync(r.root), [NAME], 'no second directory');
    } finally { rmSync(r.root, { recursive: true, force: true }); }
  });
}

test('sweep-1b an empty receipt directory: its jti is unknown, E_RECEIPT_DIR_DAMAGED (it may be this jti\'s receipt); it stays', () => {
  const root = mkdtempSync(join(tmpdir(), 'rs-takeover-'));
  try {
    mkdirSync(join(root, NAME));
    assert.throws(() => earlierReceipt(root, permit), damagedFor(/has no readable permit\.cose \(ENOENT\), so its jti is unknown and it may be this jti's receipt/));
    assert.deepEqual([readdirSync(root), readdirSync(join(root, NAME))], [[NAME], []]);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('sweep-1b the two codes stay apart: other Permit bytes for the jti are E_RECEIPT_DUPLICATE, not E_RECEIPT_DIR_DAMAGED', () => {
  const r = receiptDir((d) => writeFileSync(join(d, 'permit.cose'), Buffer.concat([Buffer.from(bundle.permit), Buffer.from([0])])));
  try {
    // the permit.cose with a trailing byte does not decode: its jti is unknown, so the directory is damaged
    assert.throws(() => earlierReceipt(r.root, permit), (e) => e.code === E_RECEIPT_DIR_DAMAGED);
  } finally { rmSync(r.root, { recursive: true, force: true }); }
  const other = { bytes: Buffer.concat([Buffer.from(bundle.permit.slice(0, -1)), Buffer.from([bundle.permit.at(-1) ^ 1])]), payload: permit.payload };
  const r2 = receiptDir();
  try {
    assert.throws(() => earlierReceipt(r2.root, other), (e) => e.code === E_RECEIPT_DUPLICATE && /with other Permit bytes/.test(e.message));
  } finally { rmSync(r2.root, { recursive: true, force: true }); }
});

test('hygiene-2 (2) earlierReceipt with the receipt index: an indexed directory is not read (its jti from the index); a directory the index does not name (a copy put there by hand) is read and named, so the duplicate is still E_RECEIPT_DUPLICATE; without an index every directory is read', () => {
  const r = receiptDir();
  try {
    const decoded = [];
    const onDecoded = (n, j) => decoded.push([n, j]);
    // indexed: taken over without reading permit.cose for the jti (the index says it)
    const t = earlierReceipt(r.root, permit, { index: { [NAME]: jti }, onDecoded });
    assert.equal(t.name, NAME);
    assert.deepEqual(decoded, [], 'nothing read for the jti');
    // another jti's indexed directory with an unreadable permit.cose is not read either (the index names it)
    const other = `00000001-${'b'.repeat(64)}`;
    mkdirSync(join(r.root, other));
    assert.equal(earlierReceipt(r.root, { ...permit, payload: new Map([[7, new Uint8Array(16).fill(9)]]) }, { index: { [NAME]: jti, [other]: '0a'.repeat(16) }, onDecoded }), null);
    assert.deepEqual(decoded, []);
    rmSync(join(r.root, other), { recursive: true });
    // a copy the index does not name: read, named, and the duplicate refused
    const copy = `00000099-${NAME.slice(9)}`;
    mkdirSync(join(r.root, copy));
    for (const f of readdirSync(r.dir)) writeFileSync(join(r.root, copy, f), readFileSync(join(r.dir, f)));
    assert.throws(() => earlierReceipt(r.root, permit, { index: { [NAME]: jti }, onDecoded }), (e) => e instanceof RuntimeError && e.code === E_RECEIPT_DUPLICATE);
    assert.deepEqual(decoded, [[copy, jti]]);
    // without an index: every directory read
    decoded.length = 0;
    assert.throws(() => earlierReceipt(r.root, permit, { onDecoded }), (e) => e.code === E_RECEIPT_DUPLICATE);
    assert.deepEqual(decoded.map(([n]) => n).sort(), [NAME, copy].sort());
  } finally { rmSync(r.root, { recursive: true, force: true }); }
});
