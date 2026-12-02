// Covers: no new CONF row; audit-2-hosted Folytatás 1 (the Grok review of efd66d9, two follow-ups of audit-1 H4, U-208): a
// revoked_writer_epochs field of null in epochs.json is E_EPOCH_FILE, not an empty list (a damaged file is never taken as 0); the
// issued-Permit book and the epochs file are written before the in-memory revocation, so a revocation that was not written is not
// a revocation (a failing write throws, and neither the process nor the next start sees the jti or the writer epoch revoked).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { makeWorld } from './p2a/world.js';
import { readEpochs, writeEpochs, E_EPOCH_FILE } from '../src/issuer/epochs.js';
import { PermitBook } from '../src/issuer/permit-book.js';

const DIGEST = 'ab'.repeat(32);
const history = { policy: [{ epoch: 1, digest: DIGEST }], mandate: [{ epoch: 1, digest: DIGEST }] };

/** A directory the test can make read-only (a write under it fails, as a full or refusing disk does). */
function withDir(f) {
  const dir = mkdtempSync(join(tmpdir(), 'riftseal-h4-'));
  try { return f(dir); } finally { chmodSync(dir, 0o700); rmSync(dir, { recursive: true, force: true }); }
}

test('audit-2 F1 (U-208, MIP-OBJ-27) epochs.json with revoked_writer_epochs: null is E_EPOCH_FILE naming the field, not an empty list; a missing field is the empty list', () => withDir((dir) => {
  const file = join(dir, 'epochs.json');
  writeFileSync(file, JSON.stringify({ ...history, revoked_writer_epochs: null }));
  let got;
  try { got = readEpochs(file); } catch (e) { got = e; }
  assert.equal(got?.code, E_EPOCH_FILE, `null is not an empty revocation list: ${got instanceof Error ? got.message : JSON.stringify(got)}`);
  assert.match(got.message, /revoked_writer_epochs/);
  writeFileSync(file, JSON.stringify(history));
  assert.deepEqual(readEpochs(file).revoked_writer_epochs, [], 'a missing field: no revoked writer epoch yet');
}));

test('audit-2 F2 (U-208, MIP-OBJ-27) a revocation the issued-Permit book cannot write throws and is not made in memory: the jti is not in revokedJtis, the book file keeps its bytes, the next start does not see it revoked', () => withDir((dir) => {
  const w = makeWorld();
  const file = join(dir, 'issued-permits.json');
  const open = () => new PermitBook({ file, openPermit: () => null, signer: w.iss.signer, now: w.now, leeway: 30 }); // audit-6: signed by the issuer key
  const book = open();
  w.iss.config = { ...w.iss.config, permitBook: book };
  w.iss.revoke('11'.repeat(16), 'failure_report'); // a written revocation: the file is there
  const before = readFileSync(file);
  const jti = '22'.repeat(16);
  chmodSync(dir, 0o500);
  let threw = null;
  try { w.iss.revoke(jti, 'final_activation_rejection'); } catch (e) { threw = e; }
  chmodSync(dir, 0o700);
  assert.equal(w.iss.revokedJtis.has(jti), false, 'a revocation that was not written is not in the revocation set');
  assert.ok(threw, 'the revoke passes the write failure on');
  assert.deepEqual(readFileSync(file), before, 'the book file keeps the bytes it had before the call');
  assert.deepEqual(book.revokedJtis(), ['11'.repeat(16)], 'nor in the book in memory');
  assert.deepEqual(open().revokedJtis(), ['11'.repeat(16)], 'the next start reads the same');
}));

test('audit-2 F2 (U-208, MIP-PROTO-9) a revoked writer epoch the epochs file cannot take throws and is not made in memory: the epoch is not revoked, the file keeps its bytes', () => withDir((dir) => {
  const w = makeWorld();
  const file = join(dir, 'epochs.json');
  writeEpochs(file, history);
  const before = readFileSync(file);
  w.iss.config = { ...w.iss.config, revokedWriterEpochsSink: (list) => writeEpochs(file, { ...history, revoked_writer_epochs: list }) };
  chmodSync(dir, 0o500);
  let threw = null;
  try { w.iss.revokeWriterEpoch(w.store.storeId, 7); } catch (e) { threw = e; }
  chmodSync(dir, 0o700);
  assert.equal(w.iss.isRevokedEpoch(w.store.storeId, 7), false, 'a writer epoch revocation that was not written is not a revocation');
  assert.ok(threw, 'the revokeWriterEpoch passes the write failure on');
  assert.deepEqual(readFileSync(file), before);
  assert.deepEqual(readEpochs(file).revoked_writer_epochs, []);
  // written: then in memory
  w.iss.revokeWriterEpoch(w.store.storeId, 7);
  assert.equal(w.iss.isRevokedEpoch(w.store.storeId, 7), true);
  assert.deepEqual(readEpochs(file).revoked_writer_epochs, [{ store_id: w.store.storeId, writer_epoch: 7 }]);
}));
