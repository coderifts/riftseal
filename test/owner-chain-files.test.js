// Covers: no CONF row; issuer-sweep-1 (13): the owner chain files of a runtime directory (src/issuer/github/owner-chain.js). The
// archived mandate history elements (mandate-history-archive.<n>.cose) are read as the key changes are: a gap in the numbers is an
// error naming the numbers, as readKeyChanges throws for key-change.<g>.cose, not a shorter history read past the gap.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { historyArchiveFile, keyChangeFile, readHistoryArchive, readKeyChanges } from '../src/issuer/github/owner-chain.js';

test('issuer-sweep-1 (13) readHistoryArchive: a gap in the archive numbers (0, 2) throws, as readKeyChanges does for the key changes; a run from 0 is read in order', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-owner-chain-'));
  try {
    for (const [f, n] of [[historyArchiveFile, 0], [historyArchiveFile, 2], [keyChangeFile, 0], [keyChangeFile, 2]]) writeFileSync(join(dir, f(n)), Buffer.from([n]));
    assert.throws(() => readKeyChanges(dir), /holds key changes 0, 2: not a chain from 0/);
    assert.throws(() => readHistoryArchive(dir), (e) => e.message === 'the runtime directory holds archived mandate history elements 0, 2: not a run from 0');
    writeFileSync(join(dir, historyArchiveFile(1)), Buffer.from([1]));
    assert.deepEqual(readHistoryArchive(dir).map((b) => b[0]), [0, 1, 2]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
