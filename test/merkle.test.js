// RFC 9162 Merkle: a rekurzív MTH és PATH (fixture-oldal) és az iteratív inclusion-ellenőrzés (verifier-oldal)
// minden 1–16 méretű fán, minden indexre egyezik; a rossz index, a rossz méret és a módosított út elbukik.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mth, inclusionPath, consistencyProof } from '../src/fixtures/merkle.js';
import { leafHash, rootFromInclusion, verifyConsistency } from '../src/verifier/merkle.js';

const leaves = (n) => Array.from({ length: n }, (_, i) => new Uint8Array(createHash('sha256').update(`leaf-${i}`).digest()));

test('RFC 6962: az üres-előtagú levél- és csomópont-hash, és egyelemű fa gyökere a levél-hash', () => {
  const l = leaves(1);
  assert.deepEqual(mth(l), leafHash(l[0]));
  assert.deepEqual(rootFromInclusion(leafHash(l[0]), 0, 1, []), leafHash(l[0]));
});

test('RFC 9162 §2.1.3: az inclusion path gyökere minden 1–16 méretű fán és indexen az MTH', () => {
  let n = 0;
  for (let size = 1; size <= 16; size++) {
    const ls = leaves(size);
    const root = mth(ls);
    for (let i = 0; i < size; i++) {
      assert.deepEqual(rootFromInclusion(leafHash(ls[i]), i, size, inclusionPath(i, ls)), root, `${size}/${i}`);
      n++;
    }
  }
  assert.equal(n, 136);
});

test('rossz index, rossz méret, módosított út: nem az MTH', () => {
  const ls = leaves(5);
  const root = mth(ls);
  const path = inclusionPath(2, ls);
  assert.equal(rootFromInclusion(leafHash(ls[2]), 5, 5, path), null);
  assert.notDeepEqual(rootFromInclusion(leafHash(ls[2]), 2, 4, path), root);
  const bad = path.map((p, i) => (i === 0 ? new Uint8Array(32) : p));
  assert.notDeepEqual(rootFromInclusion(leafHash(ls[2]), 2, 5, bad), root);
});

test('RFC 6962 §2.1.2 / RFC 9162 §2.1.4.2: a consistency proof minden 1 ≤ m < n ≤ 16 párra érvényes', () => {
  let n = 0;
  for (let size = 2; size <= 16; size++) {
    const ls = leaves(size);
    for (let m = 1; m < size; m++) {
      assert.ok(verifyConsistency(m, size, mth(ls.slice(0, m)), mth(ls), consistencyProof(m, ls)), `${m}→${size}`);
      n++;
    }
  }
  assert.equal(n, 120);
});

test('consistency proof: módosított út, rossz régi gyökér, felcserélt méret és üres út elbukik', () => {
  const ls = leaves(7);
  const proof = consistencyProof(3, ls);
  const old = mth(ls.slice(0, 3));
  assert.equal(verifyConsistency(3, 7, old, mth(ls), proof.map((p, i) => (i === 0 ? new Uint8Array(32) : p))), false);
  assert.equal(verifyConsistency(3, 7, mth(ls.slice(0, 2)), mth(ls), proof), false);
  assert.equal(verifyConsistency(7, 3, old, mth(ls), proof), false);
  assert.equal(verifyConsistency(3, 7, old, mth(ls), []), false);
});
