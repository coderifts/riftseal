// The persisted side of the transition observer (MIP 1.2as U-190, live-5): the pending observations file next to the store, and
// the store's ATTEMPTED records, which are the truth after a restart (the file only carries the receipt ingredients), and the head
// discovery for an ATTEMPTED record without a file entry: the merge result commit on the protected ref whose PR head (second
// parent) carries the record's jti in its CodeRifts-Permit trailer.
import { existsSync, readFileSync } from 'node:fs';
import { writeDurable } from '../../durable-file.js';
import { permitTrailers } from './trailers.js';
import { isOid } from '../../git-oid.js';

export const OBSERVE_FILE = 'observations.json';
/** How far back on the first-parent chain of the ref the head of an entry without a file entry is searched. */
export const HEAD_SEARCH_DEPTH = 50;
const hex = (b) => Buffer.from(b).toString('hex');

/**
 * The pending observations file: { list, state: 'ok' | 'missing' | 'unreadable', error, dropped }. audit-7-f1 (U-217): an entry's `head`
 * is the receipt's observed tip, the text of a 20-byte OID; an entry with another head is not taken (its jti in `dropped`), so its
 * record is observed through the ref, without the file's receipt ingredients.
 */
export function readObservations(file) {
  if (!file || !existsSync(file)) return { list: [], state: 'missing', error: null, dropped: [] };
  try {
    const all = JSON.parse(readFileSync(file, 'utf8'));
    if (!Array.isArray(all) || !all.every((e) => e && typeof e.jti === 'string')) return { list: [], state: 'unreadable', error: 'not a list of observation entries', dropped: [] };
    const ok = (e) => e.head === undefined || e.head === null || isOid(e.head);
    return { list: all.filter(ok), state: 'ok', error: null, dropped: all.filter((e) => !ok(e)).map((e) => e.jti) };
  } catch (err) {
    return { list: [], state: 'unreadable', error: err.message, dropped: [] };
  }
}

/** Atomic write of the pending observations (0600). */
export function writeObservations(file, entries) {
  if (!file) return;
  writeDurable(file, `${JSON.stringify(entries, null, 2)}\n`); // audit-6 (M6, U-216): fsync, rename, directory fsync
}

/** The last record per jti in the store: Map jti hex → record. */
export function lastRecords(store) {
  const out = new Map();
  for (const r of store.records ?? []) out.set(hex(r.get('jti')), r);
  return out;
}

/**
 * The merge result commit of `jtiHex` on the first-parent chain from `sha` (at most HEAD_SEARCH_DEPTH commits): a two-parent commit
 * whose second parent's message carries `CodeRifts-Permit: <jti>`. `cache` (sha → jti or null) spares the repeated reads.
 * @returns the commit sha, or null
 */
export async function findHeadOf(app, scope, sha, jtiHex, cache = new Map()) {
  const base = `/repos/${scope.owner}/${scope.repo}/git/commits`;
  let at = sha;
  for (let i = 0; at && i < HEAD_SEARCH_DEPTH; i += 1) {
    if (!cache.has(at)) {
      const c = await app.call('GET', `${base}/${at}`);
      if (c.status !== 200) return null;
      let jti = null;
      if (c.body.parents?.length === 2) {
        const pr = await app.call('GET', `${base}/${c.body.parents[1].sha}`);
        const t = pr.status === 200 ? permitTrailers(pr.body.message ?? '') : null;
        jti = t?.ok ? t.jti : null;
      }
      cache.set(at, { jti, parent: c.body.parents?.[0]?.sha ?? null });
    }
    const hit = cache.get(at);
    if (hit.jti === jtiHex) return at;
    at = hit.parent;
  }
  return null;
}
