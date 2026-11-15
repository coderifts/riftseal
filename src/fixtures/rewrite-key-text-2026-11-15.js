// One-off rewrite of the text fields of the twelve one-time test keys (P14a-c, 2026-11-15; see conformance/RESET-2026-11-15.md).
// The keys under conformance/keys/ written by src/fixtures/make-keys.js are random and fixed: every fixture signature depends on
// them, so they are never regenerated. Their `warning` and `role` fields carried the Hungarian text of the generator at the time;
// this script sets them to the English text of the current make-keys.js (WARNING and SPEC[].role), so a future make-keys run would
// write the same text. Nothing else changes: the script asserts that the old and the new object are deeply equal without the two
// text fields, that the file was in the generator's serialization (JSON.stringify(doc, null, 2) + '\n', so the key order and the
// indentation stay and the diff shows only the two lines), and it never prints key material: the output is the file name and the
// old and new sha256 of the file. Run once: `node src/fixtures/rewrite-key-text-2026-11-15.js`; a second run changes nothing.
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { WARNING, SPEC } from './make-keys.js';

const DIR = new URL('../../conformance/keys/', import.meta.url);
const TEXT_FIELDS = ['warning', 'role'];
const sha = (s) => createHash('sha256').update(s).digest('hex');
const without = (doc) => Object.fromEntries(Object.entries(doc).filter(([k]) => !TEXT_FIELDS.includes(k)));

/** The new file text for one key file; throws if anything but the two text fields would change. */
export function rewriteKeyText(oldText, spec) {
  const doc = JSON.parse(oldText);
  if (JSON.stringify(doc, null, 2) + '\n' !== oldText) throw new Error(`${spec.file}: not in the generator serialization`);
  if (Object.keys(doc).slice(0, 2).join() !== TEXT_FIELDS.join()) throw new Error(`${spec.file}: unexpected key order`);
  const next = { ...doc, warning: WARNING, role: spec.role };
  if (!isDeepStrictEqual(without(doc), without(next))) throw new Error(`${spec.file}: a field other than warning / role would change`);
  if (Object.keys(next).join() !== Object.keys(doc).join()) throw new Error(`${spec.file}: the key order would change`);
  return JSON.stringify(next, null, 2) + '\n';
}

if (import.meta.url === `file://${process.argv[1]}`) {
  for (const spec of SPEC) {
    const url = new URL(spec.file, DIR);
    const oldText = readFileSync(url, 'utf8');
    const newText = rewriteKeyText(oldText, spec);
    if (newText !== oldText) writeFileSync(url, newText);
    console.log(`conformance/keys/${spec.file}\t${sha(oldText)}\t${sha(newText)}`);
  }
}
