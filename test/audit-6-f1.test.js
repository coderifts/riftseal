// Covers: no new CONF row; audit-6-durability follow-up 1 (MIP 1.2at U-215, U-216; the Grok review of render-hardening-1, C, F, K):
// the SQL translator version 2 counts a bidi or invisible character in every field it renders (the count line was made before the
// tables, sequences, intent, diff, session, base, isolation and transactional lines counted), a known field the SQL material does
// not have is unrendered (U-212), and the escape of the three new translator versions is in their own modules, so the translator
// digest, which covers the module's own source, covers it (src/xlt/visible.js, imported by all three, was under no digest).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { encode } from '../src/cbor.js';
import { digest } from '../src/digest.js';
import { renderSql2 } from '../src/xlt/sql-2.js';
import { BUILTINS, translatorDigest } from '../src/xlt/registry.js';

const RLO = '‮';
const FIELDS = ['tables', 'sequences', 'intent', 'diff', 'session', 'base', 'isolation', 'transactional'];
/** A whole SQL material (the DB adapter's fields), with no bidi or invisible character. */
const material = () => ({
  kind: 'sql', statements: [{ sql: 'update public.accounts set balance = $1 where id = $2', params: ['10', '7'] }],
  tables: ['public.accounts'], sequences: [], intent: [{ op: 'update', table: 'public.accounts' }], diff: '{"rows":1}',
  session: { role: 'app' }, base: { kind: 'none' }, isolation: 'serializable', transactional: true,
});
/** The same material with U+202E in one field only. */
const withRlo = {
  tables: (m) => ({ ...m, tables: [`public.accounts${RLO}`] }),
  sequences: (m) => ({ ...m, sequences: [`seq${RLO}`] }),
  intent: (m) => ({ ...m, intent: [{ op: `update${RLO}` }] }),
  diff: (m) => ({ ...m, diff: `{"rows":1${RLO}}` }),
  session: (m) => ({ ...m, session: { role: `app${RLO}` } }),
  base: (m) => ({ ...m, base: { kind: `none${RLO}` } }),
  isolation: (m) => ({ ...m, isolation: `serializable${RLO}` }),
  transactional: (m) => ({ ...m, transactional: `true${RLO}` }),
};

test('audit-6 follow-up 1 (U-216, MIP-XLT-16) sql/2: U+202E in one field only, for each of tables, sequences, intent, diff, session, base, isolation and transactional, is counted in the first line (1 in 1 line) and escaped in its line', () => {
  const got = {};
  for (const f of FIELDS) {
    const r = renderSql2(withRlo[f](material()));
    got[f] = [r.sections[0], r.sections.some((l) => l.includes('<U+202E>')), r.sections.some((l) => l.includes(RLO))];
  }
  assert.deepEqual(got, Object.fromEntries(FIELDS.map((f) => [f, ['bidi and invisible characters: 1 in 1 line, files: none', true, false]])));
  assert.equal(renderSql2(material()).sections[0], 'bidi and invisible characters: 0 in 0 lines, files: none', 'the clean material counts none');
});

test('audit-6 follow-up 1 (U-216, U-212) sql/2: a known field missing from the SQL material, for each of the eight, is unrendered by name (the whole material or no approval), not a null line; the whole material is rendered with nothing unrendered', () => {
  assert.deepEqual(renderSql2(material()).unrendered, []);
  const got = {};
  for (const f of FIELDS) {
    const { [f]: _gone, ...m } = material();
    got[f] = renderSql2(m).unrendered;
  }
  assert.deepEqual(got, Object.fromEntries(FIELDS.map((f) => [f, [`${f}: missing from the SQL material, not shown`]])));
});

// semakor-1 (U-218): the http-api version 2 is the fourth module with the same escape
const NEW_VERSIONS = [['file-diff', '2', '../src/xlt/file-diff-2.js'], ['git', '3', '../src/xlt/git-3.js'], ['sql', '2', '../src/xlt/sql-2.js'], ['http-api', '2', '../src/xlt/http-api-2.js']];
const ESCAPE = /\n\/\/ ---- the escape [\s\S]*?\/\/ ---- end of the escape ----\n/;

test('audit-6 follow-up 1 (U-216, MIP-XLT-1) file-diff/2, git/3, sql/2 and (semakor-1, U-218) http-api/2 import no module of src/xlt (the escape is in each module, the same text in all four), src/xlt/visible.js is gone, and each translator digest is over its own module source', () => {
  const got = {};
  const escapes = new Set();
  for (const [kind, version, path] of NEW_VERSIONS) {
    const text = readFileSync(new URL(path, import.meta.url), 'utf8');
    const imports = [...text.matchAll(/^import\s[^;]*?from\s+'([^']+)'/gm)].map((x) => x[1]).concat([...text.matchAll(/\bimport\(\s*'([^']+)'/g)].map((x) => x[1]));
    const t = BUILTINS.find((b) => b.kind === kind && b.version === version);
    const own = createHash('sha256').update(readFileSync(new URL(path, import.meta.url))).digest('hex');
    const expected = digest('input', encode(['riftseal-xlt', kind, version, t.type, own]));
    got[`${kind}/${version}`] = { localImports: imports.filter((p) => p.startsWith('./') || p.includes('/xlt/')), escapeInModule: ESCAPE.test(text), digestOverOwnSource: Buffer.compare(Buffer.from(translatorDigest(t)), Buffer.from(expected)) === 0 };
    escapes.add(ESCAPE.exec(text)?.[0] ?? null);
  }
  got.visibleJs = existsSync(new URL('../src/xlt/visible.js', import.meta.url)) ? 'present' : 'gone';
  got.escapeTexts = escapes.size;
  const one = { localImports: [], escapeInModule: true, digestOverOwnSource: true };
  assert.deepEqual(got, { 'file-diff/2': one, 'git/3': one, 'sql/2': one, 'http-api/2': one, visibleJs: 'gone', escapeTexts: 1 });
});
