// The file-diff translator, version 2 (F1, MIP-XLT-7, MIP-XLT-14, MIP-XLT-16; render-hardening-1, MIP 1.2at U-215). Version 1
// (src/xlt/file-diff.js) stays byte for byte, for the render.v1 vectors. Version 2 renders the whole material or names what it did
// not render (U-212: no line is left out, nothing is shortened):
// - every bidi, invisible and control character is `<U+XXXX>` in its place (the escape below, in this module), and the first line
//   counts them;
// - the hunk header is its range and its context, the context escaped like the lines and labelled, so a header never draws a line;
//   a header outside the `@@ -a,b +c,d @@` form, or a line without its +, -, space or \ marker, is unrendered;
// - the head lines name the diff size (large over LARGE_LINES lines or LARGE_BYTES bytes), each opaque file (a line over
//   OPAQUE_LINE characters, a minified or source-map name, a lock file, a vendored path), each Git LFS pointer (its text is the
//   file's content; the object is not read) and the pairing of tests and sources (not normative);
// - a field the version does not render (of the material, a file or a hunk) is unrendered, so the package is not approvable.

/**
 * MIP-XLT-7: the sentence↔hunk structural check, the same as version 1's (src/xlt/file-diff.js; audit-6 Folytatás 1: here, not
 * imported, under this digest). The error's name is the one the issuer's display check catches (src/issuer/display.js).
 */
class DiffStructureError extends Error {
  constructor(message) { super(`E_SENTENCE_HUNK: ${message}`); this.name = 'DiffStructureError'; this.code = 'E_SENTENCE_HUNK'; }
}
function checkSentences(files, sentences) {
  const hunks = new Set(files.flatMap((f) => (f.hunks ?? []).map((h) => h.id)));
  for (const s of sentences) if (!hunks.has(s.hunk)) throw new DiffStructureError(`the sentence points to a nonexistent hunk: ${s.hunk}`);
  const covered = new Set(sentences.map((s) => s.hunk));
  for (const h of hunks) if (!covered.has(h)) throw new DiffStructureError(`no sentence points to the hunk: ${h}`);
}

// ---- the escape (render-hardening-1, MIP-XLT-5, MIP-XLT-14, MIP-XLT-16; audit-6 Folytatás 1, MIP 1.2at U-216: written out in this
// module, not imported, so that the translator digest, which covers this module's source (src/xlt/registry.js), covers the escape
// too; the same text stands in src/xlt/file-diff-2.js, src/xlt/git-3.js and src/xlt/sql-2.js, and the three are compared by a test) ----
// render-hardening-1 (MIP-XLT-5, MIP-XLT-14, MIP-XLT-16; Trojan Source, CVE-2021-42574): the escape of the version-2 file-diff, the
// version-3 git and the version-2 SQL translators. Every code point of the set below is shown as `<U+XXXX>` in its place, and a `<`
// that begins `U+` in the text is shown as `<U+003C>`, so an escape in the render is never the text's own. The set is fixed here,
// not taken from the runtime's Unicode tables (their version moves with Node, and the render must not): the union of
// General_Category Cc, Cf, Zl and Zp, Default_Ignorable_Code_Point and Bidi_Control of Unicode 16.0, measured with the regex
// property escapes of Node 24.12.0 (Unicode 16.0) and found the same under Node 20.20.2 (Unicode 17.0). The counted characters are
// the set without Cc: the bidi controls and the invisible ones (zero-width, joiners, fillers, variation selectors, tags); a C0 or C1
// control (a tab, a CR) is escaped too but not counted. Homoglyphs (a Cyrillic а for a Latin a) are not in the set.
/** The escaped ranges, inclusive; the first two are Cc (escaped, not counted). */
const ESCAPED_RANGES = Object.freeze([
  [0x0000, 0x001f], [0x007f, 0x009f], [0x00ad, 0x00ad], [0x034f, 0x034f], [0x0600, 0x0605], [0x061c, 0x061c], [0x06dd, 0x06dd],
  [0x070f, 0x070f], [0x0890, 0x0891], [0x08e2, 0x08e2], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180f], [0x200b, 0x200f],
  [0x2028, 0x202e], [0x2060, 0x206f], [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff0, 0xfffb],
  [0x110bd, 0x110bd], [0x110cd, 0x110cd], [0x13430, 0x1343f], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0000, 0xe0fff],
].map(Object.freeze));

const CONTROL = (c) => c <= 0x1f || (c >= 0x7f && c <= 0x9f);

function escaped(c) {
  for (const [a, b] of ESCAPED_RANGES) { if (c < a) return false; if (c <= b) return true; }
  return false;
}
/** A counted character: escaped and not a C0 or C1 control. */
const counted = (c) => escaped(c) && !CONTROL(c);

const hex = (c) => c.toString(16).toUpperCase().padStart(4, '0');

/** @returns { text, n } the text with every escaped code point as `<U+XXXX>`, and the number of counted ones in it. */
function visible(s) {
  let text = '';
  let n = 0;
  const str = String(s);
  for (let i = 0; i < str.length;) {
    const c = str.codePointAt(i);
    const w = c > 0xffff ? 2 : 1;
    if (escaped(c) || (c >= 0xd800 && c <= 0xdfff)) { text += `<U+${hex(c)}>`; if (counted(c)) n += 1; } // a lone surrogate too
    else if (c === 0x3c && str.startsWith('U+', i + 1)) text += '<U+003C>';
    else text += String.fromCodePoint(c);
    i += w;
  }
  return { text, n };
}

const esc = (s) => visible(s).text;

/**
 * A counter of the render's lines: add(line source, file) escapes and counts; line() gives the head line
 * `bidi and invisible characters: N in M lines, files: a, b` (`none` when there is no file).
 */
function hiddenCounter() {
  let n = 0;
  let lines = 0;
  const files = [];
  return {
    add(s, file = null) {
      const v = visible(s);
      if (v.n) { n += v.n; lines += 1; if (file !== null && !files.includes(file)) files.push(file); }
      return v.text;
    },
    get total() { return n; },
    line() { return `bidi and invisible characters: ${n} in ${lines} line${lines === 1 ? '' : 's'}, files: ${files.length ? files.map(esc).join(', ') : 'none'}`; },
  };
}
// ---- end of the escape ----

export const HUGE_FILE = 1024 * 1024;
export const LARGE_LINES = 2000;
export const LARGE_BYTES = 256 * 1024;
export const OPAQUE_LINE = 1000;
export const LOCK_FILES = Object.freeze(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'Cargo.lock', 'poetry.lock', 'Pipfile.lock', 'uv.lock', 'Gemfile.lock', 'composer.lock', 'go.sum']);
export const VENDOR_DIRS = Object.freeze(['vendor', 'node_modules', 'third_party']);
export const LFS_SPEC = 'version https://git-lfs.github.com/spec/v1';

const KINDS = ['text', 'binary', 'symlink', 'submodule', 'lfs'];
const MATERIAL_FIELDS = ['files', 'sentences'];
const FILE_FIELDS = ['path', 'kind', 'mode', 'size', 'sha256', 'target', 'commit', 'oid', 'hunks'];
const HUNK_FIELDS = ['id', 'header', 'lines'];
const HEADER = /^@@ -(\d+(?:,\d+)?) \+(\d+(?:,\d+)?) @@(?: (.*))?$/s;
const MARKER = /^[+\- \\]/;

/** The fields of `o` this version does not render (each unrendered by name), or `o` itself when it is no object. */
const outside = (o, fields, at, what) => (o && typeof o === 'object' && !Array.isArray(o)
  ? Object.keys(o).filter((k) => !fields.includes(k)).sort().map((k) => `${at}${esc(k)}: field outside the rendered ${what}, not shown`)
  : [`${at || what}: not an object, not shown`]);
const base = (p) => String(p).split('/').pop();
const bytes = (s) => Buffer.byteLength(s, 'utf8');

/** The opaque-file reasons of a file (the rule of render-hardening-1, stated in the head line). */
export function opaqueReasons(f) {
  const name = base(f.path);
  const out = [];
  const longest = Math.max(0, ...(f.hunks ?? []).flatMap((h) => (Array.isArray(h.lines) ? h.lines : []).map((l) => [...String(l).slice(1)].length)));
  if (longest > OPAQUE_LINE) out.push(`a line of ${longest} characters (over ${OPAQUE_LINE})`);
  if (/\.min\.(?:js|css)$/.test(name)) out.push('minified name');
  if (name.endsWith('.map')) out.push('source map');
  if (LOCK_FILES.includes(name)) out.push('lock file');
  const dir = String(f.path).split('/').slice(0, -1).find((s) => VENDOR_DIRS.includes(s));
  if (dir) out.push(`vendored path (${dir}/)`);
  return out;
}

/** The LFS pointer of a file: kind lfs, or a text whose lines carry the pointer's spec line. { oid, size } or null. */
export function lfsPointer(f) {
  const lines = (f.hunks ?? []).flatMap((h) => (Array.isArray(h.lines) ? h.lines.map(String) : []));
  const text = lines.some((l) => l.slice(1) === LFS_SPEC);
  if (f.kind !== 'lfs' && !text) return null;
  const now = lines.filter((l) => l[0] !== '-');
  const oid = now.map((l) => /^oid (sha256:[0-9a-f]{64})$/.exec(l.slice(1))?.[1]).filter(Boolean).at(-1) ?? f.oid ?? 'not given';
  const size = now.map((l) => /^size (\d+)$/.exec(l.slice(1))?.[1]).filter(Boolean).at(-1) ?? f.size ?? 'not given';
  return { oid: String(oid), size: String(size), withText: lines.length > 0 };
}

const TEST_JS = /^test\/(?:.+\/)?([^/]+)\.test\.js$/;
const TEST_PY = /^python\/tests\/(?:.+\/)?test_([^/]+)\.py$/;
const SRC_JS = /^src\/(?:.+\/)?([^/]+)\.js$/;
const SRC_PY = /^python\/(?!tests\/)(?:.+\/)?([^/]+)\.py$/;

/** The test pairing block (not normative): test/<name>.test.js ↔ src/**\/<name>.js, python/tests/test_<name>.py ↔ python/**\/<name>.py. */
export function pairing(paths) {
  const tests = paths.flatMap((p) => { const j = TEST_JS.exec(p); const y = TEST_PY.exec(p); return j ? [{ p, name: j[1], src: SRC_JS }] : y ? [{ p, name: y[1], src: SRC_PY }] : []; });
  const sources = paths.flatMap((p) => { const j = SRC_JS.exec(p); const y = SRC_PY.exec(p); return j ? [{ p, name: j[1], test: TEST_JS }] : y ? [{ p, name: y[1], test: TEST_PY }] : []; });
  if (!tests.length && !sources.length) return ['test pairing (not normative): no test or source file of the convention changed'];
  const named = (re, name) => paths.filter((p) => re.exec(p)?.[1] === name);
  return [
    `test pairing (not normative): ${tests.length} test file${tests.length === 1 ? '' : 's'}, ${sources.length} source file${sources.length === 1 ? '' : 's'} changed`,
    ...tests.map((t) => { const s = named(t.src, t.name); return `  test ${esc(t.p)}: ${s.length ? `source changed: ${s.map(esc).join(', ')}` : 'no source file of this name changed in this diff'}`; }),
    ...sources.map((s) => { const t = named(s.test, s.name); return `  source ${esc(s.p)}: ${t.length ? `test changed: ${t.map(esc).join(', ')}` : 'no test file of this name changed in this diff'}`; }),
  ];
}

function fileBody(f, i, out, count) {
  const at = `files[${i}]`;
  out.unrendered.push(...outside(f, FILE_FIELDS, `${at}.`, 'file'));
  const path = count.add(f.path ?? '', f.path ?? '');
  if (!KINDS.includes(f.kind)) out.unrendered.push(`${at}.kind: unknown file kind ${esc(f.kind)}, not shown`);
  const changed = f.mode && f.mode.from !== f.mode.to;
  out.body.push(`file: ${path} (${esc(f.kind)}${changed ? `, mode ${esc(f.mode.from)} → ${esc(f.mode.to)}` : ''})`);
  if (path !== String(f.path)) out.warnings.push(`hidden Unicode in the file name: ${path}`);
  if (changed) out.warnings.push(`file mode change: ${path} ${esc(f.mode.from)} → ${esc(f.mode.to)}`);
  if (f.kind === 'binary') out.warnings.push(`binary file: ${path}, ${esc(f.size)} bytes, sha256 ${esc(f.sha256)}`);
  if (f.kind === 'symlink') out.warnings.push(`symlink: ${path} → ${count.add(f.target ?? '', f.path)}`);
  if (f.kind === 'submodule') out.warnings.push(`submodule: ${path} → ${esc(f.commit)}`);
  if ((Number(f.size) || 0) > HUGE_FILE) out.warnings.push(`huge file: ${path}, ${esc(f.size)} bytes`);
  if (f.hunks !== undefined && !Array.isArray(f.hunks)) { out.unrendered.push(`${at}.hunks: not a list, not shown`); return; }
  (f.hunks ?? []).forEach((h, j) => {
    const hat = `${at}.hunks[${j}]`;
    out.unrendered.push(...outside(h, HUNK_FIELDS, `${hat}.`, 'hunk'));
    const m = HEADER.exec(String(h?.header ?? ''));
    const id = esc(h?.id);
    if (m) out.body.push(`  hunk ${id} @@ -${m[1]} +${m[2]} @@${m[3] !== undefined ? ` context: ${count.add(m[3], f.path)}` : ''}`);
    else { out.body.push(`  hunk ${id} header not in the @@ form: ${count.add(h?.header ?? '', f.path)}`); out.unrendered.push(`${hat}.header: not in the @@ -a,b +c,d @@ form`); }
    if (!Array.isArray(h?.lines)) { out.unrendered.push(`${hat}.lines: not a list, not shown`); return; }
    let hidden = false;
    h.lines.forEach((l, k) => {
      const v = count.add(l, f.path);
      if (v !== String(l)) hidden = true;
      if (typeof l !== 'string' || !MARKER.test(l)) out.unrendered.push(`${hat}.lines[${k}]: no +, -, space or \\ marker`);
      out.body.push(`    ${v}`);
      out.size.lines += 1;
      out.size.bytes += bytes(String(l)) + 1;
    });
    if (hidden) out.warnings.push(`hidden Unicode: ${path} hunk ${id}`);
  });
}

/** @param m { files: [...], sentences: [{ text, hunk }] } */
export function renderFileDiff2(m) {
  checkSentences(m.files ?? [], m.sentences ?? []);
  const out = { body: [], warnings: [], unrendered: outside(m, MATERIAL_FIELDS, '', 'diff'), size: { lines: 0, bytes: 0 } };
  const count = hiddenCounter();
  const files = Array.isArray(m.files) ? m.files : [];
  if (!Array.isArray(m.files)) out.unrendered.push('files: not a list, not shown');
  files.forEach((f, i) => fileBody(f ?? {}, i, out, count));
  const fileOf = new Map(files.flatMap((f) => (Array.isArray(f?.hunks) ? f.hunks.map((h) => [h?.id, f.path]) : [])));
  const sentences = (m.sentences ?? []).map((s) => `sentence [${esc(s.hunk)}]: ${count.add(s.text, fileOf.get(s.hunk) ?? null)}`);
  const large = out.size.lines > LARGE_LINES || out.size.bytes > LARGE_BYTES;
  const head = [
    count.line(),
    `diff size: ${out.size.lines} line${out.size.lines === 1 ? '' : 's'}, ${out.size.bytes} bytes${large ? `; large: over ${LARGE_LINES} lines or ${LARGE_BYTES} bytes, every line is shown below` : ''}`,
  ];
  files.forEach((f) => {
    const why = opaqueReasons(f ?? {});
    if (why.length) head.push(`opaque file: ${esc(f.path)}: ${why.join(', ')}; every line is shown below`);
  });
  files.forEach((f, i) => {
    const p = lfsPointer(f ?? {});
    if (!p) return;
    head.push(`LFS pointer: ${esc(f.path)}: the lines below are the pointer file's text; the object (oid ${esc(p.oid)}, ${esc(p.size)} bytes) is not read by the translator, the approval covers the pointer change, not the object`);
    out.warnings.push(`LFS pointer: ${esc(f.path)} oid ${esc(p.oid)}, ${esc(p.size)} bytes`);
    if (!p.withText) out.unrendered.push(`files[${i}]: LFS pointer without its text (hunks), not shown`);
  });
  head.push(...pairing(files.map((f) => String(f?.path ?? ''))));
  return { sections: [...head, ...out.body, ...sentences], warnings: out.warnings, unrendered: out.unrendered, level: 'F1' };
}
