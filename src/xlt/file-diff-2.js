// The file-diff translator, version 2 (F1, MIP-XLT-7, MIP-XLT-14, MIP-XLT-16; render-hardening-1, MIP 1.2at U-215). Version 1
// (src/xlt/file-diff.js) stays byte for byte, for the render.v1 vectors. Version 2 renders the whole material or names what it did
// not render (U-212: no line is left out, nothing is shortened):
// - every bidi, invisible and control character is `<U+XXXX>` in its place (src/xlt/visible.js), and the first line counts them;
// - the hunk header is its range and its context, the context escaped like the lines and labelled, so a header never draws a line;
//   a header outside the `@@ -a,b +c,d @@` form, or a line without its +, -, space or \ marker, is unrendered;
// - the head lines name the diff size (large over LARGE_LINES lines or LARGE_BYTES bytes), each opaque file (a line over
//   OPAQUE_LINE characters, a minified or source-map name, a lock file, a vendored path), each Git LFS pointer (its text is the
//   file's content; the object is not read) and the pairing of tests and sources (not normative);
// - a field the version does not render (of the material, a file or a hunk) is unrendered, so the package is not approvable.
import { checkSentences } from './file-diff.js';
import { esc, hiddenCounter } from './visible.js';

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
