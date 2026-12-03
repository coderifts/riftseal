// Covers: MIP-CONF-895.
// render-hardening-1 (MIP 1.2at U-215, MIP-XLT-16, MIP-CONF-895): the translator render hardening and its neighbours.
// 1. Trojan Source (CVE-2021-42574): every bidi, invisible and control code point of the corpus (test/vectors/render-hardening-1.json)
//    is `<U+XXXX>` in its place in the newest file-diff and git render, the first line counts them, and the binding is F1 (human
//    approval, no automatic Permit, MIP-UI-1). 2. A Git LFS pointer is rendered as its text and marked. 3. (audit M15) the hunk
//    header's context is escaped and labelled. 7. Opaque files and a large diff are marked, every line shown. 8. The test pairing
//    block. 4. (audit M16) the sealer matches an HTTP frame to the binding's action_digest. 5. (audit M17) the DB adapter and the
//    translator compute one SQL action_digest, and the DB material renders. 6. (audit M11) an interrupted re-sign is rolled back.
// The cases use the API the HEAD tree has too, so they are run there as the red measurement (/tmp/rh1/red-*.txt).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { sealPackage, httpBinding } from '../src/executor/package.js';
import { bindingFor, materialDigest } from '../src/xlt/material.js';
import { BUILTINS, TranslatorRegistry, descriptorOf, translatorDigest } from '../src/xlt/registry.js';
import { renderBinding, displayDigest } from '../src/xlt/render.js';
import { renderText } from '../src/xlt/text.js';
import { SCHEMA_PINS } from '../src/fixtures/render-cases.js';
import { fixed, M } from '../src/fixtures/build.js';
import { preSeal, PreSealError } from '../src/sealer/index.js';
import { sqlBinding, sqlMaterial } from '../src/db/adapter.js';
import { decode } from '../src/cbor.js';
import { mandateHistoryCheck } from '../src/issuer/github/preflight.js';
import { githubWorld, addPrApp } from './p3/github-world.js';
import { machine, provision } from './p5/provisioned.js';
import { boundedAfter } from './bounded-after.js';

const CORPUS = JSON.parse(readFileSync(new URL('./vectors/render-hardening-1.json', import.meta.url), 'utf8'));
const chr = (cp) => String.fromCodePoint(parseInt(cp.slice(2), 16));
const newest = (kind) => BUILTINS.filter((t) => t.kind === kind).sort((a, b) => Number(b.version) - Number(a.version))[0];
const registry = () => new TranslatorRegistry({ signed: [M([['translator_digests', BUILTINS.map(translatorDigest)]])], schemaPins: SCHEMA_PINS });

/** The newest translator's render of a material, through the TCB core (renderBinding), with its text. */
function rendered(kind, form, body) {
  const binding = bindingFor(kind, body, { form, domain: `rh1:${kind}` });
  const p = sealPackage({
    bindings: [binding], policyDigest: fixed('rh1/policy', 32), mandateDigest: fixed('rh1/mandate', 32), workloadId: 'wl-rh1', executorId: 'exec-rh1',
    expiresAt: 1794358800, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }], salt: (i) => fixed(`rh1/salt/${i}`, 16),
    translators: BUILTINS.map(descriptorOf),
  });
  const r = renderBinding({ pkg: p.pkg, bindingIndex: 0, material: { kind, body }, registry: registry() });
  return { ...r, text: Buffer.from(renderText(r.render)).toString('utf8') };
}
const diff = (files, sentences = files.flatMap((f) => (f.hunks ?? []).map((h) => ({ text: 's', hunk: h.id })))) => ({ files, sentences });
const textFile = (path, lines, o = {}) => ({ path, kind: 'text', size: 1, hunks: [{ id: o.id ?? 'h1', header: o.header ?? '@@ -1 +1 @@', lines }], ...(o.file ?? {}) });

test('MIP-CONF-895: render-hardening-1 (1): every corpus code point is <U+XXXX> in place in the newest file-diff render, the first line counts them, the render is F1 without an automatic Permit', () => {
  assert.equal(CORPUS.samples.length, 33);
  const raw = [];
  for (const s of CORPUS.samples) {
    const c = chr(s.cp);
    const r = rendered('file-diff', 'diff', { files: [textFile(`a${c}.js`, [`+x${c}y`], { header: `@@ -1 +1 @@ f${c}()` })], sentences: [{ text: `t${c}`, hunk: 'h1' }] });
    if (r.text.includes(c)) { raw.push(s.cp); continue; }
    const e = `<${s.cp}>`;
    assert.equal(r.render.sections[1], `bidi and invisible characters: 4 in 4 lines, files: a${e}.js`, s.cp);
    for (const line of [`file: a${e}.js (text)`, `  hunk h1 @@ -1 +1 @@ context: f${e}()`, `    +x${e}y`, `sentence [h1]: t${e}`]) assert.ok(r.render.sections.includes(line), `${s.cp}: ${line}`);
    assert.deepEqual([r.level, r.approvable, r.humanRequired, r.autoEligible], ['F1', true, true, false], s.cp);
  }
  assert.deepEqual(raw, [], 'code points shown raw');
});

test('render-hardening-1 (1): the Trojan Source line, a literal <U+…> text, and a control character; the counter is in the display_digest', () => {
  const t = CORPUS.trojan_source;
  const r = rendered('file-diff', 'diff', diff([textFile(t.path, [t.line, '+a <U+202E> b\tc'])]));
  assert.equal(r.render.sections[1], 'bidi and invisible characters: 4 in 1 line, files: src/access.js');
  assert.ok(r.render.sections.includes('    +if (isAdmin) { /*<U+202E> } <U+2066>if (isAdmin)<U+2069> <U+2066> begin admins only */'));
  // a literal `<U+` in the text is escaped, so an escape is never the text's own; a tab is escaped and not counted
  assert.ok(r.render.sections.includes('    +a <U+003C>U+202E> b<U+0009>c'));
  const without = { ...r.render, sections: r.render.sections.filter((x) => !x.startsWith('bidi and invisible')) };
  assert.notDeepEqual(Buffer.from(displayDigest(without)), Buffer.from(r.displayDigest), 'the counter line is covered by the display_digest');
  assert.ok(r.render.warnings.includes('hidden Unicode: src/access.js hunk h1'));
});

test('render-hardening-1 (1, U-212): the newest git render escapes every corpus code point in a path, counts them, and lists every changed path', () => {
  const base = { repository_id: 42, ref: 'refs/heads/main', parent_oid: 'a'.repeat(40), tree_sha256: 'b'.repeat(64) };
  const raw = [];
  for (const s of CORPUS.samples) {
    const c = chr(s.cp);
    const r = rendered('git', 'chain', { ...base, changes: [{ path: `a${c}.js`, change: 'added' }] });
    if (r.text.includes(c)) { raw.push(s.cp); continue; }
    assert.equal(r.render.sections[1], `bidi and invisible characters: 1 in 1 line, files: a<${s.cp}>.js`);
    assert.equal(r.render.sections.at(-1), `added: a<${s.cp}>.js`);
  }
  assert.deepEqual(raw, [], 'code points shown raw');
  const many = Array.from({ length: 57 }, (_, i) => ({ path: `f${String(i).padStart(3, '0')}`, change: 'added' }));
  const r = rendered('git', 'chain', { ...base, changes: many });
  assert.deepEqual([r.render.sections.filter((x) => x.startsWith('added: ')).length, r.render.sections.some((x) => /more changed paths/.test(x))], [57, false]);
  assert.equal(r.render.sections[1], 'bidi and invisible characters: 0 in 0 lines, files: none');
});

const ptr = (o) => [`oid sha256:${o.repeat(64)}`, 'size 3221225472'];

test('render-hardening-1 (2): a Git LFS pointer is rendered as its text and marked; the approval covers the pointer, not the object; a pointer without its text is unrendered', () => {
  const lines = [` ${'version https://git-lfs.github.com/spec/v1'}`, `-${ptr('d')[0]}`, `+${ptr('e')[0]}`, ` ${ptr('d')[1]}`];
  const mark = `LFS pointer: models/w.bin: the lines below are the pointer file's text; the object (oid sha256:${'e'.repeat(64)}, 3221225472 bytes) is not read by the translator, the approval covers the pointer change, not the object`;
  for (const kind of ['lfs', 'text']) {
    const r = rendered('file-diff', 'diff', diff([textFile('models/w.bin', lines, { header: '@@ -1,3 +1,3 @@', file: { kind, size: 130 } })]));
    assert.ok(r.render.sections.slice(0, 5).includes(mark), `${kind}: ${r.render.sections.slice(0, 5).join(' | ')}`);
    for (const l of lines) assert.ok(r.render.sections.includes(`    ${l}`), l);
    assert.deepEqual([r.approvable, r.humanRequired], [true, true]);
    const without = { ...r.render, sections: r.render.sections.filter((x) => x !== mark) };
    assert.notDeepEqual(Buffer.from(displayDigest(without)), Buffer.from(r.displayDigest));
  }
  const bare = rendered('file-diff', 'diff', diff([{ path: 'models/w.bin', kind: 'lfs', oid: `sha256:${'d'.repeat(64)}`, size: 3 }]));
  assert.deepEqual([bare.approvable, bare.render.unrendered], [false, ['files[0]: LFS pointer without its text (hunks), not shown']]);
});

test('render-hardening-1 (3, audit M15): the hunk header context is escaped and labelled, it draws no line; a header outside the @@ form and a line without its marker are unrendered', () => {
  const r = rendered('file-diff', 'diff', diff([textFile('a.js', ['+x'], { header: '@@ -1 +1 @@ f()\n    +approved line‮\u001b[2K' })]));
  assert.ok(r.render.sections.includes('  hunk h1 @@ -1 +1 @@ context: f()<U+000A>    +approved line<U+202E><U+001B>[2K'), r.render.sections.join('\n'));
  assert.ok(!r.text.split('\n').some((l) => /^\s*\+approved line/.test(l)), 'no rendered line comes from the header');
  assert.ok(!/[‮\u001b]/.test(r.text));
  const bad = rendered('file-diff', 'diff', diff([textFile('a.js', ['+x', 'y'], { id: 'h‮1', header: 'hunk h2 @@ -9 +9 @@' })]));
  assert.deepEqual(bad.render.unrendered, ['files[0].hunks[0].header: not in the @@ -a,b +c,d @@ form', 'files[0].hunks[0].lines[1]: no +, -, space or \\ marker']);
  assert.ok(bad.render.sections.includes('  hunk h<U+202E>1 header not in the @@ form: hunk h2 @@ -9 +9 @@'));
  assert.equal(bad.approvable, false);
  const extra = rendered('file-diff', 'diff', { ...diff([{ ...textFile('a.js', ['+x']), encoding: 'utf-16' }]), note: 'x' });
  assert.deepEqual(extra.render.unrendered, ['note: field outside the rendered diff, not shown', 'files[0].encoding: field outside the rendered file, not shown']);
});

test('render-hardening-1 (7): opaque files (long line, minified, source map, lock file, vendored path) and a large diff are marked in the head lines; every line is shown', () => {
  const long = `+${'a'.repeat(5000)}`;
  const files = [
    textFile('dist/app.min.js', [long], { id: 'h1', header: '@@ -0,0 +1 @@' }), textFile('dist/app.js.map', ['+{}'], { id: 'h2' }),
    textFile('package-lock.json', ['+{}'], { id: 'h3' }), textFile('vendor/lib/x.c', ['+int x;'], { id: 'h4' }),
    textFile('big.txt', Array.from({ length: 2500 }, (_, i) => `+line ${i}`), { id: 'h5', header: '@@ -0,0 +1,2500 @@' }),
  ];
  const r = rendered('file-diff', 'diff', diff(files));
  const head = r.render.sections.slice(1, 8);
  const bytes = 5001 + 1 + 3 + 1 + 3 + 1 + 7 + 1 + Array.from({ length: 2500 }, (_, i) => `+line ${i}`.length + 1).reduce((a, b) => a + b, 0);
  assert.deepEqual(head, [
    'bidi and invisible characters: 0 in 0 lines, files: none',
    `diff size: 2504 lines, ${bytes} bytes; large: over 2000 lines or 262144 bytes, every line is shown below`,
    'opaque file: dist/app.min.js: a line of 5000 characters (over 1000), minified name; every line is shown below',
    'opaque file: dist/app.js.map: source map; every line is shown below',
    'opaque file: package-lock.json: lock file; every line is shown below',
    'opaque file: vendor/lib/x.c: vendored path (vendor/); every line is shown below',
    'test pairing (not normative): no test or source file of the convention changed',
  ]);
  assert.ok(r.render.sections.includes(`    ${long}`), 'the 5000-character line whole');
  assert.equal(r.render.sections.filter((x) => /^ {4}\+line \d+$/.test(x)).length, 2500, 'no line left out (U-212)');
  assert.equal(r.approvable, true);
});

test('render-hardening-1 (8): the test pairing block (not normative) pairs test/<name>.test.js with src/**/<name>.js and python/tests/test_<name>.py with python/**/<name>.py', () => {
  const files = ['test/broker.test.js', 'src/broker/broker.js', 'src/db/adapter.js', 'test/free-port.test.js', 'python/tests/test_jcs.py', 'python/riftseal_verifier/jcs.py', 'python/riftseal_verifier/keys.py', 'README.md']
    .map((p, i) => textFile(p, ['+x'], { id: `h${i}` }));
  const r = rendered('file-diff', 'diff', diff(files));
  const at = r.render.sections.findIndex((x) => x.startsWith('test pairing'));
  assert.deepEqual(r.render.sections.slice(at, at + 9), [
    'test pairing (not normative): 3 test files, 4 source files changed',
    '  test test/broker.test.js: source changed: src/broker/broker.js',
    '  test test/free-port.test.js: no source file of this name changed in this diff',
    '  test python/tests/test_jcs.py: source changed: python/riftseal_verifier/jcs.py',
    '  source src/broker/broker.js: test changed: test/broker.test.js',
    '  source src/db/adapter.js: no test file of this name changed in this diff',
    '  source python/riftseal_verifier/jcs.py: test changed: python/tests/test_jcs.py',
    '  source python/riftseal_verifier/keys.py: no test file of this name changed in this diff',
    'file: test/broker.test.js (text)',
  ]);
});

// ---- 4 (audit M16): the HTTP frame and the action_digest ----

const enc = (s) => new TextEncoder().encode(s);
const D32 = (n) => new Uint8Array(32).fill(n);
const POLICY = new Map([['classification_labels', ['public', 'internal']], ['classification_table', new Map()], ['split_threshold_hunks', 50], ['split_threshold_files', 20]]);
const pkgOf = (binding) => ({ bindings: [binding], policyDigest: D32(1), mandateDigest: D32(2), workloadId: 'spiffe://riftseal.test/workload/wl-test-1', executorId: 'exec-test-1', expiresAt: 1800000000, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }], salt: (i) => new Uint8Array(16).fill(i + 1) });
const BODY = '{"sha":"0"}';
const frame = ({ method = 'PATCH', target = '/repos/o/r/git/refs/heads/b0', host = 'api.github.com', type = 'application/json', body = BODY } = {}) => enc(`${method} ${target} HTTP/1.1\r\nHost: ${host}\r\nContent-Type: ${type}\r\nContent-Length: ${enc(body).length}\r\n\r\n${body}`);
const sealHttp = (raw, binding = httpBinding({ host: 'api.github.com', method: 'PATCH', path: '/repos/o/r/git/refs/heads/b0', body: BODY, domain: 'github:o/r' }), ctx = { policy: POLICY }) => {
  try { return { sealed: Boolean(preSeal({ package: pkgOf(binding), frames: [{ kind: 'http', raw }], target: { classification: 'internal' } }, ctx).digest) }; } catch (e) {
    if (!(e instanceof PreSealError)) throw e;
    return { rule: e.rule };
  }
};

test('render-hardening-1 (4, audit M16): the sealer matches the recorded HTTP frame to the binding action_digest (MIP-WIRE-3); a frame differing in body, path, host, method, query or content-type is not SEALED', () => {
  assert.deepEqual(sealHttp(frame()), { sealed: true });
  assert.deepEqual(sealHttp(frame({ target: 'https://api.github.com/repos/o/r/git/refs/heads/b0' })), { sealed: true }, 'absolute-form names the scheme');
  const cases = {
    body: frame({ body: '{"sha":"1"}' }), path: frame({ target: '/repos/o/r/git/refs/heads/main' }), host: frame({ host: 'evil.test' }),
    method: frame({ method: 'POST' }), query: frame({ target: '/repos/o/r/git/refs/heads/b0?force=true' }), content_type: frame({ type: 'application/merge-patch+json' }),
    scheme: frame({ target: 'http://api.github.com/repos/o/r/git/refs/heads/b0' }),
  };
  const got = Object.fromEntries(Object.entries(cases).map(([k, raw]) => [k, sealHttp(raw).rule ?? 'SEALED']));
  assert.deepEqual(got, Object.fromEntries(Object.keys(cases).map((k) => [k, 'MIP-WIRE-3'])));
  // a binding with a query: the frame's pairs, percent-decoded and in any order, give the same preimage; a declared secret query
  // field of the transform (`ctx.transform`) is dropped as in WIRE-2
  const request = { scheme: 'https', host: 'api.github.com', method: 'GET', path: '/search', query: [['q', 'a b'], ['page', '2']], contentType: null, body: null };
  const withQuery = bindingFor('http-api', { request }, { form: 'request', domain: 'github:o/r' });
  const get = (target) => enc(`GET ${target} HTTP/1.1\r\nHost: api.github.com\r\n\r\n`);
  const transform = new Map([['secret_query_fields', ['access_token']], ['time_query_fields', []]]);
  assert.deepEqual([
    sealHttp(get('/search?q=a%20b&page=2'), withQuery), sealHttp(get('/search?page=2&q=a%20b'), withQuery),
    sealHttp(get('/search?q=a%20b&page=3'), withQuery), sealHttp(get('/search?q=a%20b&page=2&access_token=x'), withQuery, { policy: POLICY, transform }),
    sealHttp(get('/search?q=%E0%A4%A'), withQuery),
  ], [{ sealed: true }, { sealed: true }, { rule: 'MIP-WIRE-3' }, { sealed: true }, { rule: 'MIP-WIRE-3' }]);
});

test('render-hardening-1 (4, audit M16): the frame headers outside WIRE-2 never go out; semakor-1 (U-218): a seal request whose request binding has no recorded frame (frames: []) is not SEALED (E_SEAL_REJECTED, MIP-WIRE-3, $.frames), as the 12ap SealRequest vector now says', () => {
  const extra = enc(`PATCH /repos/o/r/git/refs/heads/b0 HTTP/1.1\r\nHost: api.github.com\r\nContent-Type: application/json\r\nX-Admin: true\r\nContent-Length: ${enc(BODY).length}\r\n\r\n${BODY}`);
  assert.deepEqual(sealHttp(extra), { sealed: true }, 'X-Admin is no WIRE-2 field; the broker serializes from the binding (MIP-WIRE-6, -7)');
  const binding = httpBinding({ host: 'api.github.com', method: 'PATCH', path: '/repos/o/r/git/refs/heads/b0', body: BODY, domain: 'github:o/r' });
  let e = null;
  try { preSeal({ package: pkgOf(binding), frames: [], target: { classification: 'internal' } }, { policy: POLICY }); } catch (x) { e = x; }
  assert.deepEqual([e instanceof PreSealError, e?.code, e?.rule, e?.fieldPath], [true, 'E_SEAL_REJECTED', 'MIP-WIRE-3', '$.frames']);
});

// ---- 5 (audit M17): one SQL action_digest ----

const PLAN = { statements: [{ sql: 'update public.accounts set balance = balance - $1 where id = $2', params: [10, 'a1'] }], tables: ['public.accounts'], sequences: [], intent: [], base: { kind: 'none' }, isolation: 'serializable', transactional: true };
const SESSION = { role: 'rs_exec', settings: { statement_timeout: '5000' } };
const plain = (o) => (o instanceof Map ? Object.fromEntries([...o].map(([k, v]) => [k, plain(v)])) : Array.isArray(o) ? o.map(plain) : o);
const hex = (b) => Buffer.from(b).toString('hex');

test('render-hardening-1 (5, audit M17): on one SQL package the DB adapter and the translator compute the same action_digest, and the DB material renders whole (every statement, parameter and field)', () => {
  const material = sqlMaterial(PLAN, SESSION, { 'public.accounts': { updated: 1 } });
  const adapter = hex(sqlBinding(material, 'db:rs_live').get('action_digest'));
  const translator = hex(materialDigest('sql', plain(material)));
  assert.equal(adapter, translator, 'one action_digest');
  const r = rendered('sql', 'request', plain(material));
  assert.deepEqual([r.translator.kind, r.approvable, r.humanRequired, r.autoEligible, r.render.unrendered], ['sql', true, true, false, []]);
  for (const line of ['statement 1: update public.accounts set balance = balance - $1 where id = $2', '  statement 1 parameter $1 = "10"', '  statement 1 parameter $2 = "a1"', 'tables: public.accounts', 'transactional: true'])
    assert.ok(r.render.sections.includes(line), line);
  const wide = rendered('sql', 'request', { ...plain(material), note: 'x' });
  assert.deepEqual(wide.render.unrendered, ['note: field outside the rendered SQL material, not shown']);
});

// ---- 6 (audit M11): the interrupted re-sign ----

for (const point of ['sign:after-policy', 'sign:renamed']) {
  test(`render-hardening-1 (6, audit M11): a re-sign interrupted at ${point} is rolled back; the mandate signed before stays valid, the preflight names the open sign, and the next sign is version 2 chained to version 1`, async () => {
    const gw = await githubWorld();
    addPrApp(gw);
    const m = await machine(gw);
    try {
      assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
      assert.equal((await provision(gw, m, ['apps'])).code, 0);
      assert.equal((await provision(gw, m, ['writers'])).code, 0);
      m.env.RIFTSEAL_VISIBLE_PATHS = 'src/';
      assert.equal((await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } })).code, 0);
      const file = (f) => join(m.runtimeDir, f);
      const bytesOf = () => Object.fromEntries(['policy.cose', 'mandate.cose', 'mandate-history.cose'].map((f) => [f, readFileSync(file(f)).toString('hex')]));
      const payload = (f) => decode(decode(new Uint8Array(readFileSync(file(f))))[2]);
      const v1 = bytesOf();
      const v1Digest = hex(payload('mandate-history.cose').get('mandate_digest'));
      m.env.RIFTSEAL_VISIBLE_PATHS = 'src/, docs/';
      const cut = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' }, faults: { crashAt: point } });
      assert.equal(cut.code, 'interrupted');
      const pre = mandateHistoryCheck({ RIFTSEAL_RUNTIME_DIR: m.runtimeDir }, m.baseDir, gw.now);
      assert.deepEqual([pre.ok, /a sign is open in the provisioning journal \(mandate_version 2\)/.test(pre.detail ?? '')], [false, true], pre.detail);
      const again = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
      assert.equal(again.code, 0, again.err);
      assert.match(again.out, /^sign: an interrupted sign \(mandate_version 2\) was rolled back: every runtime file it wrote is back at its old content, and the mandate signed before stays the valid one$/m);
      assert.deepEqual([payload('mandate.cose').get('mandate_version'), hex(payload('mandate-history.cose').get('previous_mandate_digest') ?? new Uint8Array())], [2, v1Digest], 'version 2, chained to version 1');
      assert.notDeepEqual(bytesOf(), v1);
      assert.deepEqual(readdirSync(m.runtimeDir).filter((n) => /\.sign\.(staged|old)$/.test(n) || /^mandate-history-archive\.[1-9]/.test(n)), [], 'no staged or backup file, one archived element');
    } finally { m.cleanup(); await gw.close(); }
  });
}

boundedAfter();
