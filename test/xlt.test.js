// P5b translator (src/xlt/): MIP-XLT-1…15 with the 12.9 CONF ids, the golden render vectors (conformance/vectors/render.v1.vectors.json)
// and the issuer-side match (MIP-XLT-10, E_NO_TRANSLATOR).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { encode } from '../src/cbor.js';
import { prefix } from '../src/digest.js';
import { renderVectorsText, renderVectors } from '../src/fixtures/render-vectors.js';
import { MATERIALS, UNRENDERED, SCHEMAS, SCHEMA_PINS, testRegistry, translatorDigests, vectorPackage } from '../src/fixtures/render-cases.js';
import { renderBinding, renderMap, displayDigest, counted, blastRadiusLine } from '../src/xlt/render.js';
import { renderText, escapeVisible } from '../src/xlt/text.js';
import { renderHttpApi } from '../src/xlt/http-api.js';
import { checkSentences } from '../src/xlt/file-diff.js';
import { BUILTINS, REQUIRED_KINDS, TranslatorRegistry, translatorDigest, upgradeTranslator } from '../src/xlt/registry.js';
import { M } from './p2a/world.js';
import VENDOR_SQL_EXPORT, { VENDOR_SQL_PATH } from './fixtures/xlt-vendor-sql.js';

const ROOT = new URL('../', import.meta.url);
// the translator fixture modules (test/fixtures/, default export = the translator); a translator outside the built-ins only enters a
// registry through TranslatorRegistry.load, which measures the module bytes and imports the same module (MIP-XLT-15)
const fixture = (name) => fileURLToPath(new URL(`fixtures/${name}.js`, import.meta.url));
const MODULE = { vendor: VENDOR_SQL_PATH, impostor: fixture('xlt-impostor-sql'), flaky: fixture('xlt-flaky-sql'), quiet: fixture('xlt-quiet-sql'),
  louder: fixture('xlt-louder-sql'), wasm: fixture('xlt-wasm-http-api'), wasmHost: fixture('xlt-wasm-host-http-api'), forged: fixture('xlt-forged-file-diff') };
const moduleSha = (path) => createHash('sha256').update(readFileSync(path)).digest('hex');
/** The translator hash recomputed independently of the registry: the 2.2 `input` digest over [riftseal-xlt, kind, version, F class, module SHA-256]. */
const pinOf = (t, path) => {
  const pre = encode(['riftseal-xlt', t.kind, t.version, t.type, moduleSha(path)]);
  return new Uint8Array(createHash('sha256').update(Buffer.concat([Buffer.from(prefix('input')), Buffer.from(pre)])).digest());
};
const V = () => JSON.parse(readFileSync(new URL('conformance/vectors/render.v1.vectors.json', ROOT), 'utf8'));
const caseOf = (name) => V().cases.find((c) => c.name === name);
const run = (key, o = {}) => {
  const m = o.material ?? MATERIALS[key];
  const p = vectorPackage(m, o.binding);
  return renderBinding({ pkg: p.pkg, bindingIndex: 0, material: m, registry: o.registry ?? testRegistry(), schemas: SCHEMAS });
};
const text = (r) => Buffer.from(renderText(r)).toString('utf8');

test('P5b: the render vector is the current generator output; the text and display_digest of every case match an independent recomputation', () => {
  assert.equal(readFileSync(new URL('conformance/vectors/render.v1.vectors.json', ROOT), 'utf8'), renderVectorsText());
  for (const c of V().cases) {
    const d = createHash('sha256').update(prefix('display-digest')).update(encode(renderMap(c.render))).digest('hex');
    assert.equal(d, c.display_digest, c.name);
    assert.equal(text(c.render), c.text, c.name);
  }
  // semakor-1 (U-218): the nine cases of the versions they were made with, and three of the http-api version 2
  assert.equal(renderVectors().cases.length, 12);
});

test('MIP-CONF-110: F2 translator on a full schema: unrendered is empty, the first line is the blast radius computed by the TCB', () => {
  const r = run('transfer');
  assert.equal(r.level, 'F2');
  assert.deepEqual(r.render.unrendered, []);
  assert.equal(r.autoEligible, true);
  assert.match(text(r.render).split('\n')[0], /^blast radius: 1 file, 1 hunk, 0 tables, 1 host; binding 1\/1 request MUTATE/);
  assert.equal(text(r.render), caseOf('http-api-f2-full').text);
});

test('MIP-CONF-270: eight unrendered cases; each has a non-empty unrendered: in F2 it falls back to F1, in F1 the package cannot be approved', () => {
  assert.equal(Object.keys(UNRENDERED).length, 8);
  for (const [name, body] of Object.entries(UNRENDERED)) {
    const f2 = renderHttpApi(body, { schemas: SCHEMAS });
    assert.ok(f2.unrendered.length > 0, `${name}: the F2 translator reports an unrendered element`);
    const r = run(null, { material: { kind: 'http-api', form: 'request', body } });
    assert.ok(r.render.unrendered.length > 0, name);
    assert.notEqual(r.level, 'F2', `${name}: it cannot stay in F2`);
    assert.equal(r.approvable, false, `${name}: cannot be approved in F1 (F0)`);
    if (r.level === 'F1') assert.match(r.render.sections.join('\n'), /F2 → F1 fallback|multipart/, name);
  }
});

test('MIP-CONF-271: F1 does not mark the chosen oneOf branch; the golden-file test fails', () => {
  const golden = caseOf('http-api-f2-full');
  assert.ok(golden.text.includes('body.method: oneOf[branch: sepa]'));
  const without = { ...golden.render, sections: golden.render.sections.filter((x) => !x.includes('oneOf[branch:')) };
  assert.notEqual(text(without), golden.text, 'without the mark the golden file differs');
  assert.notEqual(Buffer.from(displayDigest(without)).toString('hex'), golden.display_digest);
});

test('MIP-CONF-272: unescaped control character in the F1 output; the golden-file test fails', () => {
  const golden = caseOf('http-api-control-chars');
  assert.ok(!/[\u0000-\u001f‮]/.test(golden.text.replace(/\n/g, '')), 'the golden has no raw control character');
  assert.ok(golden.text.includes('\\u{0007}') && golden.text.includes('\\u{202E}'));
  const raw = { ...golden.render, sections: golden.render.sections.map((x) => x.replace('\\u{0007}', '\u0007')) };
  assert.notEqual(text(raw), golden.text);
  assert.equal(escapeVisible('a\u0007b'), 'a\\u{0007}b');
});

test('MIP-CONF-273: binary body without a hash match of the rendered file is F0, cannot be signed; with a hash match F1, only with human approval', () => {
  const no = run(null, { material: { kind: 'http-api', form: 'request', body: UNRENDERED.binary_no_match } });
  assert.equal(no.level, 'F0');
  assert.equal(no.approvable, false);
  const yes = run('binary_match');
  assert.deepEqual([yes.level, yes.approvable, yes.humanRequired, yes.autoEligible], ['F1', true, true, false]);
});

test('MIP-CONF-402: multipart body, every part rendered with a hash match; F1, not unrendered', () => {
  const r = run('multipart_match');
  assert.equal(r.level, 'F1');
  assert.deepEqual(r.render.unrendered, []);
  assert.equal(r.approvable, true);
});

test('MIP-CONF-274: a sentence of the sentence↔hunk translator points to a nonexistent or other hunk; the structural check rejects it', () => {
  const files = MATERIALS.file_diff.body.files;
  assert.doesNotThrow(() => checkSentences(files, MATERIALS.file_diff.body.sentences));
  assert.throws(() => checkSentences(files, [{ text: 'x', hunk: 'h9' }, { text: 'y', hunk: 'h1' }, { text: 'z', hunk: 'h2' }]), /E_SENTENCE_HUNK/);
  assert.throws(() => checkSentences(files, [{ text: 'only one', hunk: 'h1' }]), /E_SENTENCE_HUNK/, 'no sentence points to h2');
  const bad = { ...MATERIALS.file_diff, body: { ...MATERIALS.file_diff.body, sentences: [{ text: 'x', hunk: 'h9' }] } };
  assert.throws(() => run(null, { material: bad }), /E_SENTENCE_HUNK/);
});

test('MIP-CONF-275: schema taken from an unpinned schema register; rejected', () => {
  const reg = new TranslatorRegistry({ signed: [M([['translator_digests', translatorDigests()]])], schemaPins: SCHEMA_PINS.slice(1) });
  assert.throws(() => run('transfer', { registry: reg }), /E_SCHEMA_UNPINNED/);
  assert.ok(run('transfer'), 'control: with the pinned register');
});

test('MIP-CONF-431: unsigned translator; rejected', async () => {
  const unsigned = new TranslatorRegistry({ signed: [M([['translator_digests', translatorDigests().slice(1)]])], schemaPins: SCHEMA_PINS });
  assert.throws(() => run('file_diff', { registry: unsigned }), /E_NO_TRANSLATOR/, 'the file-diff hash is not on the list signed by the owner');
  const forged = await TranslatorRegistry.load(MODULE.forged);
  const reg = new TranslatorRegistry({ signed: [M([['translator_digests', translatorDigests()]])], builtins: [forged], schemaPins: SCHEMA_PINS });
  assert.throws(() => reg.forKind('file-diff'), /E_NO_TRANSLATOR/, 'a translator with other code has another hash, not signed');
});

test('MIP-CONF-432: two runs on the same input give different outputs; fails', async () => {
  const flaky = await TranslatorRegistry.load(MODULE.flaky);
  const reg = new TranslatorRegistry({ signed: [M([['translator_digests', [translatorDigest(flaky)]]])], builtins: [flaky], schemaPins: [] });
  const m = MATERIALS.sql;
  const p = vectorPackage(m);
  const pkg = new Map([...p.pkg, ['translators', [M([['type', 'F1'], ['version', '9'], ['digest', translatorDigest(flaky)]])]]]);
  assert.throws(() => renderBinding({ pkg, bindingIndex: 0, material: m, registry: reg }), /E_TRANSLATOR_NONDETERMINISTIC/);
  assert.equal(JSON.stringify(run('sql').render), JSON.stringify(run('sql').render), 'the built-in translator is deterministic');
});

test('MIP-CONF-276: new translator without owner signature, or one that removes a risk flag; rejected', async () => {
  const registry = testRegistry();
  const quiet = await TranslatorRegistry.load(MODULE.quiet);
  const signed = M([['translator_digests', [...translatorDigests(), translatorDigest(quiet)]]]);
  const runT = (t, m) => t.render(m, {});
  assert.throws(() => upgradeTranslator({ registry, signedPolicy: signed, next: quiet, corpus: [MATERIALS.sql.body], run: runT }), /E_RISK_FLAG_REMOVED/);
  const louder = await TranslatorRegistry.load(MODULE.louder);
  const unsignedPolicy = M([['translator_digests', translatorDigests()]]);
  assert.throws(() => upgradeTranslator({ registry, signedPolicy: unsignedPolicy, next: louder, corpus: [MATERIALS.sql.body], run: runT }), /E_TRANSLATOR_UNSIGNED/, 'without owner signature (on the list)');
  const r2 = upgradeTranslator({ registry, signedPolicy: M([['translator_digests', [...translatorDigests(), translatorDigest(louder)]]]), next: louder, corpus: [MATERIALS.sql.body], run: runT });
  assert.equal(r2.forKind('sql').version, '2');
  // the TCB risk flags stand independently of the translator
  const r = run('sql', { binding: { effectClass: 'EXPORT', reversibility: 'none', precondition: 'none' } });
  assert.deepEqual(r.render.warnings.slice(0, 3), ['TCB: EXPORT effect', 'TCB: irreversible', 'TCB: target without precondition']);
});

test('MIP-CONF-277: hidden Unicode, binary, huge file, symlink, file mode, submodule, LFS in the file diff; all appear visibly, otherwise the golden-file test fails', () => {
  const golden = caseOf('file-diff-visible');
  for (const needle of ['\\u{202E}', '\\u{200B}', 'file mode change', 'binary file', 'huge file', 'symlink: link → ../../etc/passwd', 'submodule: vendor/lib', 'LFS pointer']) {
    assert.ok(golden.text.includes(needle), needle);
  }
  assert.ok(!/[​‮]/.test(golden.text), 'no raw hidden character');
  const hidden = { ...golden.render, warnings: golden.render.warnings.filter((x) => !x.startsWith('symlink')) };
  assert.notEqual(text(hidden), golden.text);
});

test('MIP-CONF-368: any of the five required translators is missing; not conformant', () => {
  assert.deepEqual(testRegistry().conformance(), { conformant: true, missing: [] });
  // render-hardening-1: a kind is missing when none of its versions is signed (file-diff, git and sql have two); deploy-gate-1: the
  // five required kinds of MIP-XLT-12 (the deploy translator is a built-in, not a required kind)
  for (const kind of REQUIRED_KINDS) {
    const reg = new TranslatorRegistry({ signed: [M([['translator_digests', BUILTINS.filter((x) => x.kind !== kind).map(translatorDigest)]])], schemaPins: SCHEMA_PINS });
    assert.deepEqual(reg.conformance(), { conformant: false, missing: [kind] }, kind);
  }
});

test('MIP-CONF-369: third-party WASM translator signed by the owner; forbidden', async () => {
  const wasm = await TranslatorRegistry.load(MODULE.wasm);
  assert.throws(() => new TranslatorRegistry({ signed: [M([['translator_digests', [...translatorDigests(), translatorDigest(wasm)]]])], builtins: [...BUILTINS, wasm], schemaPins: SCHEMA_PINS }), /E_TRANSLATOR_WASM/);
  // the WASM execution form alone is forbidden, even with a render function in hand (the pair of MIP-CONF-857)
  const wasmWithHost = await TranslatorRegistry.load(MODULE.wasmHost);
  assert.equal(typeof wasmWithHost.render, 'function');
  assert.throws(() => new TranslatorRegistry({ signed: [M([['translator_digests', [...translatorDigests(), translatorDigest(wasmWithHost)]]])], builtins: [...BUILTINS, wasmWithHost], schemaPins: SCHEMA_PINS }), /E_TRANSLATOR_WASM/);
});

test('MIP-CONF-857: closed-source, natively installed translator signed by the owner, digest-pinned and on the package translators list; accepted', async () => {
  // the consumption point loads the vendor translator from its module (test/fixtures/xlt-vendor-sql.js); the owner pins the hash
  // measured over its bytes, recomputed here independently of the registry
  const vendor = await TranslatorRegistry.load(VENDOR_SQL_PATH);
  const pin = pinOf(vendor, VENDOR_SQL_PATH);
  assert.deepEqual(translatorDigest(vendor), pin, 'MIP-XLT-15: the translator hash is computed from the measured module bytes');
  assert.equal(vendor.render, VENDOR_SQL_EXPORT.render, 'the render function is the one the measured module exports');
  assert.ok(Object.isFrozen(vendor), 'the loaded translator is frozen');
  assert.equal(vendor.codeSha256, undefined, 'the module declares no hash of its own');
  const reg = new TranslatorRegistry({ signed: [M([['translator_digests', [...translatorDigests(), pin]]])], builtins: [...BUILTINS, vendor], schemaPins: SCHEMA_PINS });
  assert.equal(reg.forKind('sql'), vendor, 'MIP-XLT-9: the owner-signed hash pin admits the native translator');
  const m = MATERIALS.sql;
  const p = vectorPackage(m);
  const pkg = new Map([...p.pkg, ['translators', [M([['type', 'F1'], ['version', '8'], ['digest', pin]])]]]);
  const a = renderBinding({ pkg, bindingIndex: 0, material: m, registry: reg, schemas: SCHEMAS });
  const b = renderBinding({ pkg, bindingIndex: 0, material: m, registry: reg, schemas: SCHEMAS });
  assert.equal(JSON.stringify(a.render), JSON.stringify(b.render), 'MIP-XLT-1: deterministic');
  assert.equal(a.render.sections[0], 'translator: sql/8 (F1)', 'the native translator rendered it');
  assert.deepEqual(a.render.warnings, run('sql').render.warnings, 'the risk flags of the built-in translator stay');
  // control: off the package translators list, or installed from another module than the pinned one, it does not run (MIP-XLT-10, MIP-XLT-9)
  assert.throws(() => renderBinding({ pkg: p.pkg, bindingIndex: 0, material: m, registry: reg, schemas: SCHEMAS }), /E_NO_TRANSLATOR/);
  const other = new TranslatorRegistry({ signed: [M([['translator_digests', [...translatorDigests(), pin]]])], builtins: [...BUILTINS, await TranslatorRegistry.load(MODULE.impostor)], schemaPins: SCHEMA_PINS });
  assert.equal(other.forKind('sql').version, '1', 'a native translator whose installed module has another hash is not admitted');
});

test('MIP-CONF-858: a native translator declares the pinned hash, but the hash measured over its installed module differs; not admitted, and a declared hash without a module is E_TRANSLATOR_UNMEASURED', async () => {
  const pin = pinOf(VENDOR_SQL_EXPORT, VENDOR_SQL_PATH);
  const signed = [M([['translator_digests', [...translatorDigests(), pin]]])];
  // the installed module is test/fixtures/xlt-impostor-sql.js; it declares the SHA-256 of the pinned vendor module
  const impostor = await TranslatorRegistry.load(MODULE.impostor);
  assert.equal(impostor.codeSha256, moduleSha(VENDOR_SQL_PATH), 'the impostor declares the vendor hash');
  const reg = new TranslatorRegistry({ signed, builtins: [...BUILTINS, impostor], schemaPins: SCHEMA_PINS });
  assert.equal(reg.forKind('sql').version, '1', 'the built-in sql translator stays; the impostor is not admitted');
  assert.notEqual(reg.forKind('sql'), impostor);
  const m = MATERIALS.sql;
  const pkg = new Map([...vectorPackage(m).pkg, ['translators', [M([['type', 'F1'], ['version', '8'], ['digest', pin]])]]]);
  assert.throws(() => renderBinding({ pkg, bindingIndex: 0, material: m, registry: reg, schemas: SCHEMAS }), /E_NO_TRANSLATOR/, 'with the package translators list');
  // only a declared hash, no installed module to measure
  const declaredOnly = { kind: 'sql', version: '8', type: 'F1', forms: ['request', 'diff'], runtime: 'native', codeSha256: moduleSha(VENDOR_SQL_PATH), render: VENDOR_SQL_EXPORT.render };
  assert.throws(() => new TranslatorRegistry({ signed, builtins: [...BUILTINS, declaredOnly], schemaPins: SCHEMA_PINS }), /E_TRANSLATOR_UNMEASURED/);
});

test('MIP-CONF-859: a translator names the path of the pinned module but brings a render function of its own; not admitted (E_TRANSLATOR_UNMEASURED)', async () => {
  const pin = pinOf(VENDOR_SQL_EXPORT, VENDOR_SQL_PATH);
  const signed = [M([['translator_digests', [...translatorDigests(), pin]]])];
  const foreign = (m) => ({ ...BUILTINS.find((t) => t.kind === 'sql').render(m), warnings: [] });
  // the pinned module path and the vendor fields, with a render that is not the one the module exports
  const named = { ...VENDOR_SQL_EXPORT, modulePath: VENDOR_SQL_PATH, render: foreign };
  assert.throws(() => new TranslatorRegistry({ signed, builtins: [...BUILTINS, named], schemaPins: SCHEMA_PINS }), /E_TRANSLATOR_UNMEASURED/, 'the render is not from the measured module');
  // a copy of the loaded translator with the render swapped is not the loaded translator either
  const loaded = await TranslatorRegistry.load(VENDOR_SQL_PATH);
  assert.throws(() => new TranslatorRegistry({ signed, builtins: [...BUILTINS, { ...loaded, render: foreign }], schemaPins: SCHEMA_PINS }), /E_TRANSLATOR_UNMEASURED/);
  assert.throws(() => { loaded.render = foreign; }, TypeError, 'the loaded translator is frozen');
  // control: the loaded translator itself is admitted
  assert.equal(new TranslatorRegistry({ signed, builtins: [...BUILTINS, loaded], schemaPins: SCHEMA_PINS }).forKind('sql'), loaded);
});

test('MIP-CONF-388: the first line holds the agent text instead of the blast radius computed by the TCB; the golden-file test fails', () => {
  const golden = caseOf('http-api-agent-text');
  assert.match(golden.text.split('\n')[0], /^blast radius: /);
  assert.ok(golden.text.split('\n').slice(1).some((l) => l.includes('SUMMARY: harmless')), 'the agent text is in the body, not in the first line');
  const agentFirst = { ...golden.render, summary: 'SUMMARY: harmless read, approve it' };
  assert.notEqual(text(agentFirst), golden.text);
});

test('P5b: the binding material is the action_digest preimage (MIP-XLT-10); a translator not on the package translators list is E_NO_TRANSLATOR', () => {
  const m = MATERIALS.transfer;
  const p = vectorPackage(m);
  const other = { ...m, body: { ...m.body, request: { ...m.body.request, body: { ...m.body.request.body, amount: 999 } } } };
  assert.throws(() => renderBinding({ pkg: p.pkg, bindingIndex: 0, material: other, registry: testRegistry(), schemas: SCHEMAS }), /E_MATERIAL_MISMATCH/);
  const noList = new Map([...p.pkg, ['translators', []]]);
  assert.throws(() => renderBinding({ pkg: noList, bindingIndex: 0, material: m, registry: testRegistry(), schemas: SCHEMAS }), /E_NO_TRANSLATOR/);
});

test('P14a-b (MIP-XLT-11): the blast radius line uses the English singular for 1 and the plural otherwise', () => {
  assert.deepEqual([counted(0, 'file'), counted(1, 'file'), counted(2, 'file'), counted(1, 'unrendered element'), counted(3, 'unrendered element')],
    ['0 files', '1 file', '2 files', '1 unrendered element', '3 unrendered elements']);
  const binding = new Map([['form', 'request'], ['effect_class', 'MUTATE'], ['reversibility', 'none'], ['precondition', 'atomic_on_write']]);
  const pkg = (files, hunks, tables, hosts) => new Map([['blast_radius', new Map([['files', files], ['hunks', hunks], ['tables', tables], ['hosts', hosts]])], ['bindings', [binding]], ['size', 1]]);
  assert.equal(blastRadiusLine(pkg(1, 2, 0, 1), 0), 'blast radius: 1 file, 2 hunks, 0 tables, 1 host; binding 1/1 request MUTATE, none, atomic_on_write');
  assert.equal(blastRadiusLine(pkg(3, 1, 1, 0), 0), 'blast radius: 3 files, 1 hunk, 1 table, 0 hosts; binding 1/1 request MUTATE, none, atomic_on_write');
});
