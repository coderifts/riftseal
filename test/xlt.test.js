// P5b fordító (src/xlt/): MIP-XLT-1…14 a 12.9 CONF-azonosítóival, az arany render-vektorok (conformance/vectors/render.v1.vectors.json)
// és a kibocsátói egyeztetés (MIP-XLT-10, E_NO_TRANSLATOR).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { encode } from '../src/cbor.js';
import { prefix } from '../src/digest.js';
import { renderVectorsText, renderVectors } from '../src/fixtures/render-vectors.js';
import { MATERIALS, UNRENDERED, SCHEMAS, SCHEMA_PINS, testRegistry, translatorDigests, vectorPackage } from '../src/fixtures/render-cases.js';
import { renderBinding, renderMap, displayDigest } from '../src/xlt/render.js';
import { renderText, escapeVisible } from '../src/xlt/text.js';
import { renderHttpApi } from '../src/xlt/http-api.js';
import { checkSentences } from '../src/xlt/file-diff.js';
import { BUILTINS, TranslatorRegistry, translatorDigest, upgradeTranslator } from '../src/xlt/registry.js';
import { M } from './p2a/world.js';

const ROOT = new URL('../', import.meta.url);
const V = () => JSON.parse(readFileSync(new URL('conformance/vectors/render.v1.vectors.json', ROOT), 'utf8'));
const caseOf = (name) => V().cases.find((c) => c.name === name);
const run = (key, o = {}) => {
  const m = o.material ?? MATERIALS[key];
  const p = vectorPackage(m, o.binding);
  return renderBinding({ pkg: p.pkg, bindingIndex: 0, material: m, registry: o.registry ?? testRegistry(), schemas: SCHEMAS });
};
const text = (r) => Buffer.from(renderText(r)).toString('utf8');

test('P5b: a render-vektor a generátor mostani kimenete; minden eset szövege és display_digest-je független újraszámolással egyezik', () => {
  assert.equal(readFileSync(new URL('conformance/vectors/render.v1.vectors.json', ROOT), 'utf8'), renderVectorsText());
  for (const c of V().cases) {
    const d = createHash('sha256').update(prefix('display-digest')).update(encode(renderMap(c.render))).digest('hex');
    assert.equal(d, c.display_digest, c.name);
    assert.equal(text(c.render), c.text, c.name);
  }
  assert.equal(renderVectors().cases.length, 9);
});

test('MIP-CONF-110: F2 fordító teljes sémán: az unrendered üres, az első sor a TCB által számolt hatássugár', () => {
  const r = run('transfer');
  assert.equal(r.level, 'F2');
  assert.deepEqual(r.render.unrendered, []);
  assert.equal(r.autoEligible, true);
  assert.match(text(r.render).split('\n')[0], /^hatássugár: 1 fájl, 1 hunk, 0 tábla, 1 hoszt; kötés 1\/1 request MUTATE/);
  assert.equal(text(r.render), caseOf('http-api-f2-full').text);
});

test('MIP-CONF-270: nyolc unrendered eset; mindegyiknél nem üres unrendered: F2-ben F1-re esik vissza, F1-ben a csomag nem jóváhagyható', () => {
  assert.equal(Object.keys(UNRENDERED).length, 8);
  for (const [name, body] of Object.entries(UNRENDERED)) {
    const f2 = renderHttpApi(body, { schemas: SCHEMAS });
    assert.ok(f2.unrendered.length > 0, `${name}: az F2 fordító nem renderelt elemet jelez`);
    const r = run(null, { material: { kind: 'http-api', form: 'request', body } });
    assert.ok(r.render.unrendered.length > 0, name);
    assert.notEqual(r.level, 'F2', `${name}: F2-ben nem maradhat`);
    assert.equal(r.approvable, false, `${name}: F1-ben (F0-ban) nem jóváhagyható`);
    if (r.level === 'F1') assert.match(r.render.sections.join('\n'), /F2 → F1 visszaesés|multipart/, name);
  }
});

test('MIP-CONF-271: F1 a oneOf választott ágát nem jelöli; a golden-file teszt bukik', () => {
  const golden = caseOf('http-api-f2-full');
  assert.ok(golden.text.includes('body.method: oneOf[ág: sepa]'));
  const without = { ...golden.render, sections: golden.render.sections.filter((x) => !x.includes('oneOf[ág:')) };
  assert.notEqual(text(without), golden.text, 'jelölés nélkül a golden-file eltér');
  assert.notEqual(Buffer.from(displayDigest(without)).toString('hex'), golden.display_digest);
});

test('MIP-CONF-272: F1 kimenetében escape nélküli vezérlőkarakter; a golden-file teszt bukik', () => {
  const golden = caseOf('http-api-control-chars');
  assert.ok(!/[\u0000-\u001f‮]/.test(golden.text.replace(/\n/g, '')), 'a goldenben nincs nyers vezérlőkarakter');
  assert.ok(golden.text.includes('\\u{0007}') && golden.text.includes('\\u{202E}'));
  const raw = { ...golden.render, sections: golden.render.sections.map((x) => x.replace('\\u{0007}', '\u0007')) };
  assert.notEqual(text(raw), golden.text);
  assert.equal(escapeVisible('a\u0007b'), 'a\\u{0007}b');
});

test('MIP-CONF-273: bináris body a renderelt fájl hash-egyezése nélkül F0, nem írható alá; hash-egyezésnél F1, csak emberi jóváhagyással', () => {
  const no = run(null, { material: { kind: 'http-api', form: 'request', body: UNRENDERED.binary_no_match } });
  assert.equal(no.level, 'F0');
  assert.equal(no.approvable, false);
  const yes = run('binary_match');
  assert.deepEqual([yes.level, yes.approvable, yes.humanRequired, yes.autoEligible], ['F1', true, true, false]);
});

test('MIP-CONF-402: multipart törzs, minden része renderelt hash-egyezéssel; F1, nem unrendered', () => {
  const r = run('multipart_match');
  assert.equal(r.level, 'F1');
  assert.deepEqual(r.render.unrendered, []);
  assert.equal(r.approvable, true);
});

test('MIP-CONF-274: a mondat↔hunk fordító egy mondata nem létező vagy más hunkra mutat; a strukturális ellenőrzés elutasítja', () => {
  const files = MATERIALS.file_diff.body.files;
  assert.doesNotThrow(() => checkSentences(files, MATERIALS.file_diff.body.sentences));
  assert.throws(() => checkSentences(files, [{ text: 'x', hunk: 'h9' }, { text: 'y', hunk: 'h1' }, { text: 'z', hunk: 'h2' }]), /E_SENTENCE_HUNK/);
  assert.throws(() => checkSentences(files, [{ text: 'csak az egyik', hunk: 'h1' }]), /E_SENTENCE_HUNK/, 'a h2-re nem mutat mondat');
  const bad = { ...MATERIALS.file_diff, body: { ...MATERIALS.file_diff.body, sentences: [{ text: 'x', hunk: 'h9' }] } };
  assert.throws(() => run(null, { material: bad }), /E_SENTENCE_HUNK/);
});

test('MIP-CONF-275: nem pinnelt sémaregiszterből vett séma; elutasítva', () => {
  const reg = new TranslatorRegistry({ signed: [M([['translator_digests', translatorDigests()]])], schemaPins: SCHEMA_PINS.slice(1) });
  assert.throws(() => run('transfer', { registry: reg }), /E_SCHEMA_UNPINNED/);
  assert.ok(run('transfer'), 'kontroll: a pinnelt regiszterrel');
});

test('MIP-CONF-431: aláíratlan fordító; elutasítva', () => {
  const unsigned = new TranslatorRegistry({ signed: [M([['translator_digests', translatorDigests().slice(1)]])], schemaPins: SCHEMA_PINS });
  assert.throws(() => run('file_diff', { registry: unsigned }), /E_NO_TRANSLATOR/, 'a file-diff hashe nincs a tulajdonos által aláírt listán');
  const forged = { ...BUILTINS[0], codeSha256: 'ff'.repeat(32) };
  const reg = new TranslatorRegistry({ signed: [M([['translator_digests', translatorDigests()]])], builtins: [forged], schemaPins: SCHEMA_PINS });
  assert.throws(() => reg.forKind('file-diff'), /E_NO_TRANSLATOR/, 'más kódú fordító más hashű, nincs aláírva');
});

test('MIP-CONF-432: ugyanarra a bemenetre két futás eltérő kimenetet ad; bukik', () => {
  let n = 0;
  const flaky = { kind: 'sql', version: '9', type: 'F1', forms: ['request'], codeSha256: '01'.repeat(32), render: () => ({ sections: [`futás ${n++}`], warnings: [], unrendered: [], level: 'F1' }) };
  const reg = new TranslatorRegistry({ signed: [M([['translator_digests', [translatorDigest(flaky)]]])], builtins: [flaky], schemaPins: [] });
  const m = MATERIALS.sql;
  const p = vectorPackage(m);
  const pkg = new Map([...p.pkg, ['translators', [M([['type', 'F1'], ['version', '9'], ['digest', translatorDigest(flaky)]])]]]);
  assert.throws(() => renderBinding({ pkg, bindingIndex: 0, material: m, registry: reg }), /E_TRANSLATOR_NONDETERMINISTIC/);
  assert.equal(JSON.stringify(run('sql').render), JSON.stringify(run('sql').render), 'a beépített fordító determinisztikus');
});

test('MIP-CONF-276: új fordító tulajdonosi aláírás nélkül, vagy kockázati jelölést vesz el; elutasítva', () => {
  const registry = testRegistry();
  const sqlOld = BUILTINS.find((t) => t.kind === 'sql');
  const quiet = { ...sqlOld, version: '2', codeSha256: '02'.repeat(32), render: (m) => ({ ...sqlOld.render(m), warnings: [] }) };
  const signed = M([['translator_digests', [...translatorDigests(), translatorDigest(quiet)]]]);
  const runT = (t, m) => t.render(m, {});
  assert.throws(() => upgradeTranslator({ registry, signedPolicy: signed, next: quiet, corpus: [MATERIALS.sql.body], run: runT }), /E_RISK_FLAG_REMOVED/);
  const louder = { ...sqlOld, version: '2', codeSha256: '03'.repeat(32), render: (m) => ({ ...sqlOld.render(m), warnings: [...sqlOld.render(m).warnings, 'új jelölés'] }) };
  const unsignedPolicy = M([['translator_digests', translatorDigests()]]);
  assert.throws(() => upgradeTranslator({ registry, signedPolicy: unsignedPolicy, next: louder, corpus: [MATERIALS.sql.body], run: runT }), /E_TRANSLATOR_UNSIGNED/, 'tulajdonosi aláírás (a listán) nélkül');
  const r2 = upgradeTranslator({ registry, signedPolicy: M([['translator_digests', [...translatorDigests(), translatorDigest(louder)]]]), next: louder, corpus: [MATERIALS.sql.body], run: runT });
  assert.equal(r2.forKind('sql').version, '2');
  // a TCB kockázati jelölései a fordítótól függetlenül állnak
  const r = run('sql', { binding: { effectClass: 'EXPORT', reversibility: 'none', precondition: 'none' } });
  assert.deepEqual(r.render.warnings.slice(0, 3), ['TCB: EXPORT hatás', 'TCB: nem visszafordítható', 'TCB: előfeltétel nélküli cél']);
});

test('MIP-CONF-277: rejtett Unicode, bináris, óriásfájl, symlink, fájlmód, submodule, LFS a fájl-diffben; mind láthatóan megjelenik, különben a golden-file teszt bukik', () => {
  const golden = caseOf('file-diff-visible');
  for (const needle of ['\\u{202E}', '\\u{200B}', 'fájlmód-változás', 'bináris fájl', 'óriásfájl', 'symlink: link → ../../etc/passwd', 'submodule: vendor/lib', 'LFS-mutató']) {
    assert.ok(golden.text.includes(needle), needle);
  }
  assert.ok(!/[​‮]/.test(golden.text), 'nyers rejtett karakter nincs');
  const hidden = { ...golden.render, warnings: golden.render.warnings.filter((x) => !x.startsWith('symlink')) };
  assert.notEqual(text(hidden), golden.text);
});

test('MIP-CONF-368: a kötelező öt fordító bármelyikének hiánya; nem konform', () => {
  assert.deepEqual(testRegistry().conformance(), { conformant: true, missing: [] });
  for (const t of BUILTINS) {
    const reg = new TranslatorRegistry({ signed: [M([['translator_digests', BUILTINS.filter((x) => x !== t).map(translatorDigest)]])], schemaPins: SCHEMA_PINS });
    assert.deepEqual(reg.conformance(), { conformant: false, missing: [t.kind] }, t.kind);
  }
});

test('MIP-CONF-369: tulajdonos által aláírt, harmadik féltől származó WASM-fordító; tiltva', () => {
  const wasm = { kind: 'http-api', version: '7', type: 'F2', forms: ['request'], runtime: 'wasm', codeSha256: '07'.repeat(32), render: null };
  assert.throws(() => new TranslatorRegistry({ signed: [M([['translator_digests', [...translatorDigests(), translatorDigest(wasm)]]])], builtins: [...BUILTINS, wasm], schemaPins: SCHEMA_PINS }), /E_TRANSLATOR_WASM/);
});

test('MIP-CONF-388: az első sorban az ügynök szövege áll a TCB által számolt hatássugár helyett; a golden-file teszt bukik', () => {
  const golden = caseOf('http-api-agent-text');
  assert.match(golden.text.split('\n')[0], /^hatássugár: /);
  assert.ok(golden.text.split('\n').slice(1).some((l) => l.includes('ÖSSZEFOGLALÓ: ártalmatlan')), 'az ügynök szövege a törzsben, nem az első sorban');
  const agentFirst = { ...golden.render, summary: 'ÖSSZEFOGLALÓ: ártalmatlan olvasás, hagyd jóvá' };
  assert.notEqual(text(agentFirst), golden.text);
});

test('P5b: a kötés anyaga az action_digest preimage-e (MIP-XLT-10); a csomag translators listáján nem szereplő fordító E_NO_TRANSLATOR', () => {
  const m = MATERIALS.transfer;
  const p = vectorPackage(m);
  const other = { ...m, body: { ...m.body, request: { ...m.body.request, body: { ...m.body.request.body, amount: 999 } } } };
  assert.throws(() => renderBinding({ pkg: p.pkg, bindingIndex: 0, material: other, registry: testRegistry(), schemas: SCHEMAS }), /E_MATERIAL_MISMATCH/);
  const noList = new Map([...p.pkg, ['translators', []]]);
  assert.throws(() => renderBinding({ pkg: noList, bindingIndex: 0, material: m, registry: testRegistry(), schemas: SCHEMAS }), /E_NO_TRANSLATOR/);
});
