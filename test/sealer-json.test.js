// Covers: MIP-CONF-143, MIP-CONF-144, MIP-CONF-174, MIP-CONF-175, MIP-CONF-176, MIP-CONF-177, MIP-CONF-283, MIP-CONF-284,
// MIP-CONF-285, MIP-CONF-286, MIP-CONF-287, MIP-CONF-288, MIP-CONF-289, MIP-CONF-290, MIP-CONF-291, MIP-CONF-292, MIP-CONF-293,
// MIP-CONF-294, MIP-CONF-295, MIP-CONF-846, MIP-CONF-847.
// P6 2.1: the sealer's strict JSON parser (MIP-SEAL-1…9, RFC 8259 grammar): each forbidden input is rejected with the rule id,
// the EMILIA canonicalization vectors (conformance/external, by name) are run in full, and every golden JSON file under
// conformance/ is accepted unchanged.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { parseStrictJson, StrictJsonError, MAX_DEPTH } from '../src/sealer/strict-json.js';
import { canonicalBytes } from '../src/jcs.js';

const ROOT = new URL('../conformance/', import.meta.url).pathname;
const EMILIA = JSON.parse(readFileSync(join(ROOT, 'external/emilia-canonicalization.v1.json'), 'utf8'));
const vector = (id) => EMILIA.vectors.find((v) => v.id === id);

/** A dobott hiba szabálya (null, ha elfogadta). */
function ruleOf(input, o) {
  try { parseStrictJson(input, o); return null; } catch (e) {
    assert.ok(e instanceof StrictJsonError, `StrictJsonError expected, got ${e}`);
    assert.equal(e.code, 'E_SEAL_REJECTED');
    return e.rule;
  }
}

const nested = (n) => `${'{"d":'.repeat(n - 1)}{}${'}'.repeat(n - 1)}`;

const EMILIA_REJECT = [
  ['MIP-CONF-283', 'reject_duplicate_key_literal', 'MIP-SEAL-1'],
  ['MIP-CONF-284', 'reject_duplicate_key_escape_alias', 'MIP-SEAL-1'],
  ['MIP-CONF-285', 'reject_duplicate_key_nested', 'MIP-SEAL-1'],
  ['MIP-CONF-286', 'reject_duplicate_key_non_bmp_alias', 'MIP-SEAL-1'],
  ['MIP-CONF-287', 'reject_lone_high_surrogate', 'MIP-SEAL-2'],
  ['MIP-CONF-288', 'reject_lone_low_surrogate', 'MIP-SEAL-2'],
  ['MIP-CONF-289', 'reject_reversed_surrogate_pair', 'MIP-SEAL-2'],
  ['MIP-CONF-290', 'reject_high_surrogate_then_bmp_escape', 'MIP-SEAL-2'],
  ['MIP-CONF-291', 'reject_lone_surrogate_in_member_name', 'MIP-SEAL-2'],
  ['MIP-CONF-292', 'reject_unsafe_integer_2_53', 'MIP-SEAL-5'],
  ['MIP-CONF-293', 'reject_unsafe_large_exponent', 'MIP-SEAL-6'],
  ['MIP-CONF-294', 'reject_non_integer_real', 'MIP-SEAL-7'],
  ['MIP-CONF-295', 'reject_nested_depth_over_limit', 'MIP-SEAL-9'],
];

test('MIP-CONF-283, MIP-CONF-284, MIP-CONF-285, MIP-CONF-286, MIP-CONF-287, MIP-CONF-288, MIP-CONF-289, MIP-CONF-290, MIP-CONF-291, MIP-CONF-292, MIP-CONF-293, MIP-CONF-294, MIP-CONF-295: az EMILIA canonicalization.v1 13 negatív esete név szerint elutasítva, a MIP-SEAL-szabállyal', () => {
  assert.equal(EMILIA.count, EMILIA.vectors.length);
  for (const [conf, id, rule] of EMILIA_REJECT) {
    const v = vector(id);
    assert.equal(v.expect.valid, false, `${conf} ${id}: a vektor negatív`);
    assert.equal(ruleOf(v.canonicalization.input_json), rule, `${conf} ${id}`);
  }
  assert.equal(EMILIA.vectors.filter((v) => !v.expect.valid).length, EMILIA_REJECT.length, 'minden negatív vektor le van fedve');
});

test('P6 2.1: az EMILIA canonicalization.v1 22 pozitív esete elfogadva, és a JCS-digest a rögzített expected_digest', () => {
  const accepts = EMILIA.vectors.filter((v) => v.expect.valid);
  assert.equal(accepts.length, 22);
  for (const v of accepts) {
    const value = parseStrictJson(v.canonicalization.input_json);
    const digest = createHash('sha256').update(canonicalBytes(value)).digest('hex');
    assert.equal(digest, v.canonicalization.expected_digest, v.id);
  }
});

test('MIP-CONF-143: |n| > 2^53−1 egész a nem string sémájú helyen elutasítva (MIP-SEAL-5); a string alakú nagy szám és a 2^53−1 elfogadva', () => {
  assert.equal(ruleOf('{"n":9007199254740992}'), 'MIP-SEAL-5');
  assert.equal(ruleOf('{"n":-9007199254740992}'), 'MIP-SEAL-5');
  assert.equal(ruleOf('[123456789012345678901234567890]'), 'MIP-SEAL-5');
  assert.equal(ruleOf('{"n":9007199254740991}'), null);
  assert.equal(ruleOf('{"n":-9007199254740991}'), null);
  assert.equal(ruleOf('{"n":"9007199254740992"}'), null, 'string schema: not a number');
});

test('MIP-CONF-144: duplikált kulcs a kérés-törzsben (escape-dekódolás után is) elutasítva (MIP-SEAL-1); ugyanaz különböző szinten elfogadva', () => {
  assert.equal(ruleOf('{"sha":"a","force":false,"sha":"b"}'), 'MIP-SEAL-1');
  assert.equal(ruleOf('{"sha":"a","\\u0073ha":"b"}'), 'MIP-SEAL-1');
  assert.equal(ruleOf('{"a":{"sha":1},"sha":2}'), null);
  assert.equal(ruleOf('[{"a":1},{"a":2}]'), null);
  // a __proto__ kulcs saját mezőként jön létre, nem prototípus-írás; a második __proto__ duplikátum
  const v = parseStrictJson('{"__proto__":{"x":1}}');
  assert.deepEqual(Object.keys(v), ['__proto__']);
  assert.equal(Object.getPrototypeOf(v), Object.prototype);
  assert.equal(ruleOf('{"__proto__":1,"__proto__":2}'), 'MIP-SEAL-1');
});

test('MIP-CONF-174: kommentet tartalmazó JSON elutasítva (MIP-SEAL-4)', () => {
  assert.equal(ruleOf('{"a":1 // c\n}'), 'MIP-SEAL-4');
  assert.equal(ruleOf('/* c */{"a":1}'), 'MIP-SEAL-4');
  assert.equal(ruleOf('{"a":/* c */1}'), 'MIP-SEAL-4');
  assert.equal(ruleOf('{"a":"// not a comment /* */"}'), null);
});

test(`MIP-CONF-175: ${MAX_DEPTH + 1} mélységű konténer-beágyazás elutasítva (MIP-SEAL-9), ${MAX_DEPTH} elfogadva; tömbbel és vegyesen is`, () => {
  assert.equal(MAX_DEPTH, 64);
  assert.equal(ruleOf(nested(64)), null);
  assert.equal(ruleOf(nested(65)), 'MIP-SEAL-9');
  assert.equal(ruleOf(`${'['.repeat(64)}${']'.repeat(64)}`), null);
  assert.equal(ruleOf(`${'['.repeat(65)}${']'.repeat(65)}`), 'MIP-SEAL-9');
  assert.equal(ruleOf(`${'[{"a":'.repeat(32)}1${'}]'.repeat(32)}`), null);
  assert.equal(ruleOf(`[${'[{"a":'.repeat(32)}1${'}]'.repeat(32)}]`), 'MIP-SEAL-9');
});

test('MIP-CONF-294: alulcsorduló nem egész valós literál (1e-400, -5e-400) nem egészként elfogadva, hanem elutasítva (MIP-SEAL-7); a 0e5 és a 0.0 egész', () => {
  for (const s of ['[1e-400]', '[-5e-400]', '[0.1e-330]']) assert.equal(ruleOf(s), 'MIP-SEAL-7', s);
  for (const s of ['[0e5]', '[0.0]', '[-0.0e-400]']) assert.equal(ruleOf(s), null, s);
});

test('MIP-CONF-176: nem véges szám (NaN, Infinity, -Infinity, túlcsorduló literál) elutasítva (MIP-SEAL-8)', () => {
  for (const s of ['{"n":NaN}', '{"n":Infinity}', '{"n":-Infinity}', '[1e400]', '[-1e400]']) assert.equal(ruleOf(s), 'MIP-SEAL-8', s);
});

test('MIP-CONF-177: érvénytelen UTF-8 bájt elutasítva (MIP-SEAL-3): magányos folytatóbájt, túl hosszú kódolás, surrogate UTF-8-ban, csonka sorozat', () => {
  const wrap = (...b) => new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, ...b, 0x22, 0x7d]); // {"a":"…"}
  for (const b of [[0x80], [0xc0, 0xaf], [0xed, 0xa0, 0x80], [0xe2, 0x82], [0xff]]) assert.equal(ruleOf(wrap(...b)), 'MIP-SEAL-3', b.join(','));
  assert.equal(ruleOf(wrap(0xc3, 0xa9)), null, 'é érvényes');
});

test('MIP-CONF-846: a puszta RFC 8259 nyelvtani hibák (vezető nulla, nyers vezérlőkarakter, záró vessző, BOM, nem string kulcs, maradék, rossz escape) elutasítva', () => {
  for (const s of ['[01]', '[-01]', '{"a":"x\u0001"}', '[1,]', '{"a":1,}', '﻿{}', '{1:2}', '{a:1}', '{} {}', '["\\x41"]', '[1.]', '[.5]', '[+1]', "{'a':1}", '']) {
    assert.equal(ruleOf(s), 'RFC8259', JSON.stringify(s));
  }
  assert.equal(ruleOf(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])), 'RFC8259', 'UTF-8 BOM bájtként');
});

test('MIP-CONF-847: méretkorlát (alapérték a mandátum package_size_limit-je, 1 MiB): a nagyobb bemenet elutasítva', () => {
  const big = `["${'a'.repeat(1048576)}"]`;
  assert.equal(ruleOf(big), 'package_size_limit');
  assert.equal(ruleOf('[1,2,3]', { maxBytes: 6 }), 'package_size_limit');
  assert.equal(ruleOf('[1,2,3]', { maxBytes: 7 }), null);
});

test('P6 2.1: a conformance/ alatti minden arany JSON-fájl (a kulcsfájlok nélkül) változatlanul elfogadva, és az érték a JSON.parse értéke', () => {
  const walk = (d) => readdirSync(d).flatMap((f) => { const p = join(d, f); return statSync(p).isDirectory() ? (f === 'keys' ? [] : walk(p)) : [p]; });
  // az EMILIA tool-call-binding vektor maga hordoz nem egész valós számot (1.5) a {tool, args} anyagban: az nem lezárói bemenet
  const files = walk(ROOT).filter((f) => f.endsWith('.json') && !f.endsWith('external/emilia-tool-call-binding.v1.json'));
  assert.ok(files.length > 600, `${files.length} files`);
  for (const f of files) {
    const b = readFileSync(f);
    assert.ok(isDeepStrictEqual(parseStrictJson(new Uint8Array(b), { maxBytes: 1 << 26 }), JSON.parse(b)), f);
  }
});
