// semakor-1 (MIP 1.2at U-218): the http-api translator version 2 (MIP-XLT-17: the counted escape of MIP-XLT-16, F1 with a counted
// bidi or invisible character) and the SealRequest whose request binding has no recorded frame (MIP-WIRE-3: not SEALED).
// Covers: MIP-CONF-896, MIP-CONF-897, MIP-CONF-898.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { renderVectors } from '../src/fixtures/render-vectors.js';
import { MATERIALS, SCHEMAS } from '../src/fixtures/render-cases.js';
import { renderHttpApi2 } from '../src/xlt/http-api-2.js';
import { BUILTINS, newestBuiltin } from '../src/xlt/registry.js';
import { preSeal, PreSealError } from '../src/sealer/index.js';
import { sealRequestFromCbor } from '../src/sealer/request.js';
import { httpBinding } from '../src/executor/package.js';
import { bindingFor } from '../src/xlt/material.js';
import { SEAL_REQUEST_FRAME } from '../src/fixtures/vectors-12ap.js';

const VECTOR = JSON.parse(readFileSync(new URL('../conformance/vectors/render.v1.vectors.json', import.meta.url), 'utf8'));
const SEAL = JSON.parse(readFileSync(new URL('../conformance/vectors/seal-request.v1.json', import.meta.url), 'utf8'));
const byName = (n) => VECTOR.cases.find((c) => c.name === n);
const enc = (s) => new TextEncoder().encode(s);

test('MIP-CONF-896 (U-218, MIP-XLT-17) the http-api translator version 2 shows U+202E as <U+202E> in its place, counts it in the line after the translator line, and the binding is F1: human approval, no automatic Permit; version 1 renders the same body F2 with an automatic Permit (unchanged); version 2 is the newest http-api builtin', () => {
  const v2 = byName('http-api-2-control-chars');
  const v1 = byName('http-api-control-chars');
  assert.deepEqual([v2.translator.version, v2.level, v2.human_required, v2.auto_eligible], ['2', 'F1', true, false]);
  assert.deepEqual(v2.render.sections.slice(0, 2), ['translator: http-api/2 (F1)', 'bidi and invisible characters: 1 in 1 line, files: none']);
  assert.ok(v2.render.sections.includes('body.text = first<U+0007>line<U+000A>second<U+202E>line'), 'every code point in place, the C0 ones escaped and not counted');
  assert.ok(!v2.text.includes('‮'), 'no raw U+202E in the text display');
  assert.deepEqual([v1.translator.version, v1.level, v1.auto_eligible], ['1', 'F2', true]);
  assert.equal(newestBuiltin('http-api').version, '2');
  assert.deepEqual(BUILTINS.filter((t) => t.kind === 'http-api').map((t) => [t.version, t.type, t.source]), [['1', 'F2', './http-api.js'], ['2', 'F2', './http-api-2.js']]);
});

test('MIP-CONF-897 (U-218, MIP-XLT-17) the http-api translator version 2 on a body without a bidi or invisible character: count 0 and the class stays F2 with its automatic Permit (an ASCII body, and a body with a C0 control only, escaped and not counted); the render.v1 vector is the generator\'s output', () => {
  for (const n of ['http-api-2-f2-full', 'http-api-2-c0-only']) {
    const c = byName(n);
    assert.deepEqual([c.level, c.auto_eligible, c.render.sections[1]], ['F2', true, 'bidi and invisible characters: 0 in 0 lines, files: none'], n);
  }
  assert.ok(byName('http-api-2-c0-only').render.sections.includes('body.text = first<U+0007>line'));
  // F0 stays F0 (a binary body without a rendered hash match), whatever the count
  const noMatch = { ...MATERIALS.binary_match.body, request: { ...MATERIALS.binary_match.body.request, path: '/v1/up‮load', body: { binary: 'AAAA', rendered_sha256: '00'.repeat(32) } } };
  assert.equal(renderHttpApi2(noMatch, { schemas: SCHEMAS }).level, 'F0');
  assert.deepEqual(VECTOR, JSON.parse(JSON.stringify(renderVectors())), 'the vector file is the generator output');
});

test('MIP-CONF-898 (U-218, MIP-WIRE-3) a SealRequest whose request binding has no recorded frame is not SEALED: frames [] is E_SEAL_REJECTED (MIP-WIRE-3, $.frames) before any other check and before the seal, also with requested_decision auto; a request binding without its own frame names that binding; a SealRequest of diff bindings only carries no frame and is SEALED; the seal-request vector\'s valid case carries the recorded frame', () => {
  const refusal = (fn) => { try { fn(); } catch (e) { if (e instanceof PreSealError) return [e.code, e.rule, e.fieldPath]; throw e; } return null; };
  const empty = SEAL.invalid.find((c) => c.name === 'seal-request-frames-empty');
  assert.deepEqual(empty.expect, { code: 'E_SEAL_REJECTED', rule: 'MIP-WIRE-3', field_path: '$.frames' });
  const fromVector = sealRequestFromCbor(Buffer.from(empty.hex, 'hex'));
  const ctx = { policy: new Map([['classification_labels', ['public', 'internal']], ['classification_table', new Map()]]) };
  assert.deepEqual(refusal(() => preSeal(fromVector, ctx)), ['E_SEAL_REJECTED', 'MIP-WIRE-3', '$.frames']);
  assert.deepEqual(refusal(() => preSeal({ ...fromVector, requestedDecision: 'auto' }, ctx)), ['E_SEAL_REJECTED', 'MIP-WIRE-3', '$.frames'], 'no automatic decision on this path');
  // the first check: an unlisted label (MIP-OBJ-35) behind it is not reached
  assert.deepEqual(refusal(() => preSeal({ ...fromVector, target: { classification: 'secret' } }, ctx)), ['E_SEAL_REJECTED', 'MIP-WIRE-3', '$.frames']);
  // the valid case: its recorded frame is the binding's request, SEALED
  const valid = sealRequestFromCbor(Buffer.from(SEAL.valid.hex, 'hex'));
  assert.deepEqual(valid.frames.map((f) => [f.kind, Buffer.from(f.raw).toString('utf8'), f.bindingIndex]), [['http', SEAL_REQUEST_FRAME, 0]]);
  assert.ok(preSeal(valid, ctx).digest instanceof Uint8Array);
  // two request bindings, a frame for the first only
  const b0 = httpBinding({ host: 'api.github.com', method: 'PATCH', path: '/repos/o/r/git/refs/heads/b0', body: '{"sha":"0"}', domain: 'github:o/r', reversibility: 'exact' });
  const b1 = httpBinding({ host: 'api.github.com', method: 'PATCH', path: '/repos/o/r/git/refs/heads/b1', body: '{"sha":"0"}', domain: 'github:o/r', reversibility: 'exact' });
  const pkg = (bindings) => ({ ...valid.package, bindings });
  assert.deepEqual(refusal(() => preSeal({ ...valid, package: pkg([b0, b1]), frames: [{ kind: 'http', raw: enc(SEAL_REQUEST_FRAME), bindingIndex: 0 }] }, ctx)), ['E_SEAL_REJECTED', 'MIP-WIRE-3', '$.bindings[1]']);
  assert.deepEqual(refusal(() => preSeal({ ...valid, package: pkg([b0]), frames: undefined }, ctx)), ['E_SEAL_REJECTED', 'MIP-WIRE-3', '$.frames'], 'a JS request without frames is the same');
  // diff bindings only: no frame, SEALED
  const diff = bindingFor('file-diff', { files: [] }, { form: 'diff', domain: 'repo:o/r' });
  assert.ok(preSeal({ ...valid, package: pkg([diff]), frames: [] }, ctx).digest instanceof Uint8Array);
});
