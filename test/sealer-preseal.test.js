// Covers: MIP-CONF-103, MIP-CONF-141, MIP-CONF-130, MIP-CONF-131, MIP-CONF-144, MIP-CONF-145, MIP-CONF-146, MIP-CONF-178,
// MIP-CONF-179, MIP-CONF-180, MIP-CONF-182, MIP-CONF-186, MIP-CONF-188, MIP-CONF-189, MIP-CONF-190, MIP-CONF-193, MIP-CONF-194,
// MIP-CONF-198, MIP-CONF-296, MIP-CONF-297, MIP-CONF-298, MIP-CONF-311, MIP-CONF-382.
// P6 2.2 / 2.3: the context part of the pre-seal checker (src/sealer/index.js preSeal) in front of sealPackage: WIRE-3 on the
// sealer, the HTTP frame rules, the MCP tool schema, the hostile-text rule with the EMILIA wysiwys-hostile-text cases (by name),
// classification, stage boundary and server ids, the diff rules, the irreversible step, and the TCB predicates (sealed values,
// re-evaluated at execution through the consumption point).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { preSeal, guardEffect, PreSealError, StrictJsonError } from '../src/sealer/index.js';
import { mcpBinding, httpBinding } from '../src/executor/package.js';
import { makeWorld, issue, consume } from './p2a/world.js';

const HOSTILE = JSON.parse(readFileSync(new URL('../conformance/external/emilia-wysiwys-hostile-text.v1.json', import.meta.url), 'utf8'));
const enc = (s) => new TextEncoder().encode(s);
const D32 = (n) => new Uint8Array(32).fill(n);
const fixed = (i) => new Uint8Array(16).fill(i + 1);
const POLICY = new Map([['classification_labels', ['public', 'internal']], ['classification_table', new Map()], ['split_threshold_hunks', 50], ['split_threshold_files', 20]]);
const SCHEMA = { type: 'object', properties: { title: { type: 'string' }, body: { type: 'string' }, labels: { type: 'array', items: { type: 'string' } }, meta: { type: 'object', properties: { owner: { type: 'string' } } } } };
const CTX = { policy: POLICY, toolSchemas: { create_issue: SCHEMA } };

const frame = (args, { name = 'create_issue', id = 1 } = {}) => enc(JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }));
const callOf = (args, name = 'create_issue') => ({ method: 'tools/call', name, arguments: args });
const pkgOpts = (bindings, o = {}) => ({
  bindings, policyDigest: D32(1), mandateDigest: D32(2), workloadId: 'spiffe://riftseal.test/workload/wl-test-1', executorId: 'exec-test-1',
  expiresAt: 1800000000, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }], salt: fixed, ...o,
});
const http = (o = {}) => httpBinding({ host: 'api.github.com', method: 'PATCH', path: '/repos/o/r/git/refs/heads/b0', body: '{"sha":"0"}', domain: 'github:o/r', ...o });
/** Egy MCP-kötésű lezárási kérés a megadott argumentumokkal (a keret és a kötés ugyanabból). */
const mcpReq = (args, o = {}) => ({ package: pkgOpts([mcpBinding({ call: callOf(args), domain: 'github:o/r' })]), frames: [{ kind: 'mcp', raw: frame(args) }], target: { classification: 'internal' }, ...o });
const httpReq = (raw, o = {}) => ({ package: pkgOpts([http()]), frames: [{ kind: 'http', raw: enc(raw) }], target: { classification: 'internal' }, ...o });
const diffReq = (files, o = {}) => ({ package: pkgOpts([http()]), diff: { files }, target: { classification: 'internal' }, ...o });
const httpFrame = (headers, body = '{"sha":"0"}') => `PATCH /repos/o/r/git/refs/heads/b0 HTTP/1.1\r\n${headers.join('\r\n')}\r\n\r\n${body}`;
const H = (body = '{"sha":"0"}') => ['Host: api.github.com', 'Content-Type: application/json', `Content-Length: ${enc(body).length}`];

function rejection(fn) {
  try { fn(); } catch (e) {
    assert.ok(e instanceof PreSealError, `PreSealError expected, got ${e?.stack ?? e}`);
    return [e.code, e.rule, e.fieldPath];
  }
  return null;
}
const ruleOf = (fn) => rejection(fn)?.[1] ?? null;

test('MIP-CONF-103: a rögzített, parse előtti MCP-keret szigorú parse és JCS-újrakanonizálás után az action_digest preimage-ét adja; SEALED (a P5a frame.js-szel)', () => {
  const r = preSeal(mcpReq({ title: 'x', labels: ['a'] }), CTX);
  assert.ok(r.digest instanceof Uint8Array && r.digest.length === 32);
  assert.deepEqual([r.decision.auto, r.decision.stepUp, r.decision.stageBoundary], [true, false, false]);
  // más JSON-alak (whitespace, kulcssorrend, a JSON-RPC id) ugyanazt a preimage-et adja: SEALED
  const raw = enc('{ "params": { "arguments": { "labels": ["a"], "title": "x" }, "name": "create_issue" }, "method": "tools/call", "id": "z", "jsonrpc": "2.0" }');
  assert.ok(preSeal({ ...mcpReq({ title: 'x', labels: ['a'] }), frames: [{ kind: 'mcp', raw }] }, CTX).digest);
});

test('MIP-CONF-141: a rögzített keret parse és JCS-újrakanonizálás után nem az action_digest preimage-ét adja; nem SEALED (MIP-WIRE-3)', () => {
  const req = mcpReq({ title: 'x' });
  assert.deepEqual(rejection(() => preSeal({ ...req, frames: [{ kind: 'mcp', raw: frame({ title: 'y' }) }] }, CTX)), ['E_PRECONDITION_FAILED', 'MIP-WIRE-3', '$.frames[0]']);
  assert.equal(ruleOf(() => preSeal({ ...req, frames: [{ kind: 'mcp', raw: frame({ title: 'x' }, { name: 'delete_repo' }) }] }, CTX)), 'MIP-WIRE-3');
  // parser-differenciál (duplikált kulcs: a JSON.parse az utolsót venné): a szigorú parse-on akad meg
  const dup = enc('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_issue","arguments":{"title":"y","title":"x"}}}');
  assert.equal(ruleOf(() => preSeal({ ...req, frames: [{ kind: 'mcp', raw: dup }] }, CTX)), 'MIP-SEAL-1');
});

test('MIP-CONF-144: T34: duplikált kulcs a rögzített HTTP-kérés JSON-törzsében; elutasítva (MIP-SEAL-1)', () => {
  const body = '{"sha":"0","sha":"1"}';
  assert.equal(ruleOf(() => preSeal(httpReq(httpFrame(H(body), body)), CTX)), 'MIP-SEAL-1');
  assert.ok(preSeal(httpReq(httpFrame(H())), CTX).digest, 'egyedi kulcsokkal SEALED');
});

test('MIP-CONF-145: T34: `Content-Length` és `Transfer-Encoding` együtt a rögzített kérésben; elutasítva (MIP-SEAL-10)', () => {
  assert.equal(ruleOf(() => preSeal(httpReq(httpFrame([...H(), 'Transfer-Encoding: chunked'])), CTX)), 'MIP-SEAL-10');
  assert.equal(ruleOf(() => preSeal(httpReq(httpFrame([...H(), 'transfer-encoding: chunked'])), CTX)), 'MIP-SEAL-10', 'kisbetűs fejlécnévvel is');
});

test('MIP-CONF-146: T34: `Name` és `name` ugyanabban a kérésben: fejlécnévként (kis-nagybetű-független) ütközés, elutasítva; JSON-kulcsként (bájtra) két külön kulcs, elfogadva (MIP-SEAL-31)', () => {
  assert.deepEqual(rejection(() => preSeal(httpReq(httpFrame([...H(), 'X-Name: a', 'x-name: b'])), CTX)), ['E_PRECONDITION_FAILED', 'MIP-SEAL-31', '$.frame.headers.x-name']);
  const body = '{"Name":"a","name":"b"}';
  assert.ok(preSeal(httpReq(httpFrame(H(body), body)), CTX).digest, 'a JSON-kulcsok bájtra különböznek');
});

test('MIP-CONF-178: vezérlőkarakter HTTP-fejlécértékben; elutasítva (MIP-SEAL-11), a vízszintes tab nem vezérlő-támadás', () => {
  for (const c of ['\u0000', '\u0001', '\u001b', '\u007f', '\u000b']) assert.equal(ruleOf(() => preSeal(httpReq(httpFrame([...H(), `X-Note: a${c}b`])), CTX)), 'MIP-SEAL-11', JSON.stringify(c));
  assert.ok(preSeal(httpReq(httpFrame([...H(), 'X-Note: a\tb'])), CTX).digest);
  assert.equal(ruleOf(() => preSeal(httpReq(httpFrame(H()).replace('/b0 ', '/b0\u0000x ')), CTX)), 'RFC9112', 'vezérlőkarakter a kérés-sor céljában');
});

test('MIP-CONF-179: bidi-, zero-width- vagy vezérlőkarakter strukturált mezőben (MCP-argumentum, HTTP JSON-törzs, kulcs); elutasítva (MIP-SEAL-12)', () => {
  assert.deepEqual(rejection(() => preSeal(mcpReq({ title: 'pay‮oveR' }), CTX)), ['E_PRECONDITION_FAILED', 'MIP-SEAL-12', '$.frames[0].arguments.title']);
  assert.equal(ruleOf(() => preSeal(mcpReq({ title: 'a​b' }), CTX)), 'MIP-SEAL-12');
  const body = '{"sha":"0\\u2066"}';
  assert.equal(ruleOf(() => preSeal(httpReq(httpFrame(H(body), body)), CTX)), 'MIP-SEAL-12');
});

test('MIP-CONF-296, MIP-CONF-297, MIP-CONF-298: az EMILIA wysiwys-hostile-text három negatív esete név szerint elutasítva, a három pozitív (RTL írás, tab/soremelés) elfogadva', () => {
  const ids = HOSTILE.must_reject.map((c) => c.id);
  assert.deepEqual(ids, ['e_bidi_override_in_target_resource_id', 'f_zero_width_and_control_in_rendered_fields', 'g_hostile_codepoint_nested_in_structured_field']);
  const schema = { type: 'object', properties: { target_resource_id: {}, actor_id: {}, policy_id: {}, risk_flags: { items: {} }, rollout_metadata: { properties: { note: {}, ['k​']: {} } } } };
  const ctx = { ...CTX, toolSchemas: { create_issue: schema } };
  const reject = {
    e_bidi_override_in_target_resource_id: [{ target_resource_id: 'acct-9931‮live' }],
    f_zero_width_and_control_in_rendered_fields: [{ actor_id: 'alice​' }, { actor_id: 'al\u0000ice' }, { policy_id: 'pol\u0085icy' }],
    g_hostile_codepoint_nested_in_structured_field: [{ risk_flags: ['ok', 'b‮ad'] }, { rollout_metadata: { note: 'x⁦y' } }, { rollout_metadata: { ['k​']: 'v' } }],
  };
  for (const id of ids) for (const args of reject[id]) assert.equal(ruleOf(() => preSeal(mcpReq(args), ctx)), 'MIP-SEAL-12', `${id} ${JSON.stringify(args)}`);
  // must_accept z, z2: az arab és héber írás, és a tab / soremelés / kocsivissza nem támadás
  assert.ok(preSeal(mcpReq({ target_resource_id: 'حساب-٩٩٣١', actor_id: 'משתמש' }), ctx).digest, 'z');
  assert.ok(preSeal(mcpReq({ policy_id: 'line one\n\tline two\r\n' }), ctx).digest, 'z2');
});

test('P6 2.2: az EMILIA z3 (nem renderelt mező nem őrzött) eltér a MIP-SEAL-12-től: a lezáró minden strukturált mezőt őriz, a megjelenítésre nem kerülőt is (1.2ap)', () => {
  assert.equal(HOSTILE.must_accept.find((c) => c.id === 'z3_unrendered_field_is_not_guarded').expected.valid, true);
  const ctx = { ...CTX, toolSchemas: { create_issue: { properties: { title: {}, _internal: {} } } } };
  assert.equal(ruleOf(() => preSeal(mcpReq({ title: 'x', _internal: 'a‮b' }), ctx)), 'MIP-SEAL-12');
});

test('MIP-CONF-180: ismeretlen kulcs az MCP-argumentumokban a tool-sémához képest (felső szinten és beágyazva); elutasítva (MIP-SEAL-13)', () => {
  assert.deepEqual(rejection(() => preSeal(mcpReq({ title: 'x', assignee: 'mallory' }), CTX)), ['E_PRECONDITION_FAILED', 'MIP-SEAL-13', '$.frames[0].arguments.assignee']);
  assert.equal(ruleOf(() => preSeal(mcpReq({ title: 'x', meta: { owner: 'a', admin: true } }), CTX)), 'MIP-SEAL-13');
  assert.equal(ruleOf(() => preSeal(mcpReq({ title: 'x' }), { ...CTX, toolSchemas: { create_issue: { ...SCHEMA, additionalProperties: true } } }) && null), null, 'csak a séma kulcsai: elfogadva');
  assert.equal(ruleOf(() => preSeal(mcpReq({ title: 'x', extra: 1 }), { ...CTX, toolSchemas: { create_issue: { ...SCHEMA, additionalProperties: true } } })), 'MIP-SEAL-13', 'additionalProperties: true sem enged');
  assert.equal(ruleOf(() => preSeal(mcpReq({ title: 'x' }), { ...CTX, toolSchemas: {} })), 'MIP-SEAL-13', 'ismeretlen tool');
  const tuple = { properties: { pair: { items: [{ properties: { a: {} } }, { properties: { b: {} } }] } } };
  assert.equal(ruleOf(() => preSeal(mcpReq({ pair: [{ a: 1 }, { b: 2 }] }), { ...CTX, toolSchemas: { create_issue: tuple } })), null, 'tuple-alakú items');
  assert.equal(ruleOf(() => preSeal(mcpReq({ pair: [{ b: 1 }, { b: 2 }] }), { ...CTX, toolSchemas: { create_issue: tuple } })), 'MIP-SEAL-13');
});

test('MIP-CONF-311: olvasott forrás vagy cél `classification` címke nélkül, vagy a policy zárt listáján kívüli címkével; nem SEALED (MIP-OBJ-35)', () => {
  const r = mcpReq({ title: 'x' });
  assert.deepEqual(rejection(() => preSeal({ ...r, target: {} }, CTX)), ['E_PRECONDITION_FAILED', 'MIP-OBJ-35', '$.target.classification']);
  assert.deepEqual(rejection(() => preSeal({ ...r, target: undefined }, CTX)), ['E_PRECONDITION_FAILED', 'MIP-OBJ-35', '$.target.classification']);
  assert.deepEqual(rejection(() => preSeal({ ...r, reads: [{ id: 'r1' }] }, CTX)), ['E_PRECONDITION_FAILED', 'MIP-OBJ-35', '$.reads[0].classification']);
  assert.deepEqual(rejection(() => preSeal({ ...r, reads: [{ id: 'r1', classification: 'secret' }] }, CTX)), ['E_PRECONDITION_FAILED', 'MIP-OBJ-35', '$.reads[0].classification']);
  assert.equal(ruleOf(() => preSeal({ ...r, target: { classification: 'Public' } }, CTX)), 'MIP-OBJ-35', 'a lista bájtra összevetve');
});

test('MIP-CONF-182: az olvasott forrás `classification` címkéje a policy listájában magasabb, mint a célé; STEP_UP, automatikus Permit nincs (MIP-SEAL-15, MIP-SEAL-16)', () => {
  const r = { ...mcpReq({ title: 'x' }), reads: [{ id: 'wiki', classification: 'internal' }, { id: 'readme', classification: 'public' }], target: { classification: 'public' } };
  const s = preSeal(r, CTX);
  assert.deepEqual([s.decision.auto, s.decision.stepUp], [false, true]);
  assert.deepEqual(s.decision.reasons.map((x) => [x.rule, x.path]), [['MIP-SEAL-15', '$.reads.wiki']]);
  assert.equal(ruleOf(() => preSeal({ ...r, requestedDecision: 'auto' }, CTX)), 'MIP-SEAL-15', 'automatikus Permit kérésre a lezárás elutasít');
  // azonos vagy alacsonyabb besorolású olvasás: nincs STEP_UP
  assert.equal(preSeal({ ...r, target: { classification: 'internal' } }, CTX).decision.stepUp, false);
});

test('MIP-CONF-198: a jóváhagyandó diff titok- vagy handle-értéket tartalmaz, vagy magasabb besorolású olvasott forrásból alacsonyabb célba ír; automatikus Permit kizárva (MIP-SEAL-29, MIP-SEAL-16)', () => {
  const SECRET = 'tok-7b1f0c';
  const ctx = { ...CTX, secretValues: [SECRET] };
  for (const content of [`token = "${SECRET}"`, 'auth: rsh_0123abcd', '-----BEGIN PRIVATE KEY-----\nMII']) {
    const s = preSeal(diffReq([{ path: 'config/app.yml', hunks: 1, content }]), ctx);
    assert.deepEqual([s.decision.auto, s.decision.reasons.some((x) => x.rule === 'MIP-SEAL-29')], [false, true], content);
    assert.ok(['MIP-SEAL-29', 'MIP-SEAL-19'].includes(ruleOf(() => preSeal(diffReq([{ path: 'config/app.yml', hunks: 1, content }], { requestedDecision: 'auto' }), ctx))));
  }
  const sink = preSeal(diffReq([{ path: 'docs/a.md', hunks: 1, content: 'x' }], { reads: [{ id: 'hr', classification: 'internal' }], target: { classification: 'public' } }), ctx);
  assert.equal(sink.decision.auto, false);
  assert.equal(preSeal(diffReq([{ path: 'docs/a.md', hunks: 1, content: 'x' }]), ctx).decision.auto, true, 'tiszta diff');
});

test('MIP-CONF-186: helyőrző- vagy handle-minta a csomagban; kötelező szakaszhatár, automatikus élesítés nincs (MIP-SEAL-19)', () => {
  for (const title of ['see {{issue_id}}', 'ref ${ISSUE}', 'h rsh_9f3a']) {
    const s = preSeal(mcpReq({ title }), CTX);
    assert.deepEqual([s.decision.stageBoundary, s.decision.auto], [true, false], title);
    assert.equal(s.decision.reasons[0].rule, 'MIP-SEAL-19');
  }
  assert.equal(ruleOf(() => preSeal(mcpReq({ title: 'see {{issue_id}}' }, { requestedDecision: 'auto' }), CTX)), 'MIP-SEAL-19');
  assert.equal(preSeal(mcpReq({ title: 'plain {braces} and $dollar' }), CTX).decision.stageBoundary, false);
});

test('MIP-CONF-188: `id_assignment: server` célra a létrehozó hívás ugyanabban a csomagban a ráépülő hívással; nem SEALED (MIP-SEAL-20)', () => {
  const create = mcpBinding({ call: callOf({ title: 'x' }), domain: 'github:o/r', precondition: 'none' });
  const comment = mcpBinding({ call: callOf({ body: 'on {{issue}}' }), domain: 'github:o/r', precondition: 'none' });
  const req = {
    package: pkgOpts([new Map([...create, ['reversibility', 'exact']]), new Map([...comment, ['reversibility', 'exact']])]),
    target: { classification: 'internal' },
    steps: [{ creates: 'issue', id_assignment: 'server' }, { uses: ['issue'] }],
  };
  assert.deepEqual(rejection(() => preSeal(req, CTX)), ['E_PRECONDITION_FAILED', 'MIP-SEAL-20', '$.steps[1].uses']);
  // kliensoldali azonosító-kiosztásnál nincs szakaszhatár-kényszer ezen a szabályon
  assert.equal(ruleOf(() => preSeal({ ...req, steps: [{ creates: 'issue', id_assignment: 'client' }, { uses: ['issue'] }] }, CTX)), null);
});

test('MIP-CONF-382: a ráépülő csomag feloldatlan helyőrző-handle-t hordoz a szerveroldali azonosító helyett; nem SEALED, a hiba nevezi az előző receiptből vagy outboxból adott feloldást', () => {
  const r = { ...mcpReq({ body: 'comment on {{issue}}' }), steps: [{ uses: ['issue'] }] };
  assert.deepEqual(rejection(() => preSeal(r, CTX)), ['E_PRECONDITION_FAILED', 'MIP-SEAL-20', '$.steps[0]']);
  assert.throws(() => preSeal(r, CTX), /feloldatlan/);
  assert.throws(() => preSeal(r, { ...CTX, resolved: new Map([['{{issue}}', '1347']]) }), /feloldás megvan \("1347"\)/);
  assert.ok(preSeal({ ...mcpReq({ body: 'comment on 1347' }), steps: [{ uses: ['issue'] }] }, CTX).digest, 'a szerveroldali azonosítóval SEALED');
});

test('MIP-CONF-189: a hunk- vagy fájlszám-küszöböt túllépő csomag; a lezáró elutasítja, és lánc-kötésű részcsomagokat kér (MIP-SEAL-21)', () => {
  const files = (n, hunks) => Array.from({ length: n }, (_, i) => ({ path: `src/f${i}.js`, hunks }));
  assert.ok(preSeal(diffReq(files(20, 2)), CTX).digest, '20 fájl, 40 hunk: a küszöbön belül');
  assert.ok(preSeal(diffReq(files(10, 5)), CTX).digest, '50 hunk: a küszöbön');
  for (const [f, h] of [[21, 1], [10, 6]]) {
    try { preSeal(diffReq(files(f, h)), CTX); assert.fail('SEALED'); } catch (e) {
      assert.deepEqual([e.rule, e.fieldPath], ['MIP-SEAL-21', '$.diff']);
      assert.match(e.message, /lánc-kötésű részcsomag/);
      assert.deepEqual(e.split, { files: f, hunks: f * h, maxFiles: 20, maxHunks: 50 });
    }
  }
});

test('MIP-CONF-190: útvonal-ütközés a diffben (kis-nagybetű, NFC/NFD, `..`, kifelé mutató symlink); elutasítva (MIP-SEAL-22)', () => {
  const cases = [
    [[{ path: 'README.md' }, { path: 'readme.md' }], '$.diff.files[1].path'],
    [[{ path: 'café.txt' }, { path: 'café.txt' }], '$.diff.files[1].path'],
    [[{ path: 'src/../.git/config' }], '$.diff.files[0].path'],
    [[{ path: '/etc/passwd' }], '$.diff.files[0].path'],
    [[{ path: 'link', symlinkTarget: '../../outside' }], '$.diff.files[0].symlinkTarget'],
    [[{ path: 'a/link', symlinkTarget: '/etc' }], '$.diff.files[0].symlinkTarget'],
    [[{ path: 'a/b/link', symlinkTarget: '..\\..\\..\\etc\\passwd' }], '$.diff.files[0].symlinkTarget'],
  ];
  for (const [files, path] of cases) assert.deepEqual(rejection(() => preSeal(diffReq(files.map((f) => ({ hunks: 1, ...f }))), CTX)), ['E_PRECONDITION_FAILED', 'MIP-SEAL-22', path], JSON.stringify(files));
  assert.ok(preSeal(diffReq([{ path: 'a/b/link', symlinkTarget: '../c', hunks: 1 }, { path: 'a/c', hunks: 1 }]), CTX).digest, 'a repón belül maradó symlink');
});

test('MIP-CONF-193: `privileged_exec_later` fájl automatikus Permittel; elutasítva (MIP-SEAL-25), jóváhagyással SEALED, az automatikus Permit kizárva', () => {
  const files = [{ path: '.github/workflows/ci.yml', hunks: 1, privileged_exec_later: true }, { path: 'src/a.js', hunks: 1 }];
  assert.deepEqual(rejection(() => preSeal(diffReq(files, { requestedDecision: 'auto' }), CTX)), ['E_PRECONDITION_FAILED', 'MIP-SEAL-25', '.github/workflows/ci.yml']);
  const s = preSeal(diffReq(files, { requestedDecision: 'approve' }), CTX);
  assert.deepEqual([s.decision.auto, s.decision.reasons[0].rule], [false, 'MIP-SEAL-25']);
});

test('MIP-CONF-194: visszafordíthatatlan lépés (reversibility: none) más lépésekkel egy csomagban; nem SEALED (MIP-SEAL-26)', () => {
  const exact = new Map([...http(), ['reversibility', 'exact']]);
  const none = http({ path: '/repos/o/r/git/refs/heads/b1' });
  assert.deepEqual(rejection(() => preSeal({ package: pkgOpts([exact, none]), target: { classification: 'internal' } }, CTX)), ['E_PRECONDITION_FAILED', 'MIP-SEAL-26', '$.bindings[1].reversibility']);
  assert.ok(preSeal({ package: pkgOpts([none]), target: { classification: 'internal' } }, CTX).digest, 'egyedül, külön csomagban SEALED');
  assert.ok(preSeal({ package: pkgOpts([exact, new Map([...none, ['reversibility', 'compensating']])]), target: { classification: 'internal' } }, CTX).digest);
});

test('MIP-CONF-130: az ügynök által deklarált predikátum-érték; a lezáró elutasítja (MIP-OBJ-16), a TCB számolja (MIP-OBJ-15)', () => {
  const agent = new Map([...http(), ['predicates', new Map([['branch_protected', true]])]]);
  assert.deepEqual(rejection(() => preSeal({ package: pkgOpts([agent]), target: { classification: 'internal' } }, CTX)), ['E_PRECONDITION_FAILED', 'MIP-OBJ-16', '$.bindings[0].predicates']);
  let calls = 0;
  const ctx = { ...CTX, predicateFns: { branch_protected: () => { calls += 1; return false; } } };
  const s = preSeal({ package: pkgOpts([http()]), predicates: [['branch_protected']], target: { classification: 'internal' } }, ctx);
  assert.deepEqual([...s.pkg.get('bindings')[0].get('predicates')], [['branch_protected', false]]);
  assert.equal(calls, 1);
  assert.equal(ruleOf(() => preSeal({ package: pkgOpts([http()]), predicates: [['unknown_fact']], target: { classification: 'internal' } }, ctx)), 'MIP-SEAL-17', 'TCB-függvény nélküli név');
});

test('MIP-CONF-131: a lezáráskor rögzített predikátum-érték a végrehajtáskor más; `state: REJECTED`, `reason: predicate_mismatch`, a cél nem érintett', async () => {
  const w = makeWorld();
  let protectedNow = true;
  const fns = { branch_protected: () => protectedNow };
  const ctx = { ...CTX, policy: w.iss.policy.payload, predicateFns: fns };
  const sealOnce = (ref) => preSeal({
    package: { ...pkgOpts([http({ path: `/repos/o/r/git/refs/heads/${ref}`, domain: `github:o/${ref}` })]), policyDigest: w.iss.policy.digest, mandateDigest: w.iss.mandate.digest, expiresAt: w.now() + 3600, salt: undefined },
    predicates: [['branch_protected']], target: { classification: 'internal' },
  }, ctx);
  let effects = 0;
  const real = async () => { effects += 1; return { outcome: 'REQUEST_DISPATCHED' }; };
  // egyező érték: a hatás lefut, COMMITTED
  const s1 = sealOnce('r1');
  const p1 = issue(w, s1);
  const ok = (await consume(w, p1, { effect: guardEffect(s1.pkg.get('bindings')[0], fns, real) })).result;
  assert.deepEqual([ok.state, effects], ['COMMITTED', 1]);
  // a végrehajtás pillanatában más érték: REJECTED predicate_mismatch, a hatás nem fut
  const s2 = sealOnce('r2');
  const p2 = issue(w, s2);
  protectedNow = false;
  const r = (await consume(w, p2, { effect: guardEffect(s2.pkg.get('bindings')[0], fns, real) })).result;
  assert.deepEqual([r.state, r.reason, effects], ['REJECTED', 'predicate_mismatch', 1]);
  assert.equal(w.store.recordOf(p2.payload.get(7)).get('state'), 'REJECTED');
});

test('P6 2.2: a lezárási kérés hibái a strukturált PreSealError alakot adják (kód, MIP-szabály, mezőút), a szigorú JSON-hiba is', () => {
  try { preSeal(httpReq(httpFrame(H('{"a":01}'), '{"a":01}')), CTX); assert.fail('SEALED'); } catch (e) {
    assert.ok(e instanceof StrictJsonError && e instanceof PreSealError);
    assert.deepEqual([e.code, e.rule], ['E_PRECONDITION_FAILED', 'RFC8259']);
  }
});
