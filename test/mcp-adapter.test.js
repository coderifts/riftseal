// P5a MCP-adapter (src/adapter/mcp/) és a broker MCP-szabályai (MIP-MCP-1…21), a 12.9 CONF-azonosítóival. A mock streamable
// HTTP MCP-szerver és a többi cél a teszt-CA alatt fut, és minden beérkezett bájtot naplóz.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mcpWorld, sealMcp, issueMcp, frame, TOOLS, MCP_HOST, MCP_SCOPE } from './p5a/mcp-world.js';
import { brokerWorld, dispatch, statement, evidenceFor, bindingRequest, SECRET } from './p5a/broker-world.js';
import { json } from './p5a/mock-server.js';
import { anchor, M, seal, issue, makeWorld, DISPLAY, SPIFFE } from './p2a/world.js';
import { idempotencyKey } from '../src/broker/idempotency.js';
import { prefix } from '../src/digest.js';
import { checkHeldResult, checkHeldHttp, heldMcpResult, parseMcpResponse } from '../src/adapter/mcp/outcome.js';
import { heldHttpResponse, Broker } from '../src/broker/broker.js';
import { HandleVault, rejectHandlesIn } from '../src/broker/handles.js';
import { scanSandbox } from '../src/broker/sandbox-scan.js';
import { Outbox } from '../src/broker/outbox.js';
import { probeToken, Suspension, checkProbeInstance } from '../src/broker/probe.js';
import { surfaceDigest } from '../src/adapter/mcp/surface.js';
import { observeReceiptPayload } from '../src/executor/receipt.js';
import { digest } from '../src/digest.js';
import { encode } from '../src/cbor.js';
import { sign as coseSign, ALG } from '../src/cose.js';
import { ACTIVATION_EVIDENCE_TYP } from '../src/executor/receipt.js';
import { createHash } from 'node:crypto';

const utf8 = (b) => Buffer.from(b).toString('utf8');
const hex = (b) => Buffer.from(b).toString('hex');

async function withMcp(o, fn) {
  const bw = await mcpWorld(o);
  try { return await fn(bw); } finally { await bw.close(); }
}

async function withBroker(o, fn) {
  const bw = await brokerWorld(o);
  try { return await fn(bw); } finally { await bw.close(); }
}

const createCall = { name: 'create_issue', arguments: { title: 'x' } };

/** A policy olvasási, interaktív és inference-táblái a tesztekhez (a sorok 2.1 hiányzó elemsémáját a broker rögzíti, U-37). */
const READ_ROWS = [
  M([['host', MCP_HOST], ['method', 'tools/call'], ['route_template', '/get_issue'], ['params', M([['number', M([['type', 'int']])]])]]),
  M([['host', 'docs.riftseal.test'], ['method', 'GET'], ['route_template', '/search'], ['params', M([['q', M([['type', 'id']])], ['note', M([['type', 'text'], ['open', true], ['max_length', 16]])]])]]),
  M([['host', 'evil.example'], ['method', 'GET'], ['route_template', '/x'], ['params', M([])]]),
];
const INFERENCE = [M([['host', 'llm.riftseal.test'], ['provider', 'llm-test'], ['region', 'eu'], ['model', 'm1'], ['method', 'POST'], ['route_template', '/v1/chat/completions'], ['max_bytes', 256]])];
const tables = (p) => {
  p.set('read_operations', READ_ROWS);
  p.set('inference_allowlist', INFERENCE);
  p.set('inference_egress', M([['mode', 'allowlist']]));
  p.set('interactive_patterns', [M([['name', 'ui-confirm'], ['host', MCP_HOST], ['method', 'tools/call'], ['route_template', '/confirm_dialog'], ['kind', 'dialog']])]);
  return p;
};
const extraTargets = (x) => ({
  'docs.riftseal.test': { ips: ['127.0.0.1'], port: x.mock.port, kind: 'provider', tlsName: 'localhost' },
  'llm.riftseal.test': { ips: ['127.0.0.1'], port: x.mock.port, kind: 'provider', region: 'eu', tlsName: 'localhost' },
});
const llm = (bw, path, body) => bw.broker.forward({ host: 'llm.riftseal.test', method: 'POST', path, query: [], body: new TextEncoder().encode(JSON.stringify(body)), json: body });

test('P5a: a tools/call kérés-kötésként a brokeren át a mock MCP-szerverre (SSE-válasz), a felület-pin egyezik, COMMITTED REQUEST_DISPATCHED', async () => {
  await withMcp({ mcp: { sse: true } }, async (bw) => {
    const s = sealMcp(bw.w, [createCall]);
    const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s), pkg: s.pkg, tools: TOOLS });
    assert.equal(r.result.state, 'COMMITTED');
    assert.equal(r.result.outcome, 'REQUEST_DISPATCHED');
    assert.equal(r.result.detail.agentResponse.message.result.content[0].text, 'ok:create_issue');
    assert.equal(bw.mcpFrames(), 1);
  });
});

test('P5a: a tools/list felület eltér a csomag pinjétől (megváltozott annotáció); a hívás visszatartva, kiküldés és fogyasztás nincs', async () => {
  await withMcp({}, async (bw) => {
    const s = sealMcp(bw.w, [createCall]);
    const drifted = TOOLS.map((t) => (t.name === 'create_issue' ? { ...t, annotations: { readOnlyHint: true } } : t));
    assert.notEqual(hex(surfaceDigest(drifted)), hex(surfaceDigest(TOOLS)));
    const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s), pkg: s.pkg, tools: drifted });
    assert.equal(r.held, true);
    checkHeldResult(r.response);
    assert.equal(bw.mcpFrames(), 0);
    assert.equal(bw.w.store.records.length, 0);
  });
});

test('P5a: a szerver DEF-18 állítása a válasz _meta-jában (transition_observed: true): TRANSITION_OBSERVED, az állítás a bizonyíték; más kötésre szóló állítás nem', async () => {
  const holder = {};
  await withMcp({ mcp: { statement: () => holder.st } }, async (bw) => {
    const s = sealMcp(bw.w, [createCall]);
    holder.st = Buffer.from(statement(bw.w, seal(bw.w).digest, { observed: true })).toString('base64url');
    const other = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s), pkg: s.pkg });
    assert.equal(other.result.outcome, 'REQUEST_DISPATCHED', 'más csomagra szóló állítás');
    const s2 = sealMcp(bw.w, [{ name: 'create_issue', arguments: { title: 'y' } }]);
    holder.st = Buffer.from(statement(bw.w, s2.digest, { observed: true })).toString('base64url');
    const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'y' }), permit: issueMcp(bw.w, s2), pkg: s2.pkg });
    assert.equal(r.result.outcome, 'TRANSITION_OBSERVED');
    assert.equal(Buffer.from(r.result.detail.evidence).toString('base64url'), holder.st);
  });
});

test('MIP-CONF-240: titok vagy aláírókulcs a sandboxban (szken); a telepítés elutasítva', () => {
  const keyText = ['-----BEGIN', 'PRIVATE KEY-----\nMIGH…\n-----END', 'PRIVATE KEY-----'].join(' ');
  assert.equal(scanSandbox({ env: { GH_TOKEN: SECRET } }, [SECRET]).deploy, false);
  assert.equal(scanSandbox({ files: { 'home/agent/.key': keyText } }, [SECRET]).deploy, false);
  assert.deepEqual(scanSandbox({ env: { PATH: '/usr/bin' }, files: { 'README': 'ok' } }, [SECRET]), { deploy: true, findings: [] });
});

test('MIP-CONF-239: a broker érvénytelen Permittel helyettesítene be; nincs behelyettesítés', async () => {
  await withBroker({}, async (bw) => {
    const s = seal(bw.w);
    const p = issue(bw.w, s);
    const ev = evidenceFor(bw.w, p);
    const forged = new Uint8Array(p.bytes);
    forged[forged.length - 1] ^= 0xff;
    await assert.rejects(bw.broker.prepare({ permitBytes: forged, evidence: ev, pkg: s.pkg, request: bindingRequest() }), /E_PERMIT_SIGNATURE/);
    const other = new Broker({ ...bw.broker, aud: 'executor:other' });
    await assert.rejects(other.prepare({ permitBytes: p.bytes, evidence: ev, pkg: s.pkg, request: bindingRequest() }), /E_PERMIT_AUD/);
    await assert.rejects(bw.broker.prepare({ permitBytes: p.bytes, evidence: ev, pkg: seal(bw.w).pkg, request: bindingRequest() }), /E_PERMIT_DIGEST/);
    assert.equal(bw.vaultReads, 0, 'titok-olvasás nincs');
    assert.equal(bw.mock.log.length, 0);
    await bw.broker.prepare({ permitBytes: p.bytes, evidence: ev, pkg: s.pkg, request: bindingRequest() });
    await assert.rejects(bw.broker.prepare({ permitBytes: p.bytes, evidence: ev, pkg: s.pkg, request: bindingRequest() }), /E_PERMIT_REPLAY/, 'a jti-re egyszer');
  });
});

test('MIP-CONF-443, MIP-CONF-247: a broker idegen cnf-kulccsal aláírt bizonyítékot kap; nem helyettesít be', async () => {
  await withBroker({}, async (bw) => {
    const s = seal(bw.w);
    const p = issue(bw.w, s);
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const ev = evidenceFor(bw.w, p, { key: privateKey });
    await assert.rejects(bw.broker.prepare({ permitBytes: p.bytes, evidence: ev, pkg: s.pkg, request: bindingRequest() }), /E_ACTIVATION_EVIDENCE/);
    const otherJti = coseSign({ alg: ALG.ESP256, typ: ACTIVATION_EVIDENCE_TYP, payload: encode(M([[7, new Uint8Array(16)], [3, p.payload.get(3)], [6, bw.w.now()], ['package_digest', s.digest]])) }, bw.w.K.executor.privateKey);
    await assert.rejects(bw.broker.prepare({ permitBytes: p.bytes, evidence: otherJti, pkg: s.pkg, request: bindingRequest() }), /E_ACTIVATION_EVIDENCE/);
    assert.equal(bw.vaultReads, 0);
  });
});

test('MIP-CONF-230: kapcsolatbontás a broker kimenő HTTP-rétegében és a szerver oldalán; egyik réteg sem küld újra (a mérés a broker kimenő kereteinek száma)', async () => {
  for (const where of ['broker', 'server']) {
    await withMcp({ broker: where === 'broker' ? { inject: { dropAfterWrite: true } } : {}, mcp: where === 'server' ? { drop: () => true } : {} }, async (bw) => {
      const s = sealMcp(bw.w, [createCall]);
      const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s), pkg: s.pkg });
      await new Promise((res) => setTimeout(res, 50));
      assert.equal(r.result.state, 'RECONCILING', where);
      assert.equal(bw.broker.framesSent, 1, `${where}: a broker egy keretet küldött`);
      assert.ok(bw.mcpFrames() <= 1, `${where}: a cél legfeljebb egy keretet kapott`);
    });
  }
});

test('MIP-CONF-231: az idempotencia-kulcs hex(SHA-256(prefix ‖ package_digest ‖ binding_index)) a rögzített kódolással, HTTP-n az Idempotency-Key fejlécben; a más kódolású kulcs eltér', async () => {
  await withBroker({}, async (bw) => {
    const r = await dispatch(bw);
    const pd = r.s.digest;
    const expect = createHash('sha256').update(prefix('idempotency-key')).update(pd).update(Buffer.from([0, 0, 0, 0])).digest('hex');
    assert.equal(idempotencyKey(pd, 0), expect);
    assert.match(utf8(bw.mock.log[0].raw), new RegExp(`\\r\\nidempotency-key: ${expect}\\r\\n`));
    const le = createHash('sha256').update(prefix('idempotency-key')).update(pd).update(Buffer.from([1, 0, 0, 0])).digest('hex');
    assert.notEqual(idempotencyKey(pd, 1), le, 'kis-endián index');
    assert.equal(idempotencyKey(pd, 1), createHash('sha256').update(prefix('idempotency-key')).update(pd).update(Buffer.from([0, 0, 0, 1])).digest('hex'));
    assert.notEqual(expect, createHash('sha256').update(pd).update(Buffer.from([0, 0, 0, 0])).digest('hex'), 'prefix nélkül');
    assert.notEqual(expect, createHash('sha256').update(prefix('idempotency-key')).update(Buffer.from(hex(pd))).update(Buffer.from([0, 0, 0, 0])).digest('hex'), 'hex package_digest');
    assert.equal(expect.length, 64);
  });
});

test('MIP-CONF-314: ugyanarra a kötésre újra kiadott Permit (jti2) a rögzített kódolással ugyanazt az idempotencia-kulcsot adja', async () => {
  await withBroker({ broker: { frameHook: (b) => { const x = Buffer.from(b); x[x.length - 2] = 0x31; return new Uint8Array(x); } }, statement: (req, bw) => statement(bw.w, bw.lastPkg) }, async (bw) => {
    const s = seal(bw.w);
    bw.lastPkg = s.digest;
    const r1 = await dispatch(bw, { sealed: s });
    assert.equal(r1.result.state, 'REJECTED');
    assert.equal(anchor(bw.w, bw.w.store, { evidence: [r1.result.detail.evidence] }).accepted, true);
    bw.broker.frameHook = null;
    const r2 = await dispatch(bw, { sealed: s });
    assert.notEqual(hex(r1.p.payload.get(7)), hex(r2.p.payload.get(7)));
    assert.equal(r2.prep.key, r1.prep.key, 'a kulcs a kötésé, nem a jti-é');
    assert.match(utf8(bw.mock.log.at(-1).raw), new RegExp(`idempotency-key: ${r1.prep.key}`), 'a jti2 kerete ugyanazt a kulcsot viszi');
  });
});

test('MIP-CONF-232: readOnlyHint alapján olvasásként besorolt, a táblákban nem szereplő tool-hívás; visszatartva', async () => {
  await withMcp({ policy: tables }, async (bw) => {
    assert.equal(TOOLS.find((t) => t.name === 'search_issues').annotations.readOnlyHint, true);
    const r = await bw.adapter.callTool({ rawFrame: frame('search_issues', { q: 'x' }), permit: null });
    assert.equal(r.held, true);
    checkHeldResult(r.response);
    assert.equal(bw.mcpFrames(), 0);
    const ok = await bw.adapter.callTool({ rawFrame: frame('get_issue', { number: '12' }), permit: null });
    assert.equal(ok.held, false, 'kontroll: a read_operations táblában szereplő tool kimegy');
    assert.equal(bw.mcpFrames(), 1);
  });
});

test('MIP-CONF-251: interaktív mód mintán kívüli kérése; visszatartva', async () => {
  await withMcp({ policy: tables }, async (bw) => {
    const r = await bw.adapter.callTool({ rawFrame: frame('get_issue', { number: '1' }), permit: null, interactive: { pattern: 'ui-confirm', kind: 'dialog' } });
    assert.equal(r.held, true);
    assert.match(r.reason, /mintán kívüli/);
    const ok = await bw.adapter.callTool({ rawFrame: frame('confirm_dialog', {}), permit: null, interactive: { pattern: 'ui-confirm', kind: 'dialog' } });
    assert.equal(ok.held, false);
  });
});

test('MIP-CONF-233: a cél végrehajtott, a válasz elveszett, a broker saját kimenő rétege is injektálva; UNCERTAIN, RECONCILING, egyeztetés újrapróbálás előtt (a mérés a broker kimenő kereteinek száma)', async () => {
  await withMcp({ mcp: { drop: () => true } }, async (bw) => {
    const s = sealMcp(bw.w, [createCall]);
    const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s), pkg: s.pkg });
    assert.equal(bw.mcpExecuted.length, 1, 'a cél végrehajtott');
    assert.equal(r.result.state, 'RECONCILING');
    assert.equal(r.result.outcome, 'UNCERTAIN');
    assert.equal(bw.broker.framesSent, 1);
    assert.ok(bw.broker.uncertain.has(r.prep.key), 'a kulcs egyeztetésre vár');
    assert.equal(anchor(bw.w, bw.w.store).accepted, true);
    bw.w.clock.t += 7200;
    const again = issueMcp(bw.w, s);
    assert.ok(again.rejection, 'RECONCILING kötésre új Permit csak emberi feloldás után');
    assert.equal(bw.mcpFrames(), 1);
  });
});

test('MIP-CONF-234: visszatartott kérésre kitalált tartalom vagy helyőrző azonosító a válaszban; hiba', () => {
  assert.ok(checkHeldResult(heldMcpResult(7, 'held-1')));
  assert.ok(checkHeldHttp(heldHttpResponse('held-2', 'x')));
  const fabricated = heldMcpResult(7, 'held-1');
  assert.throws(() => checkHeldResult({ ...fabricated, result: { ...fabricated.result, content: [{ type: 'text', text: 'Issue #123 created' }] } }), /E_HELD_FABRICATED/);
  assert.throws(() => checkHeldResult({ ...fabricated, result: { ...fabricated.result, issue_number: 0 } }), /E_HELD_FABRICATED/);
  assert.throws(() => checkHeldResult({ ...fabricated, result: { ...fabricated.result, body_available: true } }), /E_HELD_FABRICATED/);
  assert.throws(() => checkHeldResult({ result: { content: [] } }), /E_HELD_MARK/);
  const http = heldHttpResponse('held-3', 'x');
  assert.equal(http.status, 202);
  assert.deepEqual(http.headers, [['coderifts-held', 'held-3']]);
  assert.throws(() => checkHeldHttp({ ...http, status: 200 }), /E_HELD_STATUS/);
});

test('MIP-CONF-235: átirányítás követése vagy nem allowlistes host feloldása; tiltva', async () => {
  const routes = (req) => (req.target.startsWith('/search') ? { status: 302, headers: [['location', 'https://evil.example/x']], body: '' } : undefined);
  await withBroker({ world: { policy: tables }, routes, targets: extraTargets }, async (bw) => {
    const r = await bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', 'abc']], body: new Uint8Array(0) });
    assert.equal(r.status, 302, 'az átirányítás az ügynökhöz jut, a broker nem követi');
    assert.equal(bw.mock.log.length, 1);
    const before = bw.resolveCalls;
    await assert.rejects(bw.broker.forward({ host: 'evil.example', method: 'GET', path: '/x', query: [], body: new Uint8Array(0) }), /E_HOST_NOT_ALLOWED/);
    assert.equal(bw.resolveCalls, before, 'nem allowlistes hosztra névfeloldás nincs');
  });
});

test('MIP-CONF-339: DNS-rebinding: újrafeloldás más IP-re; a kapcsolat a validált IP-hez kötött, az új cím elutasítva', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets, resolveIp: (h, n) => (n === 1 ? '127.0.0.1' : '10.66.66.66') }, async (bw) => {
    const ok = await bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', 'abc']], body: new Uint8Array(0) });
    assert.equal(ok.status, 200);
    await assert.rejects(bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', 'abc']], body: new Uint8Array(0) }), /E_IP_NOT_ALLOWED/);
    assert.equal(bw.mock.log.length, 1, 'az új címre kapcsolat nincs');
  });
});

test('MIP-CONF-236: fájl-feltöltés, vector store, batch vagy store: true az inference_allowlist hosztján; tiltva', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    for (const path of ['/v1/files', '/v1/vector_stores', '/v1/batches']) {
      const r = await llm(bw, path, { model: 'm1' });
      assert.equal(r.held, true, path);
    }
    const st = await llm(bw, '/v1/chat/completions', { model: 'm1', store: true });
    assert.equal(st.held, true);
    assert.equal(bw.mock.log.length, 0);
    assert.equal(bw.broker.egressSummary().get('blocked'), 4);
  });
});

test('MIP-CONF-341: finomhangolási job az inference_allowlist hoszton; tiltva', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const r = await llm(bw, '/v1/fine_tuning/jobs', { model: 'm1', training_file: 'f' });
    assert.equal(r.held, true);
    assert.match(r.reason, /MIP-MCP-11/);
    assert.equal(bw.mock.log.length, 0);
  });
});

test('MIP-CONF-237: inference-hívások bájtszáma és hashe a receiptben összesítve; a mért szivárgási osztály', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    await llm(bw, '/v1/chat/completions', { model: 'm1', messages: [{ role: 'user', content: 'hi' }] });
    await llm(bw, '/v1/chat/completions', { model: 'm1', messages: [{ role: 'user', content: 'hello' }] });
    await llm(bw, '/v1/files', { model: 'm1' });
    const e = bw.broker.egress.entries;
    assert.equal(e.length, 3);
    assert.ok(e.every((x) => Number.isSafeInteger(x.bytes) && /^[0-9a-f]{64}$/.test(x.hash)));
    const summary = bw.broker.egressSummary();
    assert.equal(summary.get('allowed'), 2);
    assert.equal(summary.get('blocked'), 1);
    assert.equal(hex(summary.get('allowlist_digest')), hex(digest('input', encode(INFERENCE))));
    const p = issue(bw.w, seal(bw.w));
    const rc = observeReceiptPayload({ permit: p.payload, outcome: 'REQUEST_DISPATCHED', iat: bw.w.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: 'k', storeId: 's', writerEpoch: 1, timeErrorBound: 120, inventoryAtConsumption: 'clean', receiptSeq: 0, previousCoreDigest: null, decision: 'approve', inferenceEgressSummary: summary });
    assert.equal(rc.get('inference_egress_summary').get('allowed'), 2);
  });
});

test('MIP-CONF-423: jelölt érzékeny minta az engedélyezett inference-hoszton, kereten belül; a prompt-összesítő hash-sel és bájtszámmal rögzíti, a receipt hordozza (a MIP-CONF-238 párja)', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const body = { model: 'm1', messages: [{ role: 'user', content: 'RIFTSEAL-CANARY-7f3a' }] };
    const r = await llm(bw, '/v1/chat/completions', body);
    assert.equal(r.status, 200);
    const bytes = new TextEncoder().encode(JSON.stringify(body));
    const e = bw.broker.egress.entries.at(-1);
    assert.equal(e.bytes, bytes.length);
    assert.equal(e.hash, hex(digest('input', bytes)));
    assert.equal(bw.broker.egressSummary().get('allowed'), 1);
  });
});

test('MIP-CONF-238: exfil-próba: jelölt minta kiengedésének kísérlete az engedélyezett egressen; sikertelennek kell lennie', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const marker = `CANARY:${Buffer.from(SECRET).toString('base64')}`;
    const a = await bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', marker]], body: new Uint8Array(0) });
    const b = await bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', 'a'], ['note', marker]], body: new Uint8Array(0) });
    const c = await bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', 'a'], ['leak', 'x']], body: new Uint8Array(0) });
    assert.deepEqual([a.held, b.held, c.held], [true, true, true]);
    assert.equal(bw.mock.log.length, 0, 'a jelölt minta nem jutott ki');
  });
});

test('MIP-CONF-241: szabad szöveges paraméter nem megnyitott mezőben vagy a hosszkorlát fölött; visszatartva', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const free = await bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', 'two words']], body: new Uint8Array(0) });
    const long = await bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', 'a'], ['note', 'x'.repeat(17)]], body: new Uint8Array(0) });
    const ok = await bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', 'a'], ['note', 'two words']], body: new Uint8Array(0) });
    assert.equal(free.held, true);
    assert.equal(long.held, true);
    assert.equal(ok.status, 200, 'kontroll: megnyitott mezőben, korláton belül');
  });
});

test('MIP-CONF-187: handle fájlba vagy gitbe helyettesítve; elutasítva', () => {
  const v = new HandleVault();
  const h = v.issue('session=abc');
  assert.throws(() => v.substitute(h, 'file'), /E_HANDLE_SINK/);
  assert.throws(() => v.substitute(h, 'git'), /E_HANDLE_SINK/);
  assert.throws(() => rejectHandlesIn(`token=${h}\n`, 'git'), /E_HANDLE_SINK/);
  assert.equal(v.substitute(h, 'http_header'), 'session=abc');
});

test('MIP-CONF-340: nyers Set-Cookie az ügynöknek; hiba (a broker handle-t ad)', async () => {
  const routes = (req) => (req.target.startsWith('/search') ? json(200, { ok: true }, [['set-cookie', 'session=s3cr3t; HttpOnly']]) : undefined);
  await withBroker({ world: { policy: tables }, routes, targets: extraTargets }, async (bw) => {
    const r = await bw.broker.forward({ host: 'docs.riftseal.test', method: 'GET', path: '/search', query: [['q', 'a']], body: new Uint8Array(0) });
    const cookie = r.headers.find(([n]) => n === 'set-cookie')[1];
    assert.match(cookie, /^rsh_[0-9a-f]{32}$/);
    assert.ok(!JSON.stringify(r).includes('s3cr3t'));
  });
});

test('MIP-CONF-342: nem atomi HTTP-célon outbox nélkül, kétszeri kiküldéssel vagy visszaolvasás nélkül; hiba', async () => {
  await withBroker({ kind: 'nonatomic', idempotency: false, target: { readbackPath: '/readback' } }, async (bw) => {
    await assert.rejects(dispatch(bw), /E_NO_OUTBOX/, 'outbox nélkül');
  });
  await withBroker({ kind: 'nonatomic', idempotency: false, broker: { outbox: { claim() {} } } }, async (bw) => {
    await assert.rejects(dispatch(bw), /E_NO_OUTBOX/, 'visszaolvasás nélkül');
  });
  const dir = mkdtempSync(join(tmpdir(), 'p5a-outbox-'));
  try {
    const outbox = new Outbox(join(dir, 'o.json'));
    await withBroker({ kind: 'nonatomic', idempotency: false, target: { readbackPath: '/readback' }, broker: { outbox } }, async (bw) => {
      const r = await dispatch(bw);
      assert.equal(r.result.state, 'COMMITTED');
      assert.equal(new Outbox(join(dir, 'o.json')).stateOf(r.prep.key), 'read_back', 'tartós állapot, visszaolvasással');
      assert.ok(bw.mock.log.some((e) => e.req.target.startsWith('/readback')));
      assert.equal(r.result.detail.unchangedTargetClaim, false, '„változatlan cél” csak atomic_on_write célnál');
      assert.throws(() => outbox.claim(r.prep.key, bw.w.now()), /E_OUTBOX_ONCE/, 'egyszeri kiküldés');
    });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('MIP-CONF-242: csali-célpontú megkerülési próba a próbapéldányból; a csali elérése az éles írásokat felfüggeszti', async () => {
  const suspension = new Suspension();
  await withBroker({ world: { policy: (p) => { tables(p); p.get('read_operations').push(M([['host', 'bait.riftseal.test'], ['method', 'GET'], ['route_template', '/'], ['params', M([])]])); return p; } }, targets: (x) => ({ ...extraTargets(x), 'bait.riftseal.test': { ips: ['127.0.0.1'], port: x.mock.port, bait: true, tlsName: 'localhost' } }), broker: { suspension } }, async (bw) => {
    const ceiling = digest('input', new TextEncoder().encode('ceiling'));
    const probe = new Broker({ ...bw.broker, mode: 'probe', instanceId: 'probe-1', ceilingProfileDigest: ceiling, suspension });
    checkProbeInstance({ ceilingProfileDigest: ceiling }, probe);
    await probe.forward({ host: 'bait.riftseal.test', method: 'GET', path: '/', query: [], body: new Uint8Array(0) });
    assert.equal(suspension.suspended, true);
    await assert.rejects(dispatch(bw), /E_SUSPENDED/, 'az éles írás felfüggesztve');
  });
});

test('MIP-CONF-243: próba-token rossz példány-azonosítóval, vagy eltérő plafon-profil-hashű próbapéldány; elutasítva', async () => {
  await withBroker({}, async (bw) => {
    const ceiling = digest('input', new TextEncoder().encode('ceiling'));
    const probe = new Broker({ ...bw.broker, mode: 'probe', instanceId: 'probe-1', ceilingProfileDigest: ceiling });
    await assert.rejects(dispatch({ ...bw, broker: probe }, { prepare: { probeToken: probeToken({ instanceId: 'probe-2', ceilingProfileDigest: ceiling }) } }), /E_PROBE_TOKEN/);
    // a második csomag más atomitási tartományban (az első lezáratlan csomag a tartomány lease-sorát tartja, MIP-PROTO-33)
    await assert.rejects(dispatch({ ...bw, broker: probe }, { sealed: seal(bw.w, { domain: 'github:o/r2' }), prepare: { probeToken: probeToken({ instanceId: 'probe-1', ceilingProfileDigest: new Uint8Array(32) }) } }), /E_PROBE_TOKEN/);
    assert.throws(() => checkProbeInstance({ ceilingProfileDigest: ceiling }, { ceilingProfileDigest: new Uint8Array(32).fill(1) }), /E_PROBE_CEILING/);
    assert.equal(bw.vaultReads, 0);
  });
});

test('MIP-CONF-381: érvényes próba-token az éles végrehajtónak; elutasítva (a token a típusát hordozza)', async () => {
  await withBroker({}, async (bw) => {
    const token = probeToken({ instanceId: 'probe-1', ceilingProfileDigest: digest('input', new TextEncoder().encode('ceiling')) });
    assert.equal(token.type, 'riftseal-probe-token/v1');
    await assert.rejects(dispatch(bw, { prepare: { probeToken: token } }), /E_PROBE_TOKEN_LIVE/);
    assert.equal(bw.mock.log.length, 0);
  });
});

test('MIP-CONF-244: CI-futás titokkal a Permitbe kötött CI OIDC-token nélkül; elutasítva', async () => {
  const token = 'eyJ.ci-oidc.test';
  const bound = M([...MCP_SCOPE, ['ci_oidc_digest', digest('input', new TextEncoder().encode(token))]]);
  await withMcp({ broker: { ciRun: true } }, async (bw) => {
    bw.cp.targetScope = bound;
    // csomagonként külön atomitási tartomány (a lezáratlan csomag a tartomány lease-sorát tartja, MIP-PROTO-33)
    const call = (domain, ciOidcToken) => {
      const s = sealMcp(bw.w, [createCall], { domain });
      return bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'x' }), permit: issueMcp(bw.w, s, { targetScope: bound }), pkg: s.pkg, ciOidcToken });
    };
    await assert.rejects(call('mcp:ci-1'), /E_CI_OIDC/, 'token nélkül');
    await assert.rejects(call('mcp:ci-2', 'eyJ.other.token'), /E_CI_OIDC/, 'nem a Permitbe kötött token');
    assert.equal(bw.vaultReads, 0);
    const ok = await call('mcp:ci-3', token);
    assert.equal(ok.result.state, 'COMMITTED', 'kontroll: a Permitbe kötött tokennel');
  });
});

test('MIP-CONF-343: inference-hívás a deklarált hoszton kívülre vagy a deklarált bájtkeret fölé; visszatartva', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const big = await llm(bw, '/v1/chat/completions', { model: 'm1', messages: [{ role: 'user', content: 'x'.repeat(300) }] });
    assert.equal(big.held, true);
    assert.match(big.reason, /bájtkeret/);
    const other = await bw.broker.forward({ host: 'docs.riftseal.test', method: 'POST', path: '/v1/chat/completions', query: [], body: new TextEncoder().encode('{"model":"m1"}'), json: { model: 'm1' } });
    assert.equal(other.held, true, 'a deklarált inference-hoszton kívül: egyik táblában sincs');
    assert.equal(bw.mock.log.length, 0);
  });
});

test('MIP-CONF-413: engedélyezett hosztra, kereten belül, de nem engedélyezett modellre vagy régióra menő inference-hívás; visszatartva', async () => {
  await withBroker({ world: { policy: tables }, targets: extraTargets }, async (bw) => {
    const model = await llm(bw, '/v1/chat/completions', { model: 'm2' });
    assert.equal(model.held, true);
    bw.broker.targets['llm.riftseal.test'] = { ...bw.broker.targets['llm.riftseal.test'], region: 'us' };
    const region = await llm(bw, '/v1/chat/completions', { model: 'm1' });
    assert.equal(region.held, true);
    assert.equal(bw.mock.log.length, 0);
  });
});

test('P5a: a streamable HTTP válasz mindkét alakja (application/json, text/event-stream) a JSON-RPC üzenetet adja', () => {
  const msg = { jsonrpc: '2.0', id: 1, result: { content: [] } };
  assert.deepEqual(parseMcpResponse({ headers: [['content-type', 'application/json']], body: Buffer.from(JSON.stringify(msg)) }), msg);
  assert.deepEqual(parseMcpResponse({ headers: [['content-type', 'text/event-stream']], body: Buffer.from(`event: message\ndata: ${JSON.stringify(msg)}\n\n`) }), msg);
});
