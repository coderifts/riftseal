// tool-gate-1 (MIP 1.2be): the world of the MCP tool gate tests, on the P2a world (test/p2a/world.js): the issuer in this process with
// the cp-tool-1 consumption point (kind tool_gate) on the software store, the gate (src/tool/service.js) with its pending file and receipt
// directory in a temporary directory, the server mock (test/p3/tool-mock.js) behind startUpstream, and the in-process approver of the hook
// gate's tests (fakeApprover: it renders the binding with the pinned mcp/1 and signs with the world's approver keys). A client is a
// session of the gate with the lines it got. The gate's sleep moves the world's clock and gives the event loop a turn.
import { mkdtempSync, mkdirSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { setImmediate } from 'node:timers';
import { join } from 'node:path';
import { signObject } from '../../src/fixtures/bundle-build.js';
import { serverIdentityOf } from '../../src/executor/package.js';
import { ToolGate, TOOL_PENDING_FILE, TOOL_POINT_ID, TOOL_RESPONSE_WAIT_DEFAULT_S, toolTargetScope } from '../../src/tool/service.js';
import { gatePermitTtl } from '../../src/issuer/issuer.js';
import { BUILTINS, translatorDigest } from '../../src/xlt/registry.js';
import { EMPTY_ROOT } from '../../src/store/soft/merkle.js';
import { openFileStore } from '../../src/store/soft/file-store.js';
import { makeWorld, consumptionPoint, M, reattestation, SPIFFE } from '../p2a/world.js';
import { ToolMock } from '../p3/tool-mock.js';
import { fakeApprover } from './hook-world.js';

export const MCP_XLT = BUILTINS.find((t) => t.kind === 'mcp');
export const TOOL_POLICY = (p) => { p.set('translator_digests', [...p.get('translator_digests'), translatorDigest(MCP_XLT)]); return p; };
export const SERVER = Object.freeze({ command: '/usr/local/bin/mock-server', argv0: '/usr/local/bin/mock-server', args: ['--stdio'], cwd: '/srv/project', commandDigest: 'cd'.repeat(32), identityHash: serverIdentityOf({ command: '/usr/local/bin/mock-server', args: ['--stdio'], cwd: '/srv/project' }) });
export const turn = () => new Promise((r) => setImmediate(r));

/** The gate's signed objects over a P2a world: what the runner reads from files. */
export function ownerParts(w) {
  const m = w.iss.mandate.payload;
  const hist = signObject(w.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', w.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  return { ownerPin: w.K.owner, issuerKey: w.K.issuer, policyBytes: w.policyBytes, mandateBytes: w.mandateBytes, mandateHistory: [hist] };
}

/** The world's store in files under `dir` (openFileStore, as the runner opens it), registered at the issuer, with a lease. */
export function storeInFiles(w, dir, storeId) {
  const { store } = openFileStore({ dir, storeId, signingKey: w.K.executor.privateKey, now: w.now, verifyReattestation: (b) => Boolean(w.iss.openReattestation(b)), evidenceVerifier: (x) => w.iss.verifyEvidence(x) });
  const { counterId, chainId } = store.disk.registered;
  const lease = w.controller.acquire(storeId, `writer-${storeId}`, { store });
  w.iss.registerStore({ storeId, reattestation: reattestation(w.K.owner, { counterId, chainId }), epoch: lease.epoch });
  w.iss.setInitialAnchor(storeId, { size: 0, root: EMPTY_ROOT, counter: store.lastHead.counter, chain: store.lastHead.chain });
  return { store, lease };
}

/** @param o { files (the store in files, not in the memory), approver (fakeApprover options), approverApi, waitS, responseWaitS, mock (ToolMock options), policy, mandate, onSleep, startUpstream, server } */
export function toolWorld(o = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rstl-')));
  mkdirSync(join(home, 'store'));
  const w = makeWorld({ policy: (p) => (o.policy ?? ((x) => x))(TOOL_POLICY(p)), mandate: o.mandate, config: { consumptionPoints: { [TOOL_POINT_ID]: { kind: 'tool_gate', storeId: o.files ? 'tool-store-1' : 'exec-store-1' } }, permitTtl: gatePermitTtl(o.responseWaitS ?? TOOL_RESPONSE_WAIT_DEFAULT_S), ...(o.config ?? {}) } });
  const server = o.server ?? SERVER;
  if (o.files) Object.assign(w, storeInFiles(w, join(home, 'store'), 'tool-store-1'));
  const cp = consumptionPoint(w, w.store, () => w.lease, { id: TOOL_POINT_ID, targetScope: toolTargetScope({ identityHash: server.identityHash, toolName: '' }) });
  const mock = new ToolMock(o.mock);
  const tw = { ...w, w, home, cp, mock, lines: [], file: join(home, 'store', TOOL_PENDING_FILE), clients: [] };
  tw.approver = o.approverApi ?? fakeApprover(tw, o.approver);
  const options = {
    iss: w.iss, cp, executorKey: w.K.executor.privateKey, executorKid: w.K.executor.kid, workloadId: SPIFFE, approver: tw.approver, file: tw.file, receiptDir: join(home, 'receipts'),
    server, startUpstream: o.startUpstream ?? ((on) => mock.start(on)), gateId: '00112233445566aa', sameMachine: false, waitS: o.waitS ?? 300, responseWaitS: o.responseWaitS ?? 1800,
    now: w.now, sleep: async (ms) => { w.clock.t += Math.max(1, Math.ceil(ms / 1000)); await turn(); await o.onSleep?.(tw); }, uid: 501, ...ownerParts(w), log: (t) => tw.lines.push(t),
  };
  tw.gate = new ToolGate(options);
  /** A restart: a new gate over the same pending file, store and receipt directory; what the old one was doing never goes on. */
  tw.restart = (over = {}) => { tw.gate = new ToolGate({ ...options, ...over }); return tw.gate; };
  tw.client = (hello = {}) => {
    const c = { got: [], err: '', ended: null };
    c.session = tw.gate.connect({ hello: { t: 'hello', uid: 502, pid: 42, session_id: 'sess-1', ...hello }, out: (l) => c.got.push(JSON.parse(l)), err: (t) => { c.err += t; }, end: (why) => { c.ended = why; } });
    c.up = mock.instances.at(-1);
    c.send = (m) => c.session.line(typeof m === 'string' ? m : JSON.stringify({ jsonrpc: '2.0', ...m }));
    c.answer = (id) => c.got.find((m) => m.id === id && m.method === undefined) ?? null;
    /** Waits (real turns of the event loop) until fn gives a value. */
    c.until = async (fn, what = String(fn)) => { for (let i = 0; i < 5000; i += 1) { const v = fn(); if (v) return v; await turn(); } throw new Error(`never: ${what}\n${tw.lines.join('\n')}`); };
    c.call = async (m) => { c.send(m); return c.until(() => c.answer(m.id), `an answer to ${m.id}`); };
    tw.clients.push(c);
    return c;
  };
  tw.records = () => tw.gate.store.all();
  tw.stateOf = (rec) => cp.store.lastStateOf(new Uint8Array(Buffer.from(rec.jti, 'hex')));
  tw.close = async () => { await Promise.race([tw.gate.stop(), new Promise((r) => { setTimeout(r, 200); })]); rmSync(home, { recursive: true, force: true }); };
  return tw;
}

/** The measured _meta of Claude Code 2.1.358 in the modern era. */
export const modernMeta = (o = {}) => ({
  'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientInfo': { name: 'claude-code', title: 'Claude Code', version: '2.1.358' },
  'io.modelcontextprotocol/clientCapabilities': { extensions: { 'io.modelcontextprotocol/tasks': {} } }, ...o,
});
let N = 0;
/** A tools/call of the modern or the legacy era. */
export function toolCall(id, name, args = { q: 1 }, { era = 'modern', toolUseId = `toolu_${String(N += 1).padStart(6, '0')}`, token = id, meta = {}, ...params } = {}) {
  return { id, method: 'tools/call', params: { name, arguments: args, ...params, _meta: { ...(era === 'modern' ? modernMeta() : {}), ...(toolUseId === null ? {} : { 'claudecode/toolUseId': toolUseId }), ...(token === null ? {} : { progressToken: token }), ...meta } } };
}
