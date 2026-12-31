// hook-gate-1 (MIP 1.2bb): the world of the Claude Code hook gate tests, on the P2a world (test/p2a/world.js): the issuer in this
// process with the cp-hook-1 consumption point (kind hook_gate) on the software store, the hook service (src/hook/service.js) with its
// pending file and receipt directory in a temporary hook directory, a workspace directory (CLAUDE_PROJECT_DIR), and an in-process
// approver with the approver service's agent API ({ submit, take }): it renders the binding itself (src/approver/approval.js) and signs
// the approvals with the world's approver keys, as the software authenticator does (key_class B with `softwareKeys`). The service's
// sleep moves the world's clock. The stdin objects carry the fields the hooks page names (code.claude.com/docs/en/hooks, measured
// 2026-12-27 and 2026-12-28).
import { mkdtempSync, mkdirSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decode, encode } from '../../src/cbor.js';
import { approverRequest } from '../../src/approver/approval.js';
import { assertionRecord } from '../../src/fixtures/build.js';
import { signObject } from '../../src/fixtures/bundle-build.js';
import { HookService, HOOK_PENDING_FILE, HOOK_POINT_ID, HOOK_WAIT_DEFAULT_S } from '../../src/hook/service.js';
import { gatePermitTtl } from '../../src/issuer/issuer.js';
import { hookTargetScope } from '../../src/hook/input.js';
import { serveHookGate } from '../../src/hook/ipc.js';
import { BUILTINS, translatorDigest } from '../../src/xlt/registry.js';
import { makeWorld, consumptionPoint, M, SPIFFE } from '../p2a/world.js';

export const HOOK_XLT = BUILTINS.find((t) => t.kind === 'hook');
const hex = (b) => Buffer.from(b).toString('hex');
const raw = (h) => new Uint8Array(Buffer.from(h, 'hex'));

/** The policy with the hook translator's digest pinned (the owner signs it, MIP-XLT-9). */
export const HOOK_POLICY = (p) => { p.set('translator_digests', [...p.get('translator_digests'), translatorDigest(HOOK_XLT)]); return p; };

/** The mandate's approver credentials as key_class B (software keys, MIP-OBJ-19). */
export const softwareKeys = (m) => new Map([...m, ['credentials', m.get('credentials').map((c) => (c.get('role') === 'approver' ? new Map([...c, ['key_class', 'B']]) : c))]]);

/**
 * The approver service's agent API in this process. mode: 'approve' | 'veto' | 'never' (no decision), or a function of the request's
 * number (1, 2, …) giving one of them; readyAfter: polls answered pending before the records. A binding that cannot be rendered or
 * approved is 422, as at the service.
 */
export function fakeApprover(hw, { mode = 'approve', readyAfter = 0, creds = ['approver1', 'approver2'] } = {}) {
  const items = new Map();
  const api = {
    items, texts: [],
    async submit(b) {
      const pkg = decode(raw(b.package_hex));
      let a;
      try { a = approverRequest({ pkg, bindingIndex: b.binding_index, material: b.material, policy: hw.iss.policy.payload, mandate: hw.iss.mandate.payload, nonce: hw.iss.nonces.issue('approval') }); } catch (e) {
        return { status: 422, json: { error: `${e.code ?? 'E_APPROVER_REQUEST'}: the binding cannot be rendered: ${e.message}` } };
      }
      const id = `req${String(api.texts.length + 1).padStart(13, '0')}`;
      items.set(id, { pkg, a, polls: 0, text: a.text, mode: typeof mode === 'function' ? mode(api.texts.length + 1) : mode });
      api.texts.push(a.text);
      return { status: 201, json: { id, state: 'pending', expires_at: hw.now() + 900 } };
    },
    async take(id) {
      const r = items.get(id);
      if (!r) return { status: 404, json: { error: 'E_APPROVER_UNKNOWN' } };
      r.polls += 1;
      if (r.mode === 'never' || r.polls <= readyAfter) return { status: 200, json: { id, state: 'pending' } };
      const content = [r.mode === 'veto' ? 'veto' : 'approve', r.a.request.get('content')[1], r.a.displayDigest];
      const records = creds.map((c) => assertionRecord(hw.K[c], content, { nonce: hw.iss.nonces.issue('approval'), iat: hw.now() }));
      items.delete(id);
      return { status: 200, json: { id, state: 'ready', records_hex: records.map((x) => hex(encode(x))) } };
    },
  };
  return api;
}

/**
 * @param o { approver (fakeApprover options), waitS, mandate (transform), policy (transform), sameMachine, config }
 */
export function hookWorld(o = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'rshk-')));
  const workspace = join(home, 'project');
  const hookDir = join(home, 'hook');
  mkdirSync(join(workspace, 'src'), { recursive: true });
  mkdirSync(join(hookDir, 'store'), { recursive: true });
  const w = makeWorld({
    policy: (p) => (o.policy ?? ((x) => x))(HOOK_POLICY(p)), mandate: o.mandate,
    config: { consumptionPoints: { [HOOK_POINT_ID]: { kind: 'hook_gate', storeId: 'exec-store-1' } }, permitTtl: gatePermitTtl(o.waitS ?? HOOK_WAIT_DEFAULT_S), ...(o.config ?? {}) },
  });
  const cp = consumptionPoint(w, w.store, () => w.lease, { id: HOOK_POINT_ID, targetScope: hookTargetScope({ workspace, toolName: '' }) });
  const hw = { ...w, w, home, workspace, hookDir, cp };
  hw.approver = o.approverApi ?? fakeApprover(hw, o.approver);
  const m = w.iss.mandate.payload;
  const hist = signObject(w.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', w.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  const options = {
    iss: w.iss, cp, executorKey: w.K.executor.privateKey, executorKid: w.K.executor.kid, workloadId: o.workloadId ?? SPIFFE, workspace,
    file: join(hookDir, 'store', HOOK_PENDING_FILE), receiptDir: join(hookDir, 'receipts'), waitS: o.waitS ?? 300, now: w.now,
    sleep: async (ms) => { w.clock.t += Math.max(1, Math.ceil(ms / 1000)); }, approver: hw.approver, sameMachine: o.sameMachine ?? false,
    owner: w.K.owner, issuerKey: w.K.issuer, policyBytes: w.policyBytes, mandateBytes: w.mandateBytes, mandateHistory: [hist], inventory: () => 'clean',
  };
  hw.service = new HookService(options);
  // fix-060: a restart of the service over the same pending file, store and receipt directory (the in-memory records are gone)
  hw.restart = (over = {}) => { hw.service.stop(); hw.service = new HookService({ ...options, ...over }); return hw.service; };
  hw.serve = async () => { hw.socket = join(home, 'h.sock'); hw.server = await serveHookGate(hw.service, hw.socket); return hw.socket; };
  hw.close = async () => { hw.service.stop(); if (hw.server) await new Promise((r) => hw.server.close(r)); rmSync(home, { recursive: true, force: true }); };
  return hw;
}

let N = 0;
/** A PreToolUse stdin object (the hooks page's fields). */
export function preInput(hw, { tool = 'Bash', input = { command: 'npm test', description: 'Run the tests' }, toolUseId = `toolu_${String(N += 1).padStart(6, '0')}`, session = 'sess-1', cwd = hw.workspace, mode = 'default' } = {}) {
  return { session_id: session, transcript_path: join(hw.home, 't.jsonl'), cwd, permission_mode: mode, hook_event_name: 'PreToolUse', tool_name: tool, tool_input: input, tool_use_id: toolUseId };
}

/** The PostToolUse (or with `error`, the PostToolUseFailure) stdin of a PreToolUse one. */
export function postInput(pre, { response = { stdout: 'ok', stderr: '', interrupted: false }, error = null } = {}) {
  const { hook_event_name: _, ...common } = pre;
  return error === null ? { ...common, hook_event_name: 'PostToolUse', tool_response: response } : { ...common, hook_event_name: 'PostToolUseFailure', error, is_interrupt: false };
}

/** The service's answer to one stdin object (the socket's handle, in this process). */
export const send = (hw, event, obj, projectDir = hw.workspace) => hw.service.handle({ event, stdin: typeof obj === 'string' ? obj : JSON.stringify(obj), projectDir });
