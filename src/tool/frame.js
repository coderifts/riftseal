// tool-gate-1 (MIP 1.2be, MIP-TOOL-2, MIP-TOOL-4, MIP-TOOL-8): the JSON-RPC lines of the MCP tool gate (MCP 2026-07-28, basic/transports/
// stdio: one message per line; schema/2026-07-28/schema.ts at b01915d4: CallToolRequestParams, InputResponseRequestParams). The gate reads
// every line of the client as one JSON object; what it sends on is built from the object it read (MIP-WIRE-6), so the server never sees
// bytes the gate read differently (a key twice, a batch). A tools/call has the params name, arguments, _meta, inputResponses and
// requestState and no other. Of its _meta only the closed list goes on (U-235): progressToken, the io.modelcontextprotocol/ keys and
// claudecode/toolUseId; the other keys are dropped and named. The gate's own answers have the shape of the request's era: a modern
// request (its _meta names io.modelcontextprotocol/protocolVersion) gets resultType and the serverInfo in _meta. A refusal is a tool
// result with isError and the authorization denial envelope of SEP-2643 (a draft, U-236: the requested operation was not performed); an
// uncertain result carries no envelope; a JSON-RPC error answers only a line that is no tools/call the gate can read, and (tool-gate-2,
// U-238) a request of the tasks extension: the gate does not gate it, so it does not pass it, and takes the tasks capability out of the
// server's answer to server/discover and initialize, and (release-080-prep) out of the client's own statement.
import { canonicalBytes } from '../jcs.js';

export const GATE_INFO = Object.freeze({ name: 'riftseal-tool-gate', version: '1' });
export const PROTOCOL_KEY = 'io.modelcontextprotocol/protocolVersion';
export const CLIENT_INFO_KEY = 'io.modelcontextprotocol/clientInfo';
export const CLIENT_CAPABILITIES_KEY = 'io.modelcontextprotocol/clientCapabilities';
export const SERVER_INFO_KEY = 'io.modelcontextprotocol/serverInfo';
export const AUTHORIZATION_KEY = 'io.modelcontextprotocol/authorization';
export const TOOL_USE_KEY = 'claudecode/toolUseId';
export const DENIAL_ENVELOPE = Object.freeze({ reason: 'insufficient_authorization', remediation: 'unavailable' });
const CALL_PARAMS = Object.freeze(['name', 'arguments', '_meta', 'inputResponses', 'requestState']);
const MAX_NAME = 256;
/** The nesting a client line may have, and the bytes of what the approvers see of a call (the approver service takes a request body of 1 MiB). */
export const MAX_DEPTH = 256;
export const MAX_CALL_BYTES = 1024 * 1024 - 64 * 1024;
const UNPRINTED = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
/** The JSON-RPC 2.0 error code of each frame error. */
const RPC_CODES = Object.freeze({ E_MCP_JSON: -32700, E_MCP_FRAME: -32600, E_MCP_METHOD: -32601, E_MCP_NAME: -32602, E_MCP_ARGUMENTS: -32602 });

export class ToolFrameError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'ToolFrameError'; this.code = code; }
}
const fail = (code, message) => { throw new ToolFrameError(code, message); };

export const plainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
/** A JSON-RPC id of MCP: a string or an integer. */
export const validId = (id) => typeof id === 'string' || Number.isSafeInteger(id);
/** An id as a map key (1 and "1" are two ids). */
export const idKey = (id) => JSON.stringify(id);

/** Whether a JSON value is nested deeper than `max` (without recursion: the value is the client's). */
function deeper(value, max) {
  let level = [value];
  for (let d = 0; level.length; d += 1) {
    if (d > max) return true;
    level = level.flatMap((v) => (v !== null && typeof v === 'object' ? Object.values(v) : []));
  }
  return false;
}

/** One line of the client as a JSON-RPC 2.0 message (a batch is none: MCP has no batch since 2025-06-18). */
export function parseClientLine(line) {
  let m;
  try { m = JSON.parse(line); } catch { fail('E_MCP_JSON', 'the line is not JSON'); }
  if (!plainObject(m) || m.jsonrpc !== '2.0') fail('E_MCP_FRAME', 'the line is not one JSON-RPC 2.0 message');
  if (deeper(m, MAX_DEPTH)) fail('E_MCP_FRAME', `the message is nested deeper than ${MAX_DEPTH} levels`);
  if (m.method !== undefined && typeof m.method !== 'string') fail('E_MCP_FRAME', 'method is not a string');
  if (m.method === undefined && !('result' in m) && !('error' in m)) fail('E_MCP_FRAME', 'the message is no request, notification or response');
  return m;
}

/** U-238: the methods of the tasks extension, and its name among the capabilities and the extensions. */
export const TASKS_PREFIX = 'tasks/';
export const TASKS_EXTENSION = 'io.modelcontextprotocol/tasks';
/** The requests whose result carries the server's capabilities. */
export const CAPABILITY_METHODS = Object.freeze(['server/discover', 'initialize']);

/** Capabilities without the tasks capability (`tasks`, and the extension's entry in `extensions`), or null when they have none. */
function capsWithoutTasks(caps) {
  if (!plainObject(caps)) return null;
  const inExtensions = plainObject(caps.extensions) && Object.hasOwn(caps.extensions, TASKS_EXTENSION);
  if (!Object.hasOwn(caps, 'tasks') && !inExtensions) return null;
  const drop = (o, name) => Object.fromEntries(Object.entries(o).filter(([k]) => k !== name));
  return { ...drop(caps, 'tasks'), ...(inExtensions ? { extensions: drop(caps.extensions, TASKS_EXTENSION) } : {}) };
}

/** The server's answer without the tasks capability, or null when it has none. */
export function withoutTasks(msg) {
  const capabilities = capsWithoutTasks(msg?.result?.capabilities);
  return capabilities && { ...msg, result: { ...msg.result, capabilities } };
}

/** A client message whose own statement (the capabilities of initialize, the _meta clientCapabilities) has no tasks capability, or null when it had none. */
export function clientWithoutTasks(msg) {
  const p = msg.params;
  if (!plainObject(p)) return null;
  const capabilities = msg.method === 'initialize' ? capsWithoutTasks(p.capabilities) : null;
  const inMeta = plainObject(p._meta) ? capsWithoutTasks(p._meta[CLIENT_CAPABILITIES_KEY]) : null;
  if (!capabilities && !inMeta) return null;
  return { ...msg, params: { ...p, ...(capabilities ? { capabilities } : {}), ...(inMeta ? { _meta: { ...p._meta, [CLIENT_CAPABILITIES_KEY]: inMeta } } : {}) } };
}

/** A server's answer: { isError, value } from its error (an error of null is none) or from its result, an object; null when it has neither. */
export function answerOf(msg) {
  if (msg.error !== undefined && msg.error !== null) return { isError: true, value: msg.error };
  return plainObject(msg.result) ? { isError: msg.result.isError === true, value: msg.result } : null;
}

/** Whether a server line is a request or a notification (a method, no result and no error), or a response (an id with a result or an error, null
 *  included, or an error that knows none). */
export function isServerMessage(msg) {
  if (!plainObject(msg)) return false;
  if (msg.method !== undefined) return typeof msg.method === 'string' && msg.result === undefined && msg.error === undefined;
  return (validId(msg.id) && ('result' in msg || 'error' in msg)) || (msg.id == null && plainObject(msg.error));
}

/** An id the gate keeps as text (a session's, a tool use's): at most 256 characters, never a cut one; else null. */
export const MAX_ID = 256;
export const keptId = (v) => (typeof v === 'string' && v.length <= MAX_ID ? v : null);

export const eraOf = (msg) => (typeof msg?.params?._meta?.[PROTOCOL_KEY] === 'string' ? 'modern' : 'legacy');

/** The parts of a tools/call the gate binds and sends on. @throws ToolFrameError */
export function readCall(msg) {
  if (!validId(msg.id)) fail('E_MCP_FRAME', 'a tools/call has an id, a string or an integer');
  const p = msg.params;
  if (!plainObject(p)) fail('E_MCP_FRAME', 'the params of a tools/call are an object');
  const extra = Object.keys(p).filter((k) => !CALL_PARAMS.includes(k));
  if (extra.length) fail('E_MCP_FRAME', `unknown params field: ${extra.map((k) => JSON.stringify(k).slice(0, 80)).join(', ')}`);
  if (typeof p.name !== 'string' || p.name === '' || p.name.length > MAX_NAME || !p.name.isWellFormed() || UNPRINTED.test(p.name)) fail('E_MCP_NAME', `the tool name is a string of 1 to ${MAX_NAME} characters without control or format characters`);
  const args = p.arguments ?? {};
  if (!plainObject(args)) fail('E_MCP_ARGUMENTS', 'arguments is a JSON object');
  if (p._meta !== undefined && !plainObject(p._meta)) fail('E_MCP_FRAME', '_meta is not an object');
  if (p.inputResponses !== undefined && !plainObject(p.inputResponses)) fail('E_MCP_ARGUMENTS', 'inputResponses is a JSON object');
  if (p.requestState !== undefined && typeof p.requestState !== 'string') fail('E_MCP_ARGUMENTS', 'requestState is a string');
  for (const [k, v] of [['arguments', args], ['inputResponses', p.inputResponses], ['requestState', p.requestState]]) {
    if (v === undefined) continue;
    try { canonicalBytes(v, { integersOnly: false }); } catch (e) { fail('E_MCP_ARGUMENTS', `${k} has no JCS form (${e.message})`); }
  }
  const size = Buffer.byteLength(JSON.stringify([args, p.inputResponses, p.requestState]));
  if (size > MAX_CALL_BYTES) fail('E_MCP_ARGUMENTS', `the content of the call is ${size} bytes; the approver service takes at most ${MAX_CALL_BYTES}`);
  return { id: msg.id, name: p.name, args, meta: p._meta ?? null, inputResponses: p.inputResponses, requestState: p.requestState, era: eraOf(msg) };
}

/** U-235: the _meta that goes on, and the names of the keys that do not. */
export function filterMeta(meta) {
  const keep = (k) => k === 'progressToken' || k === TOOL_USE_KEY || k.startsWith('io.modelcontextprotocol/');
  const entries = Object.entries(meta ?? {});
  return { kept: Object.fromEntries(entries.filter(([k]) => keep(k))), dropped: entries.map(([k]) => k).filter((k) => !keep(k)) };
}

/** The tools/call line the server gets, from the parts the approvers saw. */
export function forwardedCall({ id, name, args, meta, inputResponses, requestState }) {
  const params = { name, arguments: args, ...(inputResponses === undefined ? {} : { inputResponses }), ...(requestState === undefined ? {} : { requestState }), ...(meta === null ? {} : { _meta: filterMeta(meta).kept }) };
  return JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params });
}

/** The gate's own tool result: isError, its text, and with `denied` the denial envelope. */
export function gateResult({ id, era, text, denied }) {
  const meta = { ...(era === 'modern' ? { [SERVER_INFO_KEY]: GATE_INFO } : {}), ...(denied ? { [AUTHORIZATION_KEY]: DENIAL_ENVELOPE } : {}) };
  const result = { ...(era === 'modern' ? { resultType: 'complete' } : {}), content: [{ type: 'text', text }], isError: true, ...(Object.keys(meta).length ? { _meta: meta } : {}) };
  return JSON.stringify({ jsonrpc: '2.0', id, result });
}

/** A JSON-RPC error for a frame error; without an id the gate can answer to, id is null. */
export const errorLine = (id, e) => JSON.stringify({ jsonrpc: '2.0', id: validId(id) ? id : null, error: { code: RPC_CODES[e.code] ?? -32600, message: e.message } });

/** The progress token of a call (a string or an integer), or null. */
export const progressTokenOf = (meta) => (validId(meta?.progressToken) ? meta.progressToken : null);
export const progressLine = (token, progress, message) => JSON.stringify({ jsonrpc: '2.0', method: 'notifications/progress', params: { progressToken: token, progress, message } });

/** The client's name and version as it gives them, or null (its own statement). */
export function clientInfoOf(info) {
  const text = (v) => (typeof v === 'string' && v.isWellFormed() ? v.slice(0, 256) : null);
  return plainObject(info) && text(info.name) !== null ? { name: text(info.name), version: text(info.version) } : null;
}
