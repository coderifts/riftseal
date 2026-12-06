// Response observation for the outcome enum (MIP-OBJ-34, MIP-OBJ-39): not sent (held or outgoing byte mismatch) →
// APPROVED_REQUEST; dispatched with a JSON-RPC response → REQUEST_DISPATCHED; lost response → UNCERTAIN (MIP-MCP-5); a valid
// MIP-DEF-18 server-statement for the binding in the response `_meta` with `transition_observed: true` → TRANSITION_OBSERVED, and
// the statement's unchanged COSE bytes are the bundle evidence. A held write on MCP is a JSON-RPC result with an explicit `held`
// mark (MIP-MCP-6), without fabricated content, shadow state or placeholder id (MIP-MCP-7). audit-9 (1, MIP-MCP-8): a message the
// server sends in the response that is a request of its own (a `method` string, no `result`: sampling/createMessage, elicitation/create,
// roots/list, a notification), in any event of an event stream, is held: the agent gets the held result in place of the response, and
// the outcome is not REQUEST_DISPATCHED (the tool's result was not observed).
import { randomBytes } from 'node:crypto';
import { openStatement } from '../../broker/non-dispatch.js';
import { sameBytes } from '../../verifier/keys.js';

export const STATEMENT_META = 'riftseal/server-statement';
export const HELD_KEYS = Object.freeze(['held', 'id', 'effect_after', 'body_available']);

export class McpOutcomeError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'McpOutcomeError'; this.code = code; }
}

const contentType = (r) => r.headers.find(([n]) => n === 'content-type')?.[1]?.split(';')[0].trim() ?? null;

/**
 * audit-9 (1): every JSON-RPC message of the streamable HTTP response, in order: the `application/json` body, or the message of each
 * `data:` event of a `text/event-stream`; a JSON array (a batch) gives its elements.
 */
export function parseMcpMessages(response) {
  const text = Buffer.from(response.body).toString('utf8');
  const ct = contentType(response);
  const flat = (v) => (Array.isArray(v) ? v : [v]);
  if (ct === 'application/json') return flat(JSON.parse(text));
  if (ct === 'text/event-stream') {
    const events = text.split('\n\n').map((e) => e.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).join('\n')).filter(Boolean);
    if (!events.length) throw new McpOutcomeError('E_MCP_SSE', 'empty event stream');
    return events.flatMap((e) => flat(JSON.parse(e)));
  }
  throw new McpOutcomeError('E_MCP_CONTENT_TYPE', `not an MCP response: ${ct}`);
}

/** The streamable HTTP response: `application/json` or `text/event-stream` (the JSON-RPC message of the last `data:` event). */
export const parseMcpResponse = (response) => parseMcpMessages(response).at(-1);

/** audit-9 (1): a message the server initiates (a request or a notification): a `method` string and no `result`. */
export const serverInitiated = (m) => typeof m?.method === 'string' && !(m !== null && typeof m === 'object' && Object.hasOwn(m, 'result'));

/** The id of a held result (MIP-MCP-6). */
export const heldId = () => `held-${Buffer.from(randomBytes(8)).toString('hex')}`;

/** The broker `observe` hook for an MCP target. */
export function observeMcp(response, { policy, target, auth, key }) {
  let msgs;
  try { msgs = parseMcpMessages(response); } catch { return { outcome: 'REQUEST_DISPATCHED', statement: null, agent: { status: response.status, message: null } }; }
  // audit-9 (1, MIP-MCP-8): a request of the server in any message is in none of the three tables, so it is held: the message does
  // not reach the agent, which gets the held result (MIP-MCP-6), and there is no observed outcome (not REQUEST_DISPATCHED)
  const asked = msgs.filter(serverInitiated);
  if (asked.length) {
    const reason = `the server sent its own request (${asked.map((m) => m.method).join(', ')}) in the response; it is in none of the tables (MIP-MCP-8)`;
    return { outcome: null, held: true, reason, statement: null, agent: { status: response.status, message: heldMcpResult(key, heldId()), held: true, reason, idMatches: true } };
  }
  const msg = msgs.at(-1);
  let statement = null;
  const meta = msg?.result?._meta?.[STATEMENT_META];
  if (typeof meta === 'string' && auth) {
    const bytes = new Uint8Array(Buffer.from(meta, 'base64url'));
    const p = openStatement(policy, bytes, target.trustedServer);
    if (p && p.get('transition_observed') === true && sameBytes(p.get('package_digest'), auth.packageDigest) && p.get('binding_index') === auth.bindingIndex) statement = bytes;
  }
  return { outcome: statement ? 'TRANSITION_OBSERVED' : 'REQUEST_DISPATCHED', statement, agent: { status: response.status, message: msg, idMatches: msg?.id === key } };
}

/** The JSON-RPC result of a held tools/call (MIP-MCP-6). */
export const heldMcpResult = (rpcId, heldId) => ({ jsonrpc: '2.0', id: rpcId, result: { held: true, id: heldId, effect_after: 'stage_commit', body_available: false } });

/** Checks a held response: exactly the four fields, no content (MIP-MCP-6, MIP-MCP-7). */
export function checkHeldResult(msg) {
  const r = msg?.result;
  if (!r || r.held !== true) throw new McpOutcomeError('E_HELD_MARK', 'the held response carries an explicit held mark (MIP-MCP-6)');
  const keys = Object.keys(r).sort();
  if (keys.join() !== [...HELD_KEYS].sort().join()) throw new McpOutcomeError('E_HELD_FABRICATED', `the held response carries extra fields: ${keys.filter((k) => !HELD_KEYS.includes(k)).join(', ')} (MIP-MCP-7)`);
  if (r.body_available !== false || r.effect_after !== 'stage_commit' || typeof r.id !== 'string') throw new McpOutcomeError('E_HELD_FABRICATED', 'the shape of the held response (MIP-MCP-6, MIP-MCP-7)');
  return true;
}

/** Checks a held HTTP response (MIP-MCP-6): 202, `CodeRifts-Held` header, the four-field body. */
export function checkHeldHttp(res) {
  if (res.status !== 202) throw new McpOutcomeError('E_HELD_STATUS', 'the HTTP response of a held request is 202 Accepted');
  const h = res.headers.find(([n]) => n === 'coderifts-held')?.[1];
  if (!h || h !== res.json?.id) throw new McpOutcomeError('E_HELD_HEADER', 'the CodeRifts-Held header carries the body id');
  return checkHeldResult({ result: res.json });
}
