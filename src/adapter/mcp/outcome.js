// A válasz-megfigyelés az outcome enumhoz (MIP-OBJ-34, MIP-OBJ-39): nem küldött (visszatartott vagy kimenő-bájt eltérés) →
// APPROVED_REQUEST; kiküldve, JSON-RPC válasz → REQUEST_DISPATCHED; elveszett válasz → UNCERTAIN (MIP-MCP-5); érvényes, a kötésre
// szóló MIP-DEF-18 server-statement a válasz `_meta`-jában, `transition_observed: true` → TRANSITION_OBSERVED, és az állítás
// változatlan COSE-bájtja a bundle bizonyítéka. A visszatartott írás MCP-n JSON-RPC result explicit `held` jelöléssel (MIP-MCP-6),
// kitalált tartalom, árnyékállapot vagy helyőrző azonosító nélkül (MIP-MCP-7).
import { openStatement } from '../../broker/non-dispatch.js';
import { sameBytes } from '../../verifier/keys.js';

export const STATEMENT_META = 'riftseal/server-statement';
export const HELD_KEYS = Object.freeze(['held', 'id', 'effect_after', 'body_available']);

export class McpOutcomeError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'McpOutcomeError'; this.code = code; }
}

const contentType = (r) => r.headers.find(([n]) => n === 'content-type')?.[1]?.split(';')[0].trim() ?? null;

/** A streamable HTTP válasza: `application/json` vagy `text/event-stream` (az utolsó `data:` esemény JSON-RPC üzenete). */
export function parseMcpResponse(response) {
  const text = Buffer.from(response.body).toString('utf8');
  const ct = contentType(response);
  if (ct === 'application/json') return JSON.parse(text);
  if (ct === 'text/event-stream') {
    const events = text.split('\n\n').map((e) => e.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).join('\n')).filter(Boolean);
    if (!events.length) throw new McpOutcomeError('E_MCP_SSE', 'üres eseményfolyam');
    return JSON.parse(events.at(-1));
  }
  throw new McpOutcomeError('E_MCP_CONTENT_TYPE', `nem MCP-válasz: ${ct}`);
}

/** A broker `observe` hookja MCP-célra. */
export function observeMcp(response, { policy, target, auth, key }) {
  let msg;
  try { msg = parseMcpResponse(response); } catch { return { outcome: 'REQUEST_DISPATCHED', statement: null, agent: { status: response.status, message: null } }; }
  let statement = null;
  const meta = msg?.result?._meta?.[STATEMENT_META];
  if (typeof meta === 'string' && auth) {
    const bytes = new Uint8Array(Buffer.from(meta, 'base64url'));
    const p = openStatement(policy, bytes, target.trustedServer);
    if (p && p.get('transition_observed') === true && sameBytes(p.get('package_digest'), auth.packageDigest) && p.get('binding_index') === auth.bindingIndex) statement = bytes;
  }
  return { outcome: statement ? 'TRANSITION_OBSERVED' : 'REQUEST_DISPATCHED', statement, agent: { status: response.status, message: msg, idMatches: msg?.id === key } };
}

/** A visszatartott tools/call JSON-RPC eredménye (MIP-MCP-6). */
export const heldMcpResult = (rpcId, heldId) => ({ jsonrpc: '2.0', id: rpcId, result: { held: true, id: heldId, effect_after: 'stage_commit', body_available: false } });

/** A visszatartott válasz ellenőrzése: pontosan a négy mező, tartalom nélkül (MIP-MCP-6, MIP-MCP-7). */
export function checkHeldResult(msg) {
  const r = msg?.result;
  if (!r || r.held !== true) throw new McpOutcomeError('E_HELD_MARK', 'a visszatartott válasz explicit held jelölést hordoz (MIP-MCP-6)');
  const keys = Object.keys(r).sort();
  if (keys.join() !== [...HELD_KEYS].sort().join()) throw new McpOutcomeError('E_HELD_FABRICATED', `a visszatartott válasz többletmezőt hordoz: ${keys.filter((k) => !HELD_KEYS.includes(k)).join(', ')} (MIP-MCP-7)`);
  if (r.body_available !== false || r.effect_after !== 'stage_commit' || typeof r.id !== 'string') throw new McpOutcomeError('E_HELD_FABRICATED', 'a visszatartott válasz alakja (MIP-MCP-6, MIP-MCP-7)');
  return true;
}

/** A visszatartott HTTP-válasz ellenőrzése (MIP-MCP-6): 202, `CodeRifts-Held` fejléc, a négy mezős törzs. */
export function checkHeldHttp(res) {
  if (res.status !== 202) throw new McpOutcomeError('E_HELD_STATUS', 'a visszatartott kérés HTTP-válasza 202 Accepted');
  const h = res.headers.find(([n]) => n === 'coderifts-held')?.[1];
  if (!h || h !== res.json?.id) throw new McpOutcomeError('E_HELD_HEADER', 'a CodeRifts-Held fejléc a törzs id-jével');
  return checkHeldResult({ result: res.json });
}
