// The P5a mock servers under the test CA (conformance/keys/ca/, the key is read only by the test code): HTTP/1.1 over raw
// TLS that logs the bytes of every incoming request unchanged (measuring the broker's outgoing frames, MIP-CONF-230) and
// answers per route. Fault injection: dropping the response after execution (MIP-MCP-5), redirect (MIP-MCP-9),
// `Set-Cookie` (MIP-MCP-10), provider-side normalization of the received bytes (MIP-WIRE-9), a DEF-18 statement in the
// response or for the non-dispatch query.
import { createServer } from 'node:tls';
import { pem } from '../p2a/net.js';
import { parseRequest } from '../../src/broker/wire.js';

const STATUS = { 200: 'OK', 202: 'Accepted', 302: 'Found', 404: 'Not Found', 500: 'Internal Server Error' };

/**
 * @param handler (req, ctx) => { status, headers: [[n, v]], body: bytes | string, drop?: bool } | null
 * @returns { port, log: [{ raw, req }], connections (audit-8 (3): the TCP connections accepted, a frame or not), close }
 */
export async function startMock(handler) {
  const log = [];
  let connections = 0;
  const srv = createServer({ key: pem('server.key.pem'), cert: pem('server.cert.pem'), ca: pem('ca.cert.pem') }, (sock) => {
    let buf = Buffer.alloc(0);
    sock.on('data', (c) => {
      buf = Buffer.concat([buf, c]);
      const req = parseRequest(new Uint8Array(buf));
      if (!req) return;
      const raw = new Uint8Array(buf.subarray(0, req.length));
      log.push({ raw, req });
      const res = handler(req, { raw, log });
      if (!res || res.drop) { sock.destroy(); return; }
      const body = Buffer.from(res.body ?? '');
      const hs = [...(res.headers ?? []), ['content-length', String(body.length)], ['connection', 'close']];
      sock.end(Buffer.concat([Buffer.from(`HTTP/1.1 ${res.status} ${STATUS[res.status] ?? 'X'}\r\n${hs.map(([n, v]) => `${n}: ${v}\r\n`).join('')}\r\n`), body]));
    });
    sock.on('error', () => {});
  });
  srv.on('connection', () => { connections += 1; });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { port: srv.address().port, log, get connections() { return connections; }, close: () => new Promise((r) => srv.close(r)) };
}

export const json = (status, value, headers = []) => ({ status, headers: [['content-type', 'application/json'], ...headers], body: JSON.stringify(value) });

/**
 * Streamable HTTP MCP server (MCP specification 2026-07-28): POST on the endpoint, JSON-RPC; `initialize`, `tools/list`, `tools/call`.
 * @param o { path, tools, call: (params, req) => result, sse: bool, drop: (req) => bool, statement: (req) => base64url | null }
 */
export function mcpHandler(o) {
  return (req) => {
    if (req.method !== 'POST' || req.target !== o.path) return json(404, { error: 'not found' });
    const msg = JSON.parse(Buffer.from(req.body).toString('utf8'));
    let result;
    if (msg.method === 'initialize') result = { protocolVersion: '2026-07-28', capabilities: { tools: {} }, serverInfo: { name: 'mock-mcp', version: '1' } };
    else if (msg.method === 'tools/list') result = { tools: o.tools };
    else if (msg.method === 'tools/call') {
      o.executed?.push(msg.params);
      if (o.drop?.(req)) return { drop: true };
      result = o.call(msg.params, req);
      const st = o.statement?.(req);
      if (st) result = { ...result, _meta: { 'riftseal/server-statement': st } };
    } else return json(200, { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'method not found' } });
    const out = { jsonrpc: '2.0', id: msg.id, result };
    // audit-9 (1): `messages(out, msg)` gives the messages of the answer in order (a request of the server before or instead of the
    // result); one event each on SSE, the single message (or the array of several) on JSON
    const msgs = o.messages ? o.messages(out, msg) : [out];
    if (o.sse) return { status: 200, headers: [['content-type', 'text/event-stream']], body: msgs.map((m) => `event: message\ndata: ${JSON.stringify(m)}\n\n`).join('') };
    return json(200, msgs.length === 1 ? msgs[0] : msgs);
  };
}
