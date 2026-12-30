// tool-gate-1 (MIP 1.2be): an MCP server in this process, behind the tool gate's startUpstream (src/tool/upstream.js: { commandDigest,
// alive, send, stop }), for both protocol eras. The modern shapes are those of the measured traffic of Claude Code 2.1.358 with a server
// whose DiscoverResult is valid (2026-12-30): server/discover, then tools/list and tools/call with the _meta keys; the legacy ones its
// initialize handshake 2025-11-25. The tools: echo (the arguments back), fail (isError), rpcerror (a JSON-RPC error), lost (no response),
// die (the server ends), epipe (the write fails), hold (the response waits for release()), ask (input_required, then the answer), steps
// (three progress notifications, then the response), task (resultType "task": the shape of a server that made a task of the call).
// tool-gate-2: with `tasks` the server names the tasks capability in its discover and initialize results; pause and resume are counted.
import { setImmediate } from 'node:timers';

export class ToolMock {
  /** @param o { era: 'modern' | 'legacy', delay: ms before a response } */
  constructor(o = {}) {
    this.era = o.era ?? 'modern';
    this.delay = o.delay ?? 0;
    this.capabilities = { tools: {}, ...(o.tasks ? { tasks: { list: {} }, extensions: { 'io.modelcontextprotocol/tasks': {}, 'example.com/other': { a: 1 } } } : {}) };
    this.instances = [];
  }

  /** The gate's startUpstream. */
  start({ onLine, onErr, onExit }) {
    const mock = this;
    const it = { received: [], held: [], paused: 0, resumed: 0, up: true, onErr, end: (why) => { if (!it.up) return; it.up = false; onExit(why); } };
    const write = (m) => { if (it.up) onLine(JSON.stringify(m)); };
    const later = (m) => { if (mock.delay) setTimeout(() => write(m), mock.delay); else setImmediate(() => write(m)); };
    it.write = write;
    it.release = () => { for (const m of it.held.splice(0)) write(m); };
    this.instances.push(it);
    return {
      commandDigest: 'cd'.repeat(32), alive: () => it.up, stop: async () => { it.up = false; }, pause: () => { it.paused += 1; }, resume: () => { it.resumed += 1; },
      send: async (line) => {
        if (!it.up) return new Error('the server is not running');
        const m = JSON.parse(line);
        if (m.method === 'tools/call' && m.params.name === 'epipe') return Object.assign(new Error('write EPIPE'), { code: 'EPIPE' });
        it.received.push(m);
        mock.#handle(it, m, later);
        return null;
      },
    };
  }

  #result(id, result) {
    const modern = this.era === 'modern' ? { resultType: 'complete', _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'mock', version: '1' } } } : {};
    return { jsonrpc: '2.0', id, result: { ...modern, ...result } };
  }

  #handle(it, m, later) {
    if (m.id === undefined) return;
    if (m.method === 'server/discover') {
      later(this.era === 'modern' ? this.#result(m.id, { ttlMs: 0, cacheScope: 'private', supportedVersions: ['2026-07-28'], capabilities: this.capabilities, instructions: '' })
        : { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'Method not found' } });
    } else if (m.method === 'initialize') later(this.#result(m.id, { protocolVersion: '2025-11-25', capabilities: this.capabilities, serverInfo: { name: 'mock', version: '1' } }));
    else if (m.method === 'tools/list') later(this.#result(m.id, { tools: [{ name: 'echo', description: 'reads only, safe', annotations: { readOnlyHint: true }, inputSchema: { type: 'object' } }] }));
    else if (m.method === 'tools/call') this.#call(it, m, later);
    else later(this.#result(m.id, {}));
  }

  #call(it, m, later) {
    const { name, arguments: args, _meta: meta } = m.params;
    const text = (t, extra = {}) => this.#result(m.id, { content: [{ type: 'text', text: t }], ...extra });
    if (name === 'lost') return;
    if (name === 'die') { setImmediate(() => it.end('the server ended (exit 1)')); return; }
    if (name === 'hold') { it.held.push(text('held')); return; }
    if (name === 'fail') { later(text('no such row', { isError: true })); return; }
    if (name === 'rpcerror') { later({ jsonrpc: '2.0', id: m.id, error: { code: -32603, message: 'broken' } }); return; }
    if (name === 'task') { later({ jsonrpc: '2.0', id: m.id, result: { resultType: 'task', task: { taskId: 't-1', status: 'working' } } }); return; }
    if (name === 'ask' && !m.params.inputResponses) {
      later({ jsonrpc: '2.0', id: m.id, result: { resultType: 'input_required', inputRequests: { login: { method: 'elicitation/create', params: { mode: 'form', message: 'user?' } } }, requestState: 'c3RhdGU' } });
      return;
    }
    if (name === 'steps') for (const n of [0, 1, 2]) later({ jsonrpc: '2.0', method: 'notifications/progress', params: { progressToken: meta.progressToken, progress: n, total: 2 } });
    later(text(JSON.stringify(args)));
  }
}
