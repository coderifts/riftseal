// tool-gate-1 (MIP 1.2be): an MCP server as a real child process of the tool gate, for the environment, stderr and end-of-input cases.
// node test/p3/tool-child.js [<label>]. The tools: env (the names of its environment variables, sorted, never a value but UP_MODE's),
// echo (the arguments back), pid, exit (the process ends without a response), silent (no response). Two methods for the
// backpressure cases (tool-gate-2): flood { n, size } writes n notifications of size bytes, then answers; deaf stops reading its input;
// slow { ms } does so for ms.
import { createInterface } from 'node:readline';

const label = process.argv[2] ?? 'child';
process.stderr.write(`${label}: started\n`);
const out = (m) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`);
const text = (id, t) => out({ id, result: { resultType: 'complete', content: [{ type: 'text', text: t }] } });

createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.id === undefined) return;
  if (m.method === 'deaf') { out({ id: m.id, result: {} }); process.stdin.pause(); setInterval(() => {}, 1000); return; }
  if (m.method === 'slow') { process.stdin.pause(); setTimeout(() => process.stdin.resume(), m.params.ms); }
  if (m.method === 'flood') { for (let i = 0; i < m.params.n; i += 1) out({ method: 'notifications/message', params: { i, data: 'x'.repeat(m.params.size) } }); }
  if (m.method !== 'tools/call') { out({ id: m.id, result: { resultType: 'complete', method: m.method, label } }); return; }
  const { name, arguments: args } = m.params;
  if (name === 'env') text(m.id, JSON.stringify({ names: Object.keys(process.env).sort(), mode: process.env.UP_MODE ?? null }));
  else if (name === 'echo') text(m.id, JSON.stringify(args));
  else if (name === 'pid') text(m.id, String(process.pid));
  else if (name === 'exit') process.exit(3);
}).on('close', () => process.exit(0));
