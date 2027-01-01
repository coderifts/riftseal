// tool-gate-2 (MIP 1.2be): the docs of the MCP tool gate, in the form of test/gitea-gate-2.test.js. docs/tool-gate.md keeps its prose
// within 105 characters, has no em dash, no curly quote and none of the forbidden words, states the ceiling, the refusal of the tasks
// extension and what is not measured, has the section riftseal-tool check points to and a row for each of its steps; the README has the
// tool gate's paragraph, without a version, and the link; docs/hook-gate.md names the call that both gates decide on.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { OPERATOR_SIDE_DOC, TOOL_CHECK_STEPS } from '../src/tool/check.js';
import { TOOL_RESPONSE_WAIT_DEFAULT_S, TOOL_RESPONSE_WAIT_MAX_S, TOOL_RESPONSE_WAIT_VAR, TOOL_WAIT_DEFAULT_S, TOOL_WAIT_MAX_S, TOOL_WAIT_VAR } from '../src/tool/service.js';

const read = (rel) => readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8');
const flat = (t) => t.replace(/\s*\n\s*/g, ' ');
const FORBIDDEN = ['PQC-ready', 'quantum-safe', 'compliant', 'compliance-ready', 'audit-ready', 'tamper-proof', 'immutable', 'trustless', 'zero-trust', 'enterprise-grade', 'guarantee'];
const plain = (t, what) => {
  assert.equal(/[\u2014\u201C\u201D\u2018\u2019]/.test(t), false, `${what}: an em dash or a curly quote`);
  for (const w of FORBIDDEN) assert.equal(t.toLowerCase().includes(w.toLowerCase()), false, `${what}: ${w}`);
};

test('tool-gate-2: docs/tool-gate.md keeps its prose within 105 characters, without an em dash, a curly quote or a forbidden word; it states the ceiling, the tasks refusal and what is not measured, and gives the client line', () => {
  const doc = read('docs/tool-gate.md');
  for (const l of doc.split('\n')) if (!l.startsWith('|')) assert.ok(l.length <= 105, l);
  plain(doc, 'docs/tool-gate.md');
  const f = flat(doc);
  for (const s of ['`enforcement: observe` and `proves` at most `decision`', 'The server\'s response is the server\'s statement.', 'does not observe the effect',
    'verifiable without contacting the vendor or the operator, with the operator\'s published keys', 'the JSON-RPC error -32601 (`E_MCP_METHOD`)',
    'A secret of the server goes into the environment file and not into an argument', 'claude mcp add --scope project <name> -- node bin/riftseal-tool.js shim --tool-dir <dir>',
    '`claude-code:<session_id>#<tool_use_id>`', '`tool:<gate_id>#<128 random bits in hex>`', '"With that variable unset, Claude Code can skip asking a stdio server for 7 days, for example after the server exits when asked." (https://code.claude.com/docs/en/mcp, read 2026-12-30)',
    'to set the variable to `auto`; `legacy` stops the asking', 'so the server is not told that the client knows tasks (U-238)']) assert.ok(f.includes(s), s);
  assert.equal(f.includes('seven days'), false);
  const open = flat(doc.slice(doc.indexOf('\n## Not measured\n')));
  for (const s of ['with a real Claude Code', 'Another MCP client', 'another uid', 'The tasks extension', 'The HTTP transport']) assert.ok(open.includes(s), s);
});

test('tool-gate-2: the docs section riftseal-tool check names is there with a row for each step, and the windows table has the values of the code', () => {
  const doc = read('docs/tool-gate.md');
  assert.equal(OPERATOR_SIDE_DOC, 'docs/tool-gate.md#the-operator-side');
  assert.ok(doc.includes('\n## The operator side\n'));
  assert.deepEqual([...doc.matchAll(/^\| (\([a-i]\) [^|]+) \|/gm)].map((m) => m[1]), [...TOOL_CHECK_STEPS]);
  for (const [name, by, max] of [[TOOL_WAIT_VAR, TOOL_WAIT_DEFAULT_S, TOOL_WAIT_MAX_S], [TOOL_RESPONSE_WAIT_VAR, TOOL_RESPONSE_WAIT_DEFAULT_S, TOOL_RESPONSE_WAIT_MAX_S]]) {
    assert.ok(doc.split('\n').some((l) => l.startsWith(`| \`${name}\` |`) && l.endsWith(`| ${by} | 1 to ${max} |`)), name);
  }
});

test('tool-gate-2: the README has the tool gate paragraph after the Gitea gate\'s, with its ceiling and the link and without a version; docs/hook-gate.md names the call both gates decide on', () => {
  const readme = read('README.md');
  const at = readme.indexOf('In front of a stdio MCP server the MCP tool gate stands');
  assert.ok(at > readme.indexOf('On a Gitea server the Gitea gate stands'));
  const paragraph = flat(readme.slice(at, readme.indexOf('\n\n', at)));
  for (const s of ['`enforcement: observe` and proves at most the decision', 'the tool\'s effect is not observed', '[The MCP tool gate](docs/tool-gate.md)', 'a run with a real Claude Code is not measured']) assert.ok(paragraph.includes(s), s);
  assert.equal(/\d+\.\d+/.test(paragraph), false, 'no version');
  plain(paragraph, 'README');
  assert.ok(readme.includes('- [docs/tool-gate.md](docs/tool-gate.md): '));
  const hook = flat(read('docs/hook-gate.md'));
  assert.ok(hook.includes('[the MCP tool gate](tool-gate.md)') && hook.includes('neither gate sees the other\'s record (MIP-CONF-1053)'));
});
