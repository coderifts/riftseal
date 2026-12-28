// hook-gate-1 (MIP 1.2bb, MIP-HOOK-1, MIP-HOOK-2, MIP-HOOK-9): the stdin of a Claude Code hook as the gate reads it. The JSON object
// Claude Code writes to a command hook's stdin (code.claude.com/docs/en/hooks, measured 2026-12-27 and 2026-12-28: the common fields
// session_id, cwd, permission_mode and hook_event_name; PreToolUse adds tool_name, tool_input and tool_use_id; PostToolUse adds
// tool_response; PostToolUseFailure adds error and the optional is_interrupt) is checked field by field; a missing or mistyped field,
// or bytes that are not one JSON object, are E_INPUT and the hook answers with exit 2. The canonical paths (realpath, no trailing
// slash) give the two path digests; the workspace is CLAUDE_PROJECT_DIR. Nothing here is a credential: the stdin carries the tool's
// input, which is the material of the binding (U-226: the material comes from the consumer).
import { realpathSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { hookActionDigest, hookDomain, hookInputDigest, pathDigest } from '../executor/package.js';

export const E_INPUT = 'E_INPUT';
export const EVENTS = Object.freeze(['PreToolUse', 'PostToolUse', 'PostToolUseFailure']);
/** The permission modes the hooks page names (measured 2026-12-27); another value is kept as the gate's input error. */
export const PERMISSION_MODES = Object.freeze(['default', 'plan', 'acceptEdits', 'auto', 'dontAsk', 'bypassPermissions']);
/** The most bytes of one hook stdin the gate reads (a Write's content travels in it). */
export const MAX_INPUT_BYTES = 8 << 20;
/** An id of the atomicity domain: printable ASCII without `#` and spaces (the separator of `claude-code:<session_id>#<tool_use_id>`). */
const ID = /^[\x21-\x22\x24-\x7e]{1,256}$/;

export class HookInputError extends Error {
  constructor(message) { super(`${E_INPUT}: ${message}`); this.name = 'HookInputError'; this.code = E_INPUT; }
}
const fail = (m) => { throw new HookInputError(m); };

/** The canonical form of an absolute path: realpath (symlinks resolved), without a trailing slash; a path that does not exist fails. */
export function canonicalPath(p, what) {
  if (typeof p !== 'string' || !isAbsolute(p)) fail(`${what} is not an absolute path`);
  let real;
  try { real = realpathSync(p); } catch { fail(`${what} (${JSON.stringify(p).slice(0, 200)}) cannot be resolved`); }
  return real.length > 1 ? real.replace(/\/+$/, '') : real;
}

const plainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * One hook stdin. @param text the stdin (UTF-8 text) @param o { event: the hook this command was configured for }
 * @returns { event, sessionId, toolUseId, toolName, toolInput, cwd (canonical), permissionMode, toolResponse, error, isInterrupt }
 */
export function readHookInput(text, { event }) {
  if (!EVENTS.includes(event)) fail(`the hook event is one of ${EVENTS.join(', ')}`);
  if (typeof text !== 'string' || text.length === 0) fail('the stdin is empty');
  if (Buffer.byteLength(text, 'utf8') > MAX_INPUT_BYTES) fail(`the stdin is longer than ${MAX_INPUT_BYTES} bytes`);
  let v;
  try { v = JSON.parse(text); } catch (e) { fail(`the stdin is not one JSON object (${e.message})`); }
  if (!plainObject(v)) fail('the stdin is not one JSON object');
  if (v.hook_event_name !== event) fail(`hook_event_name is ${JSON.stringify(v.hook_event_name)}, not ${event}`);
  for (const k of ['session_id', 'tool_use_id']) if (typeof v[k] !== 'string' || !ID.test(v[k])) fail(`${k} is not 1 to 256 printable ASCII characters without # and spaces`);
  if (typeof v.tool_name !== 'string' || v.tool_name === '' || v.tool_name.length > 256) fail('tool_name is not a string of 1 to 256 characters');
  if (!plainObject(v.tool_input)) fail('tool_input is not a JSON object');
  if (v.permission_mode !== undefined && !PERMISSION_MODES.includes(v.permission_mode)) fail(`permission_mode ${JSON.stringify(v.permission_mode)} is none of ${PERMISSION_MODES.join(', ')}`);
  const cwd = canonicalPath(v.cwd, 'cwd');
  try { hookInputDigest(v.tool_input); } catch (e) { fail(`tool_input has no JCS form (${e.message})`); }
  if (event === 'PostToolUse' && !('tool_response' in v)) fail('a PostToolUse stdin carries tool_response');
  if (event === 'PostToolUseFailure') {
    if (typeof v.error !== 'string') fail('a PostToolUseFailure stdin carries error, a string');
    if (v.is_interrupt !== undefined && typeof v.is_interrupt !== 'boolean') fail('is_interrupt is a boolean');
  }
  return Object.freeze({
    event, sessionId: v.session_id, toolUseId: v.tool_use_id, toolName: v.tool_name, toolInput: v.tool_input, cwd,
    permissionMode: v.permission_mode ?? null, toolResponse: event === 'PostToolUse' ? v.tool_response : null,
    error: event === 'PostToolUseFailure' ? v.error : null, isInterrupt: v.is_interrupt ?? null,
  });
}

/** MIP-HOOK-1: the hook target_scope { workspace_hash, tool_name } of one call (workspace: CLAUDE_PROJECT_DIR, canonical). */
export function hookTargetScope({ workspace, toolName }) {
  return new Map([['workspace_hash', pathDigest(workspace)], ['tool_name', toolName]]);
}

/** MIP-HOOK-2: the binding's parts of one call: the action_digest, the atomicity domain and the material (MIP-HOOK-9). */
export function hookCall(input) {
  return {
    actionDigest: hookActionDigest({ toolName: input.toolName, inputDigest: hookInputDigest(input.toolInput), cwdDigest: pathDigest(input.cwd) }),
    domain: hookDomain(input.sessionId, input.toolUseId),
    material: { kind: 'hook', body: { tool_name: input.toolName, tool_input: input.toolInput, cwd: input.cwd } },
  };
}
