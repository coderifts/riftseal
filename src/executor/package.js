// Sealing the EffectPackage in the executor stub (MIP-OBJ-7, MIP-OBJ-8): the 2.1 field set, a fresh 128-bit salt per field in
// the salted commitments (with a repeated salt or a salt shorter than 16 bytes the package is not SEALED), the structural part of
// the pre-seal checker (src/sealer/structure.js), and the 2.2 `package-hash`.
import { randomBytes } from 'node:crypto';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { canonicalBytes, JcsError } from '../jcs.js';
import { SealError, PreSealError } from '../sealer/errors.js';
import { checkPackage, checkSalts } from '../sealer/structure.js';
import { DEFAULT_ADAPTERS } from '../sealer/passport.js';
import { checkPath } from '../broker/canonical.js';

export { SealError };

const M = (e) => new Map(e);

/** HTTP binding (MIP-WIRE-2 non-MCP array) for a broker target. */
export function httpBinding({ host, method, path, body, domain, effectClass = 'MUTATE', reversibility = 'none', precondition = 'atomic_on_write' }) {
  // audit-4 (C1): the path grammar before the seal (src/broker/canonical.js, E_PATH)
  const request = ['https', host, method, checkPath(path), [], 'application/json', digest('input', new TextEncoder().encode(body))];
  return M([
    ['form', 'request'], ['atomicity_domain', domain], ['effect_class', effectClass], ['reversibility', reversibility],
    ['precondition', precondition], ['predicates', M([])], ['action_digest', digest('action-digest', encode(request))], ['wire_digest', null],
  ]);
}

/**
 * Hosted git binding (P3, MIP-GIT-9, MIP-GIT-11): the action_digest is the 2.2 `action-digest` of the array ['git', repository_id,
 * ref, parent_oid (20 bytes), tree_sha256 (32 bytes)]; the hosted check recomputes the tree on the merge result commit.
 */
export function gitBinding({ repositoryId, ref, parentOid, treeSha256, domain }) {
  return M([
    ['form', 'request'], ['atomicity_domain', domain], ['effect_class', 'MUTATE'], ['reversibility', 'none'],
    ['precondition', 'atomic_on_write'], ['predicates', M([])], ['action_digest', gitActionDigest({ repositoryId, ref, parentOid, treeSha256 })], ['wire_digest', null],
  ]);
}

export const gitActionDigest = ({ repositoryId, ref, parentOid, treeSha256 }) => digest('action-digest', encode(['git', repositoryId, ref, parentOid, treeSha256]));

/**
 * deploy-gate-1 (MIP 1.2az, MIP-OBJ-40 deploy target, U-223): the deployment binding of a workflow job that waits on a GitHub
 * environment's custom deployment protection rule. The action_digest is the 2.2 `action-digest` of the array ['deploy',
 * repository_id, environment, sha (the 20-byte commit OID the job deploys), tree_sha256 (MIP-GIT-9 over that commit's tree)]; the
 * run is bound by the consumption (the activation's run_id), not by the digest, and the atomicity domain names it.
 */
export const deployActionDigest = ({ repositoryId, environment, sha, treeSha256 }) => digest('action-digest', encode(['deploy', repositoryId, environment, sha, treeSha256]));

export function deployBinding({ repositoryId, environment, sha, treeSha256, domain }) {
  return M([
    ['form', 'request'], ['atomicity_domain', domain], ['effect_class', 'MUTATE'], ['reversibility', 'none'],
    ['precondition', 'atomic_on_write'], ['predicates', M([])], ['action_digest', deployActionDigest({ repositoryId, environment, sha, treeSha256 })], ['wire_digest', null],
  ]);
}

/**
 * hook-gate-1 (MIP 1.2bb, MIP-HOOK-2): the binding of one Claude Code tool call that a PreToolUse hook gates. The action_digest is the
 * 2.2 `action-digest` of the array ['hook', tool_name, input_digest, cwd_digest]: input_digest is the 2.2 `input` digest of the JCS
 * bytes of tool_input (RFC 8785, any JSON number), cwd_digest the 2.2 `input` digest of the UTF-8 bytes of the canonical cwd. The
 * atomicity domain names the session and the tool call (`claude-code:<session_id>#<tool_use_id>`).
 */
export const hookInputDigest = (toolInput) => digest('input', canonicalBytes(toolInput, { integersOnly: false }));
export const pathDigest = (path) => digest('input', new TextEncoder().encode(path));
export const hookActionDigest = ({ toolName, inputDigest, cwdDigest }) => digest('action-digest', encode(['hook', toolName, inputDigest, cwdDigest]));
export const hookDomain = (sessionId, toolUseId) => `claude-code:${sessionId}#${toolUseId}`;

export function hookBinding({ toolName, toolInput, cwd, sessionId, toolUseId }) {
  return M([
    ['form', 'request'], ['atomicity_domain', hookDomain(sessionId, toolUseId)], ['effect_class', 'MUTATE'], ['reversibility', 'none'],
    ['precondition', 'atomic_on_write'], ['predicates', M([])],
    ['action_digest', hookActionDigest({ toolName, inputDigest: hookInputDigest(toolInput), cwdDigest: pathDigest(cwd) })], ['wire_digest', null],
  ]);
}

/**
 * tool-gate-1 (MIP 1.2be, MIP-TOOL-1, MIP-TOOL-2): the binding of one MCP tools/call the tool gate holds back. The action_digest is the
 * 2.2 `action-digest` of the array ['mcp', tool_name, arguments_digest, server_identity_hash]: arguments_digest is the 2.2 `input`
 * digest of the JCS bytes of `arguments` (absent: {}; any JSON number), server_identity_hash the 2.2 `input` digest of the JCS bytes of
 * [command (realpath), argv, cwd]. A retry of an `input_required` result adds the digest of its inputResponses as the fifth element, and
 * with a requestState the digest of that as the sixth (the fifth is null when only the requestState is there). This is the gate's own
 * form (MIP-WIRE-2), not the {method, name, arguments} preimage of the library broker below.
 */
export const jsonDigest = (v) => digest('input', canonicalBytes(v, { integersOnly: false }));
export const serverIdentityOf = ({ command, args, cwd }) => jsonDigest([command, args, cwd]);
export function toolActionDigest({ toolName, argumentsDigest, serverIdentityHash, inputResponsesDigest = null, requestStateDigest = null }) {
  const retry = requestStateDigest ? [inputResponsesDigest, requestStateDigest] : inputResponsesDigest ? [inputResponsesDigest] : [];
  return digest('action-digest', encode(['mcp', toolName, argumentsDigest, serverIdentityHash, ...retry]));
}

export function toolBinding({ domain, actionDigest }) {
  return M([
    ['form', 'request'], ['atomicity_domain', domain], ['effect_class', 'MUTATE'], ['reversibility', 'none'],
    ['precondition', 'atomic_on_write'], ['predicates', M([])], ['action_digest', actionDigest], ['wire_digest', null],
  ]);
}

/**
 * MCP tools/call binding: the action_digest over the bytes of `JCS({method, name, arguments})` (MIP-WIRE-2; the JSON-RPC `jsonrpc` and `id` are not part of it).
 * The preimage carries only integers: a non-integer in the seal input is MIP-SEAL-7 (E_SEAL_REJECTED, MIP 1.2ap fix); the JCS
 * library's own E_NUMBER code (src/jcs.js) does not escape the seal boundary. `adapters` is the sealer's adapter register (MIP-SEAL-28).
 */
export function mcpBinding({ call, domain, precondition = 'atomic_on_write', effectClass = 'MUTATE', adapters = DEFAULT_ADAPTERS }) {
  adapters.require('mcp'); // MIP 1.2aq U-162 (MIP-SEAL-28): only an adapter with a verified passport gets a binding
  let preimage;
  try { preimage = canonicalBytes({ method: call.method, name: call.name, arguments: call.arguments }); } catch (e) {
    if (e instanceof JcsError && e.code === 'E_NUMBER') throw new PreSealError('MIP-SEAL-7', '$.arguments', `non-integer number in the action_digest preimage: ${e.message}`);
    throw e;
  }
  return M([
    ['form', 'request'], ['atomicity_domain', domain], ['effect_class', effectClass], ['reversibility', 'none'],
    ['precondition', precondition], ['predicates', M([])],
    ['action_digest', digest('action-digest', preimage)], ['wire_digest', null],
  ]);
}

const BLAST_KEYS = Object.freeze(['files', 'hunks', 'tables', 'hosts']);

/** hook-gate-1: the package's blast_radius (2.1 four uints); absent: the stub's fixed 1, 1, 0, 1. */
function blastRadius(b) {
  if (b === undefined) return M([['files', 1], ['hunks', 1], ['tables', 0], ['hosts', 1]]);
  if (!b || BLAST_KEYS.some((k) => !Number.isSafeInteger(b[k]) || b[k] < 0) || Object.keys(b).some((k) => !BLAST_KEYS.includes(k))) {
    throw new SealError('E_SEAL_REJECTED', 'blast_radius is { files, hunks, tables, hosts }, each a non-negative integer');
  }
  return M(BLAST_KEYS.map((k) => [k, b[k]]));
}

/** The per-field salt: 16 bytes from the platform CSPRNG (MIP-OBJ-37, Node `crypto.randomBytes`). */
export const freshSalt = () => new Uint8Array(randomBytes(16));

/**
 * @param o { bindings, policyDigest, mandateDigest, workloadId, executorId, expiresAt, commitments: [{ path, value }], salt?: (i) => bytes,
 *   toolSchemaDigest?: the tools/list surface pin (P5a, src/adapter/mcp/surface.js), translators?: [{type, version, digest}] (P5b, src/xlt/),
 *   blastRadius?: { files, hunks, tables, hosts } (hook-gate-1: the consumer's own count; default 1, 1, 0, 1 as before) }
 */
export function sealPackage(o) {
  const salts = o.commitments.map((_, i) => (o.salt ? o.salt(i) : freshSalt()));
  checkSalts(salts);
  const pkg = M([
    ['bindings', o.bindings], ['reads', M([['pinned', []], ['observed', []]])],
    ['base_versions', M([['refs/heads/main', 'b'.repeat(40)]])], ['base_generations', M([['refs/heads/main', 7]])],
    ['runtime_descriptor_digest', digest('input', new TextEncoder().encode('runtime'))], ['ceiling_profile_digest', digest('input', new TextEncoder().encode('ceiling'))],
    ['translators', o.translators ?? [M([['type', 'F1'], ['version', '1'], ['digest', digest('input', new TextEncoder().encode('translator-f1'))]])]],
    ['policy_digest', o.policyDigest], ['mandate_digest', o.mandateDigest], ['tool_schema_digest', o.toolSchemaDigest ?? digest('input', new TextEncoder().encode('tool-schema'))],
    ['workload_id', o.workloadId], ['executor_id', o.executorId], ['size', o.bindings.length],
    ['blast_radius', blastRadius(o.blastRadius)], ['test_result', null], ['expires_at', o.expiresAt],
    ['commitments', o.commitments.map((c, i) => digest('salted-commitment', encode([salts[i], c.path, c.value])))],
  ]);
  // the structural part of the pre-seal checker (MIP-SEAL-17, src/sealer/structure.js): runs on every seal
  checkPackage(pkg);
  return { pkg, digest: digest('package-hash', encode(pkg)) };
}
