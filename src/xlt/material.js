// The canonical rendering material and its tie to the binding (MIP-XLT-10): the package binding carries only a digest (2.1
// ActionBinding), so the translator receives the material, and the material is matched to the binding `action_digest`. On a request
// binding the MIP-WIRE-2 array, on a git binding the MIP-GIT-9 array; for diff, dependency and SQL material WIRE-2 fixes no preimage
// (U-53), so it is the 2.2 `action-digest` of the array [form, deterministic CBOR of the material].
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { requestActionDigest } from '../broker/canonical.js';
import { deployActionDigest, gitActionDigest, hookActionDigest, hookInputDigest, jsonDigest, pathDigest, serverIdentityOf, toolActionDigest } from '../executor/package.js';
import { oidBytes, OID_REASON } from '../git-oid.js';
import { MATERIAL_MISMATCH, XltError } from './registry.js';

/** JSON-like value → CBOR-encodable (object → Map; a Map stays a Map; the key order is fixed by the deterministic encoding). */
export function toCbor(v) {
  if (Array.isArray(v)) return v.map(toCbor);
  if (v instanceof Uint8Array || v === null || typeof v !== 'object') return v;
  if (v instanceof Map) return new Map([...v].map(([k, x]) => [k, toCbor(x)]));
  return new Map(Object.entries(v).map(([k, x]) => [k, toCbor(x)]));
}

/**
 * audit M17 (render-hardening-1, 1.2at U-215): the one action_digest of a diff, dependency or SQL material, for the translator side
 * (materialDigest) and the DB adapter alike: the 2.2 `action-digest` of the deterministic CBOR array [kind tstr, material] (MIP-WIRE-2,
 * "[kind tstr, CBOR(material)]": the material is the array's second item, not a byte string wrapping its encoding).
 */
export const kindActionDigest = (kind, m) => digest('action-digest', encode([kind, toCbor(m)]));

const hexBytes = (h) => new Uint8Array(Buffer.from(h, 'hex'));

/** The action_digest of the material per translator kind. */
export function materialDigest(kind, m) {
  if (kind === 'http-api') {
    const body = m.request.body?.binary !== undefined ? new Uint8Array(Buffer.from(m.request.body.binary, 'base64')) : m.request.body;
    return requestActionDigest({ ...m.request, body });
  }
  if (kind === 'git') {
    // audit-7-f1 (U-217): the parent_oid of the git material is a 20-byte OID; another form is no preimage of a git action_digest
    const parentOid = oidBytes(m.parent_oid);
    if (!parentOid) throw new XltError(MATERIAL_MISMATCH, `the git material's parent_oid: ${OID_REASON} (MIP-XLT-10)`);
    return gitActionDigest({ repositoryId: m.repository_id, ref: m.ref, parentOid, treeSha256: hexBytes(m.tree_sha256) });
  }
  if (kind === 'deploy') {
    // deploy-gate-1 (MIP 1.2az): the deployment's commit OID is a 20-byte OID; the digest covers repository_id, environment, the sha and
    // the tree_sha256 of its tree (src/executor/package.js deployActionDigest)
    const sha = oidBytes(m.sha);
    if (!sha || typeof m.environment !== 'string') throw new XltError(MATERIAL_MISMATCH, `the deploy material's sha: ${OID_REASON}, or no environment (MIP-XLT-10)`);
    return deployActionDigest({ repositoryId: m.repository_id, environment: m.environment, sha, treeSha256: hexBytes(m.tree_sha256) });
  }
  if (kind === 'hook') {
    // hook-gate-1 (MIP 1.2bb, MIP-HOOK-2): the digest covers tool_name, the JCS of tool_input and the canonical cwd (src/executor/package.js)
    const object = m?.tool_input !== null && typeof m?.tool_input === 'object' && !Array.isArray(m.tool_input);
    if (typeof m?.tool_name !== 'string' || !object || typeof m.cwd !== 'string') throw new XltError(MATERIAL_MISMATCH, 'the hook material is { tool_name, tool_input (an object), cwd } (MIP-XLT-10)');
    let inputDigest;
    try { inputDigest = hookInputDigest(m.tool_input); } catch (e) { throw new XltError(MATERIAL_MISMATCH, `the hook material's tool_input has no JCS form: ${e.message} (MIP-XLT-10)`); }
    return hookActionDigest({ toolName: m.tool_name, inputDigest, cwdDigest: pathDigest(m.cwd) });
  }
  if (kind === 'mcp') return toolMaterialDigest(m);
  return kindActionDigest(kind, m);
}

const plain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * tool-gate-1 (MIP 1.2be, MIP-TOOL-2): the material of a gated tools/call { tool_name, arguments, server { command, args, cwd },
 * input_responses?, request_state?, era, repeat? }; the digest covers the first five (src/executor/package.js toolActionDigest), the
 * era and the repeat are the gate's own statements, shown and so covered by the display_digest alone.
 */
function toolMaterialDigest(m) {
  const s = m?.server;
  const ok = typeof m?.tool_name === 'string' && plain(m.arguments) && plain(s) && typeof s.command === 'string' && typeof s.cwd === 'string'
    && Array.isArray(s.args) && s.args.every((a) => typeof a === 'string') && (m.request_state === undefined || typeof m.request_state === 'string');
  if (!ok) throw new XltError(MATERIAL_MISMATCH, 'the mcp material is { tool_name, arguments (an object), server { command, args, cwd }, input_responses?, request_state? } (MIP-XLT-10)');
  try {
    return toolActionDigest({
      toolName: m.tool_name, argumentsDigest: jsonDigest(m.arguments), serverIdentityHash: serverIdentityOf(s),
      inputResponsesDigest: m.input_responses === undefined ? null : jsonDigest(m.input_responses),
      requestStateDigest: m.request_state === undefined ? null : jsonDigest(m.request_state),
    });
  } catch (e) { throw new XltError(MATERIAL_MISMATCH, `the mcp material has no JCS form: ${e.message} (MIP-XLT-10)`); }
}

/** The binding from the renderable material (MIP-OBJ-10): the action_digest is the material digest; the wire_digest is null at sealing. */
export function bindingFor(kind, body, { form, domain, effectClass = 'MUTATE', reversibility = 'none', precondition = 'atomic_on_write' }) {
  return new Map([
    ['form', form], ['atomicity_domain', domain], ['effect_class', effectClass], ['reversibility', reversibility], ['precondition', precondition],
    ['predicates', new Map()], ['action_digest', materialDigest(kind, body)], ['wire_digest', null],
  ]);
}
