// Sealer entry point: the pre-seal check of the seal request (MIP-SEAL-17) before the existing sealPackage. Order:
// (1) predicate values of bindings coming from the agent (MIP-OBJ-16); (2) the recorded frames: MCP tools/call → strict parse,
// WIRE-3 and the tool schema keys (MIP-SEAL-13), HTTP/1.1 → MIP-SEAL-10/11/31 and strict JSON body, on both the text of the
// structured fields (MIP-SEAL-12); (3) the diff: path (MIP-SEAL-22), threshold (MIP-SEAL-21), `privileged_exec_later`
// (MIP-SEAL-25), secret or handle (MIP-SEAL-29); (4) classification (MIP-OBJ-35, MIP-SEAL-15/16); (5) the steps:
// `id_assignment: server` (MIP-SEAL-20) and placeholders (MIP-SEAL-19); (6) the irreversible step (MIP-SEAL-26); (7) the TCB
// predicate values (MIP-OBJ-15); finally sealPackage with the structural check (src/sealer/structure.js). Exclusion of an
// automatic Permit is in the `decision` field of the output; if the request asks for an automatic Permit and it is excluded,
// sealing is rejected.
import { sealPackage } from '../executor/package.js';
import { PreSealError } from './errors.js';
import { checkStructuredText } from './text.js';
import { checkMcpFrame } from './wire3.js';
import { checkMcpArguments } from './mcp-args.js';
import { frameRequest, parseHttpFrame } from './http-frame.js';
import { CanonicalError, requestActionDigest } from '../broker/canonical.js';
import { checkPaths, checkThresholds, privilegedFiles, secretsIn } from './diff.js';
import { checkClassification, placeholdersIn, checkServerIds, checkDependentPlaceholders } from './context.js';
import { computePredicates, rejectAgentPredicates } from './predicates.js';

export { parseStrictJson, StrictJsonError } from './strict-json.js';
export { PreSealError, SealError } from './errors.js';
export { sealRequestFromCbor, SEAL_REQUEST_FIELDS } from './request.js';
export { checkPackage, checkSalts } from './structure.js';
export { checkMcpFrame } from './wire3.js';
export { frameRequest, parseHttpFrame } from './http-frame.js';
export { guardEffect, predicateDrift } from './predicates.js';

/** (2) The frames; per-binding content for the placeholder search. */
function checkFrames(frames, bindings, ctx, content) {
  frames.forEach((f, k) => {
    const path = `$.frames[${k}]`;
    const i = f.bindingIndex ?? 0;
    if (!bindings[i]) throw new PreSealError('MIP-SEAL-17', `${path}.bindingIndex`, 'nonexistent binding');
    if (f.kind === 'mcp') {
      const { call } = checkMcpFrame(f.raw, bindings[i], path);
      const schema = ctx.toolSchemas?.[call.name];
      if (!schema) throw new PreSealError('MIP-SEAL-13', `${path}.name`, `the tool is not in the recorded tool schema: ${JSON.stringify(call.name)}`);
      checkMcpArguments(call.arguments, schema, `${path}.arguments`);
      checkStructuredText(call.arguments, `${path}.arguments`);
      content[i].push(call.arguments);
    } else if (f.kind === 'http') {
      const h = parseHttpFrame(f.raw);
      if (h.json !== undefined) { checkStructuredText(h.json, `${path}.body`); content[i].push(h.json); }
      content[i].push(h.target);
      checkHttpDigest(h, bindings[i], ctx, path);
    } else throw new PreSealError('MIP-SEAL-17', `${path}.kind`, `unsupported frame: ${JSON.stringify(f.kind)}`);
  });
}

const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && a.length === b.length && a.every((x, k) => x === b[k]);

/**
 * audit M16 (1.2at U-215, MIP-WIRE-3): the WIRE-2 fields of the recorded HTTP frame give the binding's action_digest, else the package
 * is not SEALED. The transform's secret and time query fields are dropped as in WIRE-2 (`ctx.transform`, when the sealer has one).
 */
function checkHttpDigest(h, binding, ctx, path) {
  const { schemes, request } = frameRequest(h, path);
  const why = [];
  for (const scheme of schemes) {
    try { if (same(requestActionDigest({ ...request, scheme }, ctx.transform), binding.get('action_digest'))) return; } catch (e) {
      if (!(e instanceof CanonicalError)) throw e;
      why.push(e.code);
    }
  }
  throw new PreSealError('MIP-WIRE-3', path, `the recorded HTTP frame does not yield the action_digest preimage (scheme, host, method, path, query, content-type, body)${why.length ? `: ${[...new Set(why)].join(', ')}` : ''}`);
}

/** (3) The diff; the returned reasons exclude an automatic Permit. */
function checkDiff(diff, ctx, content) {
  checkPaths(diff);
  checkThresholds(diff, ctx.policy);
  content[diff.bindingIndex ?? 0].push(diff.files.map((f) => String(f.content ?? '')));
  const reasons = privilegedFiles(diff).map((p) => ({ rule: 'MIP-SEAL-25', path: p, detail: '`privileged_exec_later` file' }));
  return [...reasons, ...secretsIn(diff, ctx.secretValues).map((p) => ({ rule: 'MIP-SEAL-29', path: p, detail: 'secret or handle value in the diff to be approved' }))];
}

/**
 * @param req { package: the sealPackage input, requestedDecision?: 'auto' | 'approve', predicates?: [[name]] per binding,
 *   frames?: [{ kind: 'mcp' | 'http', raw: Uint8Array, bindingIndex? }], diff?: { files: [{ path, hunks, content?, symlinkTarget?,
 *   privileged_exec_later? }], bindingIndex? }, reads?: [{ id, classification }], target: { classification },
 *   steps?: [{ creates?, id_assignment?, uses? }] per binding }
 * @param ctx (TCB) { policy, toolSchemas: { name: inputSchema }, predicateFns: { name: () => value }, resolved: Map, secretValues: [] }
 * @returns { pkg, digest, decision: { auto, stepUp, stageBoundary, reasons: [{ rule, path, detail }] } }
 */
/**
 * semakor-1 (1.2at U-218, MIP-WIRE-3): every binding of the request form is sealed from its recorded request frame, so it has at
 * least one frame with its binding_index; a seal request with a request binding and no frame for it (`frames: []` among them) is not
 * SEALED. The check runs first: no other check, no decision and no seal on that path (fail-closed). A package of diff bindings only
 * carries no frame (its content is the diff).
 */
function requireFrames(bindings, frames) {
  if (!Array.isArray(frames)) throw new PreSealError('MIP-WIRE-3', '$.frames', 'the seal request carries no frames array');
  const framed = new Set(frames.map((f) => f?.bindingIndex ?? 0));
  const i = bindings.findIndex((x, k) => x.get('form') === 'request' && !framed.has(k));
  if (i < 0) return;
  if (frames.length === 0) throw new PreSealError('MIP-WIRE-3', '$.frames', `no recorded request frame: the request binding ${i} is sealed only from its recorded frame`);
  throw new PreSealError('MIP-WIRE-3', `$.bindings[${i}]`, `the request binding ${i} has no recorded frame: it is sealed only from its recorded frame`);
}

export function preSeal(req, ctx = {}) {
  const bindings = req.package.bindings;
  requireFrames(bindings, req.frames ?? []);
  bindings.forEach((b, i) => rejectAgentPredicates(b, `$.bindings[${i}]`));
  const content = bindings.map(() => []);
  checkFrames(req.frames, bindings, ctx, content);
  const reasons = req.diff ? checkDiff(req.diff, ctx, content) : [];
  const { sinkViolations } = checkClassification(req, ctx.policy);
  const stepUp = sinkViolations.length > 0;
  for (const id of sinkViolations) reasons.push({ rule: 'MIP-SEAL-15', path: `$.reads.${id}`, detail: 'the read source has a higher classification than the target (sink class): STEP_UP' });
  checkServerIds(req.steps);
  checkDependentPlaceholders(req.steps, content, ctx.resolved);
  const placeholders = [...placeholdersIn(content)];
  const stageBoundary = placeholders.length > 0;
  for (const p of placeholders) reasons.push({ rule: 'MIP-SEAL-19', path: p, detail: 'placeholder or handle pattern: mandatory stage boundary' });
  if (bindings.length > 1) {
    const i = bindings.findIndex((b) => b.get('reversibility') === 'none');
    if (i >= 0) throw new PreSealError('MIP-SEAL-26', `$.bindings[${i}].reversibility`, 'irreversible step in one package with other steps: a separate package is required');
  }
  const names = req.predicates ?? [];
  const sealedBindings = bindings.map((b, i) => (names[i]?.length ? new Map([...b, ['predicates', computePredicates(names[i], ctx.predicateFns, `$.predicates[${i}]`)]]) : b));
  const auto = reasons.length === 0;
  if (req.requestedDecision === 'auto' && !auto) {
    const r = reasons[0];
    throw new PreSealError(r.rule, r.path, `automatic Permit (decision: auto) excluded: ${r.detail}`);
  }
  const sealed = sealPackage({ ...req.package, bindings: sealedBindings });
  return { ...sealed, decision: { auto, stepUp, stageBoundary, reasons } };
}
