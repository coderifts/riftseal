// A lezáró (sealer) belépési pontja: a lezárási kérés pre-seal ellenőrzése (MIP-SEAL-17) a meglévő sealPackage előtt. Sorrend:
// (1) az ügynöktől érkező kötések predikátum-értéke (MIP-OBJ-16); (2) a rögzített keretek: MCP tools/call → szigorú parse,
// WIRE-3 és a tool-séma kulcsai (MIP-SEAL-13), HTTP/1.1 → MIP-SEAL-10/11/31 és szigorú JSON-törzs, mindkettőn a strukturált
// mezők szövege (MIP-SEAL-12); (3) a diff: útvonal (MIP-SEAL-22), küszöb (MIP-SEAL-21), `privileged_exec_later` (MIP-SEAL-25),
// titok vagy handle (MIP-SEAL-29); (4) a besorolás (MIP-OBJ-35, MIP-SEAL-15/16); (5) a lépések: `id_assignment: server`
// (MIP-SEAL-20) és a helyőrző (MIP-SEAL-19); (6) a visszafordíthatatlan lépés (MIP-SEAL-26); (7) a TCB predikátum-értékei
// (MIP-OBJ-15); végül a sealPackage a szerkezeti ellenőrzéssel (src/sealer/structure.js). Az automatikus Permit kizárása a
// kimenet `decision` mezőjében áll; ha a kérés automatikus Permitet kér, és az kizárt, a lezárás elutasít.
import { sealPackage } from '../executor/package.js';
import { PreSealError } from './errors.js';
import { checkStructuredText } from './text.js';
import { checkMcpFrame } from './wire3.js';
import { checkMcpArguments } from './mcp-args.js';
import { parseHttpFrame } from './http-frame.js';
import { checkPaths, checkThresholds, privilegedFiles, secretsIn } from './diff.js';
import { checkClassification, placeholdersIn, checkServerIds, checkDependentPlaceholders } from './context.js';
import { computePredicates, rejectAgentPredicates } from './predicates.js';

export { parseStrictJson, StrictJsonError } from './strict-json.js';
export { PreSealError, SealError } from './errors.js';
export { sealRequestFromCbor, SEAL_REQUEST_FIELDS } from './request.js';
export { checkPackage, checkSalts } from './structure.js';
export { checkMcpFrame } from './wire3.js';
export { parseHttpFrame } from './http-frame.js';
export { guardEffect, predicateDrift } from './predicates.js';

/** (2) A keretek; a kötésenkénti tartalom a helyőrző-kereséshez. */
function checkFrames(frames, bindings, ctx, content) {
  frames.forEach((f, k) => {
    const path = `$.frames[${k}]`;
    const i = f.bindingIndex ?? 0;
    if (!bindings[i]) throw new PreSealError('MIP-SEAL-17', `${path}.bindingIndex`, 'nem létező kötés');
    if (f.kind === 'mcp') {
      const { call } = checkMcpFrame(f.raw, bindings[i], path);
      const schema = ctx.toolSchemas?.[call.name];
      if (!schema) throw new PreSealError('MIP-SEAL-13', `${path}.name`, `a tool nincs a rögzített tool-sémában: ${JSON.stringify(call.name)}`);
      checkMcpArguments(call.arguments, schema, `${path}.arguments`);
      checkStructuredText(call.arguments, `${path}.arguments`);
      content[i].push(call.arguments);
    } else if (f.kind === 'http') {
      const h = parseHttpFrame(f.raw);
      if (h.json !== undefined) { checkStructuredText(h.json, `${path}.body`); content[i].push(h.json); }
      content[i].push(h.target);
    } else throw new PreSealError('MIP-SEAL-17', `${path}.kind`, `nem támogatott keret: ${JSON.stringify(f.kind)}`);
  });
}

/** (3) A diff; a visszaadott okok az automatikus Permitet zárják ki. */
function checkDiff(diff, ctx, content) {
  checkPaths(diff);
  checkThresholds(diff, ctx.policy);
  content[diff.bindingIndex ?? 0].push(diff.files.map((f) => String(f.content ?? '')));
  const reasons = privilegedFiles(diff).map((p) => ({ rule: 'MIP-SEAL-25', path: p, detail: '`privileged_exec_later` fájl' }));
  return [...reasons, ...secretsIn(diff, ctx.secretValues).map((p) => ({ rule: 'MIP-SEAL-29', path: p, detail: 'titok- vagy handle-érték a jóváhagyandó diffben' }))];
}

/**
 * @param req { package: a sealPackage bemenete, requestedDecision?: 'auto' | 'approve', predicates?: [[név]] kötésenként,
 *   frames?: [{ kind: 'mcp' | 'http', raw: Uint8Array, bindingIndex? }], diff?: { files: [{ path, hunks, content?, symlinkTarget?,
 *   privileged_exec_later? }], bindingIndex? }, reads?: [{ id, classification }], target: { classification },
 *   steps?: [{ creates?, id_assignment?, uses? }] kötésenként }
 * @param ctx (TCB) { policy, toolSchemas: { név: inputSchema }, predicateFns: { név: () => érték }, resolved: Map, secretValues: [] }
 * @returns { pkg, digest, decision: { auto, stepUp, stageBoundary, reasons: [{ rule, path, detail }] } }
 */
export function preSeal(req, ctx = {}) {
  const bindings = req.package.bindings;
  bindings.forEach((b, i) => rejectAgentPredicates(b, `$.bindings[${i}]`));
  const content = bindings.map(() => []);
  checkFrames(req.frames ?? [], bindings, ctx, content);
  const reasons = req.diff ? checkDiff(req.diff, ctx, content) : [];
  const { sinkViolations } = checkClassification(req, ctx.policy);
  const stepUp = sinkViolations.length > 0;
  for (const id of sinkViolations) reasons.push({ rule: 'MIP-SEAL-15', path: `$.reads.${id}`, detail: 'az olvasott forrás besorolása magasabb a célénál (nyelő-osztály): STEP_UP' });
  checkServerIds(req.steps);
  checkDependentPlaceholders(req.steps, content, ctx.resolved);
  const placeholders = [...placeholdersIn(content)];
  const stageBoundary = placeholders.length > 0;
  for (const p of placeholders) reasons.push({ rule: 'MIP-SEAL-19', path: p, detail: 'helyőrző- vagy handle-minta: kötelező szakaszhatár' });
  if (bindings.length > 1) {
    const i = bindings.findIndex((b) => b.get('reversibility') === 'none');
    if (i >= 0) throw new PreSealError('MIP-SEAL-26', `$.bindings[${i}].reversibility`, 'visszafordíthatatlan lépés más lépésekkel egy csomagban: külön csomag kell');
  }
  const names = req.predicates ?? [];
  const sealedBindings = bindings.map((b, i) => (names[i]?.length ? new Map([...b, ['predicates', computePredicates(names[i], ctx.predicateFns, `$.predicates[${i}]`)]]) : b));
  const auto = reasons.length === 0;
  if (req.requestedDecision === 'auto' && !auto) {
    const r = reasons[0];
    throw new PreSealError(r.rule, r.path, `automatikus Permit (decision: auto) kizárva: ${r.detail}`);
  }
  const sealed = sealPackage({ ...req.package, bindings: sealedBindings });
  return { ...sealed, decision: { auto, stepUp, stageBoundary, reasons } };
}
