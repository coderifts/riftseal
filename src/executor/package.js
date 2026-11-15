// Az EffectPackage lezárása a végrehajtó-stubban (MIP-OBJ-7, MIP-OBJ-8): a 2.1 mezőkészlet, mezőnként friss 128 bites só
// a sózott elkötelezésekben (só-ismétlésnél és 16 bájtnál rövidebb sónál a csomag nem SEALED), a pre-seal checker szerkezeti része
// (src/sealer/structure.js), és a 2.2 `package-hash`.
import { randomBytes } from 'node:crypto';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { canonicalBytes, JcsError } from '../jcs.js';
import { SealError, PreSealError } from '../sealer/errors.js';
import { checkPackage, checkSalts } from '../sealer/structure.js';
import { DEFAULT_ADAPTERS } from '../sealer/passport.js';

export { SealError };

const M = (e) => new Map(e);

/** HTTP-kötés (MIP-WIRE-2 nem-MCP tömb) a broker céljára. */
export function httpBinding({ host, method, path, body, domain, effectClass = 'MUTATE', reversibility = 'none', precondition = 'atomic_on_write' }) {
  const request = ['https', host, method, path, [], 'application/json', digest('input', new TextEncoder().encode(body))];
  return M([
    ['form', 'request'], ['atomicity_domain', domain], ['effect_class', effectClass], ['reversibility', reversibility],
    ['precondition', precondition], ['predicates', M([])], ['action_digest', digest('action-digest', encode(request))], ['wire_digest', null],
  ]);
}

/**
 * Hosztolt git-kötés (P3, MIP-GIT-9, MIP-GIT-11): az action_digest a ['git', repository_id, ref, parent_oid (20 bájt),
 * tree_sha256 (32 bájt)] tömb 2.2 `action-digest`-je; a hosztolt check a fát a merge-eredmény commiton újraszámolja.
 */
export function gitBinding({ repositoryId, ref, parentOid, treeSha256, domain }) {
  return M([
    ['form', 'request'], ['atomicity_domain', domain], ['effect_class', 'MUTATE'], ['reversibility', 'none'],
    ['precondition', 'atomic_on_write'], ['predicates', M([])], ['action_digest', gitActionDigest({ repositoryId, ref, parentOid, treeSha256 })], ['wire_digest', null],
  ]);
}

export const gitActionDigest = ({ repositoryId, ref, parentOid, treeSha256 }) => digest('action-digest', encode(['git', repositoryId, ref, parentOid, treeSha256]));

/**
 * MCP tools/call kötés: az action_digest a `JCS({method, name, arguments})` bájtján (MIP-WIRE-2; a JSON-RPC `jsonrpc` és `id` nem része).
 * A preimage csak egész számot hordoz: nem egész szám a lezárási bemenetben MIP-SEAL-7 (E_SEAL_REJECTED, MIP 1.2ap javítás); a JCS
 * könyvtár saját E_NUMBER kódja (src/jcs.js) a lezárás határán nem jut ki. Az `adapters` a lezáró adapter-regisztere (MIP-SEAL-28).
 */
export function mcpBinding({ call, domain, precondition = 'atomic_on_write', effectClass = 'MUTATE', adapters = DEFAULT_ADAPTERS }) {
  adapters.require('mcp'); // MIP 1.2aq U-162 (MIP-SEAL-28): csak ellenőrzött útlevelű adapter kap kötést
  let preimage;
  try { preimage = canonicalBytes({ method: call.method, name: call.name, arguments: call.arguments }); } catch (e) {
    if (e instanceof JcsError && e.code === 'E_NUMBER') throw new PreSealError('MIP-SEAL-7', '$.arguments', `nem egész szám az action_digest preimage-ében: ${e.message}`);
    throw e;
  }
  return M([
    ['form', 'request'], ['atomicity_domain', domain], ['effect_class', effectClass], ['reversibility', 'none'],
    ['precondition', precondition], ['predicates', M([])],
    ['action_digest', digest('action-digest', preimage)], ['wire_digest', null],
  ]);
}

/** A mezőnkénti só: 16 bájt a platform CSPRNG-jéből (MIP-OBJ-37, Node `crypto.randomBytes`). */
export const freshSalt = () => new Uint8Array(randomBytes(16));

/**
 * @param o { bindings, policyDigest, mandateDigest, workloadId, executorId, expiresAt, commitments: [{ path, value }], salt?: (i) => bytes,
 *   toolSchemaDigest?: a tools/list felület-pinje (P5a, src/adapter/mcp/surface.js), translators?: [{type, version, digest}] (P5b, src/xlt/) }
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
    ['blast_radius', M([['files', 1], ['hunks', 1], ['tables', 0], ['hosts', 1]])], ['test_result', null], ['expires_at', o.expiresAt],
    ['commitments', o.commitments.map((c, i) => digest('salted-commitment', encode([salts[i], c.path, c.value])))],
  ]);
  // a pre-seal checker szerkezeti része (MIP-SEAL-17, src/sealer/structure.js): minden lezárásnál fut
  checkPackage(pkg);
  return { pkg, digest: digest('package-hash', encode(pkg)) };
}
