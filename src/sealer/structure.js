// A pre-seal checker szerkezeti része (MIP-SEAL-17) a lezárandó EffectPackage CBOR-mapjén, a 2.1 mezőtábla szerint
// (MIP-OBJ-7: a 17 mező, típus és hossz; MIP-OBJ-9: egy atomitási tartomány; MIP-OBJ-10/11/12/14: az enumok; MIP-OBJ-13: az
// `action_digest` lezáráskor, a `wire_digest` lezáráskor null; MIP-OBJ-15: a `predicates` map; MIP-SEAL-23: `extensions`
// kulcs; MIP-SEAL-12: a csomag szöveg-mezői). Minden hiba PreSealError (E_PRECONDITION_FAILED, a MIP-szabállyal és a mezőúttal),
// és a csomag nem SEALED. A sóra (MIP-OBJ-8) a checkSalts áll.
import { PreSealError } from './errors.js';
import { checkStructuredText } from './text.js';

export const PACKAGE_FIELDS = Object.freeze([
  'bindings', 'reads', 'base_versions', 'base_generations', 'runtime_descriptor_digest', 'ceiling_profile_digest', 'translators',
  'policy_digest', 'mandate_digest', 'tool_schema_digest', 'workload_id', 'executor_id', 'size', 'blast_radius', 'test_result',
  'expires_at', 'commitments',
]);
export const BINDING_FIELDS = Object.freeze(['form', 'atomicity_domain', 'effect_class', 'reversibility', 'precondition', 'predicates', 'action_digest', 'wire_digest']);
export const FORMS = Object.freeze(['diff', 'request', 'chain']);
export const EFFECT_CLASSES = Object.freeze(['READ', 'MUTATE', 'EXPORT', 'UNKNOWN']);
export const REVERSIBILITY = Object.freeze(['exact', 'compensating', 'none']);
export const PRECONDITIONS = Object.freeze(['atomic_on_write', 'read_only', 'none']);
export const BLAST_RADIUS_KEYS = Object.freeze(['files', 'hunks', 'tables', 'hosts']);
export const MIN_SALT_BYTES = 16;

const fail = (rule, path, msg) => { throw new PreSealError(rule, path, msg); };
const isUint = (v) => Number.isSafeInteger(v) && v >= 0;
const isBstr = (v, n) => v instanceof Uint8Array && (n === undefined || v.length === n);
const isText = (v) => typeof v === 'string' && v.length > 0;

/** Pontos kulcskészlet: hiányzó mező, ismeretlen mező és `extensions` kulcs külön szabállyal. */
function exactKeys(map, keys, path, rule) {
  if (!(map instanceof Map)) fail(rule, path, 'nem map');
  for (const k of map.keys()) {
    if (k === 'extensions') fail('MIP-SEAL-23', `${path}.extensions`, 'ismeretlen `extensions` kulcs (a 2.1 mezőtábla ilyen mezőt nem ismer)');
    if (!keys.includes(k)) fail(rule, `${path}.${String(k)}`, 'a 2.1 mezőtáblán kívüli mező');
  }
  for (const k of keys) if (!map.has(k)) fail(rule, `${path}.${k}`, 'hiányzó mező');
}

function textMap(v, path, valueOk, what) {
  if (!(v instanceof Map)) fail('MIP-OBJ-7', path, 'nem map');
  for (const [k, x] of v) {
    if (!isText(k)) fail('MIP-OBJ-7', path, 'a kulcs nem nem-üres tstr');
    if (!valueOk(x)) fail('MIP-OBJ-7', `${path}.${k}`, `az érték nem ${what}`);
  }
}

function checkBinding(b, path) {
  exactKeys(b, BINDING_FIELDS, path, 'MIP-OBJ-7');
  if (!FORMS.includes(b.get('form'))) fail('MIP-OBJ-10', `${path}.form`, `tiltott enum-érték: ${String(b.get('form'))}`);
  if (!isText(b.get('atomicity_domain'))) fail('MIP-OBJ-9', `${path}.atomicity_domain`, 'nem nem-üres tstr');
  if (!EFFECT_CLASSES.includes(b.get('effect_class'))) fail('MIP-OBJ-11', `${path}.effect_class`, `tiltott enum-érték: ${String(b.get('effect_class'))}`);
  if (!REVERSIBILITY.includes(b.get('reversibility'))) fail('MIP-OBJ-12', `${path}.reversibility`, `tiltott enum-érték: ${String(b.get('reversibility'))}`);
  if (!PRECONDITIONS.includes(b.get('precondition'))) fail('MIP-OBJ-14', `${path}.precondition`, `tiltott enum-érték: ${String(b.get('precondition'))}`);
  const preds = b.get('predicates');
  if (!(preds instanceof Map) || [...preds.keys()].some((k) => !isText(k))) fail('MIP-OBJ-15', `${path}.predicates`, 'nem tstr-kulcsú map');
  if (!isBstr(b.get('action_digest'), 32)) fail('MIP-OBJ-13', `${path}.action_digest`, 'nem 32 bájtos bstr');
  if (b.get('wire_digest') !== null) fail('MIP-OBJ-13', `${path}.wire_digest`, 'lezáráskor nem null (a wire_digest küldéskor áll elő)');
}

/** Az EffectPackage szerkezeti ellenőrzése; hibánál PreSealError. */
export function checkPackage(pkg) {
  exactKeys(pkg, PACKAGE_FIELDS, '$', 'MIP-OBJ-7');
  const bindings = pkg.get('bindings');
  if (!Array.isArray(bindings) || bindings.length === 0) fail('MIP-OBJ-7', '$.bindings', 'nem nem-üres tömb');
  bindings.forEach((b, i) => checkBinding(b, `$.bindings[${i}]`));
  const domains = [...new Set(bindings.map((b) => b.get('atomicity_domain')))];
  if (domains.length > 1) fail('MIP-OBJ-9', '$.bindings', `egynél több atomitási tartomány: ${domains.join(', ')}`);
  const reads = pkg.get('reads');
  exactKeys(reads, ['pinned', 'observed'], '$.reads', 'MIP-OBJ-7');
  for (const k of ['pinned', 'observed']) if (!Array.isArray(reads.get(k))) fail('MIP-OBJ-7', `$.reads.${k}`, 'nem tömb');
  textMap(pkg.get('base_versions'), '$.base_versions', isText, 'nem-üres tstr');
  textMap(pkg.get('base_generations'), '$.base_generations', isUint, 'uint');
  const versions = [...pkg.get('base_versions').keys()].sort();
  const generations = [...pkg.get('base_generations').keys()].sort();
  if (versions.join('\n') !== generations.join('\n')) fail('MIP-SEAL-17', '$.base_generations', 'belső ellentmondás: a kiinduló verziók és generációk ref-készlete eltér');
  for (const k of ['runtime_descriptor_digest', 'ceiling_profile_digest', 'policy_digest', 'mandate_digest', 'tool_schema_digest']) {
    if (!isBstr(pkg.get(k), 32)) fail('MIP-OBJ-7', `$.${k}`, 'nem 32 bájtos bstr');
  }
  const translators = pkg.get('translators');
  if (!Array.isArray(translators)) fail('MIP-OBJ-7', '$.translators', 'nem tömb');
  translators.forEach((t, i) => {
    exactKeys(t, ['type', 'version', 'digest'], `$.translators[${i}]`, 'MIP-OBJ-7');
    if (!isText(t.get('type')) || !isText(t.get('version'))) fail('MIP-OBJ-7', `$.translators[${i}]`, 'a type és a version nem-üres tstr');
    if (!isBstr(t.get('digest'), 32)) fail('MIP-OBJ-7', `$.translators[${i}].digest`, 'nem 32 bájtos bstr');
  });
  for (const k of ['workload_id', 'executor_id']) if (!isText(pkg.get(k))) fail('MIP-OBJ-7', `$.${k}`, 'nem nem-üres tstr');
  for (const k of ['size', 'expires_at']) if (!isUint(pkg.get(k))) fail('MIP-OBJ-7', `$.${k}`, 'nem uint');
  const br = pkg.get('blast_radius');
  exactKeys(br, BLAST_RADIUS_KEYS, '$.blast_radius', 'MIP-OBJ-7');
  for (const k of BLAST_RADIUS_KEYS) if (!isUint(br.get(k))) fail('MIP-OBJ-7', `$.blast_radius.${k}`, 'nem uint');
  const tr = pkg.get('test_result');
  if (tr !== null) {
    exactKeys(tr, ['status', 'digest'], '$.test_result', 'MIP-OBJ-7');
    if (!['pass', 'fail'].includes(tr.get('status'))) fail('MIP-OBJ-7', '$.test_result.status', `tiltott enum-érték: ${String(tr.get('status'))}`);
    if (!isBstr(tr.get('digest'), 32)) fail('MIP-OBJ-7', '$.test_result.digest', 'nem 32 bájtos bstr');
  }
  const commitments = pkg.get('commitments');
  if (!Array.isArray(commitments) || commitments.some((c) => !isBstr(c, 32))) fail('MIP-OBJ-7', '$.commitments', 'nem 32 bájtos bstr-ek tömbje');
  checkStructuredText(new Map([...pkg].filter(([k]) => !['commitments'].includes(k))), '$');
}

/** MIP-OBJ-8: mezőnként legalább 16 bájtos, egyedi só; az ismétlés a meglévő E_SALT_REPEAT kódot adja. */
export function checkSalts(salts) {
  salts.forEach((s, i) => {
    if (!isBstr(s) || s.length < MIN_SALT_BYTES) fail('MIP-OBJ-8', `$.commitments[${i}]`, `a só rövidebb ${MIN_SALT_BYTES} bájtnál (${s?.length ?? 0} bájt)`);
  });
  const seen = new Set(salts.map((s) => Buffer.from(s).toString('hex')));
  if (seen.size !== salts.length) throw new PreSealError('MIP-OBJ-8', '$.commitments', 'só-ismétlés két vetület-mezőn: a csomag nem SEALED', 'E_SALT_REPEAT');
}
