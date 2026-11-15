// Structural part of the pre-seal checker (MIP-SEAL-17) on the CBOR map of the EffectPackage to be sealed, per the 2.1 field
// table (MIP-OBJ-7: the 17 fields, type and length; MIP-OBJ-9: one atomicity domain; MIP-OBJ-10/11/12/14: the enums;
// MIP-OBJ-13: `action_digest` at sealing, `wire_digest` null at sealing; MIP-OBJ-15: the `predicates` map; MIP-SEAL-23:
// `extensions` key; MIP-SEAL-12: the package's text fields). Every error is a PreSealError (E_PRECONDITION_FAILED, with the
// MIP rule and the field path), and the package is not SEALED. checkSalts covers the salt (MIP-OBJ-8).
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

/** Exact key set: missing field, unknown field and `extensions` key each with its own rule. */
function exactKeys(map, keys, path, rule) {
  if (!(map instanceof Map)) fail(rule, path, 'not a map');
  for (const k of map.keys()) {
    if (k === 'extensions') fail('MIP-SEAL-23', `${path}.extensions`, 'unknown `extensions` key (the 2.1 field table has no such field)');
    if (!keys.includes(k)) fail(rule, `${path}.${String(k)}`, 'field outside the 2.1 field table');
  }
  for (const k of keys) if (!map.has(k)) fail(rule, `${path}.${k}`, 'missing field');
}

function textMap(v, path, valueOk, what) {
  if (!(v instanceof Map)) fail('MIP-OBJ-7', path, 'not a map');
  for (const [k, x] of v) {
    if (!isText(k)) fail('MIP-OBJ-7', path, 'the key is not a non-empty tstr');
    if (!valueOk(x)) fail('MIP-OBJ-7', `${path}.${k}`, `the value is not ${what}`);
  }
}

function checkBinding(b, path) {
  exactKeys(b, BINDING_FIELDS, path, 'MIP-OBJ-7');
  if (!FORMS.includes(b.get('form'))) fail('MIP-OBJ-10', `${path}.form`, `forbidden enum value: ${String(b.get('form'))}`);
  if (!isText(b.get('atomicity_domain'))) fail('MIP-OBJ-9', `${path}.atomicity_domain`, 'not a non-empty tstr');
  if (!EFFECT_CLASSES.includes(b.get('effect_class'))) fail('MIP-OBJ-11', `${path}.effect_class`, `forbidden enum value: ${String(b.get('effect_class'))}`);
  if (!REVERSIBILITY.includes(b.get('reversibility'))) fail('MIP-OBJ-12', `${path}.reversibility`, `forbidden enum value: ${String(b.get('reversibility'))}`);
  if (!PRECONDITIONS.includes(b.get('precondition'))) fail('MIP-OBJ-14', `${path}.precondition`, `forbidden enum value: ${String(b.get('precondition'))}`);
  const preds = b.get('predicates');
  if (!(preds instanceof Map) || [...preds.keys()].some((k) => !isText(k))) fail('MIP-OBJ-15', `${path}.predicates`, 'not a map with tstr keys');
  if (!isBstr(b.get('action_digest'), 32)) fail('MIP-OBJ-13', `${path}.action_digest`, 'not a 32-byte bstr');
  if (b.get('wire_digest') !== null) fail('MIP-OBJ-13', `${path}.wire_digest`, 'not null at sealing (wire_digest is produced at send time)');
}

/** Structural check of the EffectPackage; PreSealError on failure. */
export function checkPackage(pkg) {
  exactKeys(pkg, PACKAGE_FIELDS, '$', 'MIP-OBJ-7');
  const bindings = pkg.get('bindings');
  if (!Array.isArray(bindings) || bindings.length === 0) fail('MIP-OBJ-7', '$.bindings', 'not a non-empty array');
  bindings.forEach((b, i) => checkBinding(b, `$.bindings[${i}]`));
  const domains = [...new Set(bindings.map((b) => b.get('atomicity_domain')))];
  if (domains.length > 1) fail('MIP-OBJ-9', '$.bindings', `more than one atomicity domain: ${domains.join(', ')}`);
  const reads = pkg.get('reads');
  exactKeys(reads, ['pinned', 'observed'], '$.reads', 'MIP-OBJ-7');
  for (const k of ['pinned', 'observed']) if (!Array.isArray(reads.get(k))) fail('MIP-OBJ-7', `$.reads.${k}`, 'not an array');
  textMap(pkg.get('base_versions'), '$.base_versions', isText, 'non-empty tstr');
  textMap(pkg.get('base_generations'), '$.base_generations', isUint, 'uint');
  const versions = [...pkg.get('base_versions').keys()].sort();
  const generations = [...pkg.get('base_generations').keys()].sort();
  if (versions.join('\n') !== generations.join('\n')) fail('MIP-SEAL-17', '$.base_generations', 'internal contradiction: the ref sets of the base versions and generations differ');
  for (const k of ['runtime_descriptor_digest', 'ceiling_profile_digest', 'policy_digest', 'mandate_digest', 'tool_schema_digest']) {
    if (!isBstr(pkg.get(k), 32)) fail('MIP-OBJ-7', `$.${k}`, 'not a 32-byte bstr');
  }
  const translators = pkg.get('translators');
  if (!Array.isArray(translators)) fail('MIP-OBJ-7', '$.translators', 'not an array');
  translators.forEach((t, i) => {
    exactKeys(t, ['type', 'version', 'digest'], `$.translators[${i}]`, 'MIP-OBJ-7');
    if (!isText(t.get('type')) || !isText(t.get('version'))) fail('MIP-OBJ-7', `$.translators[${i}]`, 'type and version must be non-empty tstr');
    if (!isBstr(t.get('digest'), 32)) fail('MIP-OBJ-7', `$.translators[${i}].digest`, 'not a 32-byte bstr');
  });
  for (const k of ['workload_id', 'executor_id']) if (!isText(pkg.get(k))) fail('MIP-OBJ-7', `$.${k}`, 'not a non-empty tstr');
  for (const k of ['size', 'expires_at']) if (!isUint(pkg.get(k))) fail('MIP-OBJ-7', `$.${k}`, 'not a uint');
  const br = pkg.get('blast_radius');
  exactKeys(br, BLAST_RADIUS_KEYS, '$.blast_radius', 'MIP-OBJ-7');
  for (const k of BLAST_RADIUS_KEYS) if (!isUint(br.get(k))) fail('MIP-OBJ-7', `$.blast_radius.${k}`, 'not a uint');
  const tr = pkg.get('test_result');
  if (tr !== null) {
    exactKeys(tr, ['status', 'digest'], '$.test_result', 'MIP-OBJ-7');
    if (!['pass', 'fail'].includes(tr.get('status'))) fail('MIP-OBJ-7', '$.test_result.status', `forbidden enum value: ${String(tr.get('status'))}`);
    if (!isBstr(tr.get('digest'), 32)) fail('MIP-OBJ-7', '$.test_result.digest', 'not a 32-byte bstr');
  }
  const commitments = pkg.get('commitments');
  if (!Array.isArray(commitments) || commitments.some((c) => !isBstr(c, 32))) fail('MIP-OBJ-7', '$.commitments', 'not an array of 32-byte bstrs');
  checkStructuredText(new Map([...pkg].filter(([k]) => !['commitments'].includes(k))), '$');
}

/** MIP-OBJ-8: a unique salt of at least 16 bytes per field; repetition gives the existing E_SALT_REPEAT code. */
export function checkSalts(salts) {
  salts.forEach((s, i) => {
    if (!isBstr(s) || s.length < MIN_SALT_BYTES) fail('MIP-OBJ-8', `$.commitments[${i}]`, `salt shorter than ${MIN_SALT_BYTES} bytes (${s?.length ?? 0} bytes)`);
  });
  const seen = new Set(salts.map((s) => Buffer.from(s).toString('hex')));
  if (seen.size !== salts.length) throw new PreSealError('MIP-OBJ-8', '$.commitments', 'salt repeated on two projection fields: the package is not SEALED', 'E_SALT_REPEAT');
}
