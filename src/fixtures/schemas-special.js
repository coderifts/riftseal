// The two schemas not in CWT-claims form, per 4.1: the anchor (2.1 `anchor`, RFC 9942 Receipt_For_Inclusion) and the
// verifier output (5.1). The anchor is built from the 2.1 header table, the verifier output from the 5.1 fields and the
// closed list of `proves_ceiling`; the name sets are the verifier's constants, which schema-mirror measures against the MIP.
import { readTable21, readTable51 } from './mip21.js';
import { V, PROVES, PROVES_CEILINGS, AS_OF_SOURCES } from '../verifier/constants.js';
import { EVIDENCE_FIELDS } from '../verifier/sidecar.js';

const alt = (xs) => xs.map((x) => `"${x}"`).join(' / ');

export function anchorCddl() {
  const { header, typ } = readTable21().anchor;
  const label = (n) => header.find((h) => h.name === n).label;
  return [
    `; anchor.v1.cddl: from the MIP 1.2ar 2.1 anchor row (${typ}), RFC 9942 §5.2.1; generated (src/fixtures/schemas-special.js).`,
    '',
    'anchor = #6.18([',
    '  protected: bstr .cbor anchor-protected,',
    '  unprotected: anchor-unprotected,',
    '  payload: nil,  ; detached: the verifier checks the Merkle root computed from the leaf and the inclusion proof',
    '  signature: bstr,',
    '])',
    '',
    'anchor-protected = {',
    `  ${label('alg')}: -19 / -9,  ; alg`,
    `  ${label('kid')}: bstr .size 32,  ; kid (RFC 9679)`,
    `  ${label('CWT-claims')}: { 6: uint },  ; CWT-claims: iat, the anchor time`,
    `  ${label('vds')}: 1,  ; vds: RFC9162_SHA256`,
    '}',
    '',
    'anchor-unprotected = {',
    `  ${label('vdp')}: { -1: [+ bstr .cbor inclusion-proof] },  ; vdp`,
    '}',
    '',
    'inclusion-proof = [tree_size: uint, leaf_index: uint, inclusion_path: [* bstr .size 32]]',
    '',
  ].join('\n');
}

export function anchorJsonSchema() {
  const b64 = (n) => ({ type: 'string', contentEncoding: 'base64url', ...(n ? { minLength: Math.ceil((4 * n) / 3), maxLength: Math.ceil((4 * n) / 3) } : {}) });
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'schemas/anchor.v1.schema.json',
    title: 'anchor (JSON projection)',
    description: 'JSON projection of the MIP 1.2ar 2.1 anchor row: the COSE_Sign1 array without the #6.18 tag; integer key → decimal text key, bstr → base64url. The CDDL is normative for the CBOR object.',
    type: 'array',
    prefixItems: [
      { type: 'object', properties: { 1: { enum: [-19, -9] }, 4: b64(32), 15: { type: 'object', properties: { 6: { type: 'integer', minimum: 0 } }, required: ['6'], additionalProperties: false }, 395: { const: 1 } }, required: ['1', '4', '15', '395'], additionalProperties: false },
      { type: 'object', properties: { 396: { type: 'object', properties: { '-1': { type: 'array', minItems: 1, items: b64() } }, required: ['-1'], additionalProperties: false } }, required: ['396'], additionalProperties: false },
      { type: 'null' },
      b64(),
    ],
    items: false,
    minItems: 4,
  };
}

const VERDICTS = Object.values(V);
const EVAL = ['evaluated', 'not_evaluated'];
const COUNTERSIGN_TIMES = ['anchored', 'self_asserted'];
const ANCHOR_KINDS = ['log', 'tsa'];

/** Verifier output fields (5.1) → CDDL type and JSON Schema; the field list comes from the MIP 5.1 table. */
function outputFields() {
  return {
    mip_version: ['tstr / null', { type: ['string', 'null'] }],
    verifier_version: ['tstr', { type: 'string' }],
    as_of: [`{ "source": ${alt(AS_OF_SOURCES)}, "value": uint }`, { type: 'object', properties: { source: { enum: [...AS_OF_SOURCES] }, value: { type: 'integer', minimum: 0 } }, required: ['source', 'value'], additionalProperties: false }],
    inputs: ['[* { "digest": bstr .size 32, "typ": tstr }]', { type: 'array', items: { type: 'object', properties: { digest: { type: 'string', contentEncoding: 'base64url', minLength: 43, maxLength: 43 }, typ: { type: 'string' } }, required: ['digest', 'typ'], additionalProperties: false } }],
    signers: ['{ "countersigner": verdict / null, "executor": verdict, "issuer": verdict }', { type: 'object', properties: { countersigner: { enum: [...VERDICTS, null] }, executor: { enum: VERDICTS }, issuer: { enum: VERDICTS } }, required: ['countersigner', 'executor', 'issuer'], additionalProperties: false }],
    receipt_verdict: ['verdict', { enum: VERDICTS }],
    key_status_evaluation: [alt(EVAL), { enum: EVAL }],
    mandate_status_evaluation: [alt(EVAL), { enum: EVAL }],
    log_completeness: [alt(['proven', 'unproven']), { enum: ['proven', 'unproven'] }],
    countersign: [alt(['valid', 'pending', 'lapsed']), { enum: ['valid', 'pending', 'lapsed'] }],
    // gate-provision-1 (MIP 1.2bj): the time basis of a valid countersignature and the anchor of the evaluation
    countersign_time: [`${alt(COUNTERSIGN_TIMES)} / null`, { enum: [...COUNTERSIGN_TIMES, null] }],
    anchor: [`{ "kind": ${alt(ANCHOR_KINDS)}, "source": tstr / null, "time": uint } / null`, { anyOf: [
      { type: 'object', properties: { kind: { enum: ANCHOR_KINDS }, source: { type: ['string', 'null'] }, time: { type: 'integer', minimum: 0 } }, required: ['kind', 'source', 'time'], additionalProperties: false },
      { type: 'null' },
    ] }],
    proves: ['proves', { enum: [...PROVES] }],
    proves_ceiling: ['proves-ceiling', { enum: [...PROVES_CEILINGS] }],
  };
}

/**
 * The non-verdict output field for the bundle's optional failure report (MIP-GIT-17): the optional row of MIP 1.2ao 5.1 (MIP-VER-29);
 * present in the output only when the bundle carries failure-report.cbor.
 */
const FAILURE_REPORT_SIGNATURE = ['valid', 'invalid', 'unknown_signer', 'malformed'];
const failureReportJson = {
  type: 'object',
  properties: {
    digest: { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' }, signature: { enum: FAILURE_REPORT_SIGNATURE },
    reason: { type: ['string', 'null'] }, jti_matches_receipt: { type: 'boolean' },
  },
  required: ['digest', 'signature', 'reason', 'jti_matches_receipt'],
  additionalProperties: false,
};

// MIP 1.2aq (U-164, MIP-SOLO-8): the optional `solo` field, only for a receipt that carries a `solo` field
const SOLO_SUBSTITUTES = ['second_hardware_key', 'timelock', 'sampling'];
const soloJson = {
  type: 'object',
  properties: {
    profile: { type: 'string', enum: ['solo'] }, substitutes: { type: 'array', items: { type: 'string', enum: SOLO_SUBSTITUTES } },
    credential_id: { anyOf: [{ type: 'string', pattern: '^[A-Za-z0-9_-]+$' }, { type: 'null' }] },
  },
  required: ['profile', 'substitutes', 'credential_id'],
  additionalProperties: false,
};

// MIP 1.2av (semakor-a-2, MIP-VER-32): the optional `receipt_chain_head` field, only when the pin carries the element
const CHAIN_HEAD_RELATIONS = ['at_head', 'below_head', 'beyond_head'];
const chainHeadJson = {
  type: 'object',
  properties: { relation: { type: 'string', enum: CHAIN_HEAD_RELATIONS }, membership: { type: 'string', enum: ['proven', 'unproven'] } },
  required: ['relation', 'membership'],
  additionalProperties: false,
};

// MIP 1.2ax (t6d-sidecar-verify, MIP-VER-34): the optional `sidecar` field, only when a sidecar is given beside the bundle; the evidence
// of a valid sidecar carries the 13 fields with their JSON values
const SIDECAR_STATUS = ['valid', 'invalid'];
const sidecarJson = {
  type: 'object',
  properties: {
    digest: { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' }, status: { enum: SIDECAR_STATUS }, code: { type: ['string', 'null'] },
    evidence: { anyOf: [{ type: 'object', properties: Object.fromEntries(EVIDENCE_FIELDS.map((n) => [n, {}])), required: [...EVIDENCE_FIELDS], additionalProperties: false }, { type: 'null' }] },
  },
  required: ['digest', 'status', 'code', 'evidence'],
  additionalProperties: false,
};

export function verifierOutputCddl() {
  const { fields } = readTable51();
  const f = outputFields();
  return [
    '; verifier-output.v1.cddl: from the MIP 1.2ar 5.1 table (MIP-VER-29); the output is JCS-serialized JSON, bstr appears as',
    '; base64url text (4.1 JSON projection). Generated (src/fixtures/schemas-special.js).',
    '',
    'verifier-output = {',
    ...fields.map((n) => `  "${n}": ${f[n][0]},`),
    '  ; optional row of MIP 1.2ar 5.1: only for a bundle that carries failure-report.cbor',
    '  ? "failure_report": failure-report-summary,',
    '  ; optional row of MIP 1.2ar 5.1: only for a receipt that carries a `solo` field (MIP-SOLO-8)',
    '  ? "solo": solo-summary,',
    '  ; optional row of MIP 1.2av 5.1: only when the pin carries receipt_chain_head (MIP-VER-32)',
    '  ? "receipt_chain_head": receipt-chain-head-summary,',
    '  ; optional row of MIP 1.2ax 5.1: only when a sidecar is given beside the bundle (MIP-VER-34)',
    '  ? "sidecar": sidecar-summary,',
    '}',
    '',
    'sidecar-summary = { "digest": bstr .size 32, "status": ' + alt(SIDECAR_STATUS) + ', "code": tstr / null, "evidence": sidecar-evidence / null }',
    '',
    'sidecar-evidence = { ' + EVIDENCE_FIELDS.map((n) => `"${n}": any`).join(', ') + ' }',
    '',
    'receipt-chain-head-summary = { "relation": ' + alt(CHAIN_HEAD_RELATIONS) + ', "membership": "proven" / "unproven" }',
    '',
    'solo-summary = { "profile": "solo", "substitutes": [* (' + alt(SOLO_SUBSTITUTES) + ')], "credential_id": tstr / null }',
    '',
    'failure-report-summary = { "digest": bstr .size 32, "signature": ' + alt(FAILURE_REPORT_SIGNATURE) + ', "reason": tstr / null, "jti_matches_receipt": bool }',
    '',
    `verdict = ${alt(VERDICTS)}`,
    `proves = ${alt(PROVES)}`,
    `proves-ceiling = ${alt(PROVES_CEILINGS)}`,
    '',
  ].join('\n');
}

export function verifierOutputJsonSchema() {
  const { fields } = readTable51();
  const f = outputFields();
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'schemas/verifier-output.v1.schema.json',
    title: 'verifier-output (MIP-VER-29)',
    description: 'The MIP 1.2ar 5.1 verifier output; the document is JSON serialized per JCS (RFC 8785).',
    type: 'object',
    properties: { ...Object.fromEntries(fields.map((n) => [n, f[n][1]])), failure_report: failureReportJson, solo: soloJson, receipt_chain_head: chainHeadJson, sidecar: sidecarJson },
    required: fields,
    additionalProperties: false,
  };
}

export function specialSchemaFiles() {
  const j = (x) => JSON.stringify(x, null, 2) + '\n';
  return {
    'schemas/anchor.v1.cddl': anchorCddl(),
    'schemas/anchor.v1.schema.json': j(anchorJsonSchema()),
    'schemas/verifier-output.v1.cddl': verifierOutputCddl(),
    'schemas/verifier-output.v1.schema.json': j(verifierOutputJsonSchema()),
  };
}
