// A két nem CWT-claims alakú séma a 4.1 szerint: a horgony (2.1 `anchor`, RFC 9942 Receipt_For_Inclusion) és a
// verifier-kimenet (5.1). A horgony a 2.1 fejléc-táblájából, a verifier-kimenet az 5.1 mezőiből és a
// `proves_ceiling` zárt listájából áll; a névkészletek a verifier konstansai, amelyeket a schema-mirror a MIP-hez mér.
import { readTable21, readTable51 } from './mip21.js';
import { V, PROVES, PROVES_CEILINGS, AS_OF_SOURCES } from '../verifier/constants.js';

const alt = (xs) => xs.map((x) => `"${x}"`).join(' / ');

export function anchorCddl() {
  const { header, typ } = readTable21().anchor;
  const label = (n) => header.find((h) => h.name === n).label;
  return [
    `; anchor.v1.cddl — a MIP 1.2ao 2.1 horgony-sorából (${typ}), RFC 9942 §5.2.1; generálva (src/fixtures/schemas-special.js).`,
    '',
    'anchor = #6.18([',
    '  protected: bstr .cbor anchor-protected,',
    '  unprotected: anchor-unprotected,',
    '  payload: nil,  ; leválasztott: a verifier a levélből és az inclusion proofból számolt Merkle-gyökeret ellenőrzi',
    '  signature: bstr,',
    '])',
    '',
    'anchor-protected = {',
    `  ${label('alg')}: -19 / -9,  ; alg`,
    `  ${label('kid')}: bstr .size 32,  ; kid (RFC 9679)`,
    `  ${label('CWT-claims')}: { 6: uint },  ; CWT-claims: iat, a horgony ideje`,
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
    title: 'anchor (JSON-vetítés)',
    description: 'A MIP 1.2ao 2.1 horgony-sorának JSON-vetítése: a #6.18 címke nélküli COSE_Sign1 tömb; egész kulcs → decimális szöveg-kulcs, bstr → base64url. A CBOR-objektumra a CDDL a normatív.',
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

/** A verifier-kimenet mezői (5.1) → CDDL-típus és JSON Schema; a mezőlista a MIP 5.1 táblájából. */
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
    proves: ['proves', { enum: [...PROVES] }],
    proves_ceiling: ['proves-ceiling', { enum: [...PROVES_CEILINGS] }],
  };
}

/**
 * A bundle opcionális bukás-jelentésének nem-verdikt kimeneti mezője (MIP-GIT-17): a MIP 1.2ao 5.1 opcionális sora (MIP-VER-29);
 * csak akkor áll a kimenetben, ha a bundle failure-report.cbor-t hordoz.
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

// MIP 1.2aq (U-164, MIP-SOLO-8): az opcionális `solo` mező, kizárólag `solo` mezőt hordozó receiptnél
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

export function verifierOutputCddl() {
  const { fields } = readTable51();
  const f = outputFields();
  return [
    '; verifier-output.v1.cddl — a MIP 1.2ao 5.1 táblájából (MIP-VER-29); a kimenet JCS-ben sorosított JSON, a bstr base64url',
    '; szövegként áll (4.1 JSON-vetítés). Generálva (src/fixtures/schemas-special.js).',
    '',
    'verifier-output = {',
    ...fields.map((n) => `  "${n}": ${f[n][0]},`),
    '  ; a MIP 1.2ao 5.1 opcionális sora: csak failure-report.cbor-t hordozó bundle-nél',
    '  ? "failure_report": failure-report-summary,',
    '  ; a MIP 1.2aq 5.1 opcionális sora: csak `solo` mezőt hordozó receiptnél (MIP-SOLO-8)',
    '  ? "solo": solo-summary,',
    '}',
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
    description: 'A MIP 1.2ao 5.1 verifier-kimenete; a dokumentum JCS (RFC 8785) szerint sorosított JSON.',
    type: 'object',
    properties: { ...Object.fromEntries(fields.map((n) => [n, f[n][1]])), failure_report: failureReportJson, solo: soloJson },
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
