// Endpoint body schemas (MIP-WIRE-18; the shape of bodies not yet described is the P2a decision, fixed by 1.2an). A missing,
// extra or wrongly typed field: BadRequest (HTTP 400, without a PROTO-8 map).
import { BadRequest } from './rejection.js';

const T = {
  tstr: (v) => typeof v === 'string',
  uint: (v) => Number.isSafeInteger(v) && v >= 0,
  bool: (v) => typeof v === 'boolean',
  bstr: (v) => v instanceof Uint8Array,
  bstr16: (v) => v instanceof Uint8Array && v.length === 16,
  bstr20: (v) => v instanceof Uint8Array && v.length === 20,
  bstr32: (v) => v instanceof Uint8Array && v.length === 32,
  map: (v) => v instanceof Map,
  array: (v) => Array.isArray(v),
};

/**
 * @param spec { field: 'type' | 'type?' (may be null) | ['type', 'optional'] (may be absent) }
 */
export function checkBody(body, spec, label) {
  if (!(body instanceof Map)) throw new BadRequest(`${label}: the body must be a CBOR map`);
  for (const k of body.keys()) if (!(k in spec)) throw new BadRequest(`${label}: unknown field: ${String(k)}`);
  for (const [k, s] of Object.entries(spec)) {
    const [type, mode] = Array.isArray(s) ? s : [s.replace('?', ''), s.endsWith('?') ? 'nullable' : 'required'];
    if (!body.has(k)) {
      if (mode === 'optional') continue;
      throw new BadRequest(`${label}: missing field: ${k}`);
    }
    const v = body.get(k);
    if (v === null && mode === 'nullable') continue;
    if (!T[type](v)) throw new BadRequest(`${label}: ${k} must be ${type}`);
  }
  return body;
}

/** Permit request (POST /v1/permit). */
export const PERMIT_REQUEST = {
  mip_version: 'tstr', package: 'map', binding_index: 'uint', aud: 'tstr', cnf: 'map', target_scope: 'map',
  secret_ref: 'map', broker_transform: 'map', approvals: 'array', display_digest: 'bstr32', task_id: 'tstr',
  interactive: 'map?', break_glass: 'map?',
  // MIP 1.2as U-180: on the hosted git path, the OID of the candidate tree in the work repo; a pointer for the issuer's own fetch of
  // the binding material (MIP-XLT-10), not material: the issuer reads the tree itself and the render checks it against action_digest
  git_tree_oid: ['bstr20', 'optional'],
};

/** Activation request (POST /v1/activate). `permit` and `evidence` are the unchanged COSE bytes. */
export const ACTIVATE_REQUEST = {
  mip_version: 'tstr', permit: 'bstr', evidence: 'bstr', package_digest: 'bstr32', store_id: 'tstr', writer_epoch: 'uint',
  check: 'tstr', run_id: 'tstr?', git: 'map?',
};

/** Countersignature request (POST /v1/countersign): the unchanged COSE bytes of the receipt signed by the executor. */
export const COUNTERSIGN_REQUEST = { mip_version: 'tstr', receipt: 'bstr' };

/** Head submission (POST /v1/anchor): `kind: nonce` for a fresh issuer nonce, `kind: submit` for the submission. */
export const ANCHOR_REQUEST = { mip_version: 'tstr', kind: 'tstr', store_id: 'tstr', submission: ['map', 'optional'] };

/** Approval nonce (POST /v1/approval, MIP 1.2as U-179): `kind` = nonce; the issuer's single-use nonce of the approver record (MIP-DEF-20). */
export const APPROVAL_REQUEST = { mip_version: 'tstr', kind: 'tstr' };

/** Owner object (POST /v1/owner): `kind` ∈ {nonce, release_binding, delete_committed_entry}; `record` is the MIP-DEF-20 assertion record. */
export const OWNER_REQUEST = { mip_version: 'tstr', kind: 'tstr', record: ['map', 'optional'], object: ['bstr', 'optional'] };
