// Issuer-side display matching at Permit issuance (MIP-XLT-10, MIP-VER-28, MIP-OBJ-17): the issuer recomputes the render from the
// binding's canonical material with the registry translator, and matches the request's `display_digest` (mirrored by the approver
// content) against it; on mismatch E_DIGEST_MISMATCH, with no translator or a non-approvable render E_NO_TRANSLATOR
// (MIP-PROTO-8, MIP-XLT-2). The Permit request (2.3) does not carry the material (U-52): it comes from the issuer's configured source
// (`iss.config.xlt.material(package_digest, binding_index)`). Without a configured translator registry the check does not run
// (the fixed render of the P2a–P5a test worlds, U-54).
import { Rejection } from './rejection.js';
import { renderBinding } from '../xlt/render.js';
import { sameBytes } from '../verifier/keys.js';

export function checkDisplay(iss, req, packageDigest) {
  const x = iss.config.xlt;
  if (!x) return null;
  const idx = req.get('binding_index');
  const material = x.material(packageDigest, idx);
  if (!material) {
    // live-pr-app-1: a material source that knows why (the hosted runtime's own read that failed) names it in the hint
    const why = x.missing?.(packageDigest, idx) ?? null;
    throw new Rejection('E_NO_TRANSLATOR', { fieldPath: 'package', hint: `the binding has no renderable canonical material (MIP-XLT-10)${why ? `: ${why}` : ''}`, nextAction: 'reseal' });
  }
  let r;
  try {
    r = renderBinding({ pkg: req.get('package'), bindingIndex: idx, material, registry: x.registry, schemas: x.schemas });
  } catch (e) {
    if (e.name !== 'XltError' && e.name !== 'DiffStructureError') throw e;
    const code = e.code === 'E_MATERIAL_MISMATCH' ? 'E_DIGEST_MISMATCH' : 'E_NO_TRANSLATOR';
    throw new Rejection(code, { fieldPath: 'package', hint: `${e.code}: the render cannot be computed (MIP-XLT-10)`, nextAction: 'reseal' });
  }
  if (!r.approvable) throw new Rejection('E_NO_TRANSLATOR', { fieldPath: 'package', hint: `${r.level}: the package is not approvable (MIP-XLT-2)`, nextAction: 'reseal' });
  if (!sameBytes(r.displayDigest, req.get('display_digest'))) throw new Rejection('E_DIGEST_MISMATCH', { fieldPath: 'display_digest', hint: 'the display_digest is not the hash of the render recomputed from the canonical material (MIP-XLT-10)' });
  return r;
}
