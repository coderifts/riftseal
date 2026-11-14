// A megjelenítés kibocsátói egyeztetése a Permit kiadásakor (MIP-XLT-10, MIP-VER-28, MIP-OBJ-17): a kibocsátó a kötés kanonikus
// anyagából a regiszter fordítójával újraszámolja a rendert, és a kérés `display_digest`-jét (amelyet a jóváhagyói content
// tükröz) ezzel egyezteti; eltérésnél E_DIGEST_MISMATCH, fordító hiányában vagy nem jóváhagyható rendernél E_NO_TRANSLATOR
// (MIP-PROTO-8, MIP-XLT-2). A Permit-kérés (2.3) az anyagot nem hordozza (U-52): az anyag a kibocsátó konfigurált forrásából jön
// (`iss.config.xlt.material(package_digest, binding_index)`). Konfigurált fordító-regiszter nélkül az ellenőrzés nem fut
// (a P2a–P5a tesztvilágainak rögzített rendere, U-54).
import { Rejection } from './rejection.js';
import { renderBinding } from '../xlt/render.js';
import { sameBytes } from '../verifier/keys.js';

export function checkDisplay(iss, req, packageDigest) {
  const x = iss.config.xlt;
  if (!x) return null;
  const idx = req.get('binding_index');
  const material = x.material(packageDigest, idx);
  if (!material) throw new Rejection('E_NO_TRANSLATOR', { fieldPath: 'package', hint: 'a kötésnek nincs renderelhető kanonikus anyaga (MIP-XLT-10)', nextAction: 'reseal' });
  let r;
  try {
    r = renderBinding({ pkg: req.get('package'), bindingIndex: idx, material, registry: x.registry, schemas: x.schemas });
  } catch (e) {
    if (e.name !== 'XltError' && e.name !== 'DiffStructureError') throw e;
    const code = e.code === 'E_MATERIAL_MISMATCH' ? 'E_DIGEST_MISMATCH' : 'E_NO_TRANSLATOR';
    throw new Rejection(code, { fieldPath: 'package', hint: `${e.code}: a render nem számolható (MIP-XLT-10)`, nextAction: 'reseal' });
  }
  if (!r.approvable) throw new Rejection('E_NO_TRANSLATOR', { fieldPath: 'package', hint: `${r.level}: a csomag nem jóváhagyható (MIP-XLT-2)`, nextAction: 'reseal' });
  if (!sameBytes(r.displayDigest, req.get('display_digest'))) throw new Rejection('E_DIGEST_MISMATCH', { fieldPath: 'display_digest', hint: 'a display_digest nem a kanonikus anyagból újraszámolt render hashe (MIP-XLT-10)' });
  return r;
}
