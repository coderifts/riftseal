// A renderelés kanonikus anyaga és a kötéshez kötése (MIP-XLT-10): a csomag kötése csak digestet hordoz (2.1 ActionBinding), ezért a
// fordító az anyagot kapja, és az anyag a kötés `action_digest`-jével egyeztetett. Kérés-kötésen a MIP-WIRE-2 tömbje, git-kötésen a
// MIP-GIT-9 tömbje; diff-, függőség- és SQL-anyagra a WIRE-2 preimage-t nem rögzít (U-53), ezért a tömb [forma, anyag
// determinisztikus CBOR-ja] 2.2 `action-digest`-je.
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { requestActionDigest } from '../broker/canonical.js';
import { gitActionDigest } from '../executor/package.js';

/** JSON-szerű érték → CBOR-kódolható (objektum → Map; a kulcsok sorrendjét a determinisztikus kódolás rögzíti). */
export function toCbor(v) {
  if (Array.isArray(v)) return v.map(toCbor);
  if (v instanceof Uint8Array || v === null || typeof v !== 'object') return v;
  return new Map(Object.entries(v).map(([k, x]) => [k, toCbor(x)]));
}

const hexBytes = (h) => new Uint8Array(Buffer.from(h, 'hex'));

/** Az anyag action_digest-je fordító-fajtánként. */
export function materialDigest(kind, m) {
  if (kind === 'http-api') {
    const body = m.request.body?.binary !== undefined ? new Uint8Array(Buffer.from(m.request.body.binary, 'base64')) : m.request.body;
    return requestActionDigest({ ...m.request, body });
  }
  if (kind === 'git') return gitActionDigest({ repositoryId: m.repository_id, ref: m.ref, parentOid: hexBytes(m.parent_oid), treeSha256: hexBytes(m.tree_sha256) });
  return digest('action-digest', encode([kind, toCbor(m)]));
}

/** A kötés a renderelhető anyagból (MIP-OBJ-10): az action_digest az anyag digestje; a wire_digest lezáráskor null. */
export function bindingFor(kind, body, { form, domain, effectClass = 'MUTATE', reversibility = 'none', precondition = 'atomic_on_write' }) {
  return new Map([
    ['form', form], ['atomicity_domain', domain], ['effect_class', effectClass], ['reversibility', reversibility], ['precondition', precondition],
    ['predicates', new Map()], ['action_digest', materialDigest(kind, body)], ['wire_digest', null],
  ]);
}
