// A jóváhagyás protokoll-rétege (MIP-OBJ-17, MIP-OBJ-20, MIP-OBJ-27, MIP-DEF-20, MIP-XLT-10), böngésző nélkül: a jóváhagyási kérés
// a csomag-hash, a kötés, a render (és a display_digest), az interaktív minta {pattern, kind} és a kibocsátói nonce; a content
// [decision, package_digest, display_digest], a WebAuthn-challenge SHA-256(nonce ‖ a content determinisztikus CBOR-tömbje). A vétó
// saját, a kibocsátótól kért nonce-ú `veto` content, így más a challenge-e, nem a jóváhagyás fordítottja. A tulajdonosi műveletek
// (release_binding, delete_committed_entry) content-je [op, jti, package_digest, binding_index, reason], `iat` nélkül.
import { createHash } from 'node:crypto';
import { encode } from '../cbor.js';
import { renderMap } from '../xlt/render.js';
import { renderText } from '../xlt/text.js';

export const challengeOf = (nonce, content) => createHash('sha256').update(Buffer.from(nonce)).update(encode(content)).digest('base64url');

/**
 * @param o { packageDigest, bindingIndex, rendered (renderBinding eredménye), interactive: { pattern, kind } | null, nonce, decision }
 */
export function approvalRequest({ packageDigest, bindingIndex, rendered, interactive = null, nonce, decision = 'approve' }) {
  if (!['approve', 'veto'].includes(decision)) throw new Error('a decision approve vagy veto (MIP-OBJ-17)');
  if (!(nonce instanceof Uint8Array) || nonce.length < 16) throw new Error('a kibocsátói nonce legalább 16 bájt (MIP-DEF-20)');
  const content = [decision, packageDigest, rendered.displayDigest];
  return new Map([
    ['package_digest', packageDigest], ['binding_index', bindingIndex], ['display_digest', rendered.displayDigest], ['render', renderMap(rendered.render)],
    ['level', rendered.level], ['human_required', rendered.humanRequired],
    ['interactive', interactive ? new Map([['pattern', interactive.pattern], ['kind', interactive.kind]]) : null],
    ['nonce', nonce], ['content', content], ['challenge', challengeOf(nonce, content)],
  ]);
}

/** A vétó: saját nonce, `veto` content (MIP-OBJ-20). */
export const vetoRequest = (o) => approvalRequest({ ...o, decision: 'veto' });

export const OWNER_OPS = Object.freeze(['release_binding', 'delete_committed_entry']);

/** A tulajdonosi művelet kérés-alakja (a POST /v1/owner `record` mezőjének content-je és challenge-e). */
export function ownerOperation({ kind, jti, packageDigest, bindingIndex, reason, nonce }) {
  if (!OWNER_OPS.includes(kind)) throw new Error(`ismeretlen tulajdonosi művelet: ${kind}`);
  const content = [kind, jti, packageDigest, bindingIndex, reason];
  return new Map([['kind', kind], ['nonce', nonce], ['content', content], ['challenge', challengeOf(nonce, content)]]);
}

/** A CLI-mintájú szöveges megjelenítő: a kérés renderének bájtja (a render-vektor `text`-je). */
export function displayText(request) {
  const r = request.get('render');
  return renderText({ summary: r.get('summary'), sections: r.get('sections'), warnings: r.get('warnings'), unrendered: r.get('unrendered') });
}
