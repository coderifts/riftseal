// The approval protocol layer (MIP-OBJ-17, MIP-OBJ-20, MIP-OBJ-27, MIP-DEF-20, MIP-XLT-10), without a browser: the approval request is
// the package hash, the binding, the render (and the display_digest), the interactive pattern {pattern, kind} and the issuer nonce; the
// content is [decision, package_digest, display_digest], the WebAuthn challenge is SHA-256(nonce ‖ the content's deterministic CBOR array).
// A veto is its own `veto` content with a nonce requested from the issuer, so its challenge differs; it is not the inverse of an approval.
// The content of the owner operations (release_binding, delete_committed_entry) is [op, jti, package_digest, binding_index, reason], without `iat`.
import { createHash } from 'node:crypto';
import { encode } from '../cbor.js';
import { renderMap } from '../xlt/render.js';
import { renderText } from '../xlt/text.js';

export const challengeOf = (nonce, content) => createHash('sha256').update(Buffer.from(nonce)).update(encode(content)).digest('base64url');

/**
 * @param o { packageDigest, bindingIndex, rendered (the renderBinding result), interactive: { pattern, kind } | null, nonce, decision }
 */
export function approvalRequest({ packageDigest, bindingIndex, rendered, interactive = null, nonce, decision = 'approve' }) {
  if (!['approve', 'veto'].includes(decision)) throw new Error('decision is approve or veto (MIP-OBJ-17)');
  if (!(nonce instanceof Uint8Array) || nonce.length < 16) throw new Error('the issuer nonce is at least 16 bytes (MIP-DEF-20)');
  const content = [decision, packageDigest, rendered.displayDigest];
  return new Map([
    ['package_digest', packageDigest], ['binding_index', bindingIndex], ['display_digest', rendered.displayDigest], ['render', renderMap(rendered.render)],
    ['level', rendered.level], ['human_required', rendered.humanRequired],
    ['interactive', interactive ? new Map([['pattern', interactive.pattern], ['kind', interactive.kind]]) : null],
    ['nonce', nonce], ['content', content], ['challenge', challengeOf(nonce, content)],
  ]);
}

/** The veto: its own nonce, `veto` content (MIP-OBJ-20). */
export const vetoRequest = (o) => approvalRequest({ ...o, decision: 'veto' });

export const OWNER_OPS = Object.freeze(['release_binding', 'delete_committed_entry']);

/** The request shape of an owner operation (the content and challenge of the POST /v1/owner `record` field). */
export function ownerOperation({ kind, jti, packageDigest, bindingIndex, reason, nonce }) {
  if (!OWNER_OPS.includes(kind)) throw new Error(`unknown owner operation: ${kind}`);
  const content = [kind, jti, packageDigest, bindingIndex, reason];
  return new Map([['kind', kind], ['nonce', nonce], ['content', content], ['challenge', challengeOf(nonce, content)]]);
}

/** The CLI-style text display: the bytes of the request render (the `text` of the render vector). */
export function displayText(request) {
  const r = request.get('render');
  return renderText({ summary: r.get('summary'), sections: r.get('sections'), warnings: r.get('warnings'), unrendered: r.get('unrendered') });
}
