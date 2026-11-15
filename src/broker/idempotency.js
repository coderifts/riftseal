// The idempotency key (MIP-MCP-3, 2.2 `idempotency-key`): hex(SHA-256(prefix ‖ package_digest (raw 32 bytes) ‖ binding_index
// (4-byte big-endian))); hex only on output, on HTTP it travels in the `Idempotency-Key` header. The key belongs to the binding,
// not the Permit: every Permit issued for the same binding (new jti) yields the same key.
import { digest } from '../digest.js';

export function idempotencyPreimage(packageDigest, bindingIndex) {
  if (!(packageDigest instanceof Uint8Array) || packageDigest.length !== 32) throw new Error('package_digest is raw 32 bytes');
  if (!Number.isSafeInteger(bindingIndex) || bindingIndex < 0 || bindingIndex > 0xffffffff) throw new Error('binding_index is a 4-byte unsigned integer');
  const out = new Uint8Array(36);
  out.set(packageDigest, 0);
  new DataView(out.buffer).setUint32(32, bindingIndex, false);
  return out;
}

export const idempotencyKey = (packageDigest, bindingIndex) => Buffer.from(digest('idempotency-key', idempotencyPreimage(packageDigest, bindingIndex))).toString('hex');
