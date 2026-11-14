// Az idempotencia-kulcs (MIP-MCP-3, 2.2 `idempotency-key`): hex(SHA-256(prefix ‖ package_digest (nyers 32 bájt) ‖ binding_index
// (4 bájtos big-endian))); a hex csak a kimeneten áll, HTTP-n az `Idempotency-Key` fejlécben utazik. A kulcs a kötésé, nem a
// Permité: ugyanarra a kötésre kiadott minden Permit (új jti) ugyanazt a kulcsot adja.
import { digest } from '../digest.js';

export function idempotencyPreimage(packageDigest, bindingIndex) {
  if (!(packageDigest instanceof Uint8Array) || packageDigest.length !== 32) throw new Error('a package_digest nyers 32 bájt');
  if (!Number.isSafeInteger(bindingIndex) || bindingIndex < 0 || bindingIndex > 0xffffffff) throw new Error('a binding_index 4 bájtos előjel nélküli egész');
  const out = new Uint8Array(36);
  out.set(packageDigest, 0);
  new DataView(out.buffer).setUint32(32, bindingIndex, false);
  return out;
}

export const idempotencyKey = (packageDigest, bindingIndex) => Buffer.from(digest('idempotency-key', idempotencyPreimage(packageDigest, bindingIndex))).toString('hex');
