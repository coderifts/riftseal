// MIP-WIRE-3 at the sealer: strict parse (MIP-SEAL-1…9) of the recorded, pre-parse MCP tools/call frame, then parse + JCS
// recanonicalization by the P5a frame module (src/adapter/mcp/frame.js); if the result is not the preimage of the binding's
// `action_digest`, the package is not SEALED. A difference between the strict parser and the JSON.parse of frame.js (parser
// differential, T34) is stopped at the strict parse and does not reach frame.js.
import { parseToolsCall } from '../adapter/mcp/frame.js';
import { canonicalBytes } from '../jcs.js';
import { parseStrictJson } from './strict-json.js';
import { PreSealError } from './errors.js';

const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** @returns { call, preimage, actionDigest } for a SEALED frame; otherwise PreSealError. */
export function checkMcpFrame(raw, binding, path = '$.frames[0]') {
  const strict = parseStrictJson(raw);
  const frame = parseToolsCall(raw);
  const strictCall = { method: strict.method, name: strict.params?.name, arguments: strict.params?.arguments ?? {} };
  if (!eq([...canonicalBytes(strictCall)], [...frame.preimage])) throw new PreSealError('MIP-WIRE-3', path, 'the preimages of the strict parse and the frame parse differ');
  const bound = binding.get('action_digest');
  if (!(bound instanceof Uint8Array) || !eq([...bound], [...frame.actionDigest])) {
    throw new PreSealError('MIP-WIRE-3', path, 'after parse and JCS recanonicalization the frame does not yield the action_digest preimage');
  }
  return { call: frame.call, preimage: frame.preimage, actionDigest: frame.actionDigest };
}
