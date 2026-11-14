// MIP-WIRE-3 a lezárón: a rögzített, parse előtti MCP tools/call keret szigorú parse-a (MIP-SEAL-1…9), majd a P5a keret-
// modul (src/adapter/mcp/frame.js) parse + JCS-újrakanonizálása; ha az eredmény nem a kötés `action_digest`-jének preimage-e,
// a csomag nem SEALED. A szigorú parser és a frame.js JSON.parse-a közti eltérés (parser-differenciál, T34) a szigorú
// parse-on akad meg, a frame.js-ig nem jut.
import { parseToolsCall } from '../adapter/mcp/frame.js';
import { canonicalBytes } from '../jcs.js';
import { parseStrictJson } from './strict-json.js';
import { PreSealError } from './errors.js';

const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** @returns { call, preimage, actionDigest } a SEALED keretre; különben PreSealError. */
export function checkMcpFrame(raw, binding, path = '$.frames[0]') {
  const strict = parseStrictJson(raw);
  const frame = parseToolsCall(raw);
  const strictCall = { method: strict.method, name: strict.params?.name, arguments: strict.params?.arguments ?? {} };
  if (!eq([...canonicalBytes(strictCall)], [...frame.preimage])) throw new PreSealError('MIP-WIRE-3', path, 'a szigorú parse és a keret-parse preimage-e eltér');
  const bound = binding.get('action_digest');
  if (!(bound instanceof Uint8Array) || !eq([...bound], [...frame.actionDigest])) {
    throw new PreSealError('MIP-WIRE-3', path, 'a keret parse és JCS-újrakanonizálás után nem az action_digest preimage-ét adja');
  }
  return { call: frame.call, preimage: frame.preimage, actionDigest: frame.actionDigest };
}
