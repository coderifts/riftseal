// Golden files of the two new MIP 1.2ap objects (MIP-SEAL-24, 4.1): conformance/vectors/seal-request.v1.json (U-85, unsigned
// SealRequest) and conformance/vectors/hook-config.v1.json (U-105, the owner-signed hook-config object). The inputs are
// fixed (deterministic CBOR, Ed25519 / ESP256 test keys); the source is the MIP 1.2ap pin (MIP_NEXT_FILE). The existing vectors
// and the 152 + 3 bundles do not depend on this. `node src/fixtures/vectors-12ap.js` writes them.
import { writeFileSync } from 'node:fs';
import { encode } from '../cbor.js';
import { signWith } from '../cose.js';
import { diag } from './diag.js';
import { digest } from '../digest.js';
import { loadKeys } from './keys.js';
import { T0, M } from './build.js';
import { MIP_NEXT_FILE, MIP_NEXT_SHA256 } from './mip-pin.js';
import { HOOK_CONFIG_TYP } from '../git-hook/mode.js';
import { httpBinding } from '../executor/package.js';

const ROOT = new URL('../../', import.meta.url);
const hex = (b) => Buffer.from(b).toString('hex');
const D32 = (n) => new Uint8Array(32).fill(n);
const source = () => ({ mip: MIP_NEXT_FILE, sha256: MIP_NEXT_SHA256 });

/**
 * semakor-1 (1.2at U-218, MIP-WIRE-3): the recorded frame of the valid SealRequest's binding, the request the binding was made from; the
 * bytes are the SEALED frame of the HTTP frame tests (test/render-hardening-1.test.js `frame()`: PATCH, the ref path, api.github.com,
 * application/json, the body {"sha":"0"}).
 */
export const SEAL_REQUEST_FRAME = 'PATCH /repos/o/r/git/refs/heads/b0 HTTP/1.1\r\nHost: api.github.com\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{"sha":"0"}';

/** The valid SealRequest (the eight 2.1 fields) with fixed inputs. */
export function sealRequestValid() {
  return M([
    ['package', M([
      ['bindings', [httpBinding({ host: 'api.github.com', method: 'PATCH', path: '/repos/o/r/git/refs/heads/b0', body: '{"sha":"0"}', domain: 'github:o/r', reversibility: 'exact' })]],
      ['policy_digest', D32(1)], ['mandate_digest', D32(2)], ['workload_id', 'spiffe://riftseal.test/workload/wl-test-1'], ['executor_id', 'exec-test-1'],
      ['expires_at', T0 + 3600], ['commitments', [M([['path', ['base_versions', 'refs/heads/main']], ['value', 'b'.repeat(40)]])]],
    ])],
    ['reads', [M([['id', 'readme'], ['classification', 'public']])]], ['target', M([['classification', 'internal']])],
    ['steps', []], ['diff', M([['files', []]])], ['frames', [M([['kind', 'http'], ['raw', new TextEncoder().encode(SEAL_REQUEST_FRAME)], ['binding_index', 0]])]],
    ['predicates', [[]]], ['requested_decision', 'approve'],
  ]);
}

const without = (m, k) => new Map([...m].filter(([x]) => x !== k));
const withKey = (m, k, v) => new Map([...m, [k, v]]);

function sealRequestVector() {
  const v = sealRequestValid();
  const inv = [
    ['seal-request-missing-target', without(v, 'target'), 'MIP-SEAL-17', '$.target'],
    ['seal-request-unknown-field', withKey(v, 'extensions', M([['x', 1]])), 'MIP-SEAL-17', '$.extensions'],
    ['seal-request-bad-decision', withKey(v, 'requested_decision', 'yolo'), 'MIP-SEAL-17', '$.requested_decision'],
    ['seal-request-unlisted-label', withKey(v, 'target', M([['classification', 'secret']])), 'MIP-OBJ-35', '$.target.classification'],
    // semakor-1 (U-218, MIP-WIRE-3): the request binding without a recorded frame is not SEALED
    ['seal-request-frames-empty', withKey(v, 'frames', []), 'MIP-WIRE-3', '$.frames'],
  ];
  return {
    vector: 'seal-request', version: 1, source: source(), signed: false,
    valid: { name: 'seal-request-valid', hex: hex(encode(v)), diag: diag(v) },
    invalid: inv.map(([name, m, rule, path]) => ({ name, hex: hex(encode(m)), expect: { code: 'E_SEAL_REJECTED', rule, field_path: path } })),
  };
}

const cfg = (o = {}) => M([[6, T0], ['mode', o.mode ?? 'enforce'], ['ref', o.ref ?? 'refs/heads/main'], ['config_version', o.version ?? 1]]);
const signAs = (k, payload) => signWith({ alg: k.doc.jwk.kty === 'EC' ? -9 : -19, kid: k.kid, typ: HOOK_CONFIG_TYP, payload: encode(payload) }, k.signRaw);

function hookConfigVector(K) {
  const valid = cfg();
  const inv = [
    ['hook-config-executor-signed', signAs(K.executor, valid), 'the mode change signature does not verify with an owner key'],
    ['hook-config-unsigned', encode(valid), 'the mode change signature does not verify with an owner key'],
    ['hook-config-unknown-mode', signAs(K.owner, cfg({ mode: 'audit' })), 'unknown mode'],
    ['hook-config-other-ref', signAs(K.owner, cfg({ ref: 'refs/heads/release' })), 'the mode change is for another ref'],
    ['hook-config-version-zero', signAs(K.owner, cfg({ version: 0 })), 'the config_version does not increase'],
  ];
  return {
    vector: 'hook-config', version: 1, source: source(), typ: HOOK_CONFIG_TYP, signer: { key_file: 'conformance/keys/owner-signing.ed25519.json', alg: -19, role: 'owner' }, signed: true,
    valid: (() => { const b = signAs(K.owner, valid); return { name: 'hook-config-valid', hex: hex(b), payload_hex: hex(encode(valid)), payload_diag: diag(valid), digests: { input: hex(digest('input', b)) } }; })(),
    invalid: inv.map(([name, bytes, reason]) => ({ name, hex: hex(bytes), expect: { layer: 'hook', code: 'E_HOOK_CONFIG', reason } })),
    context: { ref: 'refs/heads/main', current_config_version: 0 },
  };
}

export function generateVectors12ap() {
  const K = loadKeys();
  return { 'conformance/vectors/seal-request.v1.json': sealRequestVector(), 'conformance/vectors/hook-config.v1.json': hookConfigVector(K) };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files = generateVectors12ap();
  for (const [p, v] of Object.entries(files)) writeFileSync(new URL(p, ROOT), `${JSON.stringify(v, null, 2)}\n`);
  console.log(`${Object.keys(files).length} 1.2ap vectors written`);
}
