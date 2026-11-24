// Golden file of the owner key change object (schema-4, MIP 1.2at U-200, MIP-DEF-22, MIP-OBJ-46, 4.1):
// conformance/vectors/key-change.v1.json. The valid case is the key change of the rotation-planned-1 bundle byte for byte (generation
// 0, planned, signed with the pinned owner key, spec version 1.2at under crit); the invalid cases are the envelope cases of every
// signed 2.1 object (MIP-CONF-328, -792, -794, -798) with this object's protected header, and the verifier cases that replace
// key-change.0.cose in that bundle (MIP-CONF-875…881). The source is the MIP 1.2at pin. `node src/fixtures/vectors-12at.js` writes it.
import { writeFileSync } from 'node:fs';
import { decode, encode } from '../cbor.js';
import { sigStructure } from '../cose.js';
import { digest } from '../digest.js';
import { CRIT_LABEL, KEY_CHANGE_TYP, SPEC_VERSION_LABEL } from '../spec-version.js';
import { diag, encodeMapUnsorted } from './diag.js';
import { loadKeys, KEY_FILES } from './keys.js';
import { buildBundle } from './bundle-build.js';
import { scenarios, bindKeys } from './scenarios.js';
import { fixed } from './build.js';
import { MIP_AT_FILE, MIP_AT_SHA256 } from './mip-pin.js';

const ROOT = new URL('../../', import.meta.url);
const hex = (b) => Buffer.from(b).toString('hex');
const BUNDLE = 'rotation-planned-1';
const SLOT = 'key-change.0.cose';

/** A COSE_Sign1 over `payloadBytes` with the protected map `ph` (signed with `key`), the unprotected map `u`. */
const resign = (key, ph, payloadBytes, u = new Map()) => { const pb = encode(ph); return encode([pb, u, payloadBytes, key.signRaw(sigStructure(pb, payloadBytes))]); };

/** The key change of the rotation-planned-1 bundle (the valid case) and the test keys. */
function bundleKeyChange() {
  const keys = loadKeys();
  bindKeys(keys);
  const s = scenarios().find((x) => x.name === BUNDLE);
  return { keys, bytes: buildBundle(keys, s.opts).files[SLOT] };
}

function build() {
  const { keys, bytes } = bundleKeyChange();
  const owner = keys.owner;
  const payloadBytes = decode(bytes)[2];
  const payload = decode(payloadBytes);
  const base = new Map([[1, -19], [4, owner.kid], [16, KEY_CHANGE_TYP], [CRIT_LABEL, [SPEC_VERSION_LABEL]], [SPEC_VERSION_LABEL, '1.2at']]);
  const withField = (m, k, v) => new Map([...m, [k, v]]);
  const without = (m, k) => new Map([...m].filter(([x]) => x !== k));
  const pb = encode(base);
  const sigOk = owner.signRaw(sigStructure(pb, payloadBytes));
  const tampered = Uint8Array.from(payloadBytes); tampered[tampered.length - 1] ^= 0x01;
  const verifier = (code) => ({ layer: 'verifier', bundle: BUNDLE, slot: SLOT, object: 'key-change', code, exit: 1 });
  const signed = (key, p, ph = new Map([...base, [4, key.kid]])) => resign(key, ph, encode(p));
  const invalid = [
    ['MIP-CONF-328', 'alg −7 (ES256) in the protected header', resign(owner, withField(base, 1, -7), payloadBytes), { layer: 'cose', code: 'E_ALG' }],
    ['MIP-CONF-328', 'alg −8 (EdDSA) in the protected header', resign(owner, withField(base, 1, -8), payloadBytes), { layer: 'cose', code: 'E_ALG' }],
    ['MIP-CONF-794', 'without typ', resign(owner, without(base, 16), payloadBytes), { layer: 'cose', code: 'E_TYP' }],
    ['MIP-CONF-794', 'typ of another object type (application/vnd.riftseal.mandate.v1+cwt)', resign(owner, withField(base, 16, 'application/vnd.riftseal.mandate.v1+cwt'), payloadBytes), { layer: 'cose', code: 'E_TYP', expectedTyp: KEY_CHANGE_TYP }],
    ['MIP-CONF-794', 'foreign unprotected key (4)', resign(owner, base, payloadBytes, new Map([[4, owner.kid]])), { layer: 'cose', code: 'E_UNPROTECTED' }],
    ['MIP-CONF-794', 'the kid is the thumbprint of another key (def18)', resign(owner, withField(base, 4, keys.def18.kid), payloadBytes), { layer: 'cose', code: 'E_KID' }],
    ['MIP-CONF-798', 'COSE_Sign1 tag 18 before the envelope', new Uint8Array([0xd2, ...bytes]), { layer: 'cose', code: 'E_CBOR' }],
    ['MIP-CONF-798', 'CWT tag 61 before the envelope', new Uint8Array([0xd8, 0x3d, ...bytes]), { layer: 'cose', code: 'E_CBOR' }],
    ['MIP-CONF-798', 'detached payload (null)', encode([pb, new Map(), null, sigOk]), { layer: 'cose', code: 'E_DETACHED' }],
    ['MIP-CONF-798', 'last payload byte modified, signature unchanged', encode([pb, new Map(), tampered, sigOk]), { layer: 'cose', code: 'E_SIGNATURE' }],
    ['MIP-CONF-792', 'payload map keys in reversed order (with a valid signature)', resign(owner, base, encodeMapUnsorted([...payload.entries()].reverse())), { layer: 'cbor', code: 'E_KEY_ORDER' }],
    ['MIP-CONF-881', 'without the spec version (crit and spec_version removed; the 1.2ar table has no key change row)', resign(owner, without(without(base, CRIT_LABEL), SPEC_VERSION_LABEL), payloadBytes), verifier('E_SCHEMA')],
    ['MIP-CONF-881', 'spec version 1.2as (the 1.2as table has no key change row)', resign(owner, withField(base, SPEC_VERSION_LABEL, '1.2as'), payloadBytes), verifier('E_SCHEMA')],
    ['MIP-CONF-881', 'without mandate_history_head', signed(owner, without(payload, 'mandate_history_head')), verifier('E_SCHEMA')],
    ['MIP-CONF-881', 'reason routine (outside {planned, compromise})', signed(owner, withField(payload, 'reason', 'routine')), verifier('E_SCHEMA')],
    ['MIP-CONF-877', 'generation 0 with a previous_change_digest', signed(owner, withField(payload, 'previous_change_digest', fixed('vector/previous', 32))), verifier('E_KEY_CHANGE_DIGEST')],
    ['MIP-CONF-874', 'generation 1 without a generation 0', signed(owner, withField(payload, 'generation', 1)), verifier('E_KEY_CHANGE_GENERATION')],
    ['MIP-CONF-875', 'signed with a key that is neither the pinned owner key nor a recovery key (rogue-owner)', signed(keys.rogueOwner, payload), verifier('E_KEY_CHANGE_SIGNER')],
    ['MIP-CONF-878', 'reason compromise, the bundle pins no recovery key', signed(owner, withField(payload, 'reason', 'compromise')), verifier('E_KEY_CHANGE_RECOVERY_MISSING')],
    ['MIP-CONF-881', 'successor_public_key not a supported COSE_Key (an empty map)', signed(owner, withField(payload, 'successor_public_key', new Map())), verifier('E_KEY_CHANGE_SUCCESSOR')],
  ];
  return {
    vector: 'key-change', version: 1, source: { mip: MIP_AT_FILE, sha256: MIP_AT_SHA256 }, typ: KEY_CHANGE_TYP,
    signer: { key_file: `conformance/keys/${KEY_FILES.owner}`, alg: -19 },
    valid: { name: 'key-change-valid', hex: hex(bytes), payload_hex: hex(payloadBytes), payload_diag: diag(payload), digests: { input: hex(digest('input', bytes)) }, bundle: `conformance/bundles/${BUNDLE}/${SLOT}` },
    invalid: invalid.map(([conf, mutation, b, expect], i) => ({ name: `key-change-invalid-${String(i + 1).padStart(2, '0')}`, conf, mutation, hex: hex(b), expect })),
    not_generated: [],
  };
}

export function generateVectors12at() {
  return { 'conformance/vectors/key-change.v1.json': `${JSON.stringify(build(), null, 2)}\n` };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files = generateVectors12at();
  for (const [p, v] of Object.entries(files)) writeFileSync(new URL(p, ROOT), v);
  console.log(`${Object.keys(files).length} file written`);
}
