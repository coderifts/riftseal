// Covers: no new CONF row; audit-5-parity (MIP 1.2at U-214): the JS reference and the Python verifier give the same verdict on the
// shared vectors of test/vectors/audit-5-parity.json (python/tests/test_audit5_parity.py reads the same file and expects the same):
// H11 the RFC 3161 token of receipt header 270 and the anchor source list, M19 the pin key list hex and the JSON bytes of a pin,
// M20 the chain depth, and the JCS number form (RFC 8785 §3.2.2.3). The new modules are imported inside their tests, so that on a tree
// without them each test fails on its own value, not the whole file on an import.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { canonicalize } from '../src/jcs.js';
import { verifyTsaToken } from '../src/anchor-tsa.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { verifyBundle } from '../src/verifier/index.js';
import { loadWithPin, judgeWithPin } from '../src/verifier/pin-source.js';
import { newestOfChain } from '../src/verifier/status.js';

const ROOT = new URL('../', import.meta.url).pathname;
const V = JSON.parse(readFileSync(new URL('vectors/audit-5-parity.json', import.meta.url), 'utf8'));
const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const sha = (s) => (s === null ? null : createHash('sha256').update(s).digest('hex'));
const verdict = (b) => {
  try {
    const r = verifyBundle(b);
    return { exit: r.exitCode, output_sha256: sha(r.json), reasons: r.detail.reasons.map((x) => ({ object: x.object, code: x.code, message: x.message })) };
  } catch (e) { return { escaped: e.constructor.name }; }
};
const bundleDir = (name) => join(ROOT, 'conformance/bundles', name);

test('audit-5 H11 (MIP-OBJ-28, MIP-VER-25) the RFC 3161 token of header 270 against each anchor source list (the policy\'s, empty, null, missing, a map, a text, an integer): every token and list gives the shared code (ok, E_ANCHOR_FORMAT or E_ANCHOR_SOURCE), none escapes', () => {
  const tsaDir = bundleDir(V.tsa.bundle);
  const policy = decode(decode(new Uint8Array(readFileSync(join(tsaDir, 'policy.cbor'))))[2]);
  const sources = { policy: policy.get('anchor_sources'), empty_list: [], null: null, missing: undefined, map: new Map([['kind', 'tsa']]), text: 'tsa', integer: 7 };
  assert.deepEqual(Object.keys(sources), V.tsa.sources);
  const sig = fromHex(V.tsa.signature_field_hex);
  const got = {};
  for (const [tn, th] of Object.entries(V.tsa.tokens)) {
    for (const [sn, sv] of Object.entries(sources)) {
      try { verifyTsaToken(fromHex(th), sig, sv); got[`${tn}/${sn}`] = 'ok'; } catch (e) { got[`${tn}/${sn}`] = e.code ?? `escaped ${e.constructor.name}`; }
    }
  }
  assert.deepEqual(got, V.tsa.direct);
  assert.equal(got['attribute_three_elements/policy'], 'E_ANCHOR_FORMAT', 'an Attribute of three elements is no RFC 5652 Attribute');
});

test('audit-5 H11 (MIP-VER-25, MIP-VER-29) a receipt whose unsigned header 270 is missing, null, an empty bstr, a text, an integer, a list, a map, an empty SignedData, a short SignedData or a token with a malformed Attribute: the shared exit code, output and reasons', () => {
  const tsaDir = bundleDir(V.tsa.bundle);
  for (const [name, h] of Object.entries(V.tsa.receipts)) {
    assert.deepEqual(verdict({ ...loadBundleDir(tsaDir), receipt: fromHex(h) }), V.tsa.bundles[name], name);
  }
});

test('audit-5 M19 (MIP-VER-25) the pin key list: a cose_key in upper case is the key; a 0x prefix, an odd or cut hex, a non-hex digit (zz at the end too), a space, an empty or non-string cose_key, a missing kid and an entry that is not an object are each E_PIN with the shared message', () => {
  const dir = bundleDir(V.pins.bundle);
  for (const [name, e] of Object.entries(V.pins.entries)) {
    const b = loadBundleDir(dir);
    const list = [...b.pin[V.pins.field]]; list[V.pins.index] = e;
    assert.deepEqual(verdict({ ...b, pin: { ...b.pin, [V.pins.field]: list } }), V.pins.expected[name], name);
  }
});

test('audit-5 M19 (MIP-VER-25) the JSON bytes of a pin, by --pin and as the bundle\'s own pin.json: NaN, Infinity, an invalid UTF-8 byte (in a string too), a byte order mark and trailing text are no JSON on both sides; a large integer is JSON', () => {
  const dir = bundleDir(V.pin_bytes.bundle);
  const tmp = mkdtempSync(join(tmpdir(), 'rs-a5-pin-'));
  try {
    const one = (o) => {
      let l;
      try { l = loadWithPin(o); } catch { return { loaded: false }; }
      const r = judgeWithPin(l.bundle, l.source);
      return { loaded: true, exit: r.exitCode, output_sha256: sha(r.json) };
    };
    for (const [name, h] of Object.entries(V.pin_bytes.bytes)) {
      const pf = join(tmp, `${name}.json`); writeFileSync(pf, fromHex(h));
      const d = join(tmp, `dir-${name}`); cpSync(dir, d, { recursive: true }); writeFileSync(join(d, 'pin.json'), fromHex(h));
      assert.deepEqual({ configured: one({ dir, pinPath: pf }), bundle: one({ dir: d, trustBundlePin: true }) }, V.pin_bytes.expected[name], name);
    }
  } finally { rmSync(tmp, { recursive: true, force: true }); }
});

test('audit-5 M19 a JSON text nested 200 000 deep (the Python reader recursed out) is no JSON on both sides: nested deeper than JSON_MAX_DEPTH (512); 512 is JSON', async () => {
  const { parseJsonBytes, JSON_MAX_DEPTH } = await import('../src/verifier/json-bytes.js');
  assert.equal(JSON_MAX_DEPTH, 512);
  const nested = (n) => new Uint8Array(Buffer.from(`${'['.repeat(n)}${']'.repeat(n)}`));
  assert.throws(() => parseJsonBytes(nested(200000)), /nested deeper than 512/);
  assert.throws(() => parseJsonBytes(nested(513)), /nested deeper than 512/);
  assert.equal(Array.isArray(parseJsonBytes(nested(512))), true);
  assert.deepEqual(parseJsonBytes(new Uint8Array(Buffer.from('{"a":"[[[["}'))), { a: '[[[[' }, 'brackets inside a string do not count');
});

test('audit-7 (U-217, MIP-VER-25) the JSON reader on duplicate keys (json_keys): a key twice at the root, in a nested object, in an object inside an array and after its escapes are decoded is `duplicate key`; alg and Alg are two keys, one key in two objects and key-like string values are JSON; a text that is no JSON stays `not JSON` (python/tests/test_audit5_parity.py gives the same)', async () => {
  const { parseJsonBytes } = await import('../src/verifier/json-bytes.js');
  const result = (t) => { try { parseJsonBytes(new Uint8Array(Buffer.from(t))); return 'ok'; } catch (e) { return e.message; } };
  assert.deepEqual(Object.fromEntries(Object.entries(V.json_keys.texts).map(([n, t]) => [n, result(t)])), V.json_keys.expected);
});

/** The depth walk before audit-5 (recursive, a cycle counted once): the reference the new walk must equal on every graph. */
function referenceDepth(byId, e, seen = new Set()) {
  if (seen.has(e.id)) return 0;
  seen.add(e.id);
  const p = e.previous !== null ? byId.get(e.previous) : undefined;
  return 1 + (p ? referenceDepth(byId, p, seen) : 0);
}

test('audit-5 M20 (MIP-VER-19, MIP-DEF-21) the chain depth: the shared shapes (a line, forks, a cycle, a tail into a cycle, a self loop, a missing previous, a repeated id) give the shared newest element and depths; 300 random graphs give the recursive walk\'s depths', async () => {
  const status = await import('../src/verifier/status.js');
  assert.equal(typeof status.chainDepths, 'function', 'chainDepths: the iterative walk');
  for (const [name, c] of Object.entries(V.chains)) {
    const { newest, byId } = newestOfChain(c.elements);
    assert.equal(newest.id, c.newest, name);
    assert.deepEqual(Object.fromEntries(status.chainDepths(byId)), c.depths, name);
  }
  let x = 20261130;
  const next = (n) => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x % n; };
  for (let g = 0; g < 300; g += 1) {
    const n = 1 + next(12);
    const els = Array.from({ length: n }, (_, i) => ({ id: `n${i}`, previous: next(4) === 0 ? null : `n${next(n + 1)}`, own: next(3) === 0 }));
    const byId = new Map(); for (const e of els) if (!byId.has(e.id) || e.own) byId.set(e.id, e);
    const want = Object.fromEntries([...byId.values()].map((e) => [e.id, referenceDepth(byId, e)]));
    assert.deepEqual(Object.fromEntries(status.chainDepths(byId)), want, `graph ${g}`);
  }
});

test('audit-5 M20 (MIP-VER-19) a chain of 100 000 elements: the newest is the last element, in bounded time, no RangeError (the recursive walk stopped near 9 000)', () => {
  const n = V.chain_depth;
  const els = Array.from({ length: n }, (_, i) => ({ id: `e${i}`, previous: i === 0 ? null : `e${i - 1}`, own: false }));
  const t0 = performance.now();
  let got;
  try { got = newestOfChain(els).newest.id; } catch (e) { got = e.constructor.name; }
  const ms = performance.now() - t0;
  assert.equal(got, `e${n - 1}`);
  assert.ok(ms < 5000, `${Math.round(ms)} ms`);
});

test('audit-5 JCS (RFC 8785 §3.2.2.3, MIP-VER-29) the number sweep: integers, -0, 1e21, 1e-7, 0.1 + 0.2, 2^53 ± 1, 2^63, 2^64, 1.0, 100.0, 1e100, 5e-324, a long decimal, a long integer, an upper-case exponent, NaN and Infinity: the shared bytes or the shared E_NUMBER, strict and full', () => {
  const run = (v, integersOnly) => { try { return canonicalize(v, { integersOnly }); } catch (e) { return { error: e.code }; } };
  for (const c of V.jcs) {
    const v = c.special ? Number(c.special) : JSON.parse(c.text);
    assert.deepEqual({ strict: run(v, true), full: run(v, false), in_array: run([v], false) }, { strict: c.strict, full: c.full, in_array: c.in_array }, c.name);
  }
  assert.equal(V.jcs.find((c) => c.name === '2^53+1').full, '9007199254740992', 'the double of 2^53 + 1');
});

test('audit-5 F1 (M19, MIP 1.2at U-214) the issuer\'s and the approver\'s clientDataJSON (src/webauthn/checks.js) is read as the verifiers read it: an invalid UTF-8 byte in a string member and a NaN member are E_CLIENT_DATA with the message of any clientDataJSON that is no JSON; the same text in valid UTF-8 is read', async () => {
  const { checkClientData } = await import('../src/webauthn/checks.js');
  const challenge = 'Y2hhbGxlbmdl';
  const head = `{"type":"webauthn.get","challenge":"${challenge}","origin":"https://approve.riftseal.invalid","crossOrigin":false,"x":"`;
  const ok = new Uint8Array(Buffer.from(`${head}a"}`));
  const badUtf8 = new Uint8Array(Buffer.concat([Buffer.from(`${head}a`), Buffer.from([0xff]), Buffer.from('"}')]));
  const nan = new Uint8Array(Buffer.from(`{"type":"webauthn.get","challenge":"${challenge}","x":NaN}`));
  const notJson = new Uint8Array(Buffer.from('{'));
  const o = { type: 'webauthn.get', challenge, origin: 'https://approve.riftseal.invalid' };
  assert.equal(checkClientData(ok, o).x, 'a');
  const said = (b) => { try { checkClientData(b, o); return 'read'; } catch (e) { return e.message; } };
  assert.equal(said(notJson), 'E_CLIENT_DATA: the clientDataJSON is not webauthn.get');
  assert.equal(said(badUtf8), said(notJson), 'an invalid UTF-8 byte: no JSON, not a replacement character');
  assert.equal(said(nan), said(notJson));
});

// render-hardening-1 F1 (audit-5-review C, E and L; MIP 1.2at U-214): the messages, not only the codes. The texts each verifier must
// give; test_rh1f_messages in python/tests/test_audit5_parity.py expects the same texts, and the test below runs the Python reader
// and JCS on the same inputs and compares the two sides' messages directly.
const RH1F_BYTES = {
  bad_utf8_in_string: '7b2261223a22ff227d', bad_utf8_outside: '7b2261223a317dff', utf8_surrogate: '7b2261223a22eda080227d', utf8_cut: '7b2261223a22c3227d',
  nan_member: '7b2261223a4e614e7d', bom: 'efbbbf7b7d', trailing_text: '7b7d2078', deep_513: `${'5b'.repeat(513)}${'5d'.repeat(513)}`,
};
const RH1F_READER = {
  bad_utf8_in_string: 'not UTF-8', bad_utf8_outside: 'not UTF-8', utf8_surrogate: 'not UTF-8', utf8_cut: 'not UTF-8',
  nan_member: 'not JSON', bom: 'not JSON', trailing_text: 'not JSON', deep_513: 'nested deeper than 512',
};
const RH1F_NUMBERS = ['1e-7', '9007199254740993', '9223372036854775808', '18446744073709551616', '1234567890123456789012345678901234567890', '1e21', '0.1', '1e400', `1${'0'.repeat(400)}`];
const RH1F_STRICT = [
  'E_NUMBER: not a safe integer: 1e-7', 'E_NUMBER: not a safe integer: 9007199254740992', 'E_NUMBER: not a safe integer: 9223372036854776000',
  'E_NUMBER: not a safe integer: 18446744073709552000', 'E_NUMBER: not a safe integer: 1.2345678901234568e+39', 'E_NUMBER: not a safe integer: 1e+21',
  'E_NUMBER: not a safe integer: 0.1', 'E_NUMBER: NaN and Infinity are not JSON numbers (RFC 8785 §3.2.2.3)', 'E_NUMBER: NaN and Infinity are not JSON numbers (RFC 8785 §3.2.2.3)',
];
const RH1F_PY = `
import json, sys
sys.path.insert(0, sys.argv[1])
from riftseal_verifier.json_bytes import parse_json_bytes
from riftseal_verifier.jcs import canonicalize
cases = json.loads(sys.argv[2])
def said(f):
    try:
        f(); return "read"
    except ValueError as e:
        return str(e)
print(json.dumps({"reader": {k: said(lambda h=h: parse_json_bytes(bytes.fromhex(h))) for k, h in cases["bytes"].items()},
                  "strict": [said(lambda t=t: canonicalize(json.loads(t), integers_only=True)) for t in cases["numbers"]]}))
`;

test('render-hardening-1 F1 (audit-5-review C, E; MIP 1.2at U-214, MIP-VER-25) one message on both verifiers: the JSON reader on invalid UTF-8 (in a string, outside, an encoded surrogate, a cut sequence), NaN, a byte order mark, trailing text and 513 deep; the pin loaders on invalid UTF-8; the strict JCS E_NUMBER on 1e-7, 2^53 + 1, 2^63, 2^64, a long integer and an integer beyond the double range', async (t) => {
  const { parseJsonBytes } = await import('../src/verifier/json-bytes.js');
  // the JS JcsError keeps its code beside the message, the Python one in front of it: compared as "code: message"
  const said = (f) => { try { f(); return 'read'; } catch (e) { return e.code && !e.message.startsWith(`${e.code}: `) ? `${e.code}: ${e.message}` : e.message; } };
  const js = {
    reader: Object.fromEntries(Object.entries(RH1F_BYTES).map(([k, h]) => [k, said(() => parseJsonBytes(fromHex(h)))])),
    strict: RH1F_NUMBERS.map((n) => said(() => canonicalize(JSON.parse(n), { integersOnly: true }))),
  };
  assert.deepEqual(js, { reader: RH1F_READER, strict: RH1F_STRICT });
  // the pin loaders: the --pin file that is not UTF-8 and the bundle directory's pin.json are both "<path>: not UTF-8" (audit-7-f2)
  const tmp = mkdtempSync(join(tmpdir(), 'rs-rh1f-'));
  try {
    const dir = bundleDir(V.pin_bytes.bundle);
    const pf = join(tmp, 'pin.json'); writeFileSync(pf, fromHex(V.pin_bytes.bytes.bad_utf8_in_string));
    const d = join(tmp, 'dir'); cpSync(dir, d, { recursive: true }); writeFileSync(join(d, 'pin.json'), fromHex(V.pin_bytes.bytes.bad_utf8_in_string));
    assert.deepEqual([said(() => loadWithPin({ dir, pinPath: pf })), said(() => loadWithPin({ dir: d, trustBundlePin: true }))], [`${pf}: not UTF-8`, `${join(d, 'pin.json')}: not UTF-8`]);
  } finally { rmSync(tmp, { recursive: true, force: true }); }
  // the Python side on the same inputs (its reader and JCS need no dependency beyond the standard library)
  const python = [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean).find((p) => spawnSync(p, ['-c', 'import json'], { stdio: 'ignore' }).status === 0);
  if (!python) { t.diagnostic('no Python interpreter here: the Python side is measured by python/tests/test_audit5_parity.py only'); return; }
  const r = spawnSync(python, ['-I', '-c', RH1F_PY, join(ROOT, 'python'), JSON.stringify({ bytes: RH1F_BYTES, numbers: RH1F_NUMBERS })], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), js, 'the Python messages are the JS messages');
});

test('audit-7-f2 (MIP 1.2at U-219, MIP-VER-25) the --pin file the strict JSON reader refuses (not UTF-8, nested deeper than 512, not JSON, duplicate key): both CLIs give the vector\'s one stderr line, which names the reader\'s reason as the bundle\'s own pin.json does, and its exit code, with nothing on the standard output; python/tests/test_audit5_parity.py measures the Python CLI on the same vectors', (t) => {
  const P = V.pin_file_errors;
  const bundle = join(ROOT, 'conformance/bundles', P.bundle);
  const python = [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean)
    .find((p) => spawnSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }).status === 0);
  const tmp = mkdtempSync(join(tmpdir(), 'rs-a7f2-pin-'));
  try {
    const got = {}; const want = {};
    for (const [name, c] of Object.entries(P.cases)) {
      const pf = join(tmp, `${name}.json`); writeFileSync(pf, fromHex(c.hex));
      const args = ['--bundle', bundle, '--pin', pf];
      const js = spawnSync(process.execPath, [join(ROOT, 'bin/riftseal-verify.js'), ...args], { encoding: 'utf8', cwd: ROOT });
      const shape = (r) => ({ exit: r.status, stdout: r.stdout, stderr: r.stderr.replace(/\n$/, '') });
      want[name] = { exit: c.exit, stdout: '', stderr: c.stderr.replace('<pin>', pf) };
      got[name] = shape(js);
      if (python) {
        const py = spawnSync(python, ['-m', 'riftseal_verifier.cli', ...args], { encoding: 'utf8', cwd: ROOT, env: { PATH: process.env.PATH, PYTHONPATH: join(ROOT, 'python') } });
        assert.deepEqual(shape(py), got[name], `${name}: the Python CLI is the JS CLI`);
      }
    }
    assert.deepEqual(got, want);
    if (!python) t.diagnostic('no Python with the cryptography module here: the Python CLI is measured by python/tests/test_audit5_parity.py only');
  } finally { rmSync(tmp, { recursive: true, force: true }); }
});
