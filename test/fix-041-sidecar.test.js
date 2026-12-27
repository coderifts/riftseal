// Covers: MIP-CONF-942, MIP-CONF-943 (fix-041, MIP 1.2ay MIP-VER-34): the verifier's sidecar check on a receipt it has opened.
// The sidecar's receipt_seq and the receipt's match only as integers of the same type: a bool on either side is no integer, so a
// receipt and a sidecar that both carry true do not match (the JS compared with ===, the Python refused a bool only on the sidecar
// side, so false and 0 matched there). Every payload that does not decode is E_SIDECAR. The JS sidecarField and the Python sidecar_field
// get the same sidecar bytes and the same receipt payload and give the same field, byte for byte in JSON (the Python is run when an
// interpreter with the cryptography module is here: RIFTSEAL_PYTHON, python3, /usr/bin/python3). The receipts are made here: a receipt
// whose receipt_seq is a bool already fails the receipt's schema, so the bundle path never reaches the check; the field is measured
// on the opened receipt itself.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { encode, decode } from '../src/cbor.js';
import { signWith } from '../src/cose.js';
import { digest } from '../src/digest.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { fixtureEvidence, SIDECAR_BUNDLE } from '../src/fixtures/sidecar-vectors.js';
import { keyEntry } from '../src/verifier/keys.js';
import { EVIDENCE_FIELDS, SIDECAR_FORMAT, SIDECAR_TYP, sidecarField } from '../src/verifier/sidecar.js';

const keys = loadKeys();
const hex = (b) => Buffer.from(b).toString('hex');
const receiptCose = decode(new Uint8Array(readFileSync(new URL(`../${SIDECAR_BUNDLE}/receipt.cbor`, import.meta.url))));

/** The receipt payload of the sidecar bundle with its receipt_seq set to `seq` (the CBOR bytes the field digests). */
function receiptPayload(seq) {
  const p = decode(receiptCose[2]);
  p.set('receipt_seq', seq);
  return encode(p);
}

/** A sidecar of the fixture executor key over `payloadBytes` (as given: CBOR or not). */
const signed = (payloadBytes) => signWith({ alg: -9, kid: keys.executor.kid, typ: SIDECAR_TYP, payload: payloadBytes }, keys.executor.signRaw);

/** The sidecar payload bound to `receiptBytes`, with its receipt_seq set to `seq`. */
function sidecarFor(receiptBytes, seq) {
  const r = decode(receiptBytes);
  const ev = fixtureEvidence();
  return signed(encode(new Map([['format', SIDECAR_FORMAT], ['jti', r.get('permit_ref').get('jti')], ['receipt_core_digest', digest('receipt-core', receiptBytes)],
    ['receipt_seq', seq], ...EVIDENCE_FIELDS.map((k) => [k, ev[k]])])));
}

/** The JS field over an opened receipt (structural false, the executor key registered) and the sidecar bytes. */
function jsField(receiptBytes, sidecarBytes) {
  const st = { inputs: [] };
  const receipt = { structural: false, entry: keyEntry(keys.executor.coseKey), payload: decode(receiptBytes), payloadBytes: receiptBytes };
  return sidecarField(st, sidecarBytes, receipt);
}

const CASES = [
  // [name, receipt receipt_seq, sidecar receipt_seq, expected status]
  ['both 0 (control)', 0, 0, 'valid'],
  ['both true', true, true, 'invalid'],
  ['receipt false, sidecar 0', false, 0, 'invalid'],
  ['receipt 0, sidecar false', 0, false, 'invalid'],
  ['receipt 1, sidecar true', 1, true, 'invalid'],
  ['receipt true, sidecar 1', true, 1, 'invalid'],
];

function capablePython() {
  for (const p of [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean)) {
    try { execFileSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }); return p; } catch { /* the next one */ }
  }
  return null;
}

// the Python counterpart: the same receipt payload and sidecar bytes (hex on stdin), the JSON of sidecar_field on stdout
const PY = `
import json, sys
from types import SimpleNamespace
from riftseal_verifier.cbor import decode
from riftseal_verifier.keys import key_entry
from riftseal_verifier.verifier.objects import State
from riftseal_verifier.verifier.sidecar import sidecar_field
out = []
for c in json.load(sys.stdin):
    rb, sb = bytes.fromhex(c["receipt"]), bytes.fromhex(c["sidecar"])
    receipt = SimpleNamespace(structural=False, entry=key_entry(decode(bytes.fromhex(c["key"]))), payload=decode(rb), payload_bytes=rb)
    out.append(sidecar_field(State(None, None), sb, receipt))
print(json.dumps(out, separators=(",", ":"), sort_keys=True))
`;

function pyFields(python, cases) {
  const r = spawnSync(python, ['-c', PY], { input: JSON.stringify(cases), encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: new URL('../python', import.meta.url).pathname } });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}

const sorted = (v) => (Array.isArray(v) ? v.map(sorted) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v);

test('MIP-CONF-942 the sidecar\'s receipt_seq and the receipt\'s match only as integers of the same type: a bool on either side is E_SIDECAR (true with true, false with 0, 0 with false, 1 with true, true with 1), both 0 is valid; the Python field is the JS one byte for byte', (t) => {
  const vectors = CASES.map(([name, rs, ss, status]) => {
    const receipt = receiptPayload(rs);
    const sidecar = sidecarFor(receipt, ss);
    const f = jsField(receipt, sidecar);
    assert.deepEqual([f.status, f.code], status === 'valid' ? ['valid', null] : ['invalid', 'E_SIDECAR'], name);
    if (status === 'valid') assert.deepEqual(Object.keys(f.evidence), EVIDENCE_FIELDS);
    return { name, receipt: hex(receipt), sidecar: hex(sidecar), key: hex(encode(keys.executor.coseKey)), js: f };
  });
  const python = capablePython();
  if (!python) { t.diagnostic('no Python with the cryptography module here: the Python field is not measured'); return; }
  const py = pyFields(python, vectors);
  vectors.forEach((v, i) => {
    const { raw: _r, ...js } = v.js;
    assert.equal(JSON.stringify(sorted(py[i])), JSON.stringify(sorted(js)), v.name);
  });
});

test('MIP-CONF-943 a sidecar whose payload does not decode (trailing bytes, a tag, a float, a truncated map, no payload byte) is E_SIDECAR in both verifiers, never an exception; the Python field is the JS one byte for byte', (t) => {
  const receipt = receiptPayload(0);
  const payloads = { trailing: [0xa0, 0x00], tag: [0xc0, 0x00], float: [0xf9, 0x3c, 0x00], truncated: [0xa1, 0x61], empty: [] };
  const vectors = Object.entries(payloads).map(([name, bytes]) => {
    const sidecar = signed(new Uint8Array(bytes));
    const f = jsField(receipt, sidecar);
    assert.deepEqual([f.status, f.code, f.evidence], ['invalid', 'E_SIDECAR', null], name);
    return { name, receipt: hex(receipt), sidecar: hex(sidecar), key: hex(encode(keys.executor.coseKey)), js: f };
  });
  const python = capablePython();
  if (!python) { t.diagnostic('no Python with the cryptography module here: the Python field is not measured'); return; }
  const py = pyFields(python, vectors);
  vectors.forEach((v, i) => assert.equal(JSON.stringify(sorted(py[i])), JSON.stringify(sorted(v.js)), v.name));
});

test('fix-041 the help names --sidecar in each of its three usage forms (the separate-files form reads it too); the Python help names it', (t) => {
  const help = spawnSync(process.execPath, [new URL('../bin/riftseal-verify.js', import.meta.url).pathname, '--help'], { encoding: 'utf8' });
  assert.equal(help.status, 0);
  const usage = help.stdout.slice(help.stdout.indexOf('Usage:'), help.stdout.indexOf('Options:'));
  const forms = usage.split(/\n(?=  riftseal-verify )/).slice(1);
  assert.equal(forms.length, 3);
  for (const f of forms) assert.ok(f.includes('[--sidecar <sidecar.cose>]'), f);
  const python = capablePython();
  if (!python) { t.diagnostic('no Python with the cryptography module here: the Python help is not read'); return; }
  const py = spawnSync(python, ['-m', 'riftseal_verifier.cli', '--help'], { encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: new URL('../python', import.meta.url).pathname } });
  assert.equal(py.status, 0, py.stderr);
  assert.match(py.stdout, /\[--sidecar SIDECAR\]/);
});
