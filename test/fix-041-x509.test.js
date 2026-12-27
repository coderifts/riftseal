// Covers: MIP-CONF-946 (fix-041, MIP 1.2ay MIP-DEF-23): the point of an EC subjectPublicKeyInfo is checked to lie on its curve
// (src/x509-min.js onCurve, python/riftseal_verifier/x509_min.py on_curve). A certificate whose P-256 point is off the curve is the
// subjectPublicKeyInfo's format error, so an issuerAndSerialNumber token that names it is E_ANCHOR_FORMAT (before fix-041 its key
// was read and only failed to match the pin, E_ANCHOR_SOURCE). The Python verifier gives the same code on the same token bytes
// (run when an interpreter with the cryptography module is here: RIFTSEAL_PYTHON, python3, /usr/bin/python3).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { verifyTsaToken } from '../src/anchor-tsa.js';
import { AnchorError } from '../src/verifier/anchor.js';
import { buildTsaToken, caCertificate } from '../src/fixtures/tsa-build.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { M, T0, fixed } from '../src/fixtures/build.js';
import { encode } from '../src/cbor.js';
import { parse, DerError } from '../src/der.js';
import { certificateParts, coseKeyFromSpki, onCurve } from '../src/x509-min.js';

const keys = loadKeys();
const sig = fixed('receipt-signature-field', 64);
const sources = [M([['kind', 'tsa'], ['name', 'tsa-test'], ['public_key', keys.anchorTsa.coseKey]])];
const ANCHOR_CERT = caCertificate('anchor-tsa.cert.pem');
const hex = (b) => Buffer.from(b).toString('hex');
const code = (fn) => { try { fn(); } catch (e) { if (e instanceof AnchorError) return e.code; throw e; } return null; };

/** The anchor TSA certificate with the last byte of its point's y flipped: the DER stays well formed, the point leaves the curve. */
function offCurveCertificate() {
  const x = Buffer.from(keys.anchorTsa.coseKey.get(-2)); const y = Buffer.from(keys.anchorTsa.coseKey.get(-3));
  const point = Buffer.concat([Buffer.from([0x04]), x, y]);
  const at = Buffer.from(ANCHOR_CERT).indexOf(point);
  assert.ok(at > 0, 'the point is in the certificate');
  const out = Buffer.from(ANCHOR_CERT);
  out[at + point.length - 1] ^= 0x01;
  return new Uint8Array(out);
}

function capablePython() {
  for (const p of [process.env.RIFTSEAL_PYTHON, 'python3', '/usr/bin/python3'].filter(Boolean)) {
    try { execFileSync(p, ['-c', 'import cryptography'], { stdio: 'ignore' }); return p; } catch { /* the next one */ }
  }
  return null;
}

const PY = `
import json, sys
from riftseal_verifier.anchor_tsa import verify_tsa_token
from riftseal_verifier.anchor import AnchorError
from riftseal_verifier.cbor import decode
c = json.load(sys.stdin)
out = []
for t in c["tokens"]:
    try:
        verify_tsa_token(bytes.fromhex(t), bytes.fromhex(c["sig"]), decode(bytes.fromhex(c["sources"])))
        out.append(None)
    except AnchorError as e:
        out.append(e.code)
print(json.dumps(out))
`;

test('MIP-CONF-946 an EC subjectPublicKeyInfo point off its curve is a format error: coseKeyFromSpki refuses it (the on-curve point is read as before), an issuerAndSerialNumber token naming that certificate is E_ANCHOR_FORMAT, the control token with the real certificate verifies; the Python verifier gives the same codes', (t) => {
  const bad = offCurveCertificate();
  assert.throws(() => coseKeyFromSpki(certificateParts(parse(bad)).spki), (e) => e instanceof DerError && /not on its curve/.test(e.message));
  assert.equal(coseKeyFromSpki(certificateParts(parse(ANCHOR_CERT)).spki).get(-3).length, 32, 'the real certificate key');
  // the check itself: a fresh P-256 and P-384 key on their curves, one bit off is not, a coordinate at p is not
  for (const [curve, len] of [['prime256v1', 32], ['secp384r1', 48]]) {
    const j = generateKeyPairSync('ec', { namedCurve: curve }).publicKey.export({ format: 'jwk' });
    const x = Buffer.from(j.x, 'base64url'); const y = Buffer.from(j.y, 'base64url');
    assert.equal(onCurve(len, x, y), true, curve);
    const y2 = Buffer.from(y); y2[len - 1] ^= 1;
    assert.equal(onCurve(len, x, y2), false, `${curve}: one bit off`);
    assert.equal(onCurve(len, Buffer.alloc(len, 0xff), y), false, `${curve}: x not below p`);
  }
  const tokens = [
    buildTsaToken(keys, sig, { genTime: T0, sid: 'ias', iasCertificate: bad, certificates: [bad] }),
    buildTsaToken(keys, sig, { genTime: T0, sid: 'ias', iasCertificate: ANCHOR_CERT, certificates: [ANCHOR_CERT] }),
  ];
  const js = tokens.map((tok) => code(() => verifyTsaToken(tok, sig, sources)));
  assert.deepEqual(js, ['E_ANCHOR_FORMAT', null]);
  const python = capablePython();
  if (!python) { t.diagnostic('no Python with the cryptography module here: the Python code is not measured'); return; }
  const r = spawnSync(python, ['-c', PY], { input: JSON.stringify({ tokens: tokens.map(hex), sig: hex(sig), sources: hex(encode(sources)) }), encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: new URL('../python', import.meta.url).pathname } });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), js);
});
