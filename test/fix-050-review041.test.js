// Covers: MIP-CONF-967 (fix-050, MIP 1.2ba MIP-DEF-23), and the review-041 notes of fix-050: an EC subjectPublicKeyInfo point that is
// not the uncompressed 0x04 form is the same format error as a point off its curve (JS and Python, the same bytes); the blob of the
// receipt ref read only up to its ceiling, before the base64 is decoded; the empty userinfo of a TSA URL named as such; a non-array
// issuer_keys of the pin named by its own name.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { verifyTsaToken } from '../src/anchor-tsa.js';
import { AnchorError } from '../src/verifier/anchor.js';
import { buildTsaToken, caCertificate } from '../src/fixtures/tsa-build.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { M, T0, fixed } from '../src/fixtures/build.js';
import { encode } from '../src/cbor.js';
import { parse, DerError } from '../src/der.js';
import { certificateParts, coseKeyFromSpki } from '../src/x509-min.js';
import { contentsBytes, BLOB_MAX } from '../src/executor/github-hook/receipt-ref.js';
import { requestToken, TsaError } from '../src/issuer/github/tsa-client.js';
import { pinIssuerKeys } from '../src/provision/pin-extend.js';

const keys = loadKeys();
const sig = fixed('receipt-signature-field', 64);
const sources = [M([['kind', 'tsa'], ['name', 'tsa-test'], ['public_key', keys.anchorTsa.coseKey]])];
const ANCHOR_CERT = caCertificate('anchor-tsa.cert.pem');
const hex = (b) => Buffer.from(b).toString('hex');
const code = (fn) => { try { fn(); } catch (e) { if (e instanceof AnchorError) return e.code; throw e; } return null; };

/** The anchor TSA certificate with its point's first byte (0x04, uncompressed) set to `prefix`: the DER stays well formed. */
function prefixedCertificate(prefix) {
  const point = Buffer.concat([Buffer.from([0x04]), Buffer.from(keys.anchorTsa.coseKey.get(-2)), Buffer.from(keys.anchorTsa.coseKey.get(-3))]);
  const out = Buffer.from(ANCHOR_CERT);
  const at = out.indexOf(point);
  assert.ok(at > 0, 'the point is in the certificate');
  out[at] = prefix;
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

test('MIP-CONF-967 an EC subjectPublicKeyInfo point that is not the uncompressed 0x04 form (0x00, 0x02, 0x03 with the full length) is the subjectPublicKeyInfo\'s format error: an issuerAndSerialNumber token naming that certificate is E_ANCHOR_FORMAT, not E_ANCHOR_SOURCE; the Python verifier gives the same codes', (t) => {
  for (const p of [0x00, 0x02, 0x03]) {
    assert.throws(() => coseKeyFromSpki(certificateParts(parse(prefixedCertificate(p))).spki), (e) => e instanceof DerError && /not the uncompressed form/.test(e.message), `0x0${p}`);
  }
  const tokens = [0x00, 0x02, 0x03].map((p) => { const c = prefixedCertificate(p); return buildTsaToken(keys, sig, { genTime: T0, sid: 'ias', iasCertificate: c, certificates: [c] }); });
  tokens.push(buildTsaToken(keys, sig, { genTime: T0, sid: 'ias', iasCertificate: ANCHOR_CERT, certificates: [ANCHOR_CERT] }));
  const js = tokens.map((tok) => code(() => verifyTsaToken(tok, sig, sources)));
  assert.deepEqual(js, ['E_ANCHOR_FORMAT', 'E_ANCHOR_FORMAT', 'E_ANCHOR_FORMAT', null]);
  const python = capablePython();
  if (!python) { t.diagnostic('no Python with the cryptography module here: the Python code is not measured'); return; }
  const r = spawnSync(python, ['-c', PY], { input: JSON.stringify({ tokens: tokens.map(hex), sig: hex(sig), sources: hex(encode(sources)) }), encoding: 'utf8', env: { PATH: process.env.PATH, PYTHONPATH: new URL('../python', import.meta.url).pathname } });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), js);
});

test('fix-050 (review-041) a blob answer above BLOB_MAX (8 MiB) is no bytes, judged on its stated size and its base64 length before the base64 is decoded; at the ceiling it is read', () => {
  assert.equal(BLOB_MAX, 8 * 1024 * 1024);
  const at = Buffer.alloc(BLOB_MAX, 0x61);
  assert.equal(contentsBytes({ encoding: 'base64', content: at.toString('base64'), size: at.length }, { max: BLOB_MAX })?.length, BLOB_MAX);
  const over = Buffer.alloc(BLOB_MAX + 1, 0x61);
  // (=== null: an assertion diff of an 8 MiB array would not end)
  assert.ok(contentsBytes({ encoding: 'base64', content: over.toString('base64'), size: over.length }, { max: BLOB_MAX }) === null, 'a blob over the ceiling');
  assert.ok(contentsBytes({ encoding: 'base64', content: over.toString('base64'), size: 3 }, { max: BLOB_MAX }) === null, 'a base64 longer than the ceiling, whatever size it states');
});

test('fix-050 (review-041) a TSA URL with an empty userinfo (https://@host) is refused with its own sentence, not "a user name or password"', async () => {
  const e = await requestToken({ url: 'https://@tsa.example.invalid/tsr', signatureField: new Uint8Array(64), timeoutMs: 100 }).then(() => null, (x) => x);
  assert.ok(e instanceof TsaError, String(e));
  assert.match(e.message, /the TSA URL https:\/\/tsa\.example\.invalid\/tsr carries an empty userinfo \(an @ before the host with no user name or password\)/);
  const f = await requestToken({ url: 'https://u:p@tsa.example.invalid/tsr', signatureField: new Uint8Array(64), timeoutMs: 100 }).then(() => null, (x) => x);
  assert.match(f.message, /carries a user name or password/);
});

test('fix-050 (review-041) a pin whose issuer_keys is present but not an array stops pin-extend by that name, not as an empty list', () => {
  assert.throws(() => pinIssuerKeys({ issuer_keys: { kid: 'x' } }), /the current pin's issuer_keys is not an array \(an object\)/);
  assert.throws(() => pinIssuerKeys({}), /carries no readable issuer_keys/);
});
