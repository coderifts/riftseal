// Checks of the golden files (conformance/vectors/*.v1.json): every valid case decodes and its signature is valid with the
// test key; every invalid case fails with the expected reason on its own layer (cose, cbor, or the P1-3 verifier: the object
// is put in its place in the valid-request.v1 bundle). Two generator runs are byte-identical.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { decode, encode, CborError } from '../src/cbor.js';
import { verify, CoseError } from '../src/cose.js';
import { generateVectors } from '../src/fixtures/generate.js';
import { KEY_FILES } from '../src/fixtures/keys.js';
import { rfc6979k, signP256 } from '../src/fixtures/ecdsa-p256.js';
import { loadBundleDir } from '../src/verifier/bundle.js';
import { verifyBundle } from '../src/verifier/index.js';
import { verifyAnchor, AnchorError } from '../src/verifier/anchor.js';

const ROOT = new URL('../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const bytes = (h) => new Uint8Array(Buffer.from(h, 'hex'));
// schema-2 (1.2as U-197): the same file list as python/tests/test_vectors.py (every *.v1.json but the digest-prefix and verifier-output
// vectors, which have their own tests); the seal-request and hook-config files are opened here too, with the Python rule: an unsigned
// file runs its valid re-encoding (its invalid cases are the sealer's), a `hook`-layer case is the hook's (test/mip12ap-sealer-hook.test.js)
const VECTORS = readdirSync(new URL('conformance/vectors/', ROOT)).filter((f) => f.endsWith('.v1.json') && !['digest-prefix.v1.json', 'verifier-output.v1.json'].includes(f)).sort();
/** The vector cases this file runs (the Python test runs the same count, python/tests/test_vectors.py VECTOR_CASES). */
const VECTOR_CASES = 247; // schema-4 (1.2at U-200): + the key change vector (its valid case and 20 invalid ones)
let planned = 0;
const pub = (file) => {
  const { jwk } = JSON.parse(readFileSync(new URL(file, ROOT), 'utf8'));
  const { d, ...publicJwk } = jwk;
  return createPublicKey({ key: publicJwk, format: 'jwk' });
};
const keyFile = (name) => `conformance/keys/${KEY_FILES[name]}`;
const VALID_BUNDLE = new URL('conformance/bundles/valid-request.v1/', ROOT).pathname;
const SLOT = {
  policy: 'policy', mandate: 'mandate', 'key-register': 'keyRegister', 'revocation-snapshot': 'revocationSnapshot',
  permit: 'permit', receipt: 'receipt', countersignature: 'countersignature',
};

/**
 * The valid-request.v1 bundle with the given bytes in place of the `slug` object; schema-4 (1.2at U-200): a case may name its own
 * bundle (`expect.bundle`), the key change vector's rotation-planned-1 with the bytes as its key-change.0.cose.
 */
function bundleWith(slug, b, expect = {}) {
  const bundle = loadBundleDir(expect.bundle ? new URL(`conformance/bundles/${expect.bundle}/`, ROOT).pathname : VALID_BUNDLE);
  if (slug === 'key-status-snapshot') bundle.keyStatusSnapshots = [b, ...bundle.keyStatusSnapshots.slice(1)];
  else if (slug === 'key-change') bundle.keyChanges = [b, ...bundle.keyChanges.slice(1)];
  else bundle[SLOT[slug]] = b;
  return bundle;
}

function codeOf(fn) {
  try { fn(); } catch (e) {
    if (e instanceof CoseError || e instanceof CborError) return e.code;
    throw e;
  }
  return null;
}

test('the vector set: 24 golden files for the objects of section 2 (schema-2: with seal-request, hook-config and the six 4.1 objects; schema-3: the server statement, the mandate history chain element and the anchor; schema-4: the key change), the Python file list', () => {
  assert.equal(VECTORS.length, 24);
});

for (const file of VECTORS) {
  const doc = JSON.parse(read(`conformance/vectors/${file}`));
  if (doc.form === 'anchor') {
    // schema-3 (1.2as U-198): the MIP-OBJ-28 anchor against the receipt signature field and the policy anchor_sources entry
    const sources = [new Map([['kind', doc.anchor_source.kind], ['name', doc.anchor_source.name], ['public_key', decode(bytes(doc.anchor_source.cose_key_hex))]])];
    const sig = bytes(doc.valid.receipt_signature_hex);
    planned += 1;
    test(`${doc.vector}: the valid anchor verifies against the receipt signature field, with the log root, tree size and time of the vector`, () => {
      const a = verifyAnchor(bytes(doc.valid.hex), sig, sources);
      assert.deepEqual([Buffer.from(a.root).toString('hex'), a.treeSize, a.time, a.source], [doc.valid.root_hex, doc.valid.tree_size, doc.valid.time, 'log-test']);
    });
    for (const c of doc.invalid) {
      planned += 1;
      test(`${c.name} (${c.conf}): ${c.mutation}`, () => {
        assert.throws(() => verifyAnchor(bytes(c.hex), sig, sources), (e) => e instanceof AnchorError && e.code === c.expect.code);
      });
    }
    continue;
  }
  if (doc.signed === false) {
    planned += 1;
    test(`${doc.vector}: the valid case decodes and re-encodes byte-identically`, () => {
      const b = bytes(doc.valid.hex);
      assert.deepEqual(encode(decode(b)), b);
    });
    continue;
  }
  const signerKey = pub(doc.signer.key_file);

  planned += 1;
  test(`${doc.vector}: the signature of the valid case is valid with the test key, the payload decodes`, () => {
    const { payload, typ, alg } = verify(bytes(doc.valid.hex), signerKey, { expectedTyp: doc.typ });
    assert.equal(typ, doc.typ);
    assert.equal(alg, doc.signer.alg);
    assert.equal(Buffer.from(payload).toString('hex'), doc.valid.payload_hex);
    assert.ok(decode(payload) instanceof Map);
  });

  for (const c of doc.chain || []) {
    planned += 1;
    test(`${c.name}: the chain element is valid`, () => {
      assert.ok(decode(verify(bytes(c.hex), signerKey, { expectedTyp: doc.typ }).payload) instanceof Map);
    });
  }

  for (const c of doc.invalid) {
    const title = `${c.name} (${c.conf}): ${c.mutation}`;
    if (c.expect.layer === 'hook') continue; // MIP 1.2ap U-105: the hook-config mode-switch rules (test/mip12ap-sealer-hook.test.js)
    planned += 1;
    if (c.expect.layer === 'verifier') {
      test(title, () => {
        const r = verifyBundle(bundleWith(doc.vector, bytes(c.hex), c.expect));
        assert.ok(r.detail.reasons.some((x) => x.object === c.expect.object && x.code === c.expect.code), JSON.stringify(r.detail.reasons));
        assert.equal(r.exitCode, c.expect.exit);
      });
      continue;
    }
    test(title, () => {
      const key = c.expect.verifyKey ? pub(keyFile(c.expect.verifyKey)) : signerKey;
      if (c.expect.layer === 'cose') {
        assert.equal(codeOf(() => verify(bytes(c.hex), key, { expectedTyp: c.expect.expectedTyp })), c.expect.code);
      } else {
        assert.equal(c.expect.layer, 'cbor');
        const { payload } = verify(bytes(c.hex), key, { expectedTyp: doc.typ });
        assert.equal(codeOf(() => decode(payload)), c.expect.code);
      }
    });
  }
}

test('the vector cases run here: the same count as the Python vector test (schema-2)', () => {
  assert.equal(planned, VECTOR_CASES);
});

test('assertion-record: UV bit, base64url challenge = SHA-256(nonce ‖ content CBOR), P-256 signature', () => {
  const doc = JSON.parse(read('conformance/vectors/assertion-record.v1.json'));
  const rec = decode(bytes(doc.valid.hex));
  const a = rec.get('assertion');
  const challenge = createHash('sha256').update(Buffer.concat([rec.get('nonce'), encode(rec.get('content'))])).digest();
  assert.equal(challenge.toString('hex'), doc.valid.digests.challenge);
  const cd = JSON.parse(Buffer.from(a.get('clientDataJSON')).toString('utf8'));
  assert.equal(cd.type, 'webauthn.get');
  assert.equal(cd.challenge, challenge.toString('base64url'));
  assert.ok(a.get('authenticatorData')[32] & 0x04, 'UV bit');
  assert.ok(rec.get('nonce').length >= 16);
  const signed = Buffer.concat([a.get('authenticatorData'), createHash('sha256').update(a.get('clientDataJSON')).digest()]);
  assert.ok(cryptoVerify('sha256', signed, pub(doc.valid.credential_key_file), a.get('signature')));
});

test('effect-package: package_digest in the vector', () => {
  const doc = JSON.parse(read('conformance/vectors/effect-package.v1.json'));
  assert.match(doc.valid.digests.package_digest, /^[0-9a-f]{64}$/);
});

test('RFC 6979 A.2.5 (P-256, SHA-256): k and signature for the "sample" and "test" messages', () => {
  const d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721n;
  const cases = [
    ['sample', 'a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60',
      'efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8'],
    ['test', 'd16b6ae827f17175e040871a1c7ec3500192c4c92677336ec2537acaee0008e0',
      'f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083'],
  ];
  for (const [m, k, sig] of cases) {
    const msg = new TextEncoder().encode(m);
    const h1 = createHash('sha256').update(msg).digest();
    assert.equal(rfc6979k(d, h1).toString(16).padStart(64, '0'), k, m);
    assert.equal(Buffer.from(signP256(d, msg)).toString('hex'), sig, m);
  }
});

test('two generator runs are byte-identical and match the committed golden files', () => {
  const a = generateVectors();
  const b = generateVectors();
  assert.deepEqual(Object.keys(a), Object.keys(b));
  for (const p of Object.keys(a)) {
    assert.equal(a[p], b[p], p);
    assert.equal(read(p), a[p], p);
  }
});
