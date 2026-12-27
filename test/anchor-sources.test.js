// Covers: no CONF row; semakor-a-4 (T4b, MIP-PROTO-50): `riftseal-provision anchor-sources show | set-tsa <url> <key file>`
// (src/provision/anchor-sources.js) on a synthetic deployment against the P3 mock GitHub: the policy with the tsa element (its key, the
// URL's host as its name), the next mandate version and its chained history element, the URL line in riftseal.env; the refusals (before
// sign, a URL that is not http(s), a key that is not Ed25519, P-256 or P-384, an answer that is not "yes"); a later sign keeps the anchor_sources;
// status and show name them; and the env step keeps the URL line. semakor-b-2: a P-384 key (PEM and DER SubjectPublicKeyInfo) is accepted.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { join } from 'node:path';
import { decode } from '../src/cbor.js';
import { coseKeyFromKeyObject, thumbprint } from '../src/thumbprint.js';
import { loadKeys } from '../src/fixtures/keys.js';
import { githubWorld, addPrApp } from './p3/github-world.js';
import { machine, provision } from './p5/provisioned.js';

const YES = { answers: { 'Type "yes"': 'yes' } };
const hex = (b) => Buffer.from(b).toString('hex');
const policyOf = (m) => decode(decode(new Uint8Array(readFileSync(join(m.runtimeDir, 'policy.cose'))))[2]);
const mandateOf = (m) => decode(decode(new Uint8Array(readFileSync(join(m.runtimeDir, 'mandate.cose'))))[2]);
const K = loadKeys();

async function signedDeployment(fn) {
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw);
  try {
    for (const args of [['keys', '--owner-key', m.ownerKey], ['apps'], ['writers']]) assert.equal((await provision(gw, m, args)).code, 0, args[0]);
    writeFileSync(join(m.baseDir, 'tsa.pem'), K.anchorTsa.publicKey.export({ type: 'spki', format: 'pem' }));
    const early = await provision(gw, m, ['anchor-sources', 'set-tsa', 'https://tsa.example.test/tsr', 'tsa.pem']);
    assert.equal(early.code, 1);
    assert.match(early.err, /^E_STEP_ORDER: anchor-sources set-tsa needs sign done first/);
    const sign = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], YES);
    assert.equal(sign.code, 0, sign.err);
    await fn({ gw, m });
  } finally { m.cleanup(); await gw.close(); }
}

test('semakor-a-4 anchor-sources set-tsa: the policy\'s anchor_sources gets the tsa element (the key of the file, the URL\'s host as its name) and nothing else but iat changes; the next mandate version; RIFTSEAL_RUNTIME_TSA_URL in riftseal.env; show and status name them; a later sign keeps the list', async () => {
  await signedDeployment(async ({ gw, m }) => {
    assert.deepEqual(policyOf(m).get('anchor_sources'), [], 'a first signature names no anchor source');
    const before = policyOf(m); const version = mandateOf(m).get('mandate_version');
    gw.clock.t += 60;
    const set = await provision(gw, m, ['anchor-sources', 'set-tsa', 'https://tsa.example.test/tsr', 'tsa.pem'], YES);
    assert.equal(set.code, 0, set.err);
    assert.match(set.out, /^\* .*anchor_sources/m, 'the changed line is starred');
    const after = policyOf(m);
    const [el] = after.get('anchor_sources');
    assert.deepEqual([el.get('kind'), el.get('name'), hex(thumbprint(el.get('public_key')))], ['tsa', 'tsa.example.test', hex(thumbprint(coseKeyFromKeyObject(K.anchorTsa.publicKey)))]);
    assert.deepEqual([...after.keys()].filter((k) => k !== 6 && k !== 'anchor_sources' && JSON.stringify([...(after.get(k) instanceof Map ? after.get(k) : [after.get(k)])]) !== JSON.stringify([...(before.get(k) instanceof Map ? before.get(k) : [before.get(k)])])), []);
    assert.equal(mandateOf(m).get('mandate_version'), version + 1);
    assert.match(readFileSync(join(m.runtimeDir, 'riftseal.env'), 'utf8'), /^RIFTSEAL_RUNTIME_TSA_URL=https:\/\/tsa\.example\.test\/tsr$/m);
    const show = await provision(gw, m, ['anchor-sources', 'show']);
    assert.equal(show.code, 0, show.err);
    assert.match(show.out, /^anchor_sources: tsa tsa\.example\.test \(key [0-9a-f]{64}\)$/m);
    assert.match(show.out, /^RIFTSEAL_RUNTIME_TSA_URL: https:\/\/tsa\.example\.test\/tsr$/m);
    const status = await provision(gw, m, ['status']);
    assert.match(status.out, /^anchor_sources: tsa tsa\.example\.test /m);
    // a second set-tsa replaces the tsa element (one TSA), and a later sign keeps the list
    gw.clock.t += 60;
    assert.equal((await provision(gw, m, ['anchor-sources', 'set-tsa', 'http://tsa2.example.test', 'tsa.pem'], YES)).code, 0);
    assert.deepEqual(policyOf(m).get('anchor_sources').map((s) => s.get('name')), ['tsa2.example.test']);
    assert.match(readFileSync(join(m.runtimeDir, 'riftseal.env'), 'utf8').match(/RIFTSEAL_RUNTIME_TSA_URL=.*/g).join('|'), /^RIFTSEAL_RUNTIME_TSA_URL=http:\/\/tsa2\.example\.test$/);
    gw.clock.t += 60;
    const again = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], YES);
    assert.equal(again.code, 0, again.err);
    assert.deepEqual(policyOf(m).get('anchor_sources').map((s) => s.get('name')), ['tsa2.example.test'], 'sign keeps the anchor_sources');
  });
});

test('semakor-a-4 anchor-sources set-tsa refusals: a URL that is not http(s), a key file that is not a public key or not Ed25519 / P-256 / P-384, an answer that is not "yes"; nothing is written', async () => {
  await signedDeployment(async ({ gw, m }) => {
    const policy = readFileSync(join(m.runtimeDir, 'policy.cose'));
    writeFileSync(join(m.baseDir, 'rsa.pem'), generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' }));
    writeFileSync(join(m.baseDir, 'junk.pem'), 'not a key\n');
    writeFileSync(join(m.baseDir, 'p521.pem'), generateKeyPairSync('ec', { namedCurve: 'secp521r1' }).publicKey.export({ type: 'spki', format: 'pem' }));
    for (const [args, re] of [[['ftp://tsa.example.test', 'tsa.pem'], /is not an http:\/\/ or https:\/\/ URL/], [['https://tsa.example.test', 'junk.pem'], /is not a public key/],
      [['https://tsa.example.test', 'rsa.pem'], /is rsa, not Ed25519, P-256 or P-384/], [['https://tsa.example.test', 'p521.pem'], /is ec secp521r1, not Ed25519, P-256 or P-384/]]) {
      const r = await provision(gw, m, ['anchor-sources', 'set-tsa', ...args]);
      assert.equal(r.code, 1, args.join(' '));
      assert.match(r.err, re);
    }
    const no = await provision(gw, m, ['anchor-sources', 'set-tsa', 'https://tsa.example.test', 'tsa.pem'], { answers: { 'Type "yes"': 'no' } });
    assert.equal(no.code, 1);
    assert.match(no.err, /^E_NOT_CONFIRMED: /);
    assert.deepEqual(readFileSync(join(m.runtimeDir, 'policy.cose')), policy, 'nothing was written');
    const usage = await provision(gw, m, ['anchor-sources', 'set-tsa', 'https://tsa.example.test']);
    assert.equal(usage.code, 2);
  });
});

test('semakor-b-2 anchor-sources set-tsa: a P-384 TSA key, as a PEM and as a DER SubjectPublicKeyInfo (the key of conformance/keys/ca/tsa-p384.cert.pem), becomes the policy tsa element: EC2, crv 2, its RFC 9679 thumbprint the certificate key\'s', async () => {
  await signedDeployment(async ({ gw, m }) => {
    const key = new X509Certificate(readFileSync(new URL('../conformance/keys/ca/tsa-p384.cert.pem', import.meta.url))).publicKey;
    writeFileSync(join(m.baseDir, 'p384.pem'), key.export({ type: 'spki', format: 'pem' }));
    writeFileSync(join(m.baseDir, 'p384.der'), key.export({ type: 'spki', format: 'der' }));
    for (const file of ['p384.pem', 'p384.der']) {
      gw.clock.t += 60;
      const r = await provision(gw, m, ['anchor-sources', 'set-tsa', 'https://tsa-p384.example.test/tsr', file], YES);
      assert.equal(r.code, 0, r.err);
      const tsa = policyOf(m).get('anchor_sources').find((s) => s.get('kind') === 'tsa');
      assert.deepEqual([tsa.get('public_key').get(1), tsa.get('public_key').get(-1), tsa.get('public_key').get(-2).length], [2, 2, 48], file);
      assert.equal(hex(thumbprint(tsa.get('public_key'))), hex(thumbprint(coseKeyFromKeyObject(key))), file);
    }
  });
});

test('fix-041 anchor-sources: set-tsa refuses a URL with a user name or password (the URL named without them, nothing written) and a key file over 16 KiB (TSA_KEY_FILE_MAX); show and status print a hand-written URL with userinfo without it, with the note', async () => {
  const PASSWORD = 'pw-fix041-test';
  await signedDeployment(async ({ gw, m }) => {
    const policy = readFileSync(join(m.runtimeDir, 'policy.cose'));
    for (const url of [`https://tsa-user:${PASSWORD}@tsa.example.test/tsr`, 'https://tsa-user@tsa.example.test/tsr']) {
      const r = await provision(gw, m, ['anchor-sources', 'set-tsa', url, 'tsa.pem'], YES);
      assert.equal(r.code, 1, url);
      assert.match(r.err, /anchor-sources set-tsa: https:\/\/tsa\.example\.test\/tsr is not an http:\/\/ or https:\/\/ URL the environment file can carry: it carries a user name or password \(the TSA credentials belong in RIFTSEAL_RUNTIME_TSA_AUTH\); nothing was written/);
      assert.equal(`${r.out}${r.err}`.includes(PASSWORD) || `${r.out}${r.err}`.includes('tsa-user'), false, 'neither the password nor the user is printed');
    }
    // the ceiling: a PEM padded past 16 KiB is refused by its size; the same key at its own size is read
    const pem = K.anchorTsa.publicKey.export({ type: 'spki', format: 'pem' });
    writeFileSync(join(m.baseDir, 'big.pem'), `${pem}${'\n'.repeat(16 * 1024 + 1 - pem.length)}`);
    const big = await provision(gw, m, ['anchor-sources', 'set-tsa', 'https://tsa.example.test/tsr', 'big.pem'], YES);
    assert.equal(big.code, 1);
    assert.match(big.err, /big\.pem is 16385 bytes, larger than a public key file \(at most 16384 bytes\); nothing was written/);
    assert.deepEqual(readFileSync(join(m.runtimeDir, 'policy.cose')), policy, 'nothing was written');
    gw.clock.t += 60;
    assert.equal((await provision(gw, m, ['anchor-sources', 'set-tsa', 'https://tsa.example.test/tsr', 'tsa.pem'], YES)).code, 0);
    // a URL with userinfo written into the environment file by hand
    const envPath = join(m.runtimeDir, 'riftseal.env');
    const env = readFileSync(envPath, 'utf8');
    writeFileSync(envPath, env.replace(/^RIFTSEAL_RUNTIME_TSA_URL=.*$/m, `RIFTSEAL_RUNTIME_TSA_URL=https://tsa-user:${PASSWORD}@tsa.example.test/tsr`));
    const note = 'https://tsa.example.test/tsr (the URL in riftseal.env carries a user name or password: serve refuses it; the TSA credentials belong in RIFTSEAL_RUNTIME_TSA_AUTH)';
    const show = await provision(gw, m, ['anchor-sources', 'show']);
    assert.equal(show.code, 0, show.err);
    assert.ok(show.out.split('\n').includes(`RIFTSEAL_RUNTIME_TSA_URL: ${note}`), show.out);
    const status = await provision(gw, m, ['status']);
    assert.ok(status.out.split('\n').includes(`RIFTSEAL_RUNTIME_TSA_URL: ${note}`), status.out);
    for (const r of [show, status]) assert.equal(`${r.out}${r.err}`.includes(PASSWORD), false);
  });
});
