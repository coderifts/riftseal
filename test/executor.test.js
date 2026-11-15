// P2a, végrehajtó-stub: EffectPackage → Permit (mTLS, CBOR) → aktiválás → fogyasztás a szoftveres tárban → megfigyelő módú
// receipt → ellenjegyzés; a meglévő verifier a receiptet exit 0-val, proves ≤ decision (observe) plafonnal bírálja.
// MIP 1.2aq U-164: szóló profilban a stub csak a Permit-válaszból (nem a kibocsátó objektumából) veszi a `solo` leírót, és a
// receiptbe másolja; csapat-profilban a mező hiányzik.
// Mellette: a verifier futásidejű függőség-gráfja (node_modules nem szerepelhet), a teszt-CA determinizmusa és a
// cedar-wasm pontos pinje.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeWorld, seal, request, consumptionPoint, DISPLAY, SPIFFE, M } from './p2a/world.js';
import { startServer, client } from './p2a/net.js';
import { requestPermitOverTls, consumeWithEvidence, writeReceipt, assembleBundle } from '../src/executor/stub.js';
import { verifyBundle } from '../src/verifier/index.js';
import { signObject } from '../src/fixtures/bundle-build.js';
import { decode } from '../src/cbor.js';
import { verify as coseVerify } from '../src/cose.js';
import { generateCerts } from '../src/fixtures/make-certs.js';
import { PROVES } from '../src/verifier/constants.js';
import { observeBundle } from './p2a/bundle.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

async function stubFlow({ profile } = {}) {
  const w = makeWorld(profile ? { config: { profile } } : {});
  const net = await startServer(w.iss);
  try {
    const c = client(net.port);
    const cp = consumptionPoint(w, w.store, () => w.lease);
    cp.activate = (m) => c.call('POST', '/v1/activate', m);
    const sealed = seal(w);
    const permit = await requestPermitOverTls(c, request(w, sealed), w.K.issuer.publicKey);
    assert.equal(permit.ok, true);
    const kssBytes = (await c.call('GET', '/v1/snapshots/key-status')).body.get('object');
    const kssId = decode(coseVerify(kssBytes, w.K.issuer.publicKey).payload).get('snapshot_id');
    const { result } = await consumeWithEvidence(cp, permit, { executorKey: w.K.executor.privateKey, now: w.now, effect: async () => ({ outcome: 'REQUEST_DISPATCHED' }) });
    assert.equal(result.state, 'COMMITTED');
    // a végrehajtó a `solo` leírót csak a HTTP-válaszból veszi (külön folyamatú végrehajtó: a kibocsátó objektumához nem fér)
    const rc = writeReceipt({ permit, outcome: result.outcome, now: w.now, displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: kssId, store: w.store, lease: w.lease, timeErrorBound: 120, maxTimeErrorBound: w.iss.policy.payload.get('max_time_error_bound'), executorKey: w.K.executor.privateKey, decision: 'approve', solo: permit.solo });
    const cs = (await c.call('POST', '/v1/countersign', M([['mip_version', 'riftseal-mip/1.0'], ['receipt', rc.bytes]]))).body.get('countersignature');
    const reg = (await c.call('GET', '/v1/snapshots/register')).body.get('object');
    const rev = (await c.call('GET', '/v1/snapshots/revocation')).body.get('object');
    const m = w.iss.mandate.payload;
    const hist = signObject(w.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', w.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
    const bundle = assembleBundle({ receipt: rc.bytes, permit: permit.bytes, mandateBytes: w.mandateBytes, policyBytes: w.policyBytes, register: reg, revocation: rev, keyStatus: [kssBytes], countersignature: cs, owner: w.K.owner, issuer: w.K.issuer, mandateHistory: [hist], asOf: { value: w.now(), source: 'nts' } });
    return { w, rc, permit, v: verifyBundle(bundle) };
  } finally {
    await net.close();
  }
}

test('MIP-CONF-109: Szóló profil a második hardverkulccsal, időzárral; a receipt a szóló profilt és a helyettesítőt megnevezi (a leíró a Permit-válaszból, az aláírt Permiten kívül)', async () => {
  const { w, rc, permit, v } = await stubFlow({ profile: 'solo' });
  // a leíró a válasz borítékában áll, a Permit payloadjában nem (a Permit sémája változatlan)
  assert.equal(permit.payload.has('solo'), false);
  assert.deepEqual([permit.solo.get('profile'), permit.solo.get('substitutes')], ['solo', ['second_hardware_key', 'sampling']]);
  assert.equal(Buffer.from(permit.solo.get('credential_id')).toString('hex'), w.K.approver2.webauthn.credential_id_hex);
  assert.deepEqual(rc.payload.get('solo'), permit.solo);
  assert.equal(v.exitCode, 0, JSON.stringify(v.detail?.reasons));
  assert.deepEqual(v.output.solo, { profile: 'solo', substitutes: ['second_hardware_key', 'sampling'], credential_id: Buffer.from(permit.solo.get('credential_id')).toString('base64url') });
  // kontroll: csapat-profilban a válaszban és a receiptben sincs `solo`, az 5.1 kimenetben sem
  const team = await stubFlow();
  assert.equal(team.permit.solo, null);
  assert.equal(team.rc.payload.has('solo'), false);
  assert.equal('solo' in team.v.output, false);
  assert.equal(team.v.exitCode, 0);
});

test('P2a végrehajtó-stub: a végpontok ellen a stub a kliens; a verifier a szoftveres tárból írt receiptet exit 0-val, proves ≤ decision (observe) plafonnal bírálja', async () => {
  const { v, rc } = await stubFlow();
  assert.equal(v.exitCode, 0);
  assert.equal(v.output.receipt_verdict, 'SIGNATURE_VALID');
  assert.equal(v.output.proves_ceiling, 'decision_observe');
  assert.ok(PROVES.indexOf(v.output.proves) <= PROVES.indexOf('decision'));
  assert.equal(rc.payload.get('assurance_level'), 'observe');
  assert.equal(rc.payload.get('enforcement'), 'observe');
  assert.ok(rc.payload.get('claims').includes('OBSERVE_ONLY'));
  assert.ok(!rc.payload.get('claims').includes('ENFORCE_ACTIVE'));
});

test('MIP-CONF-802: nem-attesztáló (szoftveres) tárból írt receipt: a kibocsátó nem-attesztálóként regisztrálja, a Permit enforcement: observe, a receipt OBSERVE_ONLY, az ENFORCE_ACTIVE állítás MALFORMED', async () => {
  const w = makeWorld();
  assert.equal(w.iss.stores.get('exec-store-1').attesting, false);
  assert.equal(w.iss.stores.get('exec-store-1').backend, 'soft');
  const { rc, bundleWith } = await observeBundle();
  assert.equal(rc.payload.get('enforcement'), 'observe');
  assert.ok(rc.payload.get('claims').includes('OBSERVE_ONLY'));
  assert.ok(!rc.payload.get('claims').includes('ENFORCE_ACTIVE'));
  const forged = new Map(rc.payload);
  forged.set('claims', forged.get('claims').map((c) => (c === 'OBSERVE_ONLY' ? 'ENFORCE_ACTIVE' : c)));
  const v = verifyBundle(bundleWith(forged));
  assert.equal(v.exitCode, 2);
  assert.equal(v.output.receipt_verdict, 'MALFORMED');
  const enforced = new Map(rc.payload); enforced.set('enforcement', 'broker');
  assert.notEqual(verifyBundle(bundleWith(enforced)).exitCode, 0); // a Permit enforcement-je observe: több nem állítható
});

/** A statikus import-gráf a bin/riftseal-verify.js-ből: csak node:-beépített és relatív (a repóban álló) modul. */
function importGraph(entry) {
  const seen = new Set(); const external = [];
  const visit = (file) => {
    if (seen.has(file)) return;
    seen.add(file);
    const src = readFileSync(file, 'utf8');
    const specs = [...src.matchAll(/(?:import|export)\s[^'"]*?from\s+['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)|require\(\s*['"]([^'"]+)['"]\s*\)/g)].map((m) => m[1] ?? m[2] ?? m[3]);
    for (const s of specs) {
      if (s.startsWith('node:')) continue;
      if (s.startsWith('.')) visit(resolve(dirname(file), s));
      else external.push(`${file}: ${s}`);
    }
  };
  visit(entry);
  return { files: [...seen], external };
}

test('P2a mérés: a verifier futásidejű függőség-gráfja 0 (a bin/riftseal-verify.js require-fájában node_modules nem szerepel)', () => {
  const g = importGraph(resolve(ROOT, 'bin/riftseal-verify.js'));
  assert.deepEqual(g.external, []);
  assert.ok(g.files.every((f) => !f.includes('node_modules') && f.startsWith(ROOT)));
  assert.ok(g.files.every((f) => !f.includes('/src/issuer/')), 'a verifier nem tölti be a kibocsátót (cedar-wasm)');
  assert.ok(g.files.length > 10);
});

test('P2a: a kibocsátó egyetlen futásidejű függősége a @cedar-policy/cedar-wasm 4.14.0, pontos pinnel és package-lock integrity-vel', () => {
  const pkg = JSON.parse(readFileSync(resolve(ROOT, 'package.json'), 'utf8'));
  assert.deepEqual(pkg.dependencies, { '@cedar-policy/cedar-wasm': '4.14.0' });
  const lock = JSON.parse(readFileSync(resolve(ROOT, 'package-lock.json'), 'utf8'));
  const e = lock.packages['node_modules/@cedar-policy/cedar-wasm'];
  assert.equal(e.version, '4.14.0');
  assert.match(e.integrity, /^sha512-/);
  assert.equal(e.license, 'Apache-2.0');
  // a src/issuer/ teljes fája (a P3 src/issuer/github/ alkönyvtárával): idegen csomag csak a cedar-wasm
  const files = readdirSync(resolve(ROOT, 'src/issuer'), { recursive: true }).filter((f) => f.endsWith('.js'));
  assert.ok(files.includes('github/integration.js'));
  const issuerSpecs = files.flatMap((f) => [...readFileSync(resolve(ROOT, 'src/issuer', f), 'utf8').matchAll(/(?:from|require\()\s*['"]([^'".][^'"]*)['"]/g)].map((m) => m[1]));
  assert.deepEqual([...new Set(issuerSpecs.filter((s) => !s.startsWith('node:')))], ['@cedar-policy/cedar-wasm/nodejs']);
});

test('P2a: a teszt-CA determinisztikus (a generátor kimenete bájtra a committált PEM-ek), a fájlok fejléce „test material, not a secret”', () => {
  const files = generateCerts();
  assert.equal(Object.keys(files).length, 13); // + a P2b teszt-TSA: tsa.cert.pem, tsa.key.pem, tsa.pin.json
  for (const [n, content] of Object.entries(files)) {
    assert.equal(readFileSync(resolve(ROOT, 'conformance/keys/ca', n), 'utf8'), content, n);
    const first = n.endsWith('.json') ? JSON.parse(content).warning : content.split('\n')[0];
    assert.match(first, /test material, not a secret/);
  }
});
