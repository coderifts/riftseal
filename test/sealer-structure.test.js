// Covers: MIP-CONF-101, MIP-CONF-126, MIP-CONF-127, MIP-CONF-183, MIP-CONF-191, MIP-CONF-318, MIP-CONF-319.
// P6 2.2 / 2.4: the structural part of the pre-seal checker inside sealPackage (MIP-OBJ-7 fields and types, MIP-OBJ-8 salts,
// MIP-OBJ-9 single atomicity domain, MIP-OBJ-10/11/12/13/14 enums, MIP-SEAL-17 structured error, MIP-SEAL-23 extensions),
// the CSPRNG salt generator (MIP-OBJ-37), and the golden effect-package vector accepted unchanged.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { sealPackage, httpBinding, freshSalt } from '../src/executor/package.js';
import { checkPackage, PACKAGE_FIELDS } from '../src/sealer/structure.js';
import { PreSealError } from '../src/sealer/errors.js';
import { decode, encode } from '../src/cbor.js';
import { digest } from '../src/digest.js';

const D32 = (n) => new Uint8Array(32).fill(n);
const fixed = (i) => new Uint8Array(16).fill(i + 1);
const binding = (o = {}) => httpBinding({ host: 'api.github.com', method: 'PATCH', path: `/repos/o/r/git/refs/heads/${o.ref ?? 'b0'}`, body: '{"sha":"0"}', domain: o.domain ?? 'github:o/r' });
const base = (o = {}) => ({
  bindings: [binding()], policyDigest: D32(1), mandateDigest: D32(2), workloadId: 'spiffe://riftseal.test/workload/wl-test-1', executorId: 'exec-test-1',
  expiresAt: 1800000000, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }], salt: fixed, ...o,
});
const with_ = (m, k, v) => new Map([...m, [k, v]]);
const without = (m, k) => new Map([...m].filter(([x]) => x !== k));

/** A dobott PreSealError [code, rule, fieldPath]-ja. */
function rejection(fn) {
  try { fn(); } catch (e) {
    assert.ok(e instanceof PreSealError, `PreSealError expected, got ${e}`);
    return [e.code, e.rule, e.fieldPath];
  }
  return null;
}

test('MIP-CONF-101: érvényes EffectPackage egy atomitási tartománnyal és só-egyedi mező-elkötelezésekkel; SEALED, és a digest a package-hash a rögzített sókkal', () => {
  const o = base({ bindings: [binding({ ref: 'b0' }), binding({ ref: 'b1' })], commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }, { path: ['workload_id'], value: 'wl' }, { path: ['executor_id'], value: 'ex' }] });
  const s = sealPackage(o);
  assert.deepEqual([...s.pkg.keys()], PACKAGE_FIELDS);
  assert.equal(s.pkg.get('bindings').length, 2);
  assert.equal(s.pkg.get('commitments').length, 3);
  const expected = o.commitments.map((c, i) => Buffer.from(digest('salted-commitment', encode([fixed(i), c.path, c.value]))).toString('hex'));
  assert.deepEqual(s.pkg.get('commitments').map((c) => Buffer.from(c).toString('hex')), expected);
  assert.equal(Buffer.from(s.digest).toString('hex'), Buffer.from(digest('package-hash', encode(s.pkg))).toString('hex'));
  assert.equal(Buffer.from(sealPackage(o).digest).toString('hex'), Buffer.from(s.digest).toString('hex'), 'determinisztikus');
});

test('P6 2.4: az arany effect-package.v1 vektor a szerkezeti checkeren változatlanul átmegy, és a lezárt csomag ugyanazt a kulcskészletet adja', () => {
  const v = JSON.parse(readFileSync(new URL('../conformance/vectors/effect-package.v1.json', import.meta.url), 'utf8'));
  const golden = decode(new Uint8Array(Buffer.from(v.valid.hex, 'hex')));
  checkPackage(golden);
  assert.deepEqual([...golden.keys()].sort(), [...PACKAGE_FIELDS].sort());
  assert.deepEqual([...golden.get('bindings')[0].keys()].sort(), [...sealPackage(base()).pkg.get('bindings')[0].keys()].sort());
});

test('MIP-CONF-126: só-ismétlés két vetület-mezőn; nem SEALED (E_SALT_REPEAT, MIP-OBJ-8)', () => {
  const two = [{ path: ['workload_id'], value: 'a' }, { path: ['executor_id'], value: 'b' }];
  assert.deepEqual(rejection(() => sealPackage(base({ commitments: two, salt: () => new Uint8Array(16).fill(9) }))), ['E_SALT_REPEAT', 'MIP-OBJ-8', '$.commitments']);
  assert.equal(rejection(() => sealPackage(base({ commitments: two }))), null, 'különböző sókkal SEALED');
});

test('MIP-CONF-318: 64 bites só egy vetület-mezőn; nem SEALED (MIP-OBJ-8: legalább 16 bájt)', () => {
  assert.deepEqual(rejection(() => sealPackage(base({ salt: () => new Uint8Array(8).fill(5) }))), ['E_PRECONDITION_FAILED', 'MIP-OBJ-8', '$.commitments[0]']);
  assert.deepEqual(rejection(() => sealPackage(base({ salt: () => new Uint8Array(15).fill(5) }))), ['E_PRECONDITION_FAILED', 'MIP-OBJ-8', '$.commitments[0]']);
  assert.equal(rejection(() => sealPackage(base({ salt: () => new Uint8Array(32).fill(5) }))), null, '32 bájt elfogadva');
});

test('MIP-CONF-319: generátor-szintű teszt: N = 4096 só a platform CSPRNG-jéből, ismétlés 0, egyszerű eloszlás-ellenőrzés (bájtérték-χ², bitarány)', () => {
  const N = 4096;
  const salts = Array.from({ length: N }, () => freshSalt());
  assert.ok(salts.every((s) => s instanceof Uint8Array && s.length === 16));
  assert.equal(new Set(salts.map((s) => Buffer.from(s).toString('hex'))).size, N, 'ismétlés 0');
  const counts = new Array(256).fill(0);
  let ones = 0;
  for (const s of salts) for (const b of s) { counts[b] += 1; for (let k = 0; k < 8; k++) ones += (b >> k) & 1; }
  const expected = (N * 16) / 256;
  const chi2 = counts.reduce((a, c) => a + ((c - expected) ** 2) / expected, 0);
  // 255 szabadsági fok: a várható érték 255, a szórás ≈ 22.6; a 400-as korlát ≈ 6.4 szórás (csak a durva hibát fogja)
  assert.ok(chi2 < 400, `chi2 = ${chi2.toFixed(1)}`);
  const ratio = ones / (N * 16 * 8);
  assert.ok(Math.abs(ratio - 0.5) < 0.01, `bitarány ${ratio}`);
  // a durva hiba mérése: egy állandó generátor ugyanezen a próbán bukik
  assert.ok(new Set(Array.from({ length: 8 }, () => Buffer.from(new Uint8Array(16).fill(7)).toString('hex'))).size < 8);
});

test('MIP-CONF-127: két atomitási tartományt érintő csomag; nem SEALED (MIP-OBJ-9)', () => {
  assert.deepEqual(rejection(() => sealPackage(base({ bindings: [binding(), binding({ ref: 'b1', domain: 'github:o/r2' })] }))), ['E_PRECONDITION_FAILED', 'MIP-OBJ-9', '$.bindings']);
});

test('MIP-CONF-183: belső ellentmondás, hiányzó mező, tiltott enum-érték és a 2.1 mezőtáblán kívüli érték; strukturált hiba (kód, szabály, mezőút), nem SEALED', () => {
  const s = sealPackage(base());
  const pkg = s.pkg;
  const b0 = pkg.get('bindings')[0];
  const cases = [
    // belső ellentmondás: a kiinduló verziók és generációk ref-készlete eltér
    [with_(pkg, 'base_generations', new Map([['refs/heads/dev', 7]])), 'MIP-SEAL-17', '$.base_generations'],
    // hiányzó mező
    [without(pkg, 'tool_schema_digest'), 'MIP-OBJ-7', '$.tool_schema_digest'],
    [with_(pkg, 'bindings', [without(b0, 'precondition')]), 'MIP-OBJ-7', '$.bindings[0].precondition'],
    // tiltott enum-érték
    [with_(pkg, 'bindings', [with_(b0, 'form', 'patch')]), 'MIP-OBJ-10', '$.bindings[0].form'],
    [with_(pkg, 'bindings', [with_(b0, 'effect_class', 'WRITE')]), 'MIP-OBJ-11', '$.bindings[0].effect_class'],
    [with_(pkg, 'bindings', [with_(b0, 'precondition', 'cas')]), 'MIP-OBJ-14', '$.bindings[0].precondition'],
    [with_(pkg, 'test_result', new Map([['status', 'skipped'], ['digest', D32(3)]])), 'MIP-OBJ-7', '$.test_result.status'],
    // a 2.1 mezőtáblán kívüli mező és típus
    [with_(pkg, 'priority', 1), 'MIP-OBJ-7', '$.priority'],
    [with_(pkg, 'policy_digest', new Uint8Array(31)), 'MIP-OBJ-7', '$.policy_digest'],
    [with_(pkg, 'expires_at', -1), 'MIP-OBJ-7', '$.expires_at'],
    [with_(pkg, 'blast_radius', without(pkg.get('blast_radius'), 'hosts')), 'MIP-OBJ-7', '$.blast_radius.hosts'],
    [with_(pkg, 'bindings', [with_(b0, 'action_digest', null)]), 'MIP-OBJ-13', '$.bindings[0].action_digest'],
    [with_(pkg, 'bindings', [with_(b0, 'wire_digest', D32(4))]), 'MIP-OBJ-13', '$.bindings[0].wire_digest'],
  ];
  for (const [p, rule, path] of cases) assert.deepEqual(rejection(() => checkPackage(p)), ['E_PRECONDITION_FAILED', rule, path], `${rule} ${path}`);
  // a sealPackage ugyanezt a checkert hívja: a lezárás a tiltott enum-értékű kötésre nem ad csomagot
  assert.deepEqual(rejection(() => sealPackage(base({ bindings: [with_(b0, 'form', 'patch')] }))), ['E_PRECONDITION_FAILED', 'MIP-OBJ-10', '$.bindings[0].form']);
});

test('MIP-CONF-191: ismeretlen `extensions` kulcs (a csomagon és a kötésen); elutasítva (MIP-SEAL-23)', () => {
  const pkg = sealPackage(base()).pkg;
  const ext = new Map([['x-vendor', 1]]);
  assert.deepEqual(rejection(() => checkPackage(with_(pkg, 'extensions', ext))), ['E_PRECONDITION_FAILED', 'MIP-SEAL-23', '$.extensions']);
  assert.deepEqual(rejection(() => sealPackage(base({ bindings: [with_(binding(), 'extensions', ext)] }))), ['E_PRECONDITION_FAILED', 'MIP-SEAL-23', '$.bindings[0].extensions']);
  assert.deepEqual(rejection(() => checkPackage(with_(pkg, 'extensions', new Map()))), ['E_PRECONDITION_FAILED', 'MIP-SEAL-23', '$.extensions'], 'üres extensions is: a 2.1 tábla nem ismeri');
});

test('P6 2.2: a csomag szöveg-mezőiben bidi- vagy zero-width karakter (MIP-SEAL-12) a lezáráskor elutasítva', () => {
  assert.deepEqual(rejection(() => sealPackage(base({ workloadId: 'spiffe://riftseal.test/workload/wl‮1-tset' }))), ['E_PRECONDITION_FAILED', 'MIP-SEAL-12', '$.workload_id']);
  assert.deepEqual(rejection(() => sealPackage(base({ bindings: [binding({ domain: 'github:o/r​' })] }))), ['E_PRECONDITION_FAILED', 'MIP-SEAL-12', '$.bindings[0].atomicity_domain']);
});
