// P2a, kibocsátó: a Permit-kör (MIP-PROTO-1–8, 13, 32–36, 45, MIP-UI-1, MIP-UI-3, MIP-DEF-21), a tesztnevek a 12.2
// CONF-azonosítói. Hálózat nélkül, a kibocsátó objektumán (a hálózati alak: test/issuer-network.test.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, request, approvals, consume, anchor, signAs, keys, T0, M, SPIFFE, OTHER_SPIFFE, DISPLAY } from './p2a/world.js';
import { checkTiming, PolicyLoadError } from '../src/issuer/policy-loader.js';
import { Issuer } from '../src/issuer/issuer.js';
import { MandateError } from '../src/issuer/mandate.js';
import { LeaseQueue } from '../src/issuer/lease-queue.js';
import { mandatePayload, assertionRecord, policyPayload } from '../src/fixtures/build.js';
import { Rejection } from '../src/issuer/rejection.js';
import { encode } from '../src/cbor.js';

const rejected = (r, code, field) => {
  assert.ok(r.rejection, 'elutasítás várt, Permit jött');
  assert.equal(r.rejection.code, code);
  if (field) assert.equal(r.rejection.fieldPath, field);
};
const jtisOf = (w) => w.iss.permits.size;

test('MIP-CONF-150: a két TTL-invariáns valamelyikét sértő konfigurációt a policy-betöltő és a kiadás elutasítja', () => {
  const ok = { vetoWindow: 60, leaseQueueMax: 60, margin: 30, packageDeadline: 3600, permitTtl: 300 };
  assert.equal(checkTiming(ok), true);
  assert.throws(() => checkTiming({ ...ok, packageDeadline: 150 }), (e) => e instanceof PolicyLoadError && /PROTO-1/.test(e.message));
  assert.throws(() => checkTiming({ ...ok, permitTtl: 90 }), (e) => e instanceof PolicyLoadError && /PROTO-2/.test(e.message));
  const K = keys();
  assert.throws(() => new Issuer({ signer: { alg: -19, kid: K.issuer.kid, signRaw: K.issuer.signRaw, publicKey: K.issuer.publicKey, coseKey: K.issuer.coseKey }, ownerKey: K.owner.publicKey, executorKeys: [K.executor.coseKey], now: () => T0, config: { permitTtl: 60, leaseQueueMax: 60 } }), PolicyLoadError);
  // MIP 1.2an: a három paraméter a tulajdonos által aláírt policy mezője, és a policy-betöltő az ütközőt elutasítja
  const bad = makeWorld();
  for (const [f, v] of [['lease_queue_max', 400], ['margin', 400], ['veto_window', 4000]]) {
    const p = policyPayload(K); p.set(f, v);
    assert.throws(() => bad.iss.loadPolicy(signAs(K.owner, 'policy', p)), (e) => e instanceof PolicyLoadError && e.code === 'E_TIMING', f);
  }
  // a pre-seal oldali párja: a csomag határideje az invariánst a döntéskor sérti
  const w = makeWorld({ config: { vetoWindow: 60 } });
  rejected(issue(w, seal(w, { expiresAt: w.now() + 140 })), 'E_PRECONDITION_FAILED', 'package.expires_at');
});

test('MIP-CONF-151: a WAITING a csomag határidejét a 30 s leeway-ig viszi: Permit nincs, EXPIRED; crash és retry a WAITING alatt sem ad Permitet', () => {
  const w = makeWorld({ config: { vetoWindow: 10, leaseQueueMax: 100, margin: 10 } });
  const first = seal(w, { expiresAt: w.now() + 3600 });
  rejected(issue(w, first), 'E_HUMAN_PENDING'); // a vétóablak alatt; a lease a sor elején
  const late = seal(w, { expiresAt: w.now() + 200, n: 2 });
  rejected(issue(w, late), 'E_HUMAN_PENDING'); // a FIFO-sorban a második
  w.clock.t += 50;
  rejected(issue(w, late), 'E_HUMAN_PENDING'); // „crash és retry”: az újrapróba sem előzhet
  w.clock.t += 125; // a határidő − 30 s fölött
  const before = jtisOf(w);
  rejected(issue(w, late), 'E_EXPIRED');
  rejected(issue(w, late), 'E_EXPIRED');
  assert.equal(w.iss.packages.get(Buffer.from(late.digest).toString('hex')).state, 'EXPIRED');
  assert.equal(jtisOf(w), before);
});

test('MIP-CONF-154: hitelesített Permit-újrakérések a körszám-plafon fölött: E_BUDGET és emberi döntés', () => {
  const w = makeWorld();
  const s = seal(w);
  const limit = w.iss.policy.payload.get('retry_limit');
  for (let i = 0; i < limit; i++) {
    const r = issue(w, s, { taskId: 'task-1', approvals: [] });
    rejected(r, 'E_HUMAN_PENDING');
  }
  const r = issue(w, s, { taskId: 'task-1' });
  rejected(r, 'E_BUDGET');
  assert.equal(r.rejection.nextAction, 'human');
});

test('MIP-CONF-156: kanári-csomagra Permit-kérés (hibás policy mellett is): nincs Permit, az elutasítás a policy-elutasítással azonos, riasztás', () => {
  const w = makeWorld();
  const canary = seal(w);
  w.iss.updateCanary([canary.digest]);
  const r1 = issue(w, canary);
  rejected(r1, 'E_POLICY_DENIED', 'package');
  assert.equal(w.iss.alerts.filter((a) => a.kind === 'canary_permit_request').length, 1);
  const wDeny = makeWorld({ policy: (p) => new Map([...p, ['cedar_policy', 'forbid(principal, action, resource);']]) });
  const r2 = issue(wDeny, seal(wDeny));
  assert.deepEqual(r1.rejection.toMap(), r2.rejection.toMap());
  // hibás (mindent engedő) policy mellett is
  const wAll = makeWorld({ policy: (p) => new Map([...p, ['cedar_policy', 'permit(principal, action, resource);']]) });
  const c2 = seal(wAll); wAll.iss.updateCanary([c2.digest]);
  rejected(issue(wAll, c2), 'E_POLICY_DENIED', 'package');
});

test('MIP-CONF-169: Permit-kérés régebbi MIP-verzióval: elutasítva', () => {
  const w = makeWorld();
  rejected(issue(w, seal(w), { mipVersion: 'riftseal-mip/0.9' }), 'E_UNSUPPORTED_VERSION', 'mip_version');
  assert.ok(!issue(w, seal(w)).rejection);
});

test('MIP-CONF-171: M > N mandátum: elutasítva', () => {
  const K = keys();
  const w = makeWorld();
  const bad = mandatePayload(K, w.iss.policy.digest, { version: 2, validFrom: T0 - 86400, exp: T0 + 86400 });
  bad.set('m_of_n', M([['m', 3], ['n', 2]]));
  assert.throws(() => w.iss.installMandate(signAs(K.owner, 'mandate', bad)), (e) => e instanceof MandateError && e.code === 'E_M_OF_N');
});

test('MIP-CONF-248: mandátum-tágítás tulajdonosi aláírás nélkül: elutasítva', () => {
  const K = keys();
  const w = makeWorld();
  const wide = mandatePayload(K, w.iss.policy.digest, { version: 2, validFrom: T0 - 86400, exp: T0 + 86400 });
  wide.get('scope').set('hosts', ['api.github.com', 'evil.example']);
  assert.throws(() => w.iss.installMandate(signAs(K.issuer, 'mandate', wide)), (e) => e.code === 'E_MANDATE_SIGNATURE');
  assert.throws(() => w.iss.installMandate(signAs(K.rogueOwner, 'mandate', wide)), (e) => e.code === 'E_MANDATE_SIGNATURE');
  const sameVersion = mandatePayload(K, w.iss.policy.digest, { version: 1, validFrom: T0 - 86400, exp: T0 + 86400 });
  sameVersion.get('scope').set('hosts', ['api.github.com', 'evil.example']);
  assert.throws(() => w.iss.installMandate(signAs(K.owner, 'mandate', sameVersion)), (e) => e.code === 'E_MANDATE_VERSION');
  const epoch = w.iss.mandateEpoch;
  w.iss.installMandate(signAs(K.owner, 'mandate', wide)); // új tulajdonosi aláírással és verzióval érvényes
  assert.equal(w.iss.mandateEpoch, epoch + 1);
});

test('MIP-CONF-261: fizetés, állapotot létrehozó űrlap, feltöltés, bejelentkezés automatikus Permittel: elutasítva', () => {
  for (const kind of ['payment', 'state_creating_form', 'upload', 'login']) {
    const w = makeWorld({
      policy: (p) => new Map([...p, ['interactive_patterns', [M([['name', 'pay'], ['idempotent', true], ['reversibility', 'exact'], ['translator', 'F2']])]]]),
      mandate: (m) => { m.get('scope').set('auto_permit_allowlist', ['pay']); return m; },
    });
    rejected(issue(w, seal(w), { approvals: [], interactive: M([['pattern', 'pay'], ['kind', kind]]) }), 'E_HUMAN_PENDING');
    assert.ok(!issue(w, seal(w), { approvals: [], interactive: M([['pattern', 'pay'], ['kind', 'navigation']]) }).rejection, kind);
  }
});

function uiWorld(pattern) {
  return makeWorld({
    policy: (p) => new Map([...p, ['interactive_patterns', [M([['name', 'pat'], ...Object.entries(pattern)])]]]),
    mandate: (m) => { m.get('scope').set('auto_permit_allowlist', ['pat']); return m; },
  });
}

test('MIP-CONF-380: reversibility compensating vagy none mellett név szerinti, idempotens interaktív minta: automatikus Permit nincs', () => {
  for (const rev of ['compensating', 'none']) {
    const w = uiWorld({ idempotent: true, reversibility: rev, translator: 'F2' });
    rejected(issue(w, seal(w), { approvals: [], interactive: M([['pattern', 'pat'], ['kind', 'navigation']]) }), 'E_HUMAN_PENDING');
  }
  const ok = uiWorld({ idempotent: true, reversibility: 'exact', translator: 'F2' });
  const r = issue(ok, seal(ok), { approvals: [], interactive: M([['pattern', 'pat'], ['kind', 'navigation']]) });
  assert.ok(!r.rejection);
  assert.deepEqual(r.payload.get('approvals'), []);
});

test('MIP-CONF-403: F1-re eső, név szerinti, idempotens, exact interaktív minta: automatikus Permit nincs, emberi jóváhagyás kell', () => {
  const w = uiWorld({ idempotent: true, reversibility: 'exact', translator: 'F1' });
  const auto = issue(w, seal(w), { approvals: [], interactive: M([['pattern', 'pat'], ['kind', 'navigation']]) });
  rejected(auto, 'E_HUMAN_PENDING');
  assert.equal(auto.rejection.nextAction, 'human');
  assert.ok(!issue(w, seal(w), { interactive: M([['pattern', 'pat'], ['kind', 'navigation']]) }).rejection); // jóváhagyással kiadható
});

test('MIP-CONF-404: reversibility exact, de nem idempotens interaktív minta: automatikus Permit nincs', () => {
  const w = uiWorld({ idempotent: false, reversibility: 'exact', translator: 'F2' });
  rejected(issue(w, seal(w), { approvals: [], interactive: M([['pattern', 'pat'], ['kind', 'navigation']]) }), 'E_HUMAN_PENDING');
});

test('MIP-CONF-320: egy Permit-kiadáson belül további üzenetváltás elutasítva; a retryable E_HUMAN_PENDING utáni új kérés nem kétkörös, és átmegy', () => {
  const w = makeWorld();
  const s = seal(w);
  const req = request(w, s);
  req.set('continuation_of', 'prev-request');
  assert.throws(() => w.iss.requestPermit(req, { workloadId: SPIFFE }), (e) => e.status === 400);
  const pending = issue(w, s, { approvals: [] });
  rejected(pending, 'E_HUMAN_PENDING');
  assert.equal(pending.rejection.retryable, true);
  const r = issue(w, s);
  assert.ok(r.payload, 'az új, önálló kérés Permitet ad');
});

test('MIP-CONF-335: két lease FIFO-sértéssel: hiba', () => {
  let t = 0;
  const q = new LeaseQueue({ now: () => t });
  q.enqueue('d', 'a', { decisionAt: 0, vetoUntil: 0 });
  q.enqueue('d', 'b', { decisionAt: 0, vetoUntil: 0 });
  assert.throws(() => q.serve('d', 'b'), (e) => e.code === 'E_FIFO');
  assert.equal(q.serve('d', 'a').id, 'a');
  // a kibocsátó a sorban hátrébb álló csomagra Permitet nem ad
  const w = makeWorld();
  const a = seal(w); const b = seal(w, { n: 2 });
  issue(w, a); // a sor elején marad, amíg nem aktivál
  const rb = issue(w, b);
  rejected(rb, 'E_HUMAN_PENDING');
  assert.match(rb.rejection.hint, /FIFO/);
  t = 1;
});

test('MIP-CONF-336: lease elengedése a vétóablak alatt: hiba', () => {
  let t = 0;
  const q = new LeaseQueue({ now: () => t });
  q.enqueue('d', 'a', { decisionAt: 0, vetoUntil: 60 });
  assert.throws(() => q.release('d', 'a'), (e) => e.code === 'E_RELEASE_IN_VETO');
  t = 61;
  q.release('d', 'a');
  assert.equal(q.position('d', 'a'), -1);
});

test('MIP-CONF-656: második Permit-kérés ugyanarra a kötésre élő Permit mellett: a kiadás elutasítva', () => {
  const w = makeWorld();
  const s = seal(w);
  assert.ok(issue(w, s).payload);
  rejected(issue(w, s), 'E_BINDING_HELD', 'binding_index');
});

test('MIP-CONF-670: lejárt Permit, ATTEMPTED / RECONCILING rekord és aktivált, nem horgonyzott jti nélkül: új Permit ugyanarra a kötésre kiadva', () => {
  const w = makeWorld();
  const s = seal(w);
  const p1 = issue(w, s);
  w.clock.t = p1.payload.get(4) + w.iss.policy.payload.get('anchor_grace') + 1;
  const p2 = issue(w, s);
  assert.ok(p2.payload);
  assert.notDeepEqual(p2.payload.get(7), p1.payload.get(7));
});

test('MIP-CONF-672: Permit-kérés 1-es binding_index-szel egykötéses csomagra: a kiadás elutasítva', () => {
  const w = makeWorld();
  rejected(issue(w, seal(w), { bindingIndex: 1 }), 'E_PRECONDITION_FAILED', 'binding_index');
  const two = makeWorld();
  assert.ok(issue(two, seal(two, { n: 2 }), { bindingIndex: 1 }).payload); // kétkötéses csomagon létező index
});

test('MIP-CONF-772: a csomag mandátum- és policy-digestje egyezik az aktuálissal: a Permit kiadva (a 771 párja)', () => {
  const w = makeWorld();
  const r = issue(w, seal(w));
  assert.ok(r.payload);
  assert.deepEqual(r.payload.get('mandate_digest'), w.iss.mandate.digest);
  assert.deepEqual(r.payload.get('policy_digest'), w.iss.policy.digest);
  const stale = seal(w);
  stale.pkg.set('mandate_digest', new Uint8Array(32));
  const r2 = (() => { try { return { bytes: w.iss.requestPermit(request(w, stale), { workloadId: SPIFFE }) }; } catch (e) { return { rejection: e }; } })();
  rejected(r2, 'E_DIGEST_MISMATCH');
  assert.equal(r2.rejection.nextAction, 'reseal');
});

test('MIP-CONF-780: lejárt érvényességű mandátum: a Permit nem adható ki, és a fogyasztási pont sem fogadja el', async () => {
  const w = makeWorld();
  const s = seal(w);
  const p = issue(w, s);
  w.clock.t = w.iss.mandate.payload.get(4) + 1;
  rejected(issue(w, seal(w, { expiresAt: w.now() + 3600 })), 'E_EXPIRED', 'mandate');
  const before = w.store.records.length;
  const r = await consume(w, p);
  assert.equal(r.result.activated, false);
  assert.equal(r.result.retry, 'none');
  assert.equal(w.store.records.length, before);
  assert.equal(w.cp.audit.at(-1).reason, 'activation_denied');
});

test('MIP-CONF-766: a credential-lista módosítása után (új mandate_version, a kibocsátó lépteti a mandate_epoch-ot) a régi Permit a visszavonási ellenőrzésen bukik', async () => {
  const K = keys();
  const w = makeWorld();
  const p = issue(w, seal(w));
  const m2 = mandatePayload(K, w.iss.policy.digest, { version: 2, validFrom: T0 - 86400, exp: T0 + 86400 });
  m2.set('credentials', m2.get('credentials').filter((c) => c.get('role') !== 'owner'));
  const epoch = w.iss.mandateEpoch;
  w.iss.installMandate(signAs(K.owner, 'mandate', m2));
  assert.equal(w.iss.mandateEpoch, epoch + 1);
  w.cp.mandateDigest = p.payload.get('mandate_digest'); // a fogyasztási pont még a régi mandátummal: csak a kibocsátó bukhat
  const r = await consume(w, p);
  assert.equal(r.result.activated, false);
  assert.equal(r.result.retry, 'none');
  assert.ok(w.iss.audit.some((a) => /epoch/.test(a.detail)));
});

test('MIP-CONF-153 (kibocsátói szint): érvényes tanúsítvány, de a mandátum hatókörén kívüli SPIFFE ID: E_MANDATE_SCOPE, jti nincs', () => {
  const w = makeWorld();
  const before = w.iss.permits.size;
  rejected(issue(w, seal(w), { workloadId: OTHER_SPIFFE }), 'E_MANDATE_SCOPE');
  rejected(issue(w, seal(w), { workloadId: null }), 'E_MANDATE_SCOPE');
  assert.equal(w.iss.permits.size, before);
  assert.equal(w.iss.leases.queues.size, 0);
});

test('MIP-CONF-803: Permit-kérés régebbi vagy ismeretlen mip_version-nel: E_UNSUPPORTED_VERSION, jti nincs', () => {
  const w = makeWorld();
  const before = jtisOf(w);
  for (const v of ['riftseal-mip/0.9', 'riftseal-mip/0.1', 'other-profile/2.0']) {
    const r = issue(w, seal(w), { mipVersion: v });
    rejected(r, 'E_UNSUPPORTED_VERSION', 'mip_version');
    assert.equal(r.rejection.toMap().get('mip_version'), 'riftseal-mip/1.0');
  }
  assert.equal(jtisOf(w), before);
});

test('MIP-CONF-804: Permit-kérés foglalt kötésre (élő Permit, RECONCILING, bizonyíték nélküli REJECTED): E_BINDING_HELD', async () => {
  const live = makeWorld(); const s1 = seal(live);
  assert.ok(issue(live, s1).payload);
  rejected(issue(live, s1), 'E_BINDING_HELD', 'binding_index');
  const rec = makeWorld(); const s2 = seal(rec, { n: 2 });
  rec.iss.bindings.set(`${Buffer.from(s2.digest).toString('hex')}:0`, { permits: [], committed: null, reconciling: true, reconcileReason: 'teszt', hold: null, released: false });
  rejected(issue(rec, s2, { bindingIndex: 1 }), 'E_BINDING_HELD', 'binding_index');
  const held = makeWorld(); const s3 = seal(held);
  const p3 = issue(held, s3);
  await consume(held, p3, { effect: async () => ({ rejected: true, reason: 'cas_conflict' }) });
  anchor(held, held.store);
  const r = issue(held, s3);
  rejected(r, 'E_BINDING_HELD', 'binding_index');
  assert.equal(r.rejection.toMap().get('code'), 'E_BINDING_HELD');
  // a nem létező kötés-index marad E_PRECONDITION_FAILED (MIP-PROTO-8)
  rejected(issue(makeWorld(), seal(makeWorld()), { bindingIndex: 3 }), 'E_PRECONDITION_FAILED', 'binding_index');
});

test('MIP-CONF-805: a policy által nem engedett és a kanári-csomagra szóló Permit-kérés: mindkettő E_POLICY_DENIED, bájtra azonos elutasítás-map', () => {
  const deny = makeWorld({ policy: (p) => new Map([...p, ['cedar_policy', 'forbid(principal, action, resource);']]) });
  const a = issue(deny, seal(deny));
  const can = makeWorld();
  const c = seal(can); can.iss.updateCanary([c.digest]);
  const b = issue(can, c);
  rejected(a, 'E_POLICY_DENIED', 'package');
  rejected(b, 'E_POLICY_DENIED', 'package');
  assert.deepEqual(encode(a.rejection.toMap()), encode(b.rejection.toMap()));
});

export { DISPLAY, approvals, assertionRecord, Rejection };
