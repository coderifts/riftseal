// A Permit-kör (MIP-PROTO-1–8, MIP-PROTO-13, MIP-PROTO-32–36, MIP-PROTO-45, MIP-UI-1, MIP-UI-3): egyetlen kérés-válasz,
// amelynek válasza a kibocsátói kulccsal aláírt Permit (COSE_Sign1) vagy a MIP-PROTO-8 strukturált elutasítása.
import { randomBytes } from 'node:crypto';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { signWith } from '../cose.js';
import { Rejection, BadRequest } from './rejection.js';
import { checkBody, PERMIT_REQUEST } from './wire.js';
import { ACCEPTED_MIP_VERSIONS, MIP_VERSION, ISSUER_NAME, TYP, LEEWAY, BREAK_GLASS_MAX_SECONDS } from './constants.js';
import { isExpired } from './mandate.js';
import { evaluate } from './policy-loader.js';
import { verifyAssertionRecord, AssertionError } from './webauthn.js';
import { checkBreakGlass } from './break-glass.js';
import { bindingBlocker } from './bindings.js';
import { targetScopeIssue } from './activation.js';
import { repoUrlHash } from '../git-hook/scope.js';
import { checkDisplay } from './display.js';
import { soloDescriptorFor } from './solo.js';

const hex = (b) => Buffer.from(b).toString('hex');
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
/** MIP-UI-3: böngészős ügynöknél ezek nem kapnak automatikus Permitet. */
export const NO_AUTO_KINDS = Object.freeze(['payment', 'state_creating_form', 'upload', 'login']);
/** A policy-elutasítás egységes alakja: a kanári-elutasítás ettől nem különböztethető meg (MIP-PROTO-13). */
const policyRejection = () => new Rejection('E_POLICY_DENIED', { fieldPath: 'package', hint: 'a policy a kiadást nem engedi', nextAction: 'none' });

/** A csomag belső mezőinek alakja (a hiányzó vagy rossz típusú mező HTTP 400, nem kivétel). */
function checkPackageShape(pkg) {
  const b32 = (v) => v instanceof Uint8Array && v.length === 32;
  const ok = b32(pkg.get('policy_digest')) && b32(pkg.get('mandate_digest')) && Number.isSafeInteger(pkg.get('expires_at'))
    && typeof pkg.get('workload_id') === 'string' && Array.isArray(pkg.get('bindings')) && pkg.get('bindings').length > 0
    && pkg.get('bindings').every((x) => x instanceof Map && typeof x.get('atomicity_domain') === 'string' && typeof x.get('effect_class') === 'string');
  if (!ok) throw new BadRequest('Permit-kérés: a package nem a 2.1 EffectPackage alakja');
  // P5a (MIP-OBJ-13, MIP-WIRE-10, MIP-CONF-405): a kérés-kötés a wire_digest-et küldéskor hordozza, a Permit tárgyában nem kötött
  if (pkg.get('bindings').some((x) => x.has('wire_digest') && x.get('wire_digest') !== null)) throw new BadRequest('Permit-kérés: a kötés wire_digest-je lezáráskor null (MIP-WIRE-10)');
  // P5b (MIP-OBJ-12, MIP-CONF-129): a reversibility zárt enum
  if (pkg.get('bindings').some((x) => !REVERSIBILITY.includes(x.get('reversibility')))) throw new BadRequest('Permit-kérés: a reversibility ∈ {exact, compensating, none} (MIP-OBJ-12)');
}

function checkScope(iss, req, ctx) {
  const pkg = req.get('package');
  const allowed = iss.mandate.payload.get('scope').get('workloads') ?? []; // a mandátum scope.workloads listája (MIP-PROTO-7, MIP-DEF-21)
  if (!ctx.workloadId || !allowed.includes(ctx.workloadId) || pkg.get('workload_id') !== ctx.workloadId) {
    throw new Rejection('E_MANDATE_SCOPE', { fieldPath: 'workload_id', hint: 'a kliens-tanúsítvány SPIFFE ID-ja a mandátum hatókörén kívül (MIP-PROTO-7)' });
  }
}

/**
 * MIP 1.2ap U-115 (MIP-PROTO-46, a MIP-PROTO-7 kiegészítése): a `target_scope` a mandátum hatóköréhez mérve. Git-célnál a `ref` =
 * `refs/heads/<scope.branch>`, a repó hosztolt úton a `repository_full_name` = `scope.repo`, önüzemeltetett úton a `repo_url_hash` a
 * `scope.repo` kanonikus alakjáé (MIP-OBJ-40); MCP/HTTP-célnál a `host` ∈ `scope.hosts` (kisbetűs, pontos egyezés). Más cél (DB, CI)
 * ezen a szabályon kívül esik. Eltérésnél E_MANDATE_SCOPE (`field_path: target_scope`), Permit és lease nélkül.
 */
function checkTargetScope(iss, req) {
  const ts = req.get('target_scope');
  const scope = iss.mandate.payload.get('scope');
  const deny = (hint) => { throw new Rejection('E_MANDATE_SCOPE', { fieldPath: 'target_scope', hint: `${hint} (MIP-PROTO-46)` }); };
  if (!(ts instanceof Map)) return;
  const git = ts.has('repository_id') || ts.has('repo_url_hash');
  if (git) {
    if (ts.get('ref') !== `refs/heads/${scope.get('branch')}`) deny('a ref a mandátum scope.branch-én kívül');
    if (ts.has('repository_id') && ts.get('repository_full_name') !== scope.get('repo')) deny('a repó a mandátum scope.repo-ján kívül');
    if (ts.has('repo_url_hash')) {
      let want = null;
      try { want = repoUrlHash(scope.get('repo')); } catch { want = null; }
      if (!want || Buffer.compare(Buffer.from(want), Buffer.from(ts.get('repo_url_hash'))) !== 0) deny('a repo_url_hash nem a mandátum scope.repo kanonikus alakjáé');
    }
    return;
  }
  if (ts.has('host')) {
    const host = String(ts.get('host'));
    if (!(scope.get('hosts') ?? []).map((h) => String(h).toLowerCase()).includes(host.toLowerCase())) deny('a host a mandátum scope.hosts-án kívül');
  }
}

function checkPackage(iss, req) {
  const pkg = req.get('package');
  const d = digest('package-hash', encode(pkg));
  if (!same(pkg.get('policy_digest'), iss.policy.digest) || !same(pkg.get('mandate_digest'), iss.mandate.digest)) {
    throw new Rejection('E_DIGEST_MISMATCH', { fieldPath: 'package', hint: 'a csomag mandátum- vagy policy-digestje nem az aktuális; újralezárandó (MIP-PROTO-45)', nextAction: 'reseal' });
  }
  const idx = req.get('binding_index');
  if (!Array.isArray(pkg.get('bindings')) || idx >= pkg.get('bindings').length) {
    throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'binding_index', hint: 'a csomagban nem létező kötés-index (MIP-PROTO-13)' });
  }
  if (!iss.executorByKid(req.get('cnf').get(3))) {
    throw new Rejection('E_AUDIENCE_MISMATCH', { fieldPath: 'cnf', hint: 'a cnf nem regisztrált végrehajtói kulcs' });
  }
  if (req.get('aud') !== iss.config.aud) throw new Rejection('E_AUDIENCE_MISMATCH', { fieldPath: 'aud', hint: 'ismeretlen aud' });
  return d;
}

function checkBudget(iss, req) {
  const task = req.get('task_id');
  const n = (iss.attempts.get(task) ?? 0) + 1;
  iss.attempts.set(task, n);
  if (n > iss.policy.payload.get('retry_limit')) {
    throw new Rejection('E_BUDGET', { fieldPath: 'task_id', hint: 'a feladat újrapróbáinak felső száma kimerült (MIP-PROTO-32)', nextAction: 'human' });
  }
}

function checkPolicyDecision(iss, req, d, ctx) {
  if (iss.canary.has(d)) {
    iss.alert('canary_permit_request', { package_digest: hex(d) });
    throw policyRejection();
  }
  const binding = req.get('package').get('bindings')[req.get('binding_index')];
  // MIP-OBJ-11: UNKNOWN kötésre Permit nem adható, a Cedar-szabálytól függetlenül (a döntés előtt)
  if (binding.get('effect_class') === 'UNKNOWN') {
    throw new Rejection('E_POLICY_DENIED', { fieldPath: `package.bindings[${req.get('binding_index')}].effect_class`, hint: 'UNKNOWN kötésre Permit nem adható (MIP-OBJ-11)', nextAction: 'human' });
  }
  const decision = evaluate(iss.policy.cedarText, {
    principal: { type: 'Workload', id: ctx.workloadId }, action: { type: 'Action', id: binding.get('effect_class') },
    resource: { type: 'Target', id: binding.get('atomicity_domain') }, context: {},
  });
  if (decision !== 'allow') throw policyRejection();
}

export const REVERSIBILITY = Object.freeze(['exact', 'compensating', 'none']);

/**
 * P5b (MIP-UI-2): az interaktív minta darab- és időkerete feladatonként. A policy `interactive_patterns` elemének `count_limit`
 * (Permit-darab mintánként és feladatonként) és `task_seconds` (a feladat első interaktív Permitjétől) mezője (U-37); a túllépésnél
 * Permit nincs (E_BUDGET).
 */
function checkInteractiveBudget(iss, req) {
  const it = req.get('interactive');
  if (!it) return;
  const p = iss.policy.payload.get('interactive_patterns').find((x) => x instanceof Map && x.get('name') === it.get('pattern'));
  if (!p) return;
  iss.interactiveUsage ??= new Map();
  const key = `${req.get('task_id')}\u0000${it.get('pattern')}`;
  const task = iss.interactiveUsage.get(req.get('task_id')) ?? { first: iss.now() };
  const n = iss.interactiveUsage.get(key) ?? 0;
  if (p.has('count_limit') && n >= p.get('count_limit')) throw new Rejection('E_BUDGET', { fieldPath: 'interactive', hint: 'a minta darabkerete kimerült (MIP-UI-2)', nextAction: 'human' });
  if (p.has('task_seconds') && iss.now() > task.first + p.get('task_seconds')) throw new Rejection('E_BUDGET', { fieldPath: 'interactive', hint: 'a feladat időkerete lejárt (MIP-UI-2)', nextAction: 'human' });
  iss.interactiveUsage.set(req.get('task_id'), task);
  iss.interactiveUsage.set(key, n + 1);
}

/** MIP-UI-1 / MIP-UI-3: automatikus Permit csak a mandátumban név szerint rögzített, idempotens, exact, F2-es mintának. */
export function autoAllowed(iss, interactive) {
  if (!interactive) return false;
  const name = interactive.get('pattern');
  if (NO_AUTO_KINDS.includes(interactive.get('kind'))) return false;
  if (!iss.mandate.payload.get('scope').get('auto_permit_allowlist').includes(name)) return false;
  const p = iss.policy.payload.get('interactive_patterns').find((x) => x instanceof Map && x.get('name') === name);
  return Boolean(p && p.get('idempotent') === true && p.get('reversibility') === 'exact' && p.get('translator') === 'F2');
}

function verifyApprovals(iss, req, d) {
  const m = iss.mandate.payload.get('m_of_n').get('m');
  const ok = new Set();
  for (const rec of req.get('approvals')) {
    let cred;
    try {
      cred = verifyAssertionRecord(rec, { mandate: iss.mandate.payload, role: 'approver', nonces: iss.nonces, purpose: 'approval', rpIdHash: iss.rpIdHash, forbidBackupEligible: iss.config.profile === 'solo', origin: iss.config.approvalOrigin ?? null });
    } catch (e) {
      if (e instanceof AssertionError) throw new Rejection('E_HUMAN_PENDING', { fieldPath: 'approvals', hint: `érvénytelen jóváhagyás (${e.code})`, retryable: true, nextAction: 'human' });
      throw e;
    }
    const [decision, pd, dd] = rec.get('content');
    if (!same(pd, d) || !same(dd, req.get('display_digest'))) throw new Rejection('E_DIGEST_MISMATCH', { fieldPath: 'approvals', hint: 'a jóváhagyás más csomagra vagy megjelenítésre szól' });
    if (decision === 'veto') return { veto: true, approvals: [] };
    if (decision === 'approve') ok.add(hex(cred.get('credential_id')));
  }
  return { veto: false, satisfied: ok.size >= m, approvals: req.get('approvals') };
}

/** A döntés (APPROVAL_DECIDED) és a vétóablak (MIP-PROTO-5), a lease (MIP-PROTO-33) és a határidő (MIP-PROTO-4). */
function decide(iss, req, d, st) {
  const now = iss.now();
  if (st.state === 'EXPIRED' || now > st.deadline - LEEWAY) {
    st.state = 'EXPIRED';
    iss.leases.release(st.domain, hex(d), { terminal: true });
    throw new Rejection('E_EXPIRED', { fieldPath: 'package', hint: 'a WAITING a csomag határidejét a 30 s leeway-ig vitte; a csomag EXPIRED (MIP-PROTO-4)' });
  }
  if (st.state === 'VETOED') throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'approvals', hint: 'vétó: Permit nem jön létre (MIP-PROTO-5)' });
  if (st.decisionAt === null) {
    // P5b (MIP-UI-1, MIP-XLT-2): automatikus Permit csak F2-vel, nem renderelt elem nélkül renderelhető mintára
    const auto = autoAllowed(iss, req.get('interactive')) && (st.render?.autoEligible ?? true);
    const r = auto ? { veto: false, satisfied: true, approvals: [] } : verifyApprovals(iss, req, d);
    if (r.veto) { st.state = 'VETOED'; throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'approvals', hint: 'vétó: Permit nem jön létre (MIP-PROTO-5)' }); }
    if (!r.satisfied) throw new Rejection('E_HUMAN_PENDING', { fieldPath: 'approvals', hint: auto ? '' : 'emberi jóváhagyás kell (MIP-UI-1)', retryable: true, nextAction: 'human' });
    Object.assign(st, { decisionAt: now, state: 'WAITING', approvals: r.approvals, auto });
    iss.leases.enqueue(st.domain, hex(d), { decisionAt: now, vetoUntil: now + iss.config.vetoWindow });
  }
  // új Permit ugyanarra a csomagra (MIP-PROTO-13): a lease újra a sorba áll, ha az előző élesítéskor elengedte
  if (iss.leases.position(st.domain, hex(d)) < 0) iss.leases.enqueue(st.domain, hex(d), { decisionAt: st.decisionAt, vetoUntil: st.decisionAt + iss.config.vetoWindow });
  if (now < st.decisionAt + iss.config.vetoWindow) {
    throw new Rejection('E_HUMAN_PENDING', { fieldPath: 'package', hint: 'a vétóablak alatt (MIP-PROTO-5)', retryable: true, nextAction: 'retry_after', extra: { retry_after: st.decisionAt + iss.config.vetoWindow - now } });
  }
  if (!iss.leases.isHead(st.domain, hex(d))) {
    throw new Rejection('E_HUMAN_PENDING', { fieldPath: 'package', hint: 'a lease-sorban előrébb álló csomag (FIFO, MIP-PROTO-33)', retryable: true, nextAction: 'retry_after' });
  }
}

function packageState(iss, req, d) {
  const key = hex(d);
  if (!iss.packages.has(key)) {
    const pkg = req.get('package');
    const c = iss.config;
    if (!(c.vetoWindow + c.leaseQueueMax + c.margin < pkg.get('expires_at') - iss.now())) {
      throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'package.expires_at', hint: 'a csomag határideje sérti a veto_window + lease_queue_max + margin < package_deadline − decision_at invariánst (MIP-PROTO-1)', nextAction: 'reseal' });
    }
    iss.packages.set(key, { state: 'SEALED', decisionAt: null, deadline: pkg.get('expires_at'), domain: pkg.get('bindings')[0].get('atomicity_domain'), bindings: pkg.get('bindings').length });
  }
  return iss.packages.get(key);
}

function buildPermit(iss, req, d, st) {
  const now = iss.now();
  // MIP-PROTO-35: a break-glass Permitje legfeljebb a jóváhagyott időtartamig (és 15 percig) érvényes, profiltól függetlenül
  const ttl = st.breakGlassDuration ? Math.min(iss.config.permitTtl, st.breakGlassDuration, BREAK_GLASS_MAX_SECONDS) : iss.config.permitTtl;
  const jti = iss.config.newJti ? iss.config.newJti() : new Uint8Array(randomBytes(16)); // a determinisztikus vektor-generátor injektálhat
  const payload = new Map([
    [1, ISSUER_NAME], [3, req.get('aud')], [7, jti], [6, now], [5, now], [4, now + ttl], [8, req.get('cnf')],
    ['package_digest', d], ['policy_digest', iss.policy.digest], ['mandate_digest', iss.mandate.digest],
    ['policy_epoch', iss.policyEpoch], ['mandate_epoch', iss.mandateEpoch], ['secret_ref', req.get('secret_ref')],
    ['broker_transform', req.get('broker_transform')], ['attestation_profile', iss.config.attestationProfile],
    ['approvals', st.approvals], ['approvals_satisfied', !st.auto && st.approvals.length > 0], ['binding_index', req.get('binding_index')],
    ['target_scope', req.get('target_scope')], ['inventory_state', iss.config.inventory(req.get('target_scope'))],
    ['enforcement', iss.config.enforcement], ['mip_version', MIP_VERSION],
  ]);
  const bytes = signWith({ alg: iss.signer.alg, kid: iss.signer.kid, typ: TYP.permit, payload: encode(payload) }, iss.signer.signRaw);
  iss.recordPermit({ jti, payload, bytes, packageDigest: d, bindingIndex: req.get('binding_index'), auto: st.auto, solo: iss.config.profile === 'solo' ? soloDescriptorFor(st) : null });
  return bytes;
}

/** A Permit-kérés kezelése. @param ctx { workloadId } a kliens-tanúsítvány SPIFFE URI SAN-jából. */
export function requestPermit(iss, body, ctx) {
  const req = checkBody(body, PERMIT_REQUEST, 'Permit-kérés');
  if (!ACCEPTED_MIP_VERSIONS.includes(req.get('mip_version'))) {
    throw new Rejection('E_UNSUPPORTED_VERSION', { fieldPath: 'mip_version', hint: 'csak az aktuális vagy újabb MIP-verzió (MIP-PROTO-34)', nextAction: 'reseal' });
  }
  checkPackageShape(req.get('package'));
  if (!(req.get('cnf').get(3) instanceof Uint8Array)) throw new BadRequest('Permit-kérés: a cnf {3: kid}');
  const tsIssue = targetScopeIssue(req.get('target_scope')); // P9 (MIP-OBJ-40): rendezetlen tables séma-hiba
  if (tsIssue) throw new BadRequest(`Permit-kérés: ${tsIssue}`);
  checkScope(iss, req, ctx);
  checkTargetScope(iss, req);
  if (isExpired(iss.mandate.payload, iss.now())) throw new Rejection('E_EXPIRED', { fieldPath: 'mandate', hint: 'lejárt mandátumra Permit nem adható ki (MIP-DEF-21)' });
  const d = checkPackage(iss, req);
  const display = checkDisplay(iss, req, d); // P5b (MIP-XLT-10)
  const target = iss.config.targetBlocker(req.get('target_scope'));
  if (target) throw new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'target_scope', hint: target, nextAction: 'human' });
  checkBudget(iss, req);
  checkInteractiveBudget(iss, req);
  checkPolicyDecision(iss, req, d, ctx);
  const blocker = bindingBlocker(iss, d, req.get('binding_index'));
  if (blocker) throw new Rejection('E_BINDING_HELD', { fieldPath: 'binding_index', hint: blocker });
  const st = packageState(iss, req, d);
  if (display) st.render = display;
  if (req.get('break_glass')) {
    checkBreakGlass(iss, req, d, st);
    // a két tulajdonosi assertion (MIP-PROTO-35); a `breakGlassAssertions` a szóló leíró forrása (MIP-SOLO-8, 1.2aq-c)
    const assertions = req.get('break_glass').get('assertions');
    Object.assign(st, { decisionAt: iss.now(), state: 'WAITING', approvals: assertions, breakGlassAssertions: assertions, auto: false, breakGlassDuration: req.get('break_glass').get('duration') });
  } else {
    decide(iss, req, d, st);
  }
  const bytes = buildPermit(iss, req, d, st);
  st.state = 'ISSUED';
  return bytes;
}
