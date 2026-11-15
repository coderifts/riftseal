// Offline verifier (MIP 1.2ao 5. szakasz). Bemenet: egy bundle (bájtok), kimenet: az 5.1 mezői JCS-ben (köztük a
// `proves`, a `proves_ceiling` és a `signers.countersigner`) és az exit kód; a `detail` a plafonokat és az indokokat adja.
// Lépések a MIP sorrendjében: pin; boríték és payload; aláírók és kulcsállapot; mandátum; policy; visszavonás;
// receipt-mag; ellenjegyzés; proves-plafon; horgony; kimenet.
import { canonicalize } from '../jcs.js';
import { V, EXIT, AS_OF_SOURCES, VERIFIER_VERSION, ANCHOR_TYP, MIP_VERSIONS } from './constants.js';
import { pinnedKeys, keyEntry, sameBytes, findByKid } from './keys.js';
import { createState, reason, openSigned, recordInputTyp } from './inputs.js';
import { newestOfChain, isAncestorOrSelf, keyState, verdictRow, accepting } from './status.js';
import { checkMandateStatic, checkMandateAt } from './mandate.js';
import { checkApprovals } from './approvals.js';
import { permitBindingIssues, revocationIssues, policyIssues, permitTtl, writerEpochIssues } from './permit.js';
import { receiptIssues, versionIssue, rowCeiling, overclaimIssue } from './receipt.js';
import { consumeLeafIssues } from './consume-leaf.js';
import { countersignStatus } from './countersign.js';
import { effectiveProves } from './proves.js';
import { verifyAnchor, AnchorError } from './anchor.js';
import { verifyTsaToken } from '../anchor-tsa.js';
import { logCompleteness } from './log.js';
import { failureReportField } from './failure-report.js';

const RFC3161_CTT = 270; // RFC 9921 §3.1: a 3161-ctt védetlen fejléc

const hex = (b) => Buffer.from(b).toString('hex');
const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));

function normalizeAsOf(a) {
  if (!a || !Number.isSafeInteger(a.value) || a.value < 0 || !AS_OF_SOURCES.includes(a.source)) return null;
  return { value: a.value, source: a.source };
}

function loadPin(st, pin) {
  try {
    return {
      owners: pinnedKeys(pin?.owner_keys, 'owner_keys'),
      issuers: pinnedKeys(pin?.issuer_keys, 'issuer_keys'),
      mandateHistory: (pin?.mandate_history ?? []).map(fromHex),
      keyStatusSnapshots: (pin?.key_status_snapshots ?? []).map(fromHex),
      logCheckpoints: pin?.log_checkpoints ?? [],
    };
  } catch (e) {
    reason(st, 'pin', 'E_PIN', e.message);
    return null;
  }
}

function registerKeys(st, reg) {
  if (!reg?.ok) return [];
  const out = [];
  for (const k of reg.payload.get('keys')) {
    const e = keyEntry(k.get('public_key'));
    if (e && sameBytes(e.kid, k.get('kid'))) out.push({ ...e, register: k });
    else reason(st, 'key-register', 'E_REGISTER_KID', 'a bejegyzés kid-je nem a kulcs RFC 9679 thumbprintje');
  }
  return out;
}

function chainElements(st, list, slug, keys, own, toElement) {
  const out = [];
  for (const bytes of list) {
    const o = openSigned(st, slug, bytes, keys);
    if (o.ok) out.push({ ...toElement(o.payload), own, kid: o.kid });
  }
  return out;
}

/** A kulcsállapot-értékelés módja és az állapot-lekérdező (MIP-VER-19). */
function keyStatusMode(st, { snapshots, mode, T, ttl, named, regKeys }) {
  if (mode === 'none') return { evaluation: 'not_evaluated', stateOf: () => 'not_evaluated' };
  const { newest, byId } = newestOfChain(snapshots);
  const merge = (kid) => {
    const s = keyState(newest.payload, kid);
    if (!s) return null;
    const r = findByKid(regKeys, kid)?.register;
    return { status: s.status, retired_at: s.retired_at ?? r?.get('retired_at') ?? null, compromised_at: s.compromised_at ?? r?.get('compromised_at') ?? null };
  };
  if (mode === 'nts') {
    if (!newest || T - newest.iat > ttl) {
      reason(st, 'key-status-snapshot', 'E_SNAPSHOT_STALE', 'nts as_of mellett nincs a Permit TTL-jénél frissebb pillanatkép (MIP-VER-19, MIP-PROTO-21)');
      return { evaluation: 'evaluated', stateOf: () => null };
    }
    return { evaluation: 'evaluated', stateOf: merge, used: newest.id };
  }
  if (!newest || !isAncestorOrSelf(byId, newest, named)) {
    reason(st, 'key-status-snapshot', 'E_SNAPSHOT_BEHIND', 'a használt pillanatkép a láncban korábbi az ellenjegyzésben nevezettnél (MIP-VER-19)');
    return { evaluation: 'not_evaluated', stateOf: () => 'not_evaluated' };
  }
  return { evaluation: 'evaluated', stateOf: merge, used: newest.id };
}

const unjudgeable = (verdict, receiptPayload) => ({ verdict, receiptPayload });

/** Az aláírt bemenetek megnyitása; a receipt-hibák a „nem bírálható” ágat adják. */
function openAll(st, b, pin) {
  const o = {};
  o.policy = b.policy ? openSigned(st, 'policy', b.policy, pin.owners, { unknownCode: 'E_POLICY_SIGNER' }) : null;
  o.register = b.keyRegister ? openSigned(st, 'key-register', b.keyRegister, pin.issuers) : null;
  o.regKeys = registerKeys(st, o.register);
  o.snapshots = [
    ...chainElements(st, pin.keyStatusSnapshots, 'key-status-snapshot', pin.issuers, true, kssElement),
    ...chainElements(st, b.keyStatusSnapshots ?? [], 'key-status-snapshot', pin.issuers, false, kssElement),
  ];
  o.history = [
    ...chainElements(st, pin.mandateHistory, 'mandate-history', pin.owners, true, historyElement),
    ...chainElements(st, b.mandateHistory ?? [], 'mandate-history', pin.owners, false, historyElement),
  ];
  o.revocation = b.revocationSnapshot ? openSigned(st, 'revocation-snapshot', b.revocationSnapshot, pin.issuers) : null;
  o.receipt = openSigned(st, 'receipt', b.receipt, o.regKeys, { unknownCode: 'E_EXECUTOR_UNKNOWN' });
  o.permit = b.permit ? openSigned(st, 'permit', b.permit, pin.issuers, { unknownCode: 'E_ISSUER_UNKNOWN' }) : null;
  o.mandate = b.mandate ? openSigned(st, 'mandate', b.mandate, pin.owners, { unknownCode: 'E_MANDATE_SIGNER' }) : null;
  o.countersignature = b.countersignature ? openSigned(st, 'countersignature', b.countersignature, pin.issuers) : null;
  return o;
}

const kssElement = (p) => ({ id: p.get('snapshot_id'), previous: p.get('previous_snapshot_id'), iat: p.get(6), payload: p });
const historyElement = (p) => ({
  id: hex(p.get('mandate_digest')), previous: p.get('previous_mandate_digest') === null ? null : hex(p.get('previous_mandate_digest')),
  validFrom: p.get('valid_from'), version: p.get('mandate_version'),
});

/** A receipt érvényes horgonyai (MIP-OBJ-28): az RFC 9942 bundle-horgony és a receipt 270-es fejlécének RFC 3161 tokenje. */
function anchorsOf(st, b, o) {
  const sources = o.policy?.ok ? o.policy.payload.get('anchor_sources') : [];
  const sig = o.receipt.signatureField;
  const found = [];
  const attempt = (object, fn) => {
    try { found.push(fn()); } catch (e) {
      if (!(e instanceof AnchorError)) throw e;
      reason(st, object, e.code, e.message);
    }
  };
  if (b.anchor) {
    recordInputTyp(st, ANCHOR_TYP, b.anchor);
    if (sig) attempt('anchor', () => verifyAnchor(b.anchor, sig, sources));
  }
  const token = o.receipt.unprotected instanceof Map ? o.receipt.unprotected.get(RFC3161_CTT) : undefined;
  if (token !== undefined && sig) {
    attempt('anchor-tsa', () => {
      if (!(token instanceof Uint8Array)) throw new AnchorError('E_ANCHOR_FORMAT', 'a 3161-ctt (270) érték bstr');
      return verifyTsaToken(token, sig, sources);
    });
  }
  return found;
}

/** A bírálat horgonya: anchored as_of mellett az as_of idejű, különben a legkorábbi (a napló az egyenlőségnél előbb). */
function chooseAnchor(anchors, asOf) {
  if (asOf.source === 'anchored') {
    const hit = anchors.find((a) => a.time === asOf.value);
    if (hit) return hit;
  }
  return [...anchors].sort((x, y) => x.time - y.time || (x.kind === 'log' ? -1 : 1))[0] ?? null;
}

function evaluationMode(st, asOf, anchor) {
  if (asOf.source === 'self_asserted') return { mode: 'none', T: asOf.value };
  if (asOf.source === 'nts') return { mode: 'nts', T: asOf.value };
  if (anchor && anchor.time === asOf.value) return { mode: 'anchored', T: anchor.time };
  reason(st, 'as_of', 'E_ASOF_ANCHOR', 'anchored as_of érvényes, egyező idejű horgony nélkül');
  return { mode: 'none', T: asOf.value };
}

function trustedTransition(st, b, o, receipt) {
  if (!o.policy?.ok) return false;
  const servers = o.policy.payload.get('trusted_servers').map((s) => (s instanceof Map ? { name: s.get('name'), ...keyEntry(s.get('public_key')) } : null)).filter((s) => s?.key);
  let ok = false;
  for (const bytes of b.serverStatements ?? []) {
    const s = openSigned(st, 'server-statement', bytes, servers, { unknownCode: 'E_SERVER_UNTRUSTED' });
    if (!s.ok) continue;
    const p = s.payload;
    const bound = p.get(1) === s.entry.name && sameBytes(p.get('package_digest'), receipt.get('package_digest')) && p.get('binding_index') === receipt.get('binding_index');
    if (bound && p.get('transition_observed') === true) ok = true;
    else reason(st, 'server-statement', 'E_SERVER_STATEMENT', 'a DEF-18 állítás nem erre a kötésre szól, vagy nem állít átmenetet');
  }
  return ok;
}

/** A Permit tartalmi hibái (mandátum, approvals, visszavonás, kötések). */
function permitContentIssues(o, ctx) {
  const permit = o.permit?.payload && !o.permit.structural ? o.permit.payload : null;
  if (!permit) return [{ object: 'permit', code: o.permit ? 'E_PERMIT_STRUCTURE' : 'E_PERMIT_MISSING', message: 'nincs bírálható Permit' }];
  const out = [...permitBindingIssues(permit, ctx.receipt, o.receipt.kid)];
  out.push(...revocationIssues(permit, o.revocation?.ok ? o.revocation.payload : null));
  if (!o.mandate?.ok) {
    out.push({ object: 'mandate', code: o.mandate ? 'E_MANDATE_SIGNER' : 'E_MANDATE_MISSING', message: 'nincs a pinelt tulajdonosi kulccsal érvényesen aláírt mandátum (MIP-DEF-21)' });
    return out;
  }
  const mandate = o.mandate.payload;
  // MIP 1.2ao OBJ-44: a mandátumot nem írhatja alá a kibocsátó-operátor kulcsa (pinelt kibocsátói vagy regisztrált kulcs), pinben sem
  if ([...ctx.issuerKeys, ...o.regKeys].some((k) => sameBytes(k.kid, o.mandate.kid))) {
    out.push({ object: 'mandate', code: 'E_MANDATE_ISSUER_SIGNED', message: 'a mandátumot a kibocsátó-operátor kulcsa írta alá (MIP-OBJ-44)' });
    return out;
  }
  // P5a K-9 (MIP-OBJ-44): a mandátum-történet láncelemét (pinelt vagy bemutatott) sem írhatja alá a kibocsátó-operátor kulcsa
  if (o.history.some((h) => [...ctx.issuerKeys, ...o.regKeys].some((k) => sameBytes(k.kid, h.kid)))) {
    out.push({ object: 'mandate-history', code: 'E_MANDATE_ISSUER_SIGNED', message: 'a mandátum-történet láncelemét a kibocsátó-operátor kulcsa írta alá (MIP-OBJ-44)' });
    return out;
  }
  // MIP 1.2ap U-51 (MIP-OBJ-44): a tulajdonosi pinben aláírt objektum nélkül álló kibocsátói kulcs-bejegyzés nem fogadható
  const signedByOwnerKey = (k) => sameBytes(k.kid, o.mandate.kid) || o.history.some((h) => sameBytes(k.kid, h.kid));
  if ((ctx.ownerKeys ?? []).some((k) => [...ctx.issuerKeys, ...o.regKeys].some((i) => sameBytes(i.kid, k.kid)) && !signedByOwnerKey(k))) {
    out.push({ object: 'pin', code: 'E_PIN_UNSIGNED_KEY', message: 'a tulajdonosi pinben aláírt objektum nélküli kibocsátói kulcs-bejegyzés (MIP-OBJ-44)' });
    return out;
  }
  out.push(...checkMandateStatic({ mandate, mandateBytes: o.mandate.payloadBytes, permit, policy: ctx.policy }));
  if (ctx.mode !== 'none') out.push(...checkMandateAt({ mandate, permit, history: o.history, T: ctx.T }));
  out.push(...checkApprovals({ mandate, permit, receipt: ctx.receipt, decision: ctx.receipt.get('decision') }));
  return out;
}

function evaluate(st, b, pin) {
  const o = openAll(st, b, pin);
  // P3b: az opcionális bukás-jelentés a verdikttől függetlenül (nem-verdikt kimeneti mező)
  if (b.failureReport) st.failureReport = failureReportField(st, b.failureReport, o.regKeys, o.receipt.structural ? null : o.receipt.payload);
  if (o.receipt.structural) return unjudgeable(V.MALFORMED, null);
  const receipt = o.receipt.payload;
  const vReceipt = versionIssue(receipt, 'receipt', st.mipVersions);
  const vPermit = o.permit?.payload && !o.permit.structural ? versionIssue(o.permit.payload, 'permit', st.mipVersions) : null;
  if (vReceipt || vPermit) { st.reasons.push(vReceipt || vPermit); return unjudgeable(V.UNKNOWN_PROFILE_VERSION, receipt); }
  const permit = o.permit?.payload && !o.permit.structural ? o.permit.payload : null;
  const policy = o.policy?.ok ? o.policy.payload : null;
  const anchors = anchorsOf(st, b, o);
  const anchor = chooseAnchor(anchors, st.asOf);
  const log = logCompleteness(anchors.find((a) => a.kind === 'log') ?? null, b.logConsistency, pin.logCheckpoints);
  if (log.issue) st.reasons.push(log.issue);
  const { mode, T } = evaluationMode(st, st.asOf, anchor);
  const trusted = trustedTransition(st, b, o, receipt);
  // a claims alapjához a policy tartalma kell (DELAY_BOUNDED); a bizalmi mezők (anchor_sources, trusted_servers)
  // csak a pinelt tulajdonosi aláírással érvényes policyból jönnek
  const policyContent = o.policy?.payload && !o.policy.structural ? o.policy.payload : null;
  const rctx = { anchored: Boolean(anchor), countersignaturePresent: Boolean(o.countersignature), policy: policyContent, trustedTransition: trusted };
  const rIssues = [...receiptIssues(receipt, permit, rctx), ...(b.consumeLeaf ? consumeLeafIssues(st, b.consumeLeaf, receipt, anchors.find((x) => x.kind === 'log') ?? null) : [])];
  if (rIssues.length) { st.reasons.push(...rIssues); return unjudgeable(V.MALFORMED, receipt); }

  const pIssues = permitContentIssues(o, { receipt, policy, mode, T, issuerKeys: pin.issuers, ownerKeys: pin.owners });
  st.reasons.push(...pIssues);
  const permitValid = pIssues.length === 0;
  const polIssues = policy ? policyIssues(policy, o.policy.payloadBytes, permit) : [{ object: 'policy', code: 'E_POLICY_MISSING', message: 'nincs a tulajdonosi pinnel érvényes policy' }];
  st.reasons.push(...polIssues);

  const csPayload = o.countersignature?.payload && !o.countersignature.structural ? o.countersignature.payload : null;
  const named = csPayload ? csPayload.get('key_status_snapshot_id') : receipt.get('key_status_snapshot_id');
  const ks = keyStatusMode(st, { snapshots: o.snapshots, mode, T, ttl: permit ? permitTtl(permit) : 0, named, regKeys: o.regKeys });
  const stateOf = (signed) => (signed.unknownSigner || !signed.kid ? null : ks.stateOf(signed.kid));
  const anchorTime = anchor ? anchor.time : null;
  // MIP-PROTO-20: a receipt (store_id, writer_epoch) párja a visszavont írói epochok között → a receipt nem fogadható
  const wIssues = writerEpochIssues(receipt, o.revocation?.ok ? o.revocation.payload : null);
  st.reasons.push(...wIssues);
  const executor = verdictRow(stateOf(o.receipt), receipt.get(6), anchorTime, o.receipt.sigValid && permitValid && wIssues.length === 0);
  const issuer = permit ? verdictRow(stateOf(o.permit), permit.get(6), anchorTime, o.permit.sigValid && permitValid) : V.SIGNATURE_OR_PERMIT_INVALID;
  // MIP 1.2ao VER-29 elsőbbsége: a sor-plafon fölötti saját proves csak elfogadó végrehajtói verdikt mellett MALFORMED
  const overclaim = accepting(executor) ? overclaimIssue(receipt, rctx) : null;
  if (overclaim) { st.reasons.push(overclaim); return unjudgeable(V.MALFORMED, receipt); }
  const cs = countersignStatus({ cs: o.countersignature, stateOf: ks.stateOf, receipt, receiptPayloadBytes: o.receipt.payloadBytes, anchor, policy, checkTime: st.asOf.value });
  st.reasons.push(...cs.issues);
  const mandateStatusEvaluation = mode === 'none' ? 'not_evaluated' : 'evaluated';
  const pv = effectiveProves({
    executor, issuer, countersign: cs.status, policyAccepted: Boolean(policy) && polIssues.length === 0, policy, permit, receipt,
    anchor, asOf: st.asOf, keyStatusEvaluation: ks.evaluation, mandateStatusEvaluation, row: rowCeiling(receipt, rctx),
  });
  return {
    receiptPayload: receipt, executor, issuer, countersigner: cs.verdict, countersign: cs.status,
    keyStatusEvaluation: ks.evaluation, mandateStatusEvaluation, proves: pv.proves, ceiling: pv.ceiling, caps: pv.caps, anchor,
    logCompleteness: log.value,
  };
}


/** Az 5.1 kimenet (JSON-érték) és az exit kód. */
/** MIP 1.2aq U-164 (MIP-SOLO-8, 5.1): a receipt `solo` mezőjének JSON-vetítése (a bstr base64url, kitöltés nélkül). */
function soloField(s) {
  const id = s.get('credential_id');
  return { profile: s.get('profile'), substitutes: [...s.get('substitutes')], credential_id: id === null ? null : Buffer.from(id).toString('base64url') };
}

function output(st, r) {
  const inputs = [...st.inputs]
    .sort((x, y) => Buffer.compare(Buffer.from(x.typ, 'utf8'), Buffer.from(y.typ, 'utf8')) || Buffer.compare(Buffer.from(x.raw), Buffer.from(y.raw)))
    .map(({ typ, digest }) => ({ typ, digest }));
  const malformed = r.verdict !== undefined;
  const executor = malformed ? r.verdict : r.executor;
  const issuer = malformed ? r.verdict : r.issuer;
  const out = {
    mip_version: r.receiptPayload ? r.receiptPayload.get('mip_version') : null,
    verifier_version: VERIFIER_VERSION,
    as_of: { value: st.asOf.value, source: st.asOf.source },
    inputs,
    signers: { countersigner: malformed ? null : r.countersigner, executor, issuer },
    receipt_verdict: executor,
    key_status_evaluation: malformed ? 'not_evaluated' : r.keyStatusEvaluation,
    mandate_status_evaluation: malformed ? 'not_evaluated' : r.mandateStatusEvaluation,
    log_completeness: malformed ? 'unproven' : r.logCompleteness,
    countersign: malformed ? 'pending' : r.countersign,
    proves: malformed ? 'none' : r.proves,
    proves_ceiling: malformed ? 'none_unjudgeable' : r.ceiling,
    ...(st.failureReport ? { failure_report: st.failureReport } : {}),
    ...(!malformed && r.receiptPayload?.get('solo') ? { solo: soloField(r.receiptPayload.get('solo')) } : {}),
  };
  let exitCode;
  if (malformed) exitCode = EXIT.UNJUDGEABLE;
  else exitCode = accepting(executor) && accepting(issuer) ? EXIT.VALID : EXIT.INVALID;
  return { out, exitCode };
}

/**
 * A bundle ellenőrzése. A bundle: { receipt, permit, mandate, policy, keyRegister, keyStatusSnapshots[],
 * revocationSnapshot, countersignature?, anchor?, serverStatements[], mandateHistory[] } (Uint8Array-ek),
 * pin (a pin.json tartalma) és asOf {value, source}.
 * @returns {{ exitCode: number, output: object|null, json: string|null, detail: object }}
 */
export function verifyBundle(bundle, { mipVersions = MIP_VERSIONS } = {}) {
  const asOf = normalizeAsOf(bundle.asOf);
  if (!asOf) return { exitCode: EXIT.NO_AS_OF, output: null, json: null, detail: { reasons: [{ object: 'as_of', code: 'E_NO_AS_OF', message: 'az as_of hiányzik' }] } };
  const st = createState(asOf);
  st.mipVersions = mipVersions; // MIP-VER-22: a regisztrált verziók listája (alapból a MIP_VERSIONS)
  const pin = loadPin(st, bundle.pin);
  let r;
  if (!pin || !bundle.receipt) {
    if (!bundle.receipt) reason(st, 'receipt', 'E_RECEIPT_MISSING', 'nincs receipt');
    r = { verdict: V.MALFORMED, receiptPayload: null };
  } else {
    r = evaluate(st, bundle, pin);
  }
  const { out, exitCode } = output(st, r);
  const detail = {
    caps: r.caps ?? [], reasons: st.reasons, anchor_time: r.anchor ? r.anchor.time : null, anchor_kind: r.anchor ? r.anchor.kind : null,
  };
  return { exitCode, output: out, json: canonicalize(out), detail };
}

