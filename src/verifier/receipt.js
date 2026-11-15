// A receipt-mag tartalmi ellenőrzése (MIP-OBJ-23 enumok és kötések, MIP-OBJ-41 claims, MIP-OBJ-34) és a
// proves–outcome tábla sor-plafonja (MIP-VER-16, MIP-VER-18). Minden itt talált hiba séma-hiba: a receipt
// nem bírálható (MALFORMED); az ismeretlen MIP- vagy vetület-verzió UNKNOWN_PROFILE_VERSION (MIP-VER-21).
import {
  MIP_VERSIONS, PROJECTION_VERSIONS, PROVES, OUTCOMES, DECISIONS, ENFORCEMENT, GIT_ENFORCEMENT, INVENTORY,
  ATTESTATION_STATUS, CLAIMS, PRECONDITIONS, SOLO_SUBSTITUTES, provesAbove,
} from './constants.js';

const issue = (code, message) => ({ object: 'receipt', code, message });

/** UNKNOWN_PROFILE_VERSION-hiba vagy null (MIP-VER-21). */
export function versionIssue(payload, object, registered = MIP_VERSIONS) {
  if (!registered.includes(payload.get('mip_version'))) return { object, code: 'E_UNKNOWN_MIP_VERSION', message: `ismeretlen mip_version: ${payload.get('mip_version')}` };
  if (object === 'receipt' && !PROJECTION_VERSIONS.includes(payload.get('projection_version'))) {
    return { object, code: 'E_UNKNOWN_PROJECTION_VERSION', message: `ismeretlen projection_version: ${payload.get('projection_version')}` };
  }
  return null;
}

function enumIssues(r) {
  const out = [];
  const inEnum = (field, list) => { if (!list.includes(r.get(field))) out.push(issue('E_RECEIPT_ENUM', `${field} ∉ zárt enum (${r.get(field)})`)); };
  inEnum('decision', DECISIONS); inEnum('outcome', OUTCOMES); inEnum('proves', PROVES); inEnum('enforcement', ENFORCEMENT);
  inEnum('inventory_state_at_issuance', INVENTORY); inEnum('inventory_state_at_consumption', INVENTORY);
  inEnum('precondition', PRECONDITIONS);
  if (r.get('clock_source') !== 'nts') out.push(issue('E_RECEIPT_ENUM', 'clock_source ≠ nts (MIP-OBJ-23)'));
  // MIP 1.2aq U-164: az opcionális `solo` mező zárt enumjai (MIP-SOLO-8)
  const solo = r.get('solo');
  if (solo !== undefined && (solo.get('profile') !== 'solo' || !solo.get('substitutes').every((x) => SOLO_SUBSTITUTES.includes(x)))) {
    out.push(issue('E_RECEIPT_ENUM', 'solo.profile ∉ {solo} vagy solo.substitutes ∉ zárt enum (MIP-SOLO-8)'));
  }
  const ar = r.get('attestation_result');
  if (ar.size !== 2 || !ATTESTATION_STATUS.includes(ar.get('status')) || !(ar.get('evidence_digest') === null || (ar.get('evidence_digest') instanceof Uint8Array && ar.get('evidence_digest').length === 32))) {
    out.push(issue('E_RECEIPT_FIELD', 'attestation_result {status, evidence_digest} (2.1)'));
  }
  const ie = r.get('inference_egress_summary');
  const u = (x) => Number.isSafeInteger(x) && x >= 0;
  if (ie.size !== 3 || !u(ie.get('allowed')) || !u(ie.get('blocked')) || !(ie.get('allowlist_digest') instanceof Uint8Array && ie.get('allowlist_digest').length === 32)) {
    out.push(issue('E_RECEIPT_FIELD', 'inference_egress_summary {allowed, blocked, allowlist_digest} (2.1)'));
  }
  return out;
}

function bindingIssues(r, permit) {
  const out = [];
  const iss = r.get('inventory_state_at_issuance'); const con = r.get('inventory_state_at_consumption');
  if (permit && iss !== permit.get('inventory_state')) out.push(issue('E_INVENTORY_ISSUANCE', 'inventory_state_at_issuance ≠ a Permit inventory_state-je (MIP-OBJ-23)'));
  if (INVENTORY.indexOf(con) < INVENTORY.indexOf(iss)) out.push(issue('E_INVENTORY_IMPROVED', 'a fogyasztáskori leltár jobb a kiadáskorinál (MIP-OBJ-23)'));
  if (con !== 'clean' && r.get('enforcement') !== 'observe') out.push(issue('E_INVENTORY_ENFORCEMENT', 'nem-clean fogyasztáskori leltár mellett enforcement: observe (MIP-OBJ-23)'));
  if (permit && ![permit.get('enforcement'), 'observe'].includes(r.get('enforcement'))) out.push(issue('E_ENFORCEMENT_ESCALATED', 'az enforcement több a Permitben aláírtnál (MIP-OBJ-23)'));
  const tip = r.get('new_tip_oid');
  if (GIT_ENFORCEMENT.includes(r.get('enforcement')) ? !(tip instanceof Uint8Array && [20, 32].includes(tip.length)) : tip !== null) {
    out.push(issue('E_NEW_TIP_OID', 'git-receiptben a new_tip_oid kötelező, máshol null (MIP-OBJ-23)'));
  }
  // MIP 1.2ao DIV-8: a hosztolt merge group PR-száma; required_check_post mellett pontosan 1
  const mg = r.get('merge_group_size');
  if ((mg !== null && !(Number.isSafeInteger(mg) && mg >= 1)) || (r.get('enforcement') === 'required_check_post' && mg !== 1)) {
    out.push(issue('E_MERGE_GROUP_SIZE', 'required_check_post csak egy-PR-es merge groupra (merge_group_size 1; MIP-DIV-8, MIP-GIT-17)'));
  }
  // MIP 1.2ao OBJ-43: nem állíthat erősebb assurance_level-t vagy enforcement-et, mint a tár mért (attesztált) szintje
  const attested = r.get('attestation_result').get('status') === 'pass';
  if (r.get('assurance_level') !== 'observe' && !attested) out.push(issue('E_ASSURANCE_ABOVE_STORE', 'nem-observe assurance_level attesztált tár (attestation_result: pass) nélkül (MIP-OBJ-43)'));
  if (r.get('enforcement') !== 'observe' && !attested) out.push(issue('E_ENFORCEMENT_ABOVE_STORE', 'nem-observe enforcement attesztált tár (attestation_result: pass) nélkül (MIP-OBJ-43)'));
  const seq = r.get('receipt_seq'); const prev = r.get('previous_receipt_core_digest');
  if ((seq === 0) !== (prev === null)) out.push(issue('E_RECEIPT_CHAIN', 'receipt_seq 0 ↔ previous_receipt_core_digest null (MIP-OBJ-23)'));
  return out;
}

/**
 * A claims alapjai (MIP-OBJ-41). `ctx`: { anchored, countersignaturePresent, policy }.
 * A NO_DISPATCH_PROVEN (MIP-WIRE-8 (b)) és a STORE_ROOT_ANCHORED (MIP-PROTO-44) bizonyítéka nem a verifier
 * bemenete ebben a fázisban: e kódok alap nélküliek.
 */
function claimIssues(r, ctx) {
  const out = [];
  const claims = r.get('claims');
  const basis = {
    EFFECT_PERMITTED: () => ['approve', 'auto'].includes(r.get('decision')),
    TRANSITION_OBSERVED: () => r.get('outcome') === 'TRANSITION_OBSERVED',
    REQUEST_DISPATCHED: () => r.get('outcome') === 'REQUEST_DISPATCHED',
    NO_DISPATCH_PROVEN: () => false,
    ANCHORED: () => ctx.anchored,
    COUNTERSIGNED: () => ctx.countersignaturePresent,
    STORE_ROOT_ANCHORED: () => false,
    // policy-tartalom nélkül a kód nem ítélhető meg: nem séma-hiba (a policy hiánya a proves-plafonban hat)
    DELAY_BOUNDED: () => !ctx.policy || r.get('time_error_bound') <= ctx.policy.get('max_time_error_bound'),
    INVENTORY_CLEAN: () => r.get('inventory_state_at_issuance') === 'clean' && r.get('inventory_state_at_consumption') === 'clean',
    ENFORCE_ACTIVE: () => r.get('enforcement') !== 'observe' && r.get('inventory_state_at_issuance') === 'clean'
      && r.get('inventory_state_at_consumption') === 'clean' && r.get('attestation_result').get('status') === 'pass',
    OBSERVE_ONLY: () => r.get('enforcement') === 'observe',
  };
  for (const c of claims) {
    if (!CLAIMS.includes(c)) { out.push(issue('E_CLAIM_UNKNOWN', `ismeretlen claims-kód: ${c} (MIP-OBJ-41)`)); continue; }
    if (!basis[c]()) out.push(issue('E_CLAIM_BASIS', `alap nélküli claims-kód: ${c} (MIP-OBJ-41)`));
  }
  if (new Set(claims).size !== claims.length) out.push(issue('E_CLAIM_DUPLICATE', 'ismétlődő claims-kód'));
  if (claims.filter((c) => c === 'ENFORCE_ACTIVE' || c === 'OBSERVE_ONLY').length !== 1) {
    out.push(issue('E_CLAIM_ENFORCE_PAIR', 'pontosan egy az ENFORCE_ACTIVE és az OBSERVE_ONLY közül (MIP-OBJ-41)'));
  }
  return out;
}

/**
 * A proves–outcome tábla sor-plafonja a receipt mezőiből és a bizonyítékból (MIP-VER-16, MIP-VER-17, MIP-VER-18):
 * (1) observe → decision; (6) TRANSITION_OBSERVED atomi írással (`precondition: atomic_on_write`) és megbízható
 * erőforrás-szerver (MIP-DEF-18) aláírt állításával → resource_transition; (9) ehhez `propagation_modeled`,
 * `egress_closed` és érvényes horgony → complete_effect; minden más sor ((2)–(5), (7), (8)) → request.
 * @returns {{ value: string, code: string }}
 */
export function rowCeiling(r, { trustedTransition, anchored }) {
  if (r.get('assurance_level') === 'observe' || r.get('enforcement') === 'observe') return { value: 'decision', code: 'decision_observe' };
  const atomicTransition = r.get('outcome') === 'TRANSITION_OBSERVED' && r.get('precondition') === 'atomic_on_write' && trustedTransition;
  if (atomicTransition && r.get('propagation_modeled') === true && r.get('egress_closed') === true && anchored) return { value: 'complete_effect', code: 'complete_effect' };
  // MIP 1.2ap U-117 (MIP-VER-16 (6), MIP-OBJ-26): horgony nélkül a (6) sor plafonja `request`
  if (atomicTransition && !anchored) return { value: 'request', code: 'request_row' };
  if (atomicTransition) return { value: 'resource_transition', code: 'resource_transition_row' };
  return { value: 'request', code: 'request_row' };
}

/** A receipt összes séma-hibája (üres lista: bírálható). */
export function receiptIssues(r, permit, ctx) {
  const out = [...enumIssues(r)];
  if (out.length) return out;
  out.push(...bindingIssues(r, permit), ...claimIssues(r, ctx));
  return out;
}

/**
 * A sor-plafon fölötti saját `proves` (MIP-OBJ-38). MIP 1.2ao VER-29 elsőbbsége: csak elfogadó végrehajtói verdikt
 * mellett MALFORMED; a hívó ezért a verdikt után kérdezi.
 */
export function overclaimIssue(r, ctx) {
  const ceiling = rowCeiling(r, ctx);
  if (!provesAbove(r.get('proves'), ceiling.value)) return null;
  return issue('E_PROVES_CEILING', `proves: ${r.get('proves')} a sor plafonja (${ceiling.value}) fölött (MIP-VER-16, MIP-VER-18, MIP-OBJ-38)`);
}
