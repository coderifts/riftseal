// The verifier bundle cases: name, covered MIP-CONF ids, build options and the expected result.
// The expected result is fixed by hand (not taken from the verifier output): exit code, signer verdicts, countersign,
// key and mandate evaluation, `proves` and the required reason codes.
import { createHash } from 'node:crypto';
import { encode, decode } from '../cbor.js';
import { sigStructure, signWith } from '../cose.js';
import { digest } from '../digest.js';
import { T0, M, fixed, JTI, fixtureRecord, keyEntry } from './build.js';
import { kstate, DEFAULT_KSS, signObject } from './bundle-build.js';
import { otherImprint, p384TsaSigner, caCertificate } from './tsa-build.js';

const set = (pairs) => (m) => { const c = new Map(m); for (const [k, v] of pairs) c.set(k, v); return c; };
const pipe = (...fns) => (m, ctx) => fns.reduce((x, f) => f(x, ctx), m);
const claims = (list) => set([['claims', list]]);
const swapClaim = (from, to) => (r) => claims(r.get('claims').map((c) => (c === from ? to : c)))(r);
const addClaim = (c) => (r) => claims([...r.get('claims'), c])(r);
const dropClaim = (c) => (r) => claims(r.get('claims').filter((x) => x !== c))(r);
const syncRef = (r, { permit }) => set([['permit_ref', M([['jti', permit.get(7)], ['aud', permit.get(3)], ['issued_at', permit.get(6)], ['not_before', permit.get(5)], ['not_after', permit.get(4)]])]])(r);

/** The kss-2 states modified (the presented chain is kss-1 → kss-2). */
const kss2 = (states) => ({ presented: [DEFAULT_KSS[0], { ...DEFAULT_KSS[1], states }] });
const execState = (...a) => (keys) => [kstate(keys.issuer), kstate(keys.issuer2), kstate(keys.executor, ...a)];
const issuer2State = (...a) => (keys) => [kstate(keys.issuer), kstate(keys.issuer2, ...a), kstate(keys.executor)];
/** The verifier's own, newer chain element (kss-3) for the nts check. */
const freshOwn = (iat, states) => ({ own: [{ id: 'kss-3', previous: 'kss-2', iat, states }] });

const UNANCHORED = { anchor: null };
const nts = (value) => ({ asOf: { value, source: 'nts' } });
const transitionTrusted = { receipt: pipe(set([['outcome', 'TRANSITION_OBSERVED'], ['proves', 'resource_transition']]), swapClaim('REQUEST_DISPATCHED', 'TRANSITION_OBSERVED')), serverStatements: [{}] };
const completeEffect = {
  receipt: pipe(transitionTrusted.receipt, set([['proves', 'complete_effect'], ['propagation_modeled', true], ['egress_closed', true]])),
  serverStatements: [{}],
};
const observeReceipt = pipe(set([['enforcement', 'observe'], ['proves', 'decision']]), swapClaim('ENFORCE_ACTIVE', 'OBSERVE_ONLY'));


// schema-3 (MIP 1.2as U-198): the hosted git target (MIP-OBJ-40) and the 1.2as receipt fields
const GIT_SCOPE = M([['repository_id', 1001], ['installation_id', 2002], ['ref', 'refs/heads/main']]);
const gitPermit = set([['target_scope', GIT_SCOPE], ['enforcement', 'required_check_post']]);
const OBSERVED_TIP = fixed('git/observed-tip', 20);
/** The owner-signed writer baseline (MIP-GIT-18, src/issuer/github/writer-baseline.js), deterministic. */
const BASELINE_PAYLOAD = M([[6, T0 - 600], ['work_repository_id', 1001], ['chain_repository_id', 1002], ['installations', [M([
  ['installation_id', 3003], ['app_id', 4004], ['app_slug', 'ci-bot'], ['repository_selection', 'selected'], ['updated_at', '2026-11-10T00:00:00Z'],
  ['reaches_work_repo', false], ['reaches_chain_repo', false]])]]]);
export const BASELINE_DIGEST = digest('input', encode(BASELINE_PAYLOAD));
const withBaseline = (files, { keys }) => {
  files['writer-baseline.cose'] = signWith({ alg: -19, kid: keys.owner.kid, typ: 'application/vnd.riftseal.writer-baseline.v1+cwt', payload: encode(BASELINE_PAYLOAD) }, keys.owner.signRaw);
};
const transitionAs12 = pipe(set([['outcome', 'TRANSITION_OBSERVED'], ['merge_group_size', 1],
  ['writers_outside_executor_at_consumption', 0], ['observed_tip_oid', OBSERVED_TIP], ['observed_via', 'push'], ['writer_baseline_digest', BASELINE_DIGEST]]),
swapClaim('REQUEST_DISPATCHED', 'TRANSITION_OBSERVED'));
const enforceGit = set([['enforcement', 'required_check_post'], ['new_tip_oid', OBSERVED_TIP]]);

const ACCEPT = { exit: 0, executor: 'SIGNATURE_VALID', issuer: 'SIGNATURE_VALID' };
const ok = (proves, extra = {}) => ({ ...ACCEPT, countersign: 'valid', key: 'evaluated', mandate: 'evaluated', proves, ...extra });
const malformed = (...reasons) => ({ exit: 2, executor: 'MALFORMED', issuer: 'MALFORMED', reasons });
const permitInvalid = (...reasons) => ({ exit: 1, executor: 'SIGNATURE_OR_PERMIT_INVALID', issuer: 'SIGNATURE_OR_PERMIT_INVALID', proves: 'none', reasons });

/** The bundle's failure report (P3b): signed with the executor (registered consumption point) key, with deterministic fields. */
function failureReportFixture(keys) {
  const oid = (b) => new Uint8Array(20).fill(b);
  const payload = M([
    [7, JTI], [6, T0 + 30], ['parent_oid', oid(0xa1)], ['measured_head_oid', oid(0xb2)],
    ['reason', 'the tree_sha256 of the merge result tree is not the one bound in the Permit (MIP-GIT-9, MIP-GIT-10)'],
    ['package_digest', new Uint8Array(32).fill(0x11)], ['parents', [oid(0xa1), oid(0xc3)]],
    ['expected_tree_sha256', new Uint8Array(32).fill(0x22)], ['observed_tree_sha256', new Uint8Array(32).fill(0x33)], ['check_run_id', 7],
  ]);
  return signWith({ alg: -9, kid: keys.executor.kid, typ: 'application/vnd.riftseal.failure-report.v1+cwt', payload: encode(payload) }, keys.executor.signRaw);
}

function approvalsWith(second) {
  return (list, ctx) => [list[0], second(ctx)];
}

function vetoSwapped({ keys, d }) {
  const rec = fixtureRecord(keys.approver2, ['veto', d.package, d.display], { nonce: fixed('nonce/veto', 16) });
  return set([['content', ['approve', d.package, d.display]]])(rec);
}

function rawPermit(files, { keys, permit }, protectedMap) {
  const pb = encode(protectedMap);
  const payload = encode(permit);
  files['permit.cbor'] = encode([pb, new Map(), payload, keys.issuer.signRaw(sigStructure(pb, payload))]);
}


/** The cases; the bundle under `files` is produced by bundle-build.js. */
export function scenarios() {
  const S = [];
  const add = (name, conf, opts, expect, note = '') => S.push({ name, conf, opts, expect, note });

  // ---- valid and positive cases ----
  add('valid.v1', ['MIP-CONF-100', 'MIP-CONF-102', 'MIP-CONF-115', 'MIP-CONF-204', 'MIP-CONF-333', 'MIP-CONF-769', 'MIP-CONF-114'], completeEffect, ok('complete_effect', { ceiling: 'complete_effect', countersigner: 'SIGNATURE_VALID' }),
    'VER-16 row (9): atomic_on_write + propagation_modeled + egress_closed + anchor + DEF-18 statement; anchored countersignature, anchored as_of');
  add('valid-request.v1', ['MIP-CONF-481', 'MIP-CONF-762', 'MIP-CONF-114'], {}, ok('request', { ceiling: 'request_row' }),
    'the request ceiling (VER-16 (3)/(8)); the CONF-762 REJECTED/cas_conflict state is not a receipt field, the receipt has the same form; the golden vectors go into this bundle');
  add('permit-esp256', ['MIP-CONF-484'], { permitSigner: 'issuer2' }, ok('request'));
  add('unanchored-self-asserted-countersign', ['MIP-CONF-467'], { ...UNANCHORED, ...nts(T0 + 200) }, ok('request'));
  add('countersign-checked-after-deadline', ['MIP-CONF-401'], { ...nts(T0 + 3760), kss: freshOwn(T0 + 3700) }, ok('request'));
  add('retired-executor-anchored', ['MIP-CONF-202'], {
    anchor: { time: T0 + 100 },
    kss: { presented: [...DEFAULT_KSS, { id: 'kss-3', previous: 'kss-2', iat: T0 + 190, states: execState('retired', T0 + 150) }] },
  }, ok('request', { executor: 'RETIRED_KEY_VALID_AT_ISSUE' }));
  add('outcome-approved-request', ['MIP-CONF-480', 'MIP-CONF-114'], { receipt: pipe(set([['outcome', 'APPROVED_REQUEST']]), dropClaim('REQUEST_DISPATCHED')) }, ok('request'), 'VER-16 row (2)');
  add('outcome-uncertain', ['MIP-CONF-482', 'MIP-CONF-114'], { receipt: pipe(set([['outcome', 'UNCERTAIN']]), dropClaim('REQUEST_DISPATCHED')) }, ok('request'), 'VER-16 row (4)/(5)');
  add('valid-resource-transition.v1', ['MIP-CONF-483', 'MIP-CONF-114'], transitionTrusted, ok('resource_transition', { ceiling: 'resource_transition_row' }), 'VER-16 row (6) (propagation_modeled and egress_closed false)');
  add('transition-untrusted-server', ['MIP-CONF-489', 'MIP-CONF-761', 'MIP-CONF-114'], {
    receipt: pipe(set([['outcome', 'TRANSITION_OBSERVED']]), swapClaim('REQUEST_DISPATCHED', 'TRANSITION_OBSERVED')),
  }, ok('request'), 'VER-16 row (7); the CONF-761 non-atomic read-back has the same form in the receipt');
  add('observe-and-request-ceiling', ['MIP-CONF-473', 'MIP-CONF-114'], { receipt: observeReceipt }, ok('decision'), 'VER-16 row (1)');
  add('inventory-tainted-at-consumption', ['MIP-CONF-624'], {
    receipt: pipe(set([['inventory_state_at_consumption', 'tainted'], ['enforcement', 'observe'], ['proves', 'decision']]), claims(['EFFECT_PERMITTED', 'REQUEST_DISPATCHED', 'DELAY_BOUNDED', 'OBSERVE_ONLY'])),
  }, ok('decision'));
  add('anchor-within-batch-window', ['MIP-CONF-505'], { anchor: { time: T0 + 400 }, countersig: { iat: T0 + 450 } }, ok('request'));
  add('mandate-current-at-anchor-newer-since', ['MIP-CONF-784'], {
    history: { own: [{ version: 1, validFrom: T0 - 86400, digest: 'self' }, { version: 2, validFrom: T0 + 1000, digest: fixed('mandate-v2', 32), previous: 'self' }] },
  }, ok('request'));
  add('verifier-snapshot-newer-than-anchor', ['MIP-CONF-626', 'MIP-CONF-115'], { kss: { own: [{ id: 'kss-3', previous: 'kss-2', iat: T0 + 5000 }] } }, ok('request'));

  // ---- key status (VER-1–8, VER-19) ----
  add('unknown-key-status', ['MIP-CONF-199'], { kss: kss2((keys) => [kstate(keys.issuer), kstate(keys.issuer2)]) },
    { exit: 1, executor: 'UNKNOWN_KEY_STATUS', issuer: 'SIGNATURE_VALID', proves: 'none' });
  add('revoked-executor-before-signing', ['MIP-CONF-200'], { kss: kss2(execState('revoked', null, T0 + 30)) }, { exit: 1, executor: 'REVOKED_KEY', issuer: 'SIGNATURE_VALID', proves: 'none' });
  add('revoked-executor-after-signing', ['MIP-CONF-200'], { kss: kss2(execState('revoked', null, T0 + 100)) }, { exit: 1, executor: 'REVOKED_KEY', issuer: 'SIGNATURE_VALID', proves: 'none' });
  add('retired-executor-after-signing', ['MIP-CONF-201'], { kss: kss2(execState('retired', T0 + 30)) }, { exit: 1, executor: 'KEY_RETIRED_AFTER_SIGNING', proves: 'none' });
  add('retired-executor-unanchored', ['MIP-CONF-203'], { ...UNANCHORED, ...nts(T0 + 200), kss: kss2(execState('retired', T0 + 150)) },
    { exit: 1, executor: 'RETIRED_KEY_UNANCHORED', proves: 'none' });
  add('composite-revoked-and-retired', ['MIP-CONF-331'], { kss: kss2(execState('revoked', T0 + 30)) }, { exit: 1, executor: 'REVOKED_KEY' });
  add('composite-unknown-and-retired', ['MIP-CONF-331'], { kss: kss2(execState('suspended', T0 + 30)) }, { exit: 1, executor: 'UNKNOWN_KEY_STATUS' });
  add('composite-active-and-retired', ['MIP-CONF-331'], { kss: kss2(execState('active', T0 + 30)) }, { exit: 1, executor: 'KEY_RETIRED_AFTER_SIGNING' });
  add('issuer-key-revoked', ['MIP-CONF-206', 'MIP-CONF-332', 'MIP-CONF-310'], { permitSigner: 'issuer2', kss: kss2(issuer2State('revoked', null, T0 - 10)) },
    { exit: 1, executor: 'SIGNATURE_VALID', issuer: 'REVOKED_KEY', countersign: 'valid', proves: 'none' });
  add('issuer-key-retired-after-signing', ['MIP-CONF-312'], { permitSigner: 'issuer2', kss: kss2(issuer2State('retired', T0 - 10)) },
    { exit: 1, executor: 'SIGNATURE_VALID', issuer: 'KEY_RETIRED_AFTER_SIGNING', countersign: 'valid', proves: 'none' });
  add('countersign-key-retired-unanchored', ['MIP-CONF-313'], { ...UNANCHORED, ...nts(T0 + 200), countersig: { signer: 'issuer2' }, kss: kss2(issuer2State('retired', T0 + 300)) },
    { ...ACCEPT, countersign: 'pending', proves: 'decision', ceiling: 'decision_countersign', countersigner: 'RETIRED_KEY_UNANCHORED', reasons: ['E_COUNTERSIGN_SIGNER'] },
    'MIP-VER-10: the countersigner rejecting row in signers.countersigner, exit 0, proves decision');
  add('nts-snapshot-older-than-ttl', ['MIP-CONF-213', 'MIP-CONF-617'], { ...UNANCHORED, ...nts(T0 + 400) },
    { exit: 1, executor: 'UNKNOWN_KEY_STATUS', issuer: 'UNKNOWN_KEY_STATUS', key: 'evaluated', proves: 'none', reasons: ['E_SNAPSHOT_STALE'] });
  add('anchored-own-snapshot-behind-named', ['MIP-CONF-616'], { ...transitionTrusted, kss: { presented: [], own: [DEFAULT_KSS[0]] } },
    { ...ACCEPT, key: 'not_evaluated', proves: 'request', reasons: ['E_SNAPSHOT_BEHIND'] });
  add('anchored-presented-snapshot-behind-named', ['MIP-CONF-638'], { ...transitionTrusted, kss: { presented: [DEFAULT_KSS[0]] } },
    { ...ACCEPT, key: 'not_evaluated', proves: 'request', reasons: ['E_SNAPSHOT_BEHIND'] });
  add('snapshot-duplicate-kid', [], { kss: kss2((keys) => [kstate(keys.issuer), kstate(keys.issuer2), kstate(keys.executor), kstate(keys.executor, 'revoked', null, T0 - 10)]) },
    { exit: 1, executor: 'UNKNOWN_KEY_STATUS', proves: 'none' }, 'two key_states entries for the same kid: unknown status (fail-closed)');
  add('verifier-newer-snapshot-revokes', ['MIP-CONF-643'], { kss: { own: [{ id: 'kss-3', previous: 'kss-2', iat: T0 + 5000, states: execState('revoked', null, T0 + 4000) }] } },
    { exit: 1, executor: 'REVOKED_KEY', proves: 'none' });

  // ---- countersignature (OBJ-21/22, VER-10) ----
  add('countersign-missing-pending', ['MIP-CONF-463'], { countersig: null }, { ...ACCEPT, countersign: 'pending', proves: 'decision' });
  add('countersign-missing-lapsed', ['MIP-CONF-205', 'MIP-CONF-310'], { countersig: null, ...nts(T0 + 3760), kss: freshOwn(T0 + 3700) }, { ...ACCEPT, countersign: 'lapsed', proves: 'decision' });
  add('countersign-issuer-time-late', ['MIP-CONF-464'], { ...UNANCHORED, countersig: { iat: T0 + 3700 }, ...nts(T0 + 3760), kss: freshOwn(T0 + 3700) },
    { ...ACCEPT, countersign: 'lapsed', proves: 'decision', reasons: ['E_COUNTERSIGN_LATE'] });
  add('countersign-unsigned-envelope-claim', ['MIP-CONF-465'], { countersig: null, extraFiles: { 'countersign-claim.json': { countersign: 'valid' } } },
    { ...ACCEPT, countersign: 'pending', proves: 'decision' }, 'the verifier does not read the bundle\'s unsigned "countersign: valid" flag');
  add('countersign-anchored-without-anchor-header', ['MIP-CONF-466'], { countersig: { unprotected: 'none' } },
    { ...ACCEPT, countersign: 'pending', proves: 'decision', reasons: ['E_COUNTERSIGN_ANCHOR'] });
  add('countersign-anchor-after-deadline', ['MIP-CONF-507'], { anchor: { time: T0 + 3700 }, countersig: { iat: T0 + 3710 } },
    { ...ACCEPT, countersign: 'lapsed', proves: 'decision', reasons: ['E_COUNTERSIGN_LATE'] });
  add('anchor-from-unlisted-source', ['MIP-CONF-507'], { anchor: { signer: 'def18' } },
    { ...ACCEPT, countersign: 'pending', key: 'not_evaluated', mandate: 'not_evaluated', proves: 'decision', reasons: ['E_ANCHOR_SOURCE', 'E_COUNTERSIGN_ANCHOR'] });
  add('countersign-other-receipt-digest', ['MIP-CONF-134'], { countersig: { digest: new Uint8Array(32) } },
    { ...ACCEPT, countersign: 'pending', proves: 'decision', countersigner: 'SIGNATURE_OR_PERMIT_INVALID', reasons: ['E_COUNTERSIGN_DIGEST'] },
    'MIP-VER-29 (1.2ak): an invalid countersignature is SIGNATURE_OR_PERMIT_INVALID in row 6 of countersigner');

  // ---- proves ceiling (VER-16/18/26, OBJ-38) ----
  add('observe-overclaim', ['MIP-CONF-207'], { receipt: pipe(observeReceipt, set([['outcome', 'TRANSITION_OBSERVED'], ['proves', 'resource_transition']]), swapClaim('REQUEST_DISPATCHED', 'TRANSITION_OBSERVED')), serverStatements: [{}] },
    malformed('E_PROVES_CEILING'));
  add('observe-with-invalid-issuer-signature', ['MIP-CONF-207'], { receipt: observeReceipt, permitSigner: 'issuer2', kss: kss2(issuer2State('revoked', null, T0 - 10)) },
    { exit: 1, executor: 'SIGNATURE_VALID', issuer: 'REVOKED_KEY', proves: 'none' });
  add('complete-effect-anchored', ['MIP-CONF-208', 'MIP-CONF-249'], { ...transitionTrusted, receipt: pipe(transitionTrusted.receipt, set([['proves', 'complete_effect']])) }, malformed('E_PROVES_CEILING'));
  add('complete-effect-unanchored', ['MIP-CONF-168'], { ...transitionTrusted, ...UNANCHORED, ...nts(T0 + 200), receipt: pipe(transitionTrusted.receipt, set([['proves', 'complete_effect']])) }, malformed('E_PROVES_CEILING'));
  add('read-only-race-overclaim', ['MIP-CONF-408'], { receipt: pipe(set([['outcome', 'UNCERTAIN'], ['proves', 'resource_transition']]), dropClaim('REQUEST_DISPATCHED')), serverStatements: [{}] }, malformed('E_PROVES_CEILING'));
  add('untrusted-server-overclaim', ['MIP-CONF-409'], { receipt: transitionTrusted.receipt }, malformed('E_PROVES_CEILING'));
  add('revoked-executor-claims-transition', ['MIP-CONF-472'], { ...transitionTrusted, kss: kss2(execState('revoked', null, T0 + 30)) }, { exit: 1, executor: 'REVOKED_KEY', proves: 'none' });

  // ---- version, time, policy (VER-21, VER-27) ----
  add('unknown-mip-version', ['MIP-CONF-209'], { receipt: set([['mip_version', 'riftseal-mip/9.9']]) }, { exit: 2, executor: 'UNKNOWN_PROFILE_VERSION', issuer: 'UNKNOWN_PROFILE_VERSION', reasons: ['E_UNKNOWN_MIP_VERSION'] });
  add('unknown-projection-version', ['MIP-CONF-209'], { receipt: set([['projection_version', '9']]) }, { exit: 2, executor: 'UNKNOWN_PROFILE_VERSION', reasons: ['E_UNKNOWN_PROJECTION_VERSION'] });
  add('anchor-after-batch-window', ['MIP-CONF-459'], { anchor: { time: T0 + 700 }, countersig: { iat: T0 + 750 } }, { ...ACCEPT, countersign: 'valid', proves: 'decision' });
  add('time-error-bound-above-policy', ['MIP-CONF-504'], { receipt: pipe(set([['time_error_bound', 500]]), dropClaim('DELAY_BOUNDED')) }, { ...ACCEPT, countersign: 'valid', proves: 'decision' });
  add('unanchored-after-grace', ['MIP-CONF-506'], { ...UNANCHORED, ...nts(T0 + 700), kss: freshOwn(T0 + 650) }, { ...ACCEPT, countersign: 'valid', proves: 'decision' });
  add('unanchored-self-asserted-as-of', ['MIP-CONF-534'], { ...UNANCHORED, asOf: { value: T0 + 200, source: 'self_asserted' } },
    { ...ACCEPT, key: 'not_evaluated', mandate: 'not_evaluated', proves: 'decision', source: 'self_asserted' });
  add('policy-anchor-grace-above-ttl', ['MIP-CONF-532'], { policy: set([['anchor_grace', 600]]) }, { ...ACCEPT, proves: 'decision', reasons: ['E_POLICY_ANCHOR_GRACE'] });
  add('policy-batch-max-above-ttl', ['MIP-CONF-533'], { policy: set([['anchor_batch_max', 600]]) }, { ...ACCEPT, proves: 'decision', reasons: ['E_POLICY_BATCH_MAX'] });
  add('policy-signed-by-issuer', ['MIP-CONF-797'], { policySigner: 'issuer' }, { ...ACCEPT, proves: 'decision', reasons: ['E_POLICY_SIGNER'] });

  // ---- mandate (DEF-21) ----
  add('mandate-signed-by-issuer', ['MIP-CONF-764'], { mandateSigner: 'issuer' }, permitInvalid('E_MANDATE_SIGNER'));
  // MIP 1.2ao OBJ-44: the issuer key is also in the owner pin; even so the mandate signer cannot be the issuer operator key
  add('mandate-signed-by-issuer-pinned-as-owner', ['MIP-CONF-829'], { mandateSigner: 'issuer', pinOwners: ['owner', 'issuer'] }, permitInvalid('E_MANDATE_ISSUER_SIGNED'));
  // P5a K-9 (OBJ-44): the owner signs the mandate, the issuer key (also pinned as owner) signs the pinned mandate history chain element
  add('mandate-history-signed-by-issuer-pinned-as-owner', ['MIP-CONF-829'], {
    pinOwners: ['owner', 'issuer'], history: { own: [{ version: 1, validFrom: T0 - 86400, digest: 'self', signer: 'issuer' }] },
  }, permitInvalid('E_MANDATE_ISSUER_SIGNED'));
  // MIP 1.2ao OBJ-43: non-observe assurance_level without an attested store (enforcement observe, claims OBSERVE_ONLY, proves decision)
  add('receipt-assurance-above-store', ['MIP-CONF-828'], {
    receipt: (r) => set([['attestation_result', M([['status', 'not_evaluated'], ['evidence_digest', null]])], ['enforcement', 'observe'], ['proves', 'decision'],
      ['claims', r.get('claims').map((c) => (c === 'ENFORCE_ACTIVE' ? 'OBSERVE_ONLY' : c))]])(r),
  }, malformed('E_ASSURANCE_ABOVE_STORE'));
  // MIP 1.2ao DIV-8 / VER-23: the merge group PR count and the issuer_verified field paths in the verifier input
  add('receipt-merge-group-size-2-required-check', ['MIP-CONF-539'], {
    permit: set([['enforcement', 'required_check_post']]),
    receipt: set([['enforcement', 'required_check_post'], ['new_tip_oid', new Uint8Array(20).fill(0xb2)], ['merge_group_size', 2]]),
  }, malformed('E_MERGE_GROUP_SIZE'));
  add('countersign-issuer-verified-new-projection-field', ['MIP-CONF-210'], { countersig: { issuerVerified: ['new_tree_sha256'] } },
    { ...ACCEPT, countersign: 'pending', proves: 'decision', countersigner: 'SIGNATURE_OR_PERMIT_INVALID', reasons: ['E_ISSUER_VERIFIED_FIELD'] });
  add('countersign-issuer-verified-outside-projection', ['MIP-CONF-250'], { countersig: { issuerVerified: ['outcome'] } },
    { ...ACCEPT, countersign: 'pending', proves: 'decision', countersigner: 'SIGNATURE_OR_PERMIT_INVALID', reasons: ['E_ISSUER_VERIFIED_FIELD'] });
  add('mandate-signed-by-rogue-owner', ['MIP-CONF-770'], { mandateSigner: 'rogueOwner', register: (r) => set([['keys', [...r.get('keys'), keyEntryOf('rogueOwner')]]])(r) }, permitInvalid('E_MANDATE_SIGNER'));
  add('mandate-digest-mismatch', ['MIP-CONF-765'], { permit: set([['mandate_digest', new Uint8Array(32)]]) }, permitInvalid('E_MANDATE_DIGEST'));
  for (const [conf, label, fn] of [
    ['MIP-CONF-327', 'no-prefix', (b) => createHash('sha256').update(b).digest()],
    ['MIP-CONF-415', 'policy-prefix', (b) => digest('policy-digest', b)],
    ['MIP-CONF-326', 'sha3-256', (b) => createHash('sha3-256').update(b).digest()],
  ]) {
    add(`mandate-digest-${label}`, [conf], { permit: (p, { d, keys }) => set([['mandate_digest', new Uint8Array(fn(mandateBytes(keys, d)))]])(p) }, permitInvalid('E_MANDATE_DIGEST'));
  }
  const v2 = { version: 2, validFrom: T0 + 100, digest: fixed('mandate-v2', 32), previous: 'self' };
  add('mandate-not-current-at-as-of', ['MIP-CONF-778'], { history: { own: [{ version: 1, validFrom: T0 - 86400, digest: 'self' }, v2] } }, permitInvalid('E_MANDATE_NOT_CURRENT'));
  add('mandate-older-history-presented', ['MIP-CONF-785'], { history: { own: [{ version: 1, validFrom: T0 - 86400, digest: 'self' }, v2], presented: [{ version: 1, validFrom: T0 - 86400, digest: 'self' }] } },
    permitInvalid('E_MANDATE_NOT_CURRENT'));
  add('mandate-self-asserted-as-of', ['MIP-CONF-786'], { ...transitionTrusted, asOf: { value: T0 + 200, source: 'self_asserted' } },
    { ...ACCEPT, key: 'not_evaluated', mandate: 'not_evaluated', proves: 'request', source: 'self_asserted' });
  add('mandate-expired-at-as-of', ['MIP-CONF-780'], { mandate: set([[4, T0 + 100]]) }, permitInvalid('E_MANDATE_EXPIRED'));

  // ---- approvals (VER-28, DEF-20, OBJ-17/18/19) ----
  add('approvals-one-of-two', ['MIP-CONF-117'], { approvals: (list) => [list[0]] }, permitInvalid('E_APPROVALS_THRESHOLD'));
  add('approval-veto-swapped-to-approve', ['MIP-CONF-744'], { approvals: approvalsWith(vetoSwapped) }, permitInvalid('E_APPROVAL_CHALLENGE'));
  add('approval-other-package', ['MIP-CONF-745'], { approvals: approvalsWith(({ keys, d }) => fixtureRecord(keys.approver2, ['approve', new Uint8Array(32), d.display], { nonce: fixed('nonce/other-package', 16) })) },
    permitInvalid('E_APPROVAL_PACKAGE'));
  add('approval-short-nonce', ['MIP-CONF-746', 'MIP-CONF-743'], { approvals: approvalsWith(({ keys, content }) => fixtureRecord(keys.approver2, content, { nonce: fixed('nonce/short', 15) })) },
    permitInvalid('E_APPROVAL_NONCE'));
  add('approval-without-nonce', ['MIP-CONF-746', 'MIP-CONF-743'], { approvals: approvalsWith(({ keys, content }) => { const r = new Map(fixtureRecord(keys.approver2, content, { nonce: fixed('nonce/none', 16) })); r.delete('nonce'); return r; }) },
    permitInvalid('E_APPROVAL_FORMAT'));
  add('approval-without-uv', ['MIP-CONF-132'], { approvals: approvalsWith(({ keys, content }) => fixtureRecord(keys.approver2, content, { nonce: fixed('nonce/no-uv', 16), uv: false })) },
    permitInvalid('E_APPROVAL_UV'));
  add('approval-credential-not-in-mandate', ['MIP-CONF-753', 'MIP-CONF-788'], { approvals: approvalsWith(({ keys, content }) => fixtureRecord(keys.rogueWebauthn, content, { nonce: fixed('nonce/rogue', 16) })) },
    permitInvalid('E_APPROVAL_CREDENTIAL'));
  add('approval-credential-only-in-register', ['MIP-CONF-757'], {
    approvals: approvalsWith(({ keys, content }) => fixtureRecord(keys.rogueWebauthn, content, { nonce: fixed('nonce/rogue-register', 16) })),
    register: (r) => set([['keys', [...r.get('keys'), keyEntryOf('rogueWebauthn')]]])(r),
  }, permitInvalid('E_APPROVAL_CREDENTIAL'));
  add('approval-owner-role-credential', [], { approvals: approvalsWith(({ keys, content }) => fixtureRecord(keys.ownerWebauthn, content, { nonce: fixed('nonce/owner', 16) })) },
    permitInvalid('E_APPROVAL_ROLE'), 'MIP-VER-28: credential without the approver role');
  add('approval-display-digest-mismatch', ['MIP-CONF-754'], { receipt: set([['display_digest', new Uint8Array(32)]]) }, permitInvalid('E_APPROVAL_DISPLAY'));
  add('mandate-credential-key-class-invalid', ['MIP-CONF-133'], {
    mandate: (m) => set([['credentials', m.get('credentials').map((c, i) => (i === 0 ? set([['key_class', 'C']])(c) : c))]])(m),
  }, permitInvalid('E_MANDATE_CREDENTIAL', 'E_APPROVAL_KEY_CLASS'));
  // MIP 1.2an: scope.workloads is required, at least one SPIFFE ID (MIP-PROTO-7, MIP-DEF-21); the CONF rows (808, 809) are in 1.2ao
  const scopeWith = (f) => (m) => { const sc = new Map(m.get('scope')); f(sc); return set([['scope', sc]])(m); };
  add('mandate-workloads-empty', ['MIP-CONF-808'], { mandate: scopeWith((sc) => sc.set('workloads', [])) }, permitInvalid('E_MANDATE_WORKLOADS'), 'MIP-PROTO-7, MIP-DEF-21: empty scope.workloads');
  add('mandate-workloads-missing', ['MIP-CONF-809'], { mandate: scopeWith((sc) => sc.delete('workloads')) }, permitInvalid('E_SCHEMA'), 'MIP 1.2ao 2.1: scope.workloads is a required field');

  // ---- Permit (OBJ-1/3/4/6, PROTO-20) ----
  add('permit-ttl-above-3600', ['MIP-CONF-119'], { permit: set([[4, T0 + 3700]]), receipt: syncRef }, permitInvalid('E_PERMIT_TTL'));
  add('permit-not-before-in-future', ['MIP-CONF-120'], { permit: set([[5, T0 + 100]]), receipt: syncRef }, permitInvalid('E_PERMIT_NOT_YET'));
  add('permit-expired-at-consumption', ['MIP-CONF-121'], { receipt: set([[6, T0 + 400]]), anchor: { time: T0 + 450 }, countersig: { iat: T0 + 460 } }, permitInvalid('E_PERMIT_EXPIRED'));
  add('permit-wrong-cnf', ['MIP-CONF-124'], { permit: (p, { keys }) => set([[8, M([[3, keys.issuer.kid]])]])(p) }, permitInvalid('E_CNF'));
  add('permit-cnf-as-identifier', ['MIP-CONF-441'], { permit: set([[8, 'wl-test-1']]) }, permitInvalid('E_SCHEMA', 'E_PERMIT_STRUCTURE'));
  add('package-hash-submitted-as-permit', ['MIP-CONF-125'], { post: (files, { keys, d }) => { files['permit.cbor'] = signRawPayload(keys.issuer, 'permit', encode(d.package)); } },
    permitInvalid('E_PERMIT_STRUCTURE'));
  add('permit-alg-hmac', ['MIP-CONF-118'], { post: (files, ctx) => rawPermit(files, ctx, M([[1, 5], [4, ctx.keys.issuer.kid], [16, 'application/vnd.riftseal.permit.v1+cwt']])) },
    permitInvalid('E_ALG', 'E_PERMIT_STRUCTURE'));
  add('permit-jti-revoked', [], { revocation: set([['revoked_jtis', [JTI]]]) }, permitInvalid('E_REVOKED_JTI'), 'MIP-PROTO-20, MIP-OBJ-27');
  add('permit-mandate-epoch-revoked', [], { revocation: set([['mandate_epoch', 2]]) }, permitInvalid('E_REVOKED_EPOCH'), 'MIP-PROTO-20, MIP-OBJ-5');
  add('receipt-writer-epoch-revoked', [], { revocation: set([['revoked_writer_epochs', [M([['store_id', 'exec-store-1'], ['writer_epoch', 1]])]]]) },
    { exit: 1, executor: 'SIGNATURE_OR_PERMIT_INVALID', issuer: 'SIGNATURE_VALID', proves: 'none', ceiling: 'none_invalid_receipt', reasons: ['E_REVOKED_WRITER_EPOCH'] },
    'MIP-PROTO-20 (1.2ak): the receipt (store_id, writer_epoch) pair is revoked');
  // P3b: the optional failure report (MIP-GIT-17) next to valid-request.v1: the verifier names it in the non-verdict
  // failure_report output field; the verdict, proves and the other 5.1 fields equal those of valid-request.v1 (test/github-p3b.test.js)
  add('failure-report-present', ['MIP-CONF-827'], { post: (files, { keys }) => { files['failure-report.cbor'] = failureReportFixture(keys); } }, ok('request', { ceiling: 'request_row' }),
    'P3b: failure report in the bundle (failure-report.cbor), signed with the registered key of the consumption point');
  add('receipt-other-writer-epoch-revoked', [], { revocation: set([['revoked_writer_epochs', [M([['store_id', 'exec-store-1'], ['writer_epoch', 0]])]]]) },
    ok('request', { ceiling: 'request_row' }), 'MIP-PROTO-20: only the receipt\'s own pair counts');

  // ---- receipt core and claims (OBJ-23, OBJ-34, OBJ-41, DIV) ----
  const forbidden = {
    'MIP-CONF-379': 'SOURCE_SEAL_OF_BUILD_OUTPUT', 'MIP-CONF-508': 'ISSUER_LIE_PROTECTED', 'MIP-CONF-522': 'HOSTED_APP_COMPROMISE_PROTECTED',
    'MIP-CONF-548': 'UNKNOWN_CLAIM', 'MIP-CONF-554': 'STORE_PROTECTED_FROM_EXECUTOR', 'MIP-CONF-594': 'DUAL_APP_COMPROMISE_PROTECTED',
    'MIP-CONF-605': 'BACKDATING_PROTECTED', 'MIP-CONF-614': 'DUAL_NTS_COMPROMISE_PROTECTED', 'MIP-CONF-621': 'STORE_COMPROMISE_PREVENTED',
    'MIP-CONF-644': 'POST_SNAPSHOT_COMPROMISE_DETECTED', 'MIP-CONF-646': 'CANARY_UNDETECTABLE', 'MIP-CONF-700': 'DOUBLE_EFFECT_EXCLUDED',
    'MIP-CONF-726': 'DB_RELEASE_PROVEN', 'MIP-CONF-749': 'ISSUER_REGISTRY_PROTECTED', 'MIP-CONF-767': 'OWNER_KEY_COMPROMISE_PROTECTED',
    'MIP-CONF-776': 'HOSTED_ENFORCE_LIE_PROTECTED', 'MIP-CONF-789': 'WITHHELD_MANDATE_LINK_PROTECTED',
  };
  for (const [conf, code] of Object.entries(forbidden)) {
    add(`claim-forbidden-${conf.slice(9)}`, [conf], { receipt: addClaim(code) }, malformed('E_CLAIM_UNKNOWN'), `code ${code} is not in the closed enum`);
  }
  add('claims-neither-enforce-nor-observe', ['MIP-CONF-555'], { receipt: dropClaim('ENFORCE_ACTIVE') }, malformed('E_CLAIM_ENFORCE_PAIR'));
  add('claims-both-enforce-and-observe', ['MIP-CONF-555'], { receipt: addClaim('OBSERVE_ONLY') }, malformed('E_CLAIM_ENFORCE_PAIR'));
  add('claim-anchored-without-anchor', ['MIP-CONF-556', 'MIP-CONF-579'], { ...UNANCHORED, ...nts(T0 + 200), receipt: addClaim('ANCHORED') }, malformed('E_CLAIM_BASIS'));
  add('claim-enforce-active-under-observe', ['MIP-CONF-556', 'MIP-CONF-584'], { receipt: set([['enforcement', 'observe'], ['proves', 'decision']]) }, malformed('E_CLAIM_BASIS'));
  add('claim-effect-permitted-on-deny', ['MIP-CONF-575'], { receipt: set([['decision', 'deny'], ['proves', 'decision']]) }, malformed('E_CLAIM_BASIS'));
  add('claim-transition-without-outcome', ['MIP-CONF-576'], { receipt: addClaim('TRANSITION_OBSERVED') }, malformed('E_CLAIM_BASIS'));
  add('claim-dispatched-without-outcome', ['MIP-CONF-577'], { receipt: set([['outcome', 'UNCERTAIN']]) }, malformed('E_CLAIM_BASIS'));
  add('claim-no-dispatch-proven', ['MIP-CONF-578'], { receipt: addClaim('NO_DISPATCH_PROVEN') }, malformed('E_CLAIM_BASIS'));
  add('claim-countersigned-without-object', ['MIP-CONF-580'], { countersig: null, receipt: addClaim('COUNTERSIGNED') }, malformed('E_CLAIM_BASIS'));
  add('claim-store-root-anchored', ['MIP-CONF-581'], { receipt: addClaim('STORE_ROOT_ANCHORED') }, malformed('E_CLAIM_BASIS'));
  add('claim-delay-bounded-above-policy', ['MIP-CONF-582'], { receipt: set([['time_error_bound', 500]]) }, malformed('E_CLAIM_BASIS'));
  add('claim-inventory-clean-on-unknown', ['MIP-CONF-583'], {
    receipt: pipe(set([['inventory_state_at_consumption', 'unknown'], ['enforcement', 'observe'], ['proves', 'decision']]), swapClaim('ENFORCE_ACTIVE', 'OBSERVE_ONLY')),
  }, malformed('E_CLAIM_BASIS'));
  add('claim-enforce-active-without-attestation', ['MIP-CONF-584'], { receipt: set([['attestation_result', M([['status', 'not_evaluated'], ['evidence_digest', null]])]]) }, malformed('E_CLAIM_BASIS'));
  add('claim-observe-only-without-observe', ['MIP-CONF-585'], { receipt: swapClaim('ENFORCE_ACTIVE', 'OBSERVE_ONLY') }, malformed('E_CLAIM_BASIS'));
  add('git-receipt-without-new-tip-oid', ['MIP-CONF-586'], { permit: set([['enforcement', 'server_hook']]), receipt: set([['enforcement', 'server_hook']]) }, malformed('E_NEW_TIP_OID'));
  add('inventory-clean-over-tainted-permit', ['MIP-CONF-606'], { permit: set([['inventory_state', 'tainted']]) }, malformed('E_INVENTORY_ISSUANCE'));
  add('inventory-improved-at-consumption', ['MIP-CONF-625'], {
    permit: set([['inventory_state', 'tainted']]),
    receipt: pipe(set([['inventory_state_at_issuance', 'tainted'], ['enforcement', 'observe'], ['proves', 'decision']]), claims(['EFFECT_PERMITTED', 'REQUEST_DISPATCHED', 'DELAY_BOUNDED', 'OBSERVE_ONLY'])),
  }, malformed('E_INVENTORY_IMPROVED'));
  add('inventory-unknown-with-enforce-active', ['MIP-CONF-639'], {
    receipt: pipe(set([['inventory_state_at_consumption', 'unknown'], ['enforcement', 'observe'], ['proves', 'decision']]), dropClaim('INVENTORY_CLEAN')),
  }, malformed('E_CLAIM_BASIS'));
  add('inventory-unknown-without-observe', ['MIP-CONF-640'], {
    receipt: pipe(set([['inventory_state_at_consumption', 'unknown']]), claims(['EFFECT_PERMITTED', 'REQUEST_DISPATCHED', 'DELAY_BOUNDED', 'OBSERVE_ONLY'])),
  }, malformed('E_INVENTORY_ENFORCEMENT'));
  add('outcome-empty', ['MIP-CONF-398'], { receipt: set([['outcome', '']]) }, malformed('E_RECEIPT_ENUM'));
  add('outcome-outside-enum', ['MIP-CONF-309'], { receipt: set([['outcome', 'RESOURCE_TRANSITION']]) }, malformed('E_RECEIPT_ENUM'));
  add('receipt-chain-inconsistent', [], { receipt: set([['receipt_seq', 1]]) }, malformed('E_RECEIPT_CHAIN'), 'MIP-OBJ-23 receipt_seq ↔ previous_receipt_core_digest');

  // ---- RFC 3161 anchor (MIP-OBJ-28, MIP-VER-27) and log completeness (MIP-VER-20) ----
  const tsaBroken = (code) => ({ ...ACCEPT, countersign: 'pending', countersigner: 'SIGNATURE_OR_PERMIT_INVALID', key: 'not_evaluated', mandate: 'not_evaluated', proves: 'decision', ceiling: 'decision_countersign', reasons: [code, 'E_COUNTERSIGN_ANCHOR'] });
  add('valid-tsa.v1', ['MIP-CONF-588'], { anchor: null, tsa: {} }, ok('request', { ceiling: 'request_row', countersigner: 'SIGNATURE_VALID', log: 'unproven' }),
    'RFC 3161 token in receipt header 270, anchored as_of with the genTime; the countersignature element 270 is the same token');
  add('tsa-wrong-message-imprint', [], { anchor: null, tsa: { imprint: otherImprint() } }, tsaBroken('E_TSA_IMPRINT'), 'MIP-OBJ-28: the messageImprint is not the SHA-256 of the receipt signature field');
  add('tsa-gentime-after-grace', [], { anchor: null, tsa: { genTime: T0 + 700 }, countersig: { iat: T0 + 710 } },
    { ...ACCEPT, countersign: 'valid', proves: 'decision', ceiling: 'decision_anchor_window' }, 'MIP-VER-27: the genTime is after not_after + anchor_grace (the anchor condition fails)');
  add('tsa-unlisted-source', [], { anchor: null, tsa: { signer: 'def18' } }, tsaBroken('E_ANCHOR_SOURCE'), 'MIP-OBJ-21: the token was not issued by a TSA in the policy anchor_sources (Ed25519 signer)');
  add('tsa-bad-signature', [], { anchor: null, tsa: { badSignature: true } }, tsaBroken('E_ANCHOR_SIGNATURE'), 'RFC 5652 §5.4: the TSA signature is invalid');
  add('tsa-malformed-signed-attributes', [], { anchor: null, tsa: { malformedAttrs: true } }, tsaBroken('E_ANCHOR_FORMAT'),
    'MIP-VER-29 (1.2ak): a DER error in the anchor is a format error, the receipt is unanchored (the P1b Python parity caught the JS exception)');
  // semakor-b-2 (MIP 1.2aw, MIP-DEF-23): the issuerAndSerialNumber sid matched to a certificate of the token, and the P-384 signer
  const ANCHOR_CERT = caCertificate('anchor-tsa.cert.pem');
  const OTHER_CERT = caCertificate('tsa.cert.pem');
  const P384 = p384TsaSigner();
  const ias = (o = {}) => ({ anchor: null, tsa: { sid: 'ias', iasCertificate: ANCHOR_CERT, certificates: [ANCHOR_CERT, OTHER_CERT], ...o } });
  const tsaP384 = (p) => { const c = new Map(p); c.set('anchor_sources', [...p.get('anchor_sources').filter((x) => x.get('kind') !== 'tsa'), M([['kind', 'tsa'], ['name', 'tsa-p384-test'], ['public_key', P384.coseKey]])]); return c; };
  const p384 = (o = {}) => ({ anchor: null, policy: tsaP384, tsa: { signerKey: P384, sid: 'ias', iasCertificate: P384.certificate, certificates: [P384.certificate], ...o } });
  const TSA_OK = ok('request', { ceiling: 'request_row', countersigner: 'SIGNATURE_VALID', log: 'unproven' });
  add('tsa-ias-cert-match', ['MIP-CONF-915'], ias(), TSA_OK,
    'MIP-DEF-23 (1.2aw): an issuerAndSerialNumber sid; the one certificate of the token with that issuer and serial carries the pinned key, so the token anchors the receipt');
  add('tsa-ias-no-certificate', ['MIP-CONF-916'], ias({ certificates: undefined }), tsaBroken('E_ANCHOR_FORMAT'),
    'MIP-DEF-23 (1.2aw): an issuerAndSerialNumber sid and no certificates set: no certificate names the key');
  add('tsa-ias-serial-mismatch', ['MIP-CONF-917'], ias({ serialDelta: 1, certificates: [ANCHOR_CERT] }), tsaBroken('E_ANCHOR_FORMAT'),
    'MIP-DEF-23 (1.2aw): the certificate has the sid issuer and another serialNumber: no certificate matches');
  add('tsa-ias-unpinned-key', ['MIP-CONF-918'], ias({ iasCertificate: OTHER_CERT, certificates: [OTHER_CERT] }), tsaBroken('E_ANCHOR_SOURCE'),
    'MIP-DEF-23 (1.2aw): the matching certificate carries a key the policy anchor_sources does not pin');
  add('tsa-ias-two-matches', ['MIP-CONF-919'], ias({ certificates: [ANCHOR_CERT, ANCHOR_CERT] }), tsaBroken('E_ANCHOR_FORMAT'),
    'MIP-DEF-23 (1.2aw): two certificates of the token have the sid issuer and serial: the key is not decided');
  add('tsa-p384-sha512-valid', ['MIP-CONF-920'], p384(), TSA_OK,
    'MIP-OBJ-28 (1.2aw): ecdsa-with-SHA512 with the pinned P-384 TSA key and the SHA-512 digest anchors the receipt');
  add('tsa-p384-wrong-hash', ['MIP-CONF-921'], p384({ sigHash: 'sha256' }), tsaBroken('E_ANCHOR_SIGNATURE'),
    'MIP-OBJ-28 (1.2aw): the P-384 signature is over SHA-256 while the signer OID names SHA-512: the hash follows the OID');
  add('tsa-p384-key-outside-tsa-role', ['MIP-CONF-922'], { pinIssuerExtra: [P384] }, malformed('E_PIN'),
    'MIP-DEF-23 (1.2aw): a P-384 key is read only as a TSA key; in the pin issuer_keys it is not a supported COSE_Key');
  // semakor-b-3b (MIP 1.2aw): the ecdsa-with-SHA384 profile of the P-384 TSA key
  add('tsa-p384-sha384-valid', ['MIP-CONF-924'], p384({ hash: 'sha384' }), TSA_OK,
    'MIP-OBJ-28 (1.2aw): ecdsa-with-SHA384 with the pinned P-384 TSA key and the SHA-384 digest anchors the receipt');
  add('tsa-p384-sha384-digest-mismatch', ['MIP-CONF-925'], p384({ hash: 'sha384', digestHash: 'sha512' }), tsaBroken('E_ANCHOR_FORMAT'),
    'MIP-OBJ-28 (1.2aw): ecdsa-with-SHA384 with a SHA-512 digestAlgorithm is no signer profile');
  add('valid-log-consistent.v1', ['MIP-CONF-333'], { logConsistency: {} }, ok('request', { ceiling: 'request_row', log: 'proven' }),
    'MIP-VER-20: RFC 6962 §2.1.2 consistency proof from the pinned previous root (2 leaves) to the anchor root (4 leaves)');
  add('log-consistency-bad-proof', [], { logConsistency: { badPath: true } }, ok('request', { log: 'unproven', reasons: ['E_LOG_CONSISTENCY'] }), 'MIP-VER-20: bad consistency proof → unproven');
  add('log-consistency-unpinned-previous', [], { logConsistency: { unpinned: true } }, ok('request', { log: 'unproven', reasons: ['E_LOG_CONSISTENCY'] }),
    'MIP-VER-20: the previous root is not in the verifier pin material → unproven');

  // ---- anchor and envelope (OBJ-28, VER-20, WIRE-15/16/17, VER-29) ----
  add('anchor-invalid-inclusion-proof', ['MIP-CONF-211'], { anchor: { badIndex: 7 } },
    { ...ACCEPT, countersign: 'pending', key: 'not_evaluated', mandate: 'not_evaluated', proves: 'decision', reasons: ['E_ANCHOR_PROOF'] }, 'anchor rejected; the receipt is judged as unanchored');
  add('anchor-forged-log-signature', ['MIP-CONF-211'], { anchor: { forgeRoot: true } },
    { ...ACCEPT, countersign: 'pending', key: 'not_evaluated', mandate: 'not_evaluated', proves: 'decision', reasons: ['E_ANCHOR_SIGNATURE'] }, 'anchor rejected; the receipt is judged as unanchored');
  add('receipt-signature-invalid', ['MIP-CONF-798'], { post: (files) => { files['receipt.cbor'] = flipLastSignatureByte(files['receipt.cbor']); } },
    { exit: 1, executor: 'SIGNATURE_OR_PERMIT_INVALID', issuer: 'SIGNATURE_VALID', proves: 'none', reasons: ['E_SIGNATURE'] });
  add('receipt-bad-signature-and-schema', [], {
    post: (files, { keys, receipt }) => {
      const p = new Map(receipt); p.set('extra_field', 1);
      const arr = decode(signObject(keys.executor, 'receipt', p)); const sig = Uint8Array.from(arr[3]); sig[0] ^= 0x01;
      files['receipt.cbor'] = encode([arr[0], arr[1], arr[2], sig]);
    },
  }, malformed('E_SCHEMA'), 'MIP-VER-29: invalid signature and schema-invalid payload → the receipt cannot be judged (the P1b Python parity caught the JS exception)');
  add('receipt-seq-above-2-53', [], { receipt: set([['receipt_seq', 2n ** 53n], ['previous_receipt_core_digest', fixed('previous-receipt', 32)]]) },
    malformed('E_SCHEMA'), 'MIP 1.2ao 2.1: the uint upper bound is 2^53 − 1; 2^53 is a schema error');
  add('forged-signature-with-complete-effect-claim', [], {
    ...completeEffect,
    post: (files) => { files['receipt.cbor'] = flipLastSignatureByte(files['receipt.cbor']); },
  }, { exit: 1, executor: 'SIGNATURE_OR_PERMIT_INVALID', issuer: 'SIGNATURE_VALID', proves: 'none', ceiling: 'none_invalid_receipt' },
  'MIP 1.2ao VER-29 precedence: forged signature (exit 1) before the complete_effect claim above the row ceiling (MALFORMED)');
  add('receipt-tagged-cose', ['MIP-CONF-798'], { post: (files) => { files['receipt.cbor'] = new Uint8Array([0xd2, ...files['receipt.cbor']]); } }, malformed('E_CBOR'));
  add('as-of-missing', ['MIP-CONF-796'], { asOf: null }, { exit: 3 });
  // MIP 1.2ap U-116 (MIP-VER-30): the optional consume leaf (consume-leaf.cbor), the store root in the bundle log; new bundles
  const leaf = (state, reason, more = {}) => ({ consumeLeaf: { state, reason, ...more } });
  add('consume-leaf-rejected-transition', ['MIP-CONF-838'], { receipt: pipe(set([['outcome', 'TRANSITION_OBSERVED']]), swapClaim('REQUEST_DISPATCHED', 'TRANSITION_OBSERVED')), serverStatements: [{}], ...leaf('REJECTED', 'cas_conflict') },
    malformed('E_CONSUME_LEAF_REJECTED'), 'MIP 1.2ap U-116: TRANSITION_OBSERVED with a REJECTED consume leaf');
  add('consume-leaf-rejected-rt', ['MIP-CONF-839'], { ...transitionTrusted, ...leaf('REJECTED', 'diff_mismatch') }, malformed('E_CONSUME_LEAF_REJECTED'),
    'MIP 1.2ap U-116: proves: resource_transition with a REJECTED consume leaf');
  add('consume-leaf-committed', ['MIP-CONF-840'], { ...leaf('COMMITTED', null) }, ok('request', { ceiling: 'request_row' }),
    'MIP 1.2ap U-116: COMMITTED consume leaf; verdict and proves equal those of valid-request.v1');
  add('consume-leaf-unanchored-root', ['MIP-CONF-849'], { ...leaf('REJECTED', 'cas_conflict', { logged: false }) }, malformed('E_CONSUME_LEAF_ANCHOR'),
    'MIP 1.2ap fix: the store_root of the consume leaf is not the anchored root of the bundle (the log does not contain it); the leaf is not evidence');
  // mip-window-1 (MIP 1.2at U-205, MIP-CONF-893): with a consume leaf the Permit window is measured on the record's attempted_at,
  // and attempted_at <= iat; the Permit window is [T0, T0 + 300] with the 30 s leeway, the anchor and the countersignature after iat
  const late = { anchor: { time: T0 + 450 }, countersig: { iat: T0 + 460 } };
  add('consume-leaf-attempted-before-window', ['MIP-CONF-893'], { ...leaf('COMMITTED', null, { attemptedAt: T0 - 60 }) }, permitInvalid('E_PERMIT_NOT_YET'),
    'MIP 1.2at U-205: the consume leaf attempted_at is before not_before beyond the leeway, the receipt iat inside the window');
  add('consume-leaf-attempted-after-window', ['MIP-CONF-893'], { receipt: set([[6, T0 + 420]]), ...late, ...leaf('COMMITTED', null, { attemptedAt: T0 + 400 }) },
    permitInvalid('E_PERMIT_EXPIRED'), 'MIP 1.2at U-205: the consume leaf attempted_at is after not_after beyond the leeway');
  add('consume-leaf-iat-after-window', ['MIP-CONF-893'], { receipt: set([[6, T0 + 400]]), ...late, ...leaf('COMMITTED', null, { attemptedAt: T0 + 280 }) },
    ok('request', { ceiling: 'request_row' }), 'MIP 1.2at U-205: attempted_at inside the window, the receipt iat after it; the window is measured on attempted_at');
  add('consume-leaf-attempted-after-iat', ['MIP-CONF-893'], { ...leaf('COMMITTED', null, { attemptedAt: T0 + 90 }) }, permitInvalid('E_ATTEMPTED_AFTER_IAT'),
    'MIP 1.2at U-205: the consume leaf attempted_at (T0 + 90) is later than the receipt iat (T0 + 60), both inside the window');
  // schema-2 (MIP 1.2as U-197, MIP-CONF-868): the leaf record is the 2.1 consume record (the store writer's rule, src/consume-record.js);
  // the proofs hold over the changed bytes (the verifier-parity review, the three proof-consistent rows), so only the record check rejects
  const edited = (state, reason, edit) => leaf(state, reason, { recordEdit: (r) => edit(new Map(r)) });
  add('consume-leaf-record-extra-key', ['MIP-CONF-868'], edited('COMMITTED', null, (r) => r.set('extra_inner', 1)), malformed('E_CONSUME_LEAF_SCHEMA'),
    'MIP 1.2as U-197: a consume leaf record with a key outside the 2.1 row (extra_inner); the store and log proofs hold');
  add('consume-leaf-record-missing-outcome', ['MIP-CONF-868'], edited('COMMITTED', null, (r) => { r.delete('outcome'); return r; }), malformed('E_CONSUME_LEAF_SCHEMA'),
    'MIP 1.2as U-197: a consume leaf record without the outcome field of the 2.1 row; the store and log proofs hold');
  add('consume-leaf-record-reason-not-in-enum', ['MIP-CONF-868'], edited('REJECTED', 'other', (r) => r.set('reason', 'not_in_enum')), malformed('E_CONSUME_LEAF_SCHEMA'),
    'MIP 1.2as U-197: a REJECTED consume leaf record whose reason is outside the closed MIP-OBJ-26 enum; the store and log proofs hold');
  // MIP 1.2aq U-160 (MIP-PROTO-22): the revocation window = Permit TTL; the snapshot predates the revocation, so it passes
  add('revocation-after-snapshot-within-ttl', ['MIP-CONF-112'], { kss: { presented: [...DEFAULT_KSS, { id: 'kss-3', previous: 'kss-2', iat: T0 + 50 }] } }, ok('request'),
    'MIP 1.2aq U-160: the executor key was revoked at T0 + 100, the newest presented snapshot (kss-3, T0 + 50) still shows it active; within the TTL window the activation passes (MIP-PROTO-22)');
  // MIP 1.2aq U-164 (MIP-SOLO-8): the solo profile receipt with the `solo` field; the non-verdict `solo` field of the 5.1 output
  add('solo-profile-receipt', ['MIP-CONF-109'], {
    receipt: set([['solo', M([['profile', 'solo'], ['substitutes', ['second_hardware_key', 'timelock']], ['credential_id', fixed('solo-second-key', 16)]])]]),
  }, ok('request', { solo: { profile: 'solo', substitutes: ['second_hardware_key', 'timelock'], credential_id: Buffer.from(fixed('solo-second-key', 16)).toString('base64url') } }),
  'MIP 1.2aq U-164: solo profile with the second hardware key and timelock; verdict and proves equal those of valid-request.v1');
  // schema-1 (MIP 1.2as U-196, MIP-CONF-867): the spec version in the protected header of the 2.1 objects (must-understand by crit,
  // RFC 9052 §3.1) and the bundle format version in pin.json; the earlier bundles carry neither and read as 1.2ar
  const unknownVersion = (...reasons) => ({ exit: 2, executor: 'UNKNOWN_PROFILE_VERSION', issuer: 'UNKNOWN_PROFILE_VERSION', reasons });
  add('spec-version-1.2ar', ['MIP-CONF-867'], { spec: '1.2ar', pinSpec: '1.2ar' }, ok('request', { ceiling: 'request_row' }),
    'MIP 1.2as U-196: every 2.1 object carries spec_version "1.2ar" under crit, pin.json the same bundle version; verdict and proves equal those of valid-request.v1');
  add('spec-version-unknown-receipt', ['MIP-CONF-867'], { spec: { receipt: '9.9zz' } }, unknownVersion('E_SPEC_VERSION_UNSUPPORTED'),
    'MIP 1.2as U-196: a receipt spec version the verifier does not know: UNKNOWN_PROFILE_VERSION (MIP-VER-21), not a schema error');
  add('spec-version-unknown-pin', ['MIP-CONF-867'], { pinSpec: '9.9zz' }, unknownVersion('E_SPEC_VERSION_UNSUPPORTED'),
    'MIP 1.2as U-196: a bundle format version the verifier does not know (pin.json spec_version): UNKNOWN_PROFILE_VERSION');
  add('spec-version-unknown-server-statement', ['MIP-CONF-867'], { ...transitionTrusted, spec: { 'server-statement': '9.9zz' } }, unknownVersion('E_SPEC_VERSION_UNSUPPORTED'),
    'MIP 1.2as U-196: a resource_transition receipt whose DEF-18 server statement alone carries a spec version the verifier does not know: UNKNOWN_PROFILE_VERSION, not SIGNATURE_VALID');
  add('spec-version-without-crit', ['MIP-CONF-867'], {
    post: (files, { keys, receipt }) => {
      // the spec version without crit: the protected header {1, 4, 16, "spec_version"} signed as such (not must-understand)
      const pb = encode(M([[1, -9], [4, keys.executor.kid], [16, 'application/vnd.riftseal.receipt.v1+cwt'], ['spec_version', '1.2ar']]));
      const payload = encode(receipt);
      files['receipt.cbor'] = encode([pb, new Map(), payload, keys.executor.signRaw(sigStructure(pb, payload))]);
    },
  }, malformed('E_PROTECTED'), 'MIP 1.2as U-196: a spec version that crit does not name is not accepted (RFC 9052 §3.1): the receipt is MALFORMED');

  // schema-3 (MIP 1.2as U-198, MIP-CONF-869): receipts of table version 1.2as (the four fields of D8) on a hosted git target, with the
  // owner-signed writer baseline element; the bundle format version 1.2as in pin.json; the negatives on the enforce form
  const v12as = (receipt, more = {}) => ({ spec: '1.2as', pinSpec: '1.2as', permit: gitPermit, receipt: pipe(transitionAs12, receipt), post: withBaseline, ...more });
  add('receipt-1.2as-enforce', ['MIP-CONF-869'], v12as(enforceGit), ok('request', { ceiling: 'request_row' }),
    'MIP 1.2as U-198: an enforce (required_check_post) receipt of table version 1.2as: writer count 0 with INVENTORY_CLEAN, the observed transition (observed_tip_oid, observed_via push) and the writer baseline digest of the bundle element');
  add('receipt-1.2as-observe', ['MIP-CONF-869'], v12as(pipe(observeReceipt, set([['observed_via', 'poll']]))), ok('decision', { ceiling: 'decision_observe' }),
    'MIP 1.2as U-198: an observe receipt of table version 1.2as (new_tip_oid null, the observed transition by a poll, writer count 0 with INVENTORY_CLEAN)');
  // mip-window-1 (MIP 1.2at U-206, MIP-CONF-894): merge_group_size is informational, an integer or null (null: not measured, the
  // hosted check's truncated compare on an attesting store); the binding is the tree and the parent
  const observePoll = (more) => v12as(pipe(observeReceipt, set([['observed_via', 'poll'], ...more])));
  add('receipt-merge-group-size-null-observe', ['MIP-CONF-894'], observePoll([['merge_group_size', null]]), ok('decision', { ceiling: 'decision_observe' }),
    'MIP 1.2at U-206: the observe receipt of the hosted check with merge_group_size null (the PR count not measured); verdict and proves equal those of receipt-1.2as-observe');
  add('receipt-merge-group-size-zero', ['MIP-CONF-894'], observePoll([['merge_group_size', 0]]), malformed('E_MERGE_GROUP_SIZE'),
    'mip-window-1b (Grok 4): merge_group_size 0, an integer below 1, on the hosted observe receipt: E_MERGE_GROUP_SIZE, a schema error as with required_check_post (null, or an integer not below 1)');
  add('receipt-merge-group-size-text', ['MIP-CONF-894'], observePoll([['merge_group_size', '1']]), malformed('E_SCHEMA'),
    'MIP 1.2at U-206: merge_group_size neither an integer nor null (the text "1"): a schema error');
  add('receipt-1.2as-missing-field', ['MIP-CONF-869'], v12as(pipe(enforceGit, (r) => { const c = new Map(r); c.delete('writers_outside_executor_at_consumption'); return c; })), malformed('E_SCHEMA'),
    'MIP 1.2as U-198: a 1.2as receipt without writers_outside_executor_at_consumption (required, nullable): a schema error');
  add('receipt-1.2as-inventory-clean-writers', ['MIP-CONF-869'], v12as(pipe(enforceGit, set([['writers_outside_executor_at_consumption', 1]]))), malformed('E_CLAIM_BASIS'),
    'MIP 1.2as U-198: INVENTORY_CLEAN with one writer outside the executor at consumption (MIP-OBJ-41)');
  add('receipt-1.2as-inventory-clean-unread', ['MIP-CONF-869'], v12as(pipe(enforceGit, set([['writers_outside_executor_at_consumption', null]]))), malformed('E_CLAIM_BASIS'),
    'MIP 1.2as U-198: INVENTORY_CLEAN with an unread writer count (null is not zero, MIP-OBJ-41)');
  add('receipt-1.2as-transition-null-tip', ['MIP-CONF-869'], v12as(pipe(enforceGit, set([['observed_tip_oid', null], ['observed_via', null]]))), malformed('E_CLAIM_BASIS'),
    'MIP 1.2as U-198: TRANSITION_OBSERVED on a git target with a null observed_tip_oid (MIP-OBJ-41)');
  add('receipt-1.2as-observed-without-pair', ['MIP-CONF-869'], v12as(pipe(enforceGit, set([['observed_via', null]]))), malformed('E_RECEIPT_FIELD'),
    'MIP 1.2as U-198: observed_tip_oid without observed_via (both null or both set, MIP-OBJ-41)');
  add('receipt-1.2as-baseline-digest-mismatch', ['MIP-CONF-869'], v12as(pipe(enforceGit, set([['writer_baseline_digest', fixed('other-baseline', 32)]]))), malformed('E_WRITER_BASELINE_DIGEST'),
    'MIP 1.2as U-198: the writer-baseline element payload digest is not the receipt writer_baseline_digest');
  // schema-3b: the observed fields off a git target (the golden Permit target_scope is the MCP/HTTP form) and two different tips
  add('receipt-1.2as-observed-on-mcp-target', ['MIP-CONF-869'], v12as(set([['merge_group_size', null]]), { permit: undefined }), malformed('E_RECEIPT_FIELD'),
    'MIP 1.2as U-198: TRANSITION_OBSERVED with the observed pair on an MCP target (target_scope without ref): the observed fields are set only on a git target (MIP-OBJ-41)');
  add('receipt-1.2as-enforce-tip-mismatch', ['MIP-CONF-869'], v12as(pipe(enforceGit, set([['new_tip_oid', fixed('git/other-tip', 20)]]))), malformed('E_RECEIPT_FIELD'),
    'MIP 1.2as U-198: an enforce receipt whose new_tip_oid and observed_tip_oid name different tips (MIP-OBJ-41)');
  add('receipt-1.2as-baseline-absent', ['MIP-CONF-869'], v12as(enforceGit, { post: undefined }), ok('request', { ceiling: 'request_row' }),
    'MIP 1.2as U-198: without the writer-baseline element the receipt is judged as before (the digest is the executor statement alone)');

  // schema-4 (MIP 1.2at U-200, MIP-DEF-22, MIP-OBJ-46): the owner key change chain, bundle format 1.2at. The mandate history has one
  // element per key; a key change's mandate_history_head names the last element of the outgoing key, and the policy (the same
  // payload) and the newest mandate are signed with the end of the chain
  const V1 = fixed('rotation/mandate-v1', 32); const V2 = fixed('rotation/mandate-v2', 32);
  const DAY = 86400;
  const v1Own = { version: 1, validFrom: T0 - 3 * DAY, digest: V1, signer: 'owner' };
  const rotated = (signer, own, keyChanges, more = {}) => ({
    pinSpec: '1.2at', keyChanges, mandate: set([['mandate_version', own.length]]), mandateSigner: signer, policySigner: signer,
    history: { own }, ...more,
  });
  const planned1 = (more = {}, change = {}) => rotated('owner2', [v1Own, { version: 2, validFrom: T0 - DAY, digest: 'self', previous: V1, signer: 'owner2' }],
    [{ generation: 0, signer: 'owner', successor: 'owner2', reason: 'planned', head: V1, ...change }], more);
  add('rotation-planned-1', ['MIP-CONF-871'], planned1(), ok('request'),
    'MIP 1.2at U-200: one planned key change signed with the pinned owner key; the policy (same payload), the new mandate version and its history element signed with the successor key');
  add('rotation-planned-old-receipt', ['MIP-CONF-871'], {
    pinSpec: '1.2at', policySigner: 'owner2',
    keyChanges: [{ generation: 0, signer: 'owner', successor: 'owner2', reason: 'planned', head: 'self' }],
    history: { own: [{ version: 1, validFrom: T0 - DAY, digest: 'self', signer: 'owner' }, { version: 2, validFrom: T0 + 1000, digest: V2, previous: 'self', signer: 'owner2' }] },
  }, ok('request'), 'MIP 1.2at U-200: a receipt of the earlier mandate (signed with the pinned key, the head of the key change); the newer element of the successor key is valid only after the as_of');
  add('rotation-planned-2', ['MIP-CONF-872'], rotated('owner3', [v1Own, { version: 2, validFrom: T0 - 2 * DAY, digest: V2, previous: V1, signer: 'owner2' }, { version: 3, validFrom: T0 - DAY, digest: 'self', previous: V2, signer: 'owner3' }],
    [{ generation: 0, signer: 'owner', successor: 'owner2', head: V1 }, { generation: 1, signer: 'owner2', successor: 'owner3', head: V2 }]), ok('request'),
  'MIP 1.2at U-200: two planned key changes, the second bound to the first by its 2.2 input digest; the mandate of the third key');
  add('rotation-compromise', ['MIP-CONF-873'], planned1({ pinRecovery: 'recovery' }, { signer: 'recovery', reason: 'compromise' }), ok('request'),
    'MIP 1.2at U-200: a compromise key change signed with the pinned recovery key alone (pin recovery_keys)');
  // the negatives (MIP-OBJ-46)
  add('rotation-generation-skipped', ['MIP-CONF-874'], rotated('owner3', [v1Own, { version: 2, validFrom: T0 - 2 * DAY, digest: V2, previous: V1, signer: 'owner2' }, { version: 3, validFrom: T0 - DAY, digest: 'self', previous: V2, signer: 'owner3' }],
    [{ generation: 0, signer: 'owner', successor: 'owner2', head: V1 }, { generation: 2, signer: 'owner2', successor: 'owner3', head: V2 }]), permitInvalid('E_KEY_CHANGE_GENERATION', 'E_MANDATE_SIGNER'),
  'MIP 1.2at U-200: generation 0, then 2: the chain ends at generation 0, and the mandate of the third key does not open');
  add('rotation-planned-foreign-signer', ['MIP-CONF-875'], planned1({}, { signer: 'rogueOwner' }), permitInvalid('E_KEY_CHANGE_SIGNER', 'E_MANDATE_SIGNER'),
    'MIP 1.2at U-200: a planned key change signed with a key that is neither the pinned owner key nor the recovery key');
  add('rotation-compromise-old-owner', ['MIP-CONF-876'], planned1({ pinRecovery: 'recovery' }, { reason: 'compromise' }), permitInvalid('E_KEY_CHANGE_REASON_SIGNER', 'E_MANDATE_SIGNER'),
    'MIP 1.2at U-200: a compromise key change signed with the outgoing (stolen) owner key, not the recovery key');
  add('rotation-planned-recovery-signer', ['MIP-CONF-876'], planned1({ pinRecovery: 'recovery' }, { signer: 'recovery' }), permitInvalid('E_KEY_CHANGE_REASON_SIGNER', 'E_MANDATE_SIGNER'),
    'MIP 1.2at U-200: a planned key change signed with the recovery key');
  add('rotation-digest-break', ['MIP-CONF-877'], rotated('owner3', [v1Own, { version: 2, validFrom: T0 - 2 * DAY, digest: V2, previous: V1, signer: 'owner2' }, { version: 3, validFrom: T0 - DAY, digest: 'self', previous: V2, signer: 'owner3' }],
    [{ generation: 0, signer: 'owner', successor: 'owner2', head: V1 }, { generation: 1, signer: 'owner2', successor: 'owner3', head: V2, previous: fixed('rotation/other-change', 32) }]), permitInvalid('E_KEY_CHANGE_DIGEST', 'E_MANDATE_SIGNER'),
  'MIP 1.2at U-200: generation 1 whose previous_change_digest is not the input digest of generation 0');
  add('rotation-generation-0-digest', ['MIP-CONF-877'], planned1({}, { previous: fixed('rotation/before-the-first', 32) }), permitInvalid('E_KEY_CHANGE_DIGEST', 'E_MANDATE_SIGNER'),
    'MIP 1.2at U-200: generation 0 with a non-null previous_change_digest');
  add('rotation-compromise-no-recovery', ['MIP-CONF-878'], planned1({}, { signer: 'recovery', reason: 'compromise' }), permitInvalid('E_KEY_CHANGE_RECOVERY_MISSING', 'E_MANDATE_SIGNER'),
    'MIP 1.2at U-200: a compromise key change in a bundle whose pin names no recovery key');
  add('rotation-history-outgoing-after-head', ['MIP-CONF-879'], planned1({ history: { own: [v1Own, { version: 2, validFrom: T0 - DAY, digest: 'self', previous: V1, signer: 'owner2' }],
    presented: [{ version: 3, validFrom: T0 - 3600, digest: fixed('rotation/forged-v3', 32), previous: 'self', signer: 'owner' }] } }), permitInvalid('E_KEY_CHANGE_ERA'),
  'MIP 1.2at U-200: a presented history element after the head, signed with the outgoing key and dated before the as_of (what a stolen key could add): refused by its place in the chain');
  add('rotation-head-unknown', ['MIP-CONF-879'], planned1({}, { head: fixed('rotation/no-such-element', 32) }), permitInvalid('E_KEY_CHANGE_HEAD', 'E_KEY_CHANGE_ERA'),
    'MIP 1.2at U-200: a mandate_history_head that names no element of the mandate history');
  add('rotation-new-key-without-change', ['MIP-CONF-880'], rotated('owner2', [v1Own, { version: 2, validFrom: T0 - DAY, digest: 'self', previous: V1, signer: 'owner2' }], []), permitInvalid('E_MANDATE_SIGNER'),
    'MIP 1.2at U-200: the mandate, the policy and the history element of another owner key, without a key change: E_MANDATE_SIGNER as before');
  add('rotation-key-change-without-spec-version', ['MIP-CONF-881'], planned1({}, { spec: null }), permitInvalid('E_SCHEMA', 'E_MANDATE_SIGNER'),
    'MIP 1.2at U-200: a key change without the spec version (the 1.2ar table has no key change row): a schema error, the chain ends before it');
  add('rotation-key-change-reason-not-in-enum', ['MIP-CONF-881'], planned1({}, { reason: 'routine' }), permitInvalid('E_SCHEMA', 'E_MANDATE_SIGNER'),
    'MIP 1.2at U-200: a key change whose reason is outside its enum');
  // schema-4b (1.2at U-200): the pin of the bundle format 1.2at: one owner key (the chain's root), a recovery key that is not it
  add('rotation-pin-two-owner-keys', ['MIP-CONF-880'], planned1({ pinOwners: ['owner', 'owner2'] }), malformed('E_PIN'),
    'MIP 1.2at U-200: a pin of the bundle format 1.2at with two owner keys (the second the successor): E_PIN, owner_keys is the root with one key');
  add('rotation-recovery-equals-owner', ['MIP-CONF-878'], planned1({ pinRecovery: 'owner' }, { signer: 'owner', reason: 'compromise' }), malformed('E_PIN'),
    'MIP 1.2at U-200: a pin whose recovery key is its owner key (a stolen owner key would sign a compromise key change): E_PIN');
  add('rotation-history-tail', ['MIP-CONF-879'], rotated('owner3', [{ version: 3, validFrom: T0 - DAY, digest: 'self', previous: V2, signer: 'owner3' }],
    [{ generation: 0, signer: 'owner', successor: 'owner2', head: V1 }, { generation: 1, signer: 'owner2', successor: 'owner3', head: V2 }]), permitInvalid('E_KEY_CHANGE_HEAD'),
  'MIP 1.2at U-200: both key changes, but the pin holds only the newest mandate history element: the heads are not on the chain, E_KEY_CHANGE_HEAD (the bundle or the pin carries the history up to the first head)');
  // semakor-a-2 (MIP 1.2av, MIP-VER-32): the receipt chain head of the pin; the head names a receipt_seq and the receipt-core digest
  const AT_HEAD = { relation: 'at_head', membership: 'proven' };
  add('chain-head-at-head', ['MIP-CONF-899'], withHead((d) => ({ receipt_seq: 0, receipt_digest: hexOf(d.receipt_core), as_of: T0 + 300 })), ok('request', { ceiling: 'request_row', chainHead: AT_HEAD }),
    'MIP 1.2av: the pin head names the receipt_seq and the receipt-core digest of this receipt: at_head, membership proven; the verdict is that of valid-request.v1');
  add('chain-head-below', ['MIP-CONF-900'], withHead(() => ({ receipt_seq: 3, receipt_digest: hexOf(fixed('chain-head/later', 32)), as_of: T0 + 300 })), ok('request', { ceiling: 'request_row', chainHead: { relation: 'below_head', membership: 'unproven' } }),
    'MIP 1.2av: the receipt_seq 0 is below the head\'s 3: below_head, membership unproven by the head alone');
  add('chain-head-beyond', ['MIP-CONF-901'], {
    receipt: set([['receipt_seq', 2], ['previous_receipt_core_digest', fixed('chain-head/previous', 32)]]),
    ...withHead(() => ({ receipt_seq: 1, receipt_digest: hexOf(fixed('chain-head/earlier', 32)), as_of: T0 + 300 })),
  }, ok('request', { ceiling: 'request_row', chainHead: { relation: 'beyond_head', membership: 'unproven' } }),
  'MIP 1.2av: a receipt with receipt_seq 2 (a previous_receipt_core_digest, MIP-OBJ-23) beyond the head\'s 1: beyond_head, membership unproven');
  add('chain-head-mismatch', ['MIP-CONF-902'], withHead(() => ({ receipt_seq: 0, receipt_digest: hexOf(fixed('chain-head/other-receipt', 32)), as_of: T0 + 300 })),
    { exit: 1, executor: 'SIGNATURE_OR_PERMIT_INVALID', issuer: 'SIGNATURE_VALID', proves: 'none', reasons: ['E_RECEIPT_CHAIN_HEAD'] },
    'MIP 1.2av: the head names this receipt_seq with another receipt-core digest: E_RECEIPT_CHAIN_HEAD, the receipt is not acceptable (exit 1)');
  add('chain-head-bad-shape', ['MIP-CONF-903'], withHead((d) => ({ receipt_seq: -1, receipt_digest: hexOf(d.receipt_core), as_of: T0 + 300 })), malformed('E_PIN'),
    'MIP 1.2av: a head whose receipt_seq is not an integer from 0 to 2^53 − 1: E_PIN, the bundle is not assessable (exit 2)');
  // semakor-a-3b (MIP 1.2av, MIP-VER-33): the Permit decision of table version 1.2av; the bundle does not carry the request, so an
  // automatic Permit proves at most decision
  const PATTERN = 'ui-confirm';
  const pattern = (flags) => M([['name', PATTERN], ['host', 'api.example.test'], ['method', 'POST'], ['route_template', '/confirm'], ...flags]);
  const F2_EXACT = [['idempotent', true], ['reversibility', 'exact'], ['translator', 'F2']];
  const autoBundle = ({ allowlist = [PATTERN], flags = F2_EXACT, permit = id } = {}) => ({
    spec: { permit: '1.2av' },
    policy: set([['interactive_patterns', [pattern(flags)]]]),
    mandate: (m) => { const c = new Map(m); c.set('scope', new Map(c.get('scope')).set('auto_permit_allowlist', allowlist)); return c; },
    approvals: () => [],
    permit: pipe(set([['approvals_satisfied', false], ['decision', 'auto'], ['auto_pattern', PATTERN]]), permit),
    receipt: set([['decision', 'auto']]),
  });
  const humanBundle = (permit, extra = {}) => ({ spec: { permit: '1.2av' }, permit, ...extra });
  add('auto-listed-decision-only', ['MIP-CONF-904'], autoBundle(), ok('decision', { ceiling: 'decision_auto' }),
    'MIP 1.2av: an automatic Permit under a listed, idempotent, exact, F2 pattern: valid, proves at most decision (decision_auto: the request is not in the bundle)');
  add('auto-pattern-unlisted', ['MIP-CONF-905'], autoBundle({ allowlist: ['pattern-not-bound-by-the-digests'] }), permitInvalid('E_PERMIT_AUTO'),
    'MIP 1.2av: the hotfix-011 bundle: decision auto, the auto_pattern is not on the mandate\'s allowlist (the allowlist names another pattern)');
  add('auto-pattern-flags-missing', ['MIP-CONF-906'], autoBundle({ flags: [['idempotent', false], ['reversibility', 'none'], ['translator', 'F1']] }), permitInvalid('E_PERMIT_AUTO'),
    'MIP 1.2av: the auto_pattern is listed, but the policy\'s pattern is not idempotent, exact and F2');
  add('permit-decision-missing', ['MIP-CONF-907'], humanBundle(id), permitInvalid('E_PERMIT_DECISION'),
    'MIP 1.2av: a Permit of table version 1.2av without decision');
  add('human-with-auto-pattern', ['MIP-CONF-908'], humanBundle(set([['decision', 'human'], ['auto_pattern', PATTERN]])), permitInvalid('E_PERMIT_DECISION'),
    'MIP 1.2av: a human Permit that carries an auto_pattern');
  add('receipt-decision-mismatch', ['MIP-CONF-909'], humanBundle(set([['decision', 'human']]), { receipt: set([['decision', 'auto']]) }), permitInvalid('E_PERMIT_DECISION'),
    'MIP 1.2av: a human Permit (with its approvals) and a receipt with decision auto');
  return S;
}

const id = (x) => x;
const hexOf = (b) => Buffer.from(b).toString('hex');
/** semakor-a-2: the bundle options that put a receipt_chain_head into pin.json (built from the bundle's digests). */
function withHead(head) {
  return { post: (files, { d }) => { files['pin.json'] = { ...files['pin.json'], receipt_chain_head: head(d) }; } };
}

let KEYS_FOR_REGISTER = null;
/** The register entry for a named test key (the scenario runner sets the key set). */
function keyEntryOf(name) { return keyEntry(KEYS_FOR_REGISTER[name]); }
export function bindKeys(keys) { KEYS_FOR_REGISTER = keys; }

function mandateBytes(keys, d) { return d.mandateBytes; }

function signRawPayload(key, slug, payloadBytes) {
  return signObject(key, slug, decode(payloadBytes));
}

function flipLastSignatureByte(bytes) {
  const arr = decode(bytes);
  const sig = Uint8Array.from(arr[3]);
  sig[sig.length - 1] ^= 0x01;
  return encode([arr[0], arr[1], arr[2], sig]);
}
