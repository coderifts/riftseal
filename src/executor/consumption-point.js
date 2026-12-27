// The executor-side consumption point (part of the executor stub, MIP-PROTO-11 order): (0) local check (the installed
// mandate digest, the hash computed from its own `target_scope`), (1) activation at the issuer (no store write), (2) ATTEMPTED
// record in the store, only then the effect, then COMMITTED or REJECTED. Rejections in the activation phase are recorded by its own
// activation audit record (MIP-OBJ-42), not the store; a repeat for an already consumed jti is an idempotent read of the record.
import { targetScopeHash, targetScopeIssue } from '../issuer/activation.js';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { TYP } from '../issuer/constants.js';
import { Rejection } from '../issuer/rejection.js';

const has = (list, b) => list.some((x) => same(x, b));

const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
/** The outcomes of a COMMITTED record: the executor's observation after the send began (MIP-OBJ-39, U-182). */
const DISPATCHED = Object.freeze(['REQUEST_DISPATCHED', 'TRANSITION_OBSERVED']);

export class ConsumptionPoint {
  /**
   * @param o { id, store, lease: () => lease, activate: async (Map) => { status, body }, mandateDigest, mandate (payload), targetScope,
   *   now, timeErrorBound, anchorGrace, clock (P5b, src/time/nts.js TrustedClock; without it the fixed timeErrorBound),
   *   revocation (P5c, { fetch, issuerKey }: the source of the local revocation snapshot, MIP-PROTO-21),
   *   aud (P9, MIP-PROTO-24: the consumer's own identifier; if given, the Permit `aud` is matched to it byte for byte),
   *   keyStatus (P9, { fetch, issuerKey }: the source of the issuer key status snapshot, MIP-PROTO-23),
   *   trace (P9: if true, the step order in the `steps` list, MIP-PROTO-11), faults (P9: only for fault injection in tests) }
   */
  constructor(o) {
    Object.assign(this, o);
    this.audit = [];
    this.steps = [];
  }

  #step(name, jti) { if (this.trace) this.steps.push({ step: name, jti: Buffer.from(jti).toString('hex') }); }

  /** P9 (MIP-PROTO-23): the issuer key that signed the Permit is active at consumption time; null if valid, otherwise the detail. */
  #keyStatusCheck(permitBytes) {
    if (!this.keyStatus) return null;
    let kss;
    try { kss = decode(coseVerify(this.keyStatus.fetch(), this.keyStatus.issuerKey, { expectedTyp: TYP['key-status-snapshot'] }).payload); } catch {
      return 'E_SIGNER_UNKNOWN';
    }
    let kid;
    try { kid = decode(decode(permitBytes)[0]).get(4); } catch { return 'E_PERMIT_FORMAT'; }
    const st = kss.get('key_states').find((k) => same(k.get('kid'), kid));
    if (!st) return 'E_KEY_UNKNOWN';
    return st.get('status') === 'active' ? null : `E_KEY_${String(st.get('status')).toUpperCase()}`;
  }

  #auditDenied(permit, reason, retry, detail = null) {
    // `detail` is set only on time check (P5b) rejections; the shape of the other audit records is unchanged (MIP-OBJ-42)
    this.audit.push({ jti: permit.get(7), package_digest: permit.get('package_digest'), at: this.now(), reason, retry, ...(detail ? { detail } : {}) });
    return { activated: false, reason, retry, ...(detail ? { detail } : {}) };
  }

  /**
   * P5b (MIP-PROTO-41): with a trusted clock, the time and `time_error_bound` come from independent NTS sources; no activation with an
   * unreachable or non-independent source, an exceeded bound, or a Permit expired according to the trusted time.
   */
  #trustedTime(permit) {
    if (!this.clock) return { ok: true, timeErrorBound: this.timeErrorBound, now: this.now() };
    let t;
    try { t = this.clock.read(); } catch (e) { return { ok: false, detail: e.code ?? 'E_TIME' }; }
    // a zero or non-integer bound means a faulty clock (MIP-PROTO-41: at least δ/2; MIP-CONF-457)
    if (!Number.isSafeInteger(t.timeErrorBound) || t.timeErrorBound <= 0) return { ok: false, detail: 'E_TIME_ERROR_BOUND_ZERO' };
    if (t.now > permit.get(4) || t.now < permit.get(5)) return { ok: false, detail: 'E_PERMIT_TIME_TRUSTED' };
    return { ok: true, timeErrorBound: t.timeErrorBound, now: t.now };
  }

  /** (0) local check: on a mismatch, no consumption and no issuer request (MIP-PROTO-11 (0)). */
  localCheck(permit, evidencePayloadHash, ownTargetScope = this.targetScope) {
    if (!this.mandateDigest || !same(permit.get('mandate_digest'), this.mandateDigest)) return false;
    if (this.mandate && (this.now() >= this.mandate.get(4) || this.now() < this.mandate.get(5))) return false; // expired installed mandate (MIP-DEF-21)
    // deploy-gate-1 (MIP 1.2az): a consumer whose own target depends on the event (the deployment gate: the environment the job waits
    // on) gives it per consumption; the match against the Permit and the evidence is the same
    const own = targetScopeHash(ownTargetScope);
    return same(own, evidencePayloadHash) && same(own, targetScopeHash(permit.get('target_scope')));
  }

  /**
   * P5c (MIP-PROTO-21, MIP-PROTO-20): with a local revocation snapshot source (`revocation: { fetch: () => COSE bytes, issuerKey }`)
   * the single revocation check before activation is the snapshot: an object signed by the issuer, no older than the Permit TTL
   * (not_after − not_before) measured against the trusted time, that does not list the jti, has no newer policy or mandate epoch, and
   * does not name this store's writer epoch. The detail codes are the verifier's (E_SIGNER_UNKNOWN, E_SNAPSHOT_STALE, E_REVOKED_JTI,
   * E_REVOKED_EPOCH, E_REVOKED_WRITER_EPOCH). Without a source the consumption point works as before (the issuer checks).
   */
  #snapshotCheck(permit, now) {
    if (!this.revocation) return null;
    let p;
    try { p = decode(coseVerify(this.revocation.fetch(), this.revocation.issuerKey, { expectedTyp: TYP['revocation-snapshot'] }).payload); } catch {
      return { detail: 'E_SIGNER_UNKNOWN', retry: 'allowed' };
    }
    if (now - p.get(6) > permit.get(4) - permit.get(5)) return { detail: 'E_SNAPSHOT_STALE', retry: 'allowed' };
    if (has(p.get('revoked_jtis'), permit.get(7))) return { detail: 'E_REVOKED_JTI', retry: 'none' };
    if (permit.get('policy_epoch') < p.get('policy_epoch') || permit.get('mandate_epoch') < p.get('mandate_epoch')) return { detail: 'E_REVOKED_EPOCH', retry: 'none' };
    const epoch = this.lease().epoch;
    if (p.get('revoked_writer_epochs').some((x) => x.get('store_id') === this.store.storeId && x.get('writer_epoch') === epoch)) return { detail: 'E_REVOKED_WRITER_EPOCH', retry: 'none' };
    return null;
  }

  /**
   * @param o { permitBytes, permit (payload), evidence (COSE), targetScopeHash, ownTargetScope (deploy-gate-1: the consumer's own
   *   target of this consumption; default the consumption point's), effect: async () => outcome,
   *   check: 'consume' | 'read', runId, git, crashAt (the ATTEMPTED), commitCrashAt (the COMMITTED mutation) }
   */
  async consume(o) {
    const { permit } = o;
    const tt = this.#trustedTime(permit);
    if (!tt.ok) return this.#auditDenied(permit, 'activation_denied', 'allowed', tt.detail);
    o = { ...o, trusted: tt };
    const snap = this.#snapshotCheck(permit, tt.now);
    if (snap) return this.#auditDenied(permit, 'activation_denied', snap.retry, snap.detail);
    // P9 (MIP-PROTO-24): the `aud` is matched byte for byte to the consumer's own identifier, without an issuer request
    if (this.aud !== undefined && permit.get(3) !== this.aud) return this.#auditDenied(permit, 'activation_denied', 'none', 'E_AUDIENCE_MISMATCH');
    const key = this.#keyStatusCheck(o.permitBytes);
    if (key) return this.#auditDenied(permit, 'activation_denied', 'none', key);
    // P9 (MIP-OBJ-40): a target_scope schema error (unsorted tables) at the local check, without an issuer request
    if (targetScopeIssue(permit.get('target_scope'))) return this.#auditDenied(permit, 'activation_denied', 'none', 'E_TARGET_SCOPE_SCHEMA');
    if (!this.localCheck(permit, o.targetScopeHash, o.ownTargetScope ?? this.targetScope)) return this.#auditDenied(permit, 'activation_denied', 'none');
    if (this.faults?.attemptBeforeActivation) { this.#step('attempted', permit.get(7)); this.store.attempt(this.#record(o), this.lease(), { crashAt: o.crashAt }); }
    const existing = this.store.recordOf(permit.get(7));
    if (existing) return { activated: false, idempotent: true, record: existing };
    let resp;
    try {
      resp = await this.activate(new Map([
        ['mip_version', permit.get('mip_version')], ['permit', o.permitBytes], ['evidence', o.evidence], ['package_digest', permit.get('package_digest')],
        ['store_id', this.store.storeId], ['writer_epoch', this.lease().epoch], ['check', o.check ?? 'consume'], ['run_id', o.runId ?? null], ['git', o.git ?? null],
      ]));
    } catch {
      return this.#auditDenied(permit, 'issuer_unreachable', 'allowed');
    }
    // MIP 1.2ap U-75 (MIP-OBJ-42): the issuer's bodiless HTTP 400 response is `request_rejected` (MIP-WIRE-18), not unreachability
    if (resp.status === 400) return this.#auditDenied(permit, 'request_rejected', 'none');
    if (resp.status !== 200 || !resp.body) return this.#auditDenied(permit, 'issuer_unreachable', 'allowed');
    if (resp.body.get('activated') !== true) return this.#auditDenied(permit, 'activation_denied', resp.body.get('retry'));
    this.#step('activated', permit.get(7));
    if ((o.check ?? 'consume') === 'read') return { activated: true, read: true };
    return this.#execute(o);
  }

  #record(o) {
    const { permit } = o;
    return {
      jti: permit.get(7), packageDigest: permit.get('package_digest'), bindingIndex: permit.get('binding_index'),
      attemptedAt: o.trusted?.now ?? this.now(), timeErrorBound: o.trusted?.timeErrorBound ?? this.timeErrorBound, heldUntil: permit.get(4) + this.anchorGrace, targetKind: o.targetKind ?? 'provider',
    };
  }

  /** P9 (MIP-PROTO-8, MIP-PROTO-14): the structured cas_conflict response to the executor, with the fresh base OID. */
  static casRejection(outcome) {
    const retry = outcome.retry ?? 'human';
    return new Rejection('E_CAS_CONFLICT', {
      fieldPath: 'target', hint: 'the target precondition (the expected base value) does not hold (MIP-PROTO-14)', retryable: retry === 'allowed',
      nextAction: retry === 'allowed' ? 'retry' : 'human', extra: { fresh_base: outcome.freshBase ?? null, retry },
    }).toMap();
  }

  async #execute(o) {
    const { permit } = o;
    const lease = this.lease();
    const rec = this.#record(o);
    // P7 (MIP-GIT-2): the git hook's target-specific check after activation, before the effect; on failure a single REJECTED record
    const pre = o.precheck ? await o.precheck() : null;
    if (pre) {
      const r = this.store.rejectDirect(rec, { reason: pre.reason }, lease, { crashAt: o.crashAt });
      return { activated: true, state: 'REJECTED', reason: r.reason, effect: false, detail: pre, ...(r.reason === 'cas_conflict' ? { rejection: ConsumptionPoint.casRejection(pre) } : {}) };
    }
    let early = null;
    if (this.faults?.effectBeforeAttempt) { this.#step('effect', permit.get(7)); early = await o.effect(); }
    const att = this.faults?.attemptBeforeActivation ? { state: 'ATTEMPTED' } : this.store.attempt(rec, lease, { crashAt: o.crashAt });
    if (!this.faults?.attemptBeforeActivation) this.#step('attempted', permit.get(7));
    if (att.state === 'REJECTED') return { activated: true, state: 'REJECTED', reason: att.reason, effect: false };
    if (!early) this.#step('effect', permit.get(7));
    let outcome = early;
    if (!early) {
      try { outcome = await o.effect(); } catch (e) {
        // audit-9 (4a, MIP-PROTO-12, R3): the effect threw after the ATTEMPTED record, so its result is not known: RECONCILING with
        // `outcome: UNCERTAIN` (a lock until reconciliation), then the error goes on to the caller; before, the record stayed ATTEMPTED
        this.store.reconcile(permit.get(7), lease, { crashAt: o.commitCrashAt });
        throw e;
      }
    }
    // P7 (MIP-GIT-3): on the self-hosted hook, the successful outcome (COMMITTED) is written by post-receive after the ref update;
    // pre-receive writes only the ATTEMPTED and the REJECTED of a failed target check
    if (outcome.deferred) return { activated: true, state: 'ATTEMPTED', deferred: true, effect: false };
    if (outcome.reconciling) {
      // MIP-WIRE-8 otherwise branch, MIP-MCP-5: unprovable non-dispatch or lost response → RECONCILING, `outcome: UNCERTAIN`
      this.store.reconcile(permit.get(7), lease, { crashAt: o.commitCrashAt });
      return { activated: true, state: 'RECONCILING', outcome: 'UNCERTAIN', reason: outcome.reason ?? null, effect: outcome.dispatched ?? false, detail: outcome };
    }
    if (outcome.rejected) {
      this.store.reject(permit.get(7), { reason: outcome.reason, outcome: outcome.outcome ?? 'APPROVED_REQUEST', evidence: outcome.evidence ?? null }, lease);
      return { activated: true, state: 'REJECTED', reason: outcome.reason, effect: true, detail: outcome, ...(outcome.reason === 'cas_conflict' ? { rejection: ConsumptionPoint.casRejection(outcome) } : {}) };
    }
    // MIP 1.2as U-182 (MIP-CONF-407): COMMITTED carries only an outcome the executor observed after the send began
    // (REQUEST_DISPATCHED or TRANSITION_OBSERVED, MIP-OBJ-39). An effect that reports none is not taken as sent from the decision:
    // the result is not known, so it is the MIP-WIRE-8 otherwise branch, RECONCILING with `outcome: UNCERTAIN`. Before U-182 the
    // missing outcome fell through to the store's default and the record said REQUEST_DISPATCHED.
    if (!DISPATCHED.includes(outcome.outcome)) {
      this.store.reconcile(permit.get(7), lease, { crashAt: o.commitCrashAt });
      return { activated: true, state: 'RECONCILING', outcome: 'UNCERTAIN', reason: 'no_observed_outcome', effect: outcome.dispatched ?? false, detail: outcome };
    }
    this.store.commit(permit.get(7), { outcome: outcome.outcome }, lease, { crashAt: o.commitCrashAt });
    return { activated: true, state: 'COMMITTED', outcome: outcome.outcome, effect: true, detail: outcome };
  }
}

/**
 * P9 (MIP-PROTO-11, MIP-PROTO-42): conformance of the consumption step order on the `steps` log: ATTEMPTED only after a successful
 * activation (the issuer's check of the evidence), the effect only after the ATTEMPTED mutation (with the head chain extend).
 * @returns [{ jti, rule, detail }] (empty: valid)
 */
export function consumptionConformance(steps) {
  const out = [];
  const seen = new Map();
  for (const s of steps) {
    const before = seen.get(s.jti) ?? [];
    if (s.step === 'attempted' && !before.includes('activated')) out.push({ jti: s.jti, rule: 'MIP-PROTO-11', detail: 'ATTEMPTED before the issuer check of the evidence (activation)' });
    if (s.step === 'effect' && !before.includes('attempted')) out.push({ jti: s.jti, rule: 'MIP-PROTO-11', detail: 'effect dispatched before the ATTEMPTED mutation' });
    seen.set(s.jti, [...before, s.step]);
  }
  return out;
}
