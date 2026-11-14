// A végrehajtói oldali fogyasztási pont (a végrehajtó-stub része, MIP-PROTO-11 sorrendje): (0) helyi egyeztetés (a telepített
// mandátum digestje, a saját `target_scope`-ból számolt hash), (1) aktiválás a kibocsátónál (tárírás nélkül), (2) ATTEMPTED
// levél a tárban, csak utána a hatás, majd COMMITTED vagy REJECTED. Az aktiválási szakasz elutasításait a saját
// aktiválási audit-rekordja (MIP-OBJ-42) rögzíti, nem a tár; a már fogyasztott jti-re az ismétlés a rekord idempotens olvasása.
import { targetScopeHash } from '../issuer/activation.js';

const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

export class ConsumptionPoint {
  /**
   * @param o { id, store, lease: () => lease, activate: async (Map) => { status, body }, mandateDigest, mandate (payload), targetScope,
   *   now, timeErrorBound, anchorGrace, clock (P5b, src/time/nts.js TrustedClock; nélküle a rögzített timeErrorBound) }
   */
  constructor(o) {
    Object.assign(this, o);
    this.audit = [];
  }

  #auditDenied(permit, reason, retry, detail = null) {
    // a `detail` csak az idő-ellenőrzés (P5b) elutasításán áll; a többi audit-rekord alakja változatlan (MIP-OBJ-42)
    this.audit.push({ jti: permit.get(7), package_digest: permit.get('package_digest'), at: this.now(), reason, retry, ...(detail ? { detail } : {}) });
    return { activated: false, reason, retry, ...(detail ? { detail } : {}) };
  }

  /**
   * P5b (MIP-PROTO-41): megbízható óra mellett az idő és a `time_error_bound` a független NTS-forrásokból jön; elérhetetlen vagy
   * nem független forrás, a korlát túllépése, vagy a megbízható idő szerint lejárt Permit mellett nincs aktiválás.
   */
  #trustedTime(permit) {
    if (!this.clock) return { ok: true, timeErrorBound: this.timeErrorBound, now: this.now() };
    let t;
    try { t = this.clock.read(); } catch (e) { return { ok: false, detail: e.code ?? 'E_TIME' }; }
    // nulla vagy nem egész korlát hibás óra (MIP-PROTO-41: legalább δ/2; MIP-CONF-457)
    if (!Number.isSafeInteger(t.timeErrorBound) || t.timeErrorBound <= 0) return { ok: false, detail: 'E_TIME_ERROR_BOUND_ZERO' };
    if (t.now > permit.get(4) || t.now < permit.get(5)) return { ok: false, detail: 'E_PERMIT_TIME_TRUSTED' };
    return { ok: true, timeErrorBound: t.timeErrorBound, now: t.now };
  }

  /** (0) helyi egyeztetés: eltérésnél fogyasztás és kibocsátói kérelem nélkül (MIP-PROTO-11 (0)). */
  localCheck(permit, evidencePayloadHash) {
    if (!this.mandateDigest || !same(permit.get('mandate_digest'), this.mandateDigest)) return false;
    if (this.mandate && (this.now() >= this.mandate.get(4) || this.now() < this.mandate.get(5))) return false; // lejárt telepített mandátum (MIP-DEF-21)
    const own = targetScopeHash(this.targetScope);
    return same(own, evidencePayloadHash) && same(own, targetScopeHash(permit.get('target_scope')));
  }

  /**
   * @param o { permitBytes, permit (payload), evidence (COSE), targetScopeHash, effect: async () => outcome,
   *   check: 'consume' | 'read', runId, git, crashAt (az ATTEMPTED), commitCrashAt (a COMMITTED mutáció) }
   */
  async consume(o) {
    const { permit } = o;
    const tt = this.#trustedTime(permit);
    if (!tt.ok) return this.#auditDenied(permit, 'activation_denied', 'allowed', tt.detail);
    o = { ...o, trusted: tt };
    if (!this.localCheck(permit, o.targetScopeHash)) return this.#auditDenied(permit, 'activation_denied', 'none');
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
    if (resp.status !== 200 || !resp.body) return this.#auditDenied(permit, 'issuer_unreachable', 'allowed');
    if (resp.body.get('activated') !== true) return this.#auditDenied(permit, 'activation_denied', resp.body.get('retry'));
    if ((o.check ?? 'consume') === 'read') return { activated: true, read: true };
    return this.#execute(o);
  }

  async #execute(o) {
    const { permit } = o;
    const lease = this.lease();
    const att = this.store.attempt({
      jti: permit.get(7), packageDigest: permit.get('package_digest'), bindingIndex: permit.get('binding_index'),
      attemptedAt: o.trusted?.now ?? this.now(), timeErrorBound: o.trusted?.timeErrorBound ?? this.timeErrorBound, heldUntil: permit.get(4) + this.anchorGrace, targetKind: o.targetKind ?? 'provider',
    }, lease, { crashAt: o.crashAt });
    if (att.state === 'REJECTED') return { activated: true, state: 'REJECTED', reason: att.reason, effect: false };
    const outcome = await o.effect();
    if (outcome.reconciling) {
      // MIP-WIRE-8 különben-ága, MIP-MCP-5: nem bizonyítható nem-küldés vagy elveszett válasz → RECONCILING, `outcome: UNCERTAIN`
      this.store.reconcile(permit.get(7), lease, { crashAt: o.commitCrashAt });
      return { activated: true, state: 'RECONCILING', outcome: 'UNCERTAIN', reason: outcome.reason ?? null, effect: outcome.dispatched ?? false, detail: outcome };
    }
    if (outcome.rejected) {
      this.store.reject(permit.get(7), { reason: outcome.reason, outcome: outcome.outcome ?? 'APPROVED_REQUEST', evidence: outcome.evidence ?? null }, lease);
      return { activated: true, state: 'REJECTED', reason: outcome.reason, effect: true, detail: outcome };
    }
    this.store.commit(permit.get(7), { outcome: outcome.outcome }, lease, { crashAt: o.commitCrashAt });
    return { activated: true, state: 'COMMITTED', outcome: outcome.outcome, effect: true, detail: outcome };
  }
}
