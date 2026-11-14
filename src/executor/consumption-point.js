// A végrehajtói oldali fogyasztási pont (a végrehajtó-stub része, MIP-PROTO-11 sorrendje): (0) helyi egyeztetés (a telepített
// mandátum digestje, a saját `target_scope`-ból számolt hash), (1) aktiválás a kibocsátónál (tárírás nélkül), (2) ATTEMPTED
// levél a tárban, csak utána a hatás, majd COMMITTED vagy REJECTED. Az aktiválási szakasz elutasításait a saját
// aktiválási audit-rekordja (MIP-OBJ-42) rögzíti, nem a tár; a már fogyasztott jti-re az ismétlés a rekord idempotens olvasása.
import { targetScopeHash } from '../issuer/activation.js';
import { decode } from '../cbor.js';
import { verify as coseVerify } from '../cose.js';
import { TYP } from '../issuer/constants.js';

const has = (list, b) => list.some((x) => same(x, b));

const same = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

export class ConsumptionPoint {
  /**
   * @param o { id, store, lease: () => lease, activate: async (Map) => { status, body }, mandateDigest, mandate (payload), targetScope,
   *   now, timeErrorBound, anchorGrace, clock (P5b, src/time/nts.js TrustedClock; nélküle a rögzített timeErrorBound),
   *   revocation (P5c, { fetch, issuerKey }: a helyi visszavonási pillanatkép forrása, MIP-PROTO-21) }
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
   * P5c (MIP-PROTO-21, MIP-PROTO-20): helyi visszavonási pillanatkép forrásával (`revocation: { fetch: () => COSE-bájt, issuerKey }`)
   * az aktiválás előtti egyetlen visszavonási ellenőrzés a pillanatkép: a kibocsátó aláírt objektuma, legfeljebb a Permit TTL-jének
   * (not_after − not_before) korú a megbízható időhöz mérve, és nem listázza a jti-t, nem újabb a policy- vagy mandátum-epochja, és
   * nem nevezi e tár írói epochját. A részlet-kódok a verifieréi (E_SIGNER_UNKNOWN, E_SNAPSHOT_STALE, E_REVOKED_JTI,
   * E_REVOKED_EPOCH, E_REVOKED_WRITER_EPOCH). Forrás nélkül a fogyasztási pont a korábbiak szerint működik (a kibocsátó ellenőriz).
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
   * @param o { permitBytes, permit (payload), evidence (COSE), targetScopeHash, effect: async () => outcome,
   *   check: 'consume' | 'read', runId, git, crashAt (az ATTEMPTED), commitCrashAt (a COMMITTED mutáció) }
   */
  async consume(o) {
    const { permit } = o;
    const tt = this.#trustedTime(permit);
    if (!tt.ok) return this.#auditDenied(permit, 'activation_denied', 'allowed', tt.detail);
    o = { ...o, trusted: tt };
    const snap = this.#snapshotCheck(permit, tt.now);
    if (snap) return this.#auditDenied(permit, 'activation_denied', snap.retry, snap.detail);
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
    const rec = {
      jti: permit.get(7), packageDigest: permit.get('package_digest'), bindingIndex: permit.get('binding_index'),
      attemptedAt: o.trusted?.now ?? this.now(), timeErrorBound: o.trusted?.timeErrorBound ?? this.timeErrorBound, heldUntil: permit.get(4) + this.anchorGrace, targetKind: o.targetKind ?? 'provider',
    };
    // P7 (MIP-GIT-2): a git-hook célspecifikus ellenőrzése az aktiválás után, a hatás előtt; bukásnál egyetlen REJECTED levél
    const pre = o.precheck ? await o.precheck() : null;
    if (pre) {
      const r = this.store.rejectDirect(rec, { reason: pre.reason }, lease, { crashAt: o.crashAt });
      return { activated: true, state: 'REJECTED', reason: r.reason, effect: false, detail: pre };
    }
    const att = this.store.attempt(rec, lease, { crashAt: o.crashAt });
    if (att.state === 'REJECTED') return { activated: true, state: 'REJECTED', reason: att.reason, effect: false };
    const outcome = await o.effect();
    // P7 (MIP-GIT-3): az önüzemeltetett hookon a sikeres kimenetet (COMMITTED) a post-receive írja a ref-frissítés után; a
    // pre-receive csak az ATTEMPTED-et és a cél-ellenőrzés bukásának REJECTED-jét
    if (outcome.deferred) return { activated: true, state: 'ATTEMPTED', deferred: true, effect: false };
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
