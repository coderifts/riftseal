"""The MIP-VER-1–8 verdict table per signer, MIP-VER-19 chained snapshots (the newest chain element decides),
MIP-OBJ-21/22 and MIP-VER-10 countersignature, MIP-VER-20 log completeness."""
from ..cbor import encode, decode, CborError
from ..digest import digest
from ..merkle import verify_consistency
from .constants import js
from .constants import (
    UNKNOWN_KEY_STATUS, REVOKED_KEY, KEY_RETIRED_AFTER_SIGNING, RETIRED_KEY_VALID_AT_ISSUE, RETIRED_KEY_UNANCHORED,
    SIGNATURE_VALID, SIGNATURE_OR_PERMIT_INVALID, ACCEPTING, RFC3161_CTT, is_int, SAFE, PROJECTION_FIELDS,
)

VDP = 396


def accepting(verdict):
    return verdict in ACCEPTING


# ---- chains (key-status snapshot, mandate history) ----

def chain_depths(by_id):
    """audit-5 (M20, MIP 1.2at U-214): the depth of every chain element (the distinct elements on its previous walk, a cycle counted
    once), each element walked once: linear, no depth limit (the walk per element was quadratic: 20 000 elements took 50 s); the JS
    chainDepths is the same walk."""
    depth = {}
    for start in by_id.values():
        if start["id"] in depth:
            continue
        path, at, e = [], {}, start
        while e is not None and e["id"] not in depth and e["id"] not in at:
            at[e["id"]] = len(path)
            path.append(e)
            e = by_id.get(e["previous"]) if e["previous"] is not None else None
        base = depth[e["id"]] if e is not None and e["id"] in depth else 0
        end = len(path)
        if e is not None and e["id"] in at:  # the walk came back to itself: the elements from there on are the cycle
            end = at[e["id"]]
            base = len(path) - end
            for x in path[end:]:
                depth[x["id"]] = base
        for x in reversed(path[:end]):
            base += 1
            depth[x["id"]] = base
    return depth


def newest_of_chain(elements):
    """The end of the longest chain; on a tie, the verifier's own element. Element: dict id, previous, own (+ data)."""
    by_id = {}
    for e in elements:
        if e["id"] not in by_id or e["own"]:
            by_id[e["id"]] = e
    depths = chain_depths(by_id)

    best, best_depth = None, -1
    for e in by_id.values():
        d = depths[e["id"]]
        if d > best_depth or (d == best_depth and e["own"] and not best["own"]):
            best, best_depth = e, d
    return best, by_id


def _chain_roots(by_id):
    """The id of the first element of the chain each element is in (of a cycle: one element of it); the JS chainRoots."""
    roots = {}
    for start in by_id.values():
        path, seen, e, root = [], set(), start, None
        while root is None:
            if e["id"] in roots:
                root = roots[e["id"]]
            elif e["id"] in seen:
                root = e["id"]
            else:
                seen.add(e["id"])
                path.append(e["id"])
                following = by_id.get(e["previous"]) if e["previous"] is not None else None
                if following is None:
                    root = e["id"]
                else:
                    e = following
        for i in path:
            roots[i] = root
    return roots


def _has_cycle(by_id):
    """True if the previous walk of an element comes back to itself; each element is walked once (the JS hasCycle)."""
    done = set()
    for start in by_id.values():
        path, e = set(), start
        while e is not None and e["id"] not in done:
            if e["id"] in path:
                return True
            path.add(e["id"])
            e = by_id.get(e["previous"]) if e["previous"] is not None else None
        done |= path
    return False


def _name_order(e):
    """The first id in byte order is the greatest (the JS byName): the complement of each byte, then an end mark above all of them."""
    return tuple(255 - x for x in e["id"].encode("utf-8")) + (256,)


def _is_revocation(s):
    return s["status"] == "revoked" or s["compromised_at"] is not None


def _is_retirement(s):
    return s["status"] == "retired" or s["retired_at"] is not None


def _retired_at(v):
    """A retirement's time; one that is no time counts as the earliest (unknown, fail-closed)."""
    return v if is_int(v) and -SAFE <= v <= SAFE else float("-inf")


def _statements_against(elements):
    """What the snapshots say against keys: kid → the time from which the key is out, -inf for a revocation. One pass (the JS
    statementsAgainst)."""
    against = {}
    for e in elements:
        by_kid = {}
        for s in e["payload"]["key_states"]:
            if isinstance(s, dict) and isinstance(s.get("kid"), bytes):
                by_kid.setdefault(s["kid"], []).append(s)
        for kid, hits in by_kid.items():
            if len(hits) != 1:  # a repeated entry says nothing (key_state)
                continue
            s = _state_of_entry(hits[0])
            if _is_revocation(s) or _is_retirement(s):
                since = float("-inf") if _is_revocation(s) else _retired_at(s["retired_at"])
                against[kid] = min(since, against.get(kid, float("inf")))
    return against


def acceptable_snapshots(elements):
    """fix-084 (MIP 1.2bi, U-243, MIP-VER-19): (the key status snapshots that are used, lost). One signed by a key that another one gives as
    revoked or compromised is left out: it has no place in a chain and says nothing. What a snapshot says of its own signer leaves none
    out. lost: one that is left out gives a key as revoked, or as retired earlier, and none in use does: the holder of one issuer key
    could take the revocations out that another one signed, so no key status is known (fail-closed). The JS acceptableSnapshots is the
    same rule."""
    signers = {e["kid"] for e in elements}
    out = {k for k in signers if revocation_in([e for e in elements if e["kid"] != k], k) is not None}
    kept = [e for e in elements if e["kid"] not in out]
    in_use = _statements_against(kept)
    left_out = _statements_against([e for e in elements if e["kid"] in out])
    return kept, any(since < in_use.get(kid, float("inf")) for kid, since in left_out.items())


def snapshot_chains(elements):
    """(by_id, fork, cycle) of the key status snapshots (MIP-VER-19). fork (fix-083 U-242, fix-084 U-243): two of them, pinned or presented,
    have one id and are not the same; the same bytes twice are one element, the verifier's own. cycle: the previous links of one lead
    back to it. With either there is no order. The JS snapshotChains is the same."""
    by_id = {}
    for e in elements:
        if e["id"] not in by_id or (e["own"] and not by_id[e["id"]]["own"]):
            by_id[e["id"]] = e
    fork = any(e["data"] != by_id[e["id"]]["data"] for e in elements)
    return by_id, fork, not fork and _has_cycle(by_id)


def newest_snapshot(by_id):
    """The newest snapshot of chains without a fork or a cycle. Within one chain it is the end of the longest, at one length the one with the
    later signed time; chains with no snapshot in common have no order by length: the end with the later signed time (fix-083, U-242).
    Then the verifier's own, then the id's byte order (fix-084, U-243). The JS newestSnapshot is the same rule."""
    depths = chain_depths(by_id)
    roots = _chain_roots(by_id)
    chains = {}
    for e in by_id.values():
        chains.setdefault(roots[e["id"]], []).append(e)
    ends = [max(c, key=lambda e: (depths[e["id"]], e["iat"], e["own"], _name_order(e))) for c in chains.values()]
    return max(ends, key=lambda e: (e["iat"], e["own"], depths[e["id"]], _name_order(e)), default=None)


def newest_from(by_id, start):
    """fix-084 (U-243): the newest snapshot of the chain that the snapshot start is in: itself or one that leads to it; None without it (the
    JS newestFrom)."""
    if start not in by_id:
        return None
    depths = chain_depths(by_id)
    after = {}
    for e in by_id.values():
        after.setdefault(e["previous"], []).append(e)
    found = [by_id[start]]
    for e in found:
        found.extend(after.get(e["id"], []))
    return max(found, key=lambda e: (depths[e["id"]], e["iat"], e["own"], _name_order(e)))


def revocation_in(elements, kid):
    """fix-083 (U-242): the revoked state if one of the elements gives the kid as revoked or compromised, or None (the JS revocationIn): it
    counts from every snapshot that is used, and no later snapshot hides or lifts it (fix-084, U-243)."""
    for e in elements:
        s = key_state(e["payload"], kid)
        if s is not None and _is_revocation(s):
            return {**s, "status": "revoked"}
    return None


def state_across(elements, newest, kid, registered):
    """fix-084 (U-243): the state of the kid by all of the elements: a revocation, else what newest has, with the earliest retirement of any;
    None: unknown. registered: the register's retired_at of the key or None, the time of a retirement that gives none (the JS
    stateAcross)."""
    revoked = revocation_in(elements, kid)
    if revoked is not None:
        return revoked
    s = key_state(newest["payload"], kid)
    if s is None or s["status"] not in ("active", "retired"):
        return s
    return retirement_in(elements, kid, registered) or s


def retirement_in(elements, kid, registered):
    """release-084-prep (U-244): the retired state with the earliest retirement that any of the elements gives the kid, or None without one;
    registered as above. It needs no newest snapshot, only a time that can be trusted (the JS retirementIn)."""
    found = [x for x in (key_state(e["payload"], kid) for e in elements) if x is not None and _is_retirement(x)]
    if not found:
        return None
    return {"status": "retired", "retired_at": min((x["retired_at"] if x["retired_at"] is not None else registered for x in found), key=_retired_at),
            "compromised_at": None}


def _state_of_entry(s):
    return {"status": s.get("status"), "retired_at": s.get("retired_at"), "compromised_at": s.get("compromised_at")}


def key_state(snapshot_payload, kid):
    """The key_states entry of the kid; None for a missing or repeated entry (fail-closed)."""
    hits = [s for s in snapshot_payload["key_states"] if isinstance(s, dict) and s.get("kid") == kid]
    if len(hits) != 1:
        return None
    return _state_of_entry(hits[0])


def verdict_row(state, sign_time, anchor_time, sound):
    """The first matching row (MIP-VER-1). state: dict | None (unknown) | 'not_evaluated'."""
    if state == "not_evaluated":
        return SIGNATURE_VALID if sound else SIGNATURE_OR_PERMIT_INVALID
    if not isinstance(state, dict) or state.get("status") not in ("active", "retired", "revoked"):
        return UNKNOWN_KEY_STATUS
    if state["status"] == "revoked" or state["compromised_at"] is not None:
        return REVOKED_KEY
    if state["status"] == "retired" or state["retired_at"] is not None:
        retired_at = state["retired_at"]
        if not (is_int(retired_at) and -SAFE <= retired_at <= SAFE):
            return UNKNOWN_KEY_STATUS
        if sign_time > retired_at:
            return KEY_RETIRED_AFTER_SIGNING
        if anchor_time is not None and anchor_time <= retired_at:
            return RETIRED_KEY_VALID_AT_ISSUE if sound else SIGNATURE_OR_PERMIT_INVALID
        return RETIRED_KEY_UNANCHORED
    return SIGNATURE_VALID if sound else SIGNATURE_OR_PERMIT_INVALID


# ---- countersignature ----

def _cs(code, message):
    return {"object": "countersignature", "code": code, "message": message}


def _countersign_content(cs, receipt_payload_bytes, anchor, receipt):
    # sweep-1: the object and the text of the JS reasons (src/verifier/countersign.js)
    issues = []
    add = lambda code, message: issues.append(_cs(code, message))
    p = cs.payload
    if p["receipt_core_digest"] != digest("receipt-core", receipt_payload_bytes):
        add("E_COUNTERSIGN_DIGEST", "the countersignature covers a different receipt-core digest (MIP-OBJ-21)")
    mode = p["countersign_time"]
    u = cs.unprotected if isinstance(cs.unprotected, dict) else {}
    header = "the anchor header (vdp or 3161-ctt) of the anchored countersignature is not that of the receipt anchor (MIP-OBJ-21)"
    if mode == "anchored":
        if anchor is None:
            add("E_COUNTERSIGN_ANCHOR", "anchored countersignature without a valid anchor (MIP-OBJ-21)")
        elif anchor["kind"] == "tsa":
            if u.get(RFC3161_CTT) != anchor["token"]:
                add("E_COUNTERSIGN_ANCHOR", header)
        elif VDP not in u or encode(u[VDP]) != encode(anchor["vdp"]):
            add("E_COUNTERSIGN_ANCHOR", header)
    elif mode == "self_asserted":
        if anchor is not None:
            add("E_COUNTERSIGN_TIME", "the countersignature of an anchored receipt is self_asserted (MIP-OBJ-21)")
        if u:
            add("E_COUNTERSIGN_ANCHOR", "a self_asserted countersignature carries an anchor (MIP-OBJ-21)")
    else:
        add("E_COUNTERSIGN_TIME", f"countersign_time ∉ {{anchored, self_asserted}} ({js(mode)})")
    # MIP 1.2ao VER-23: issuer_verified field paths may only be non-null projection fields of the receipt projection version
    version = receipt.get("projection_version")
    allowed = PROJECTION_FIELDS.get(version, ())
    for path in p["issuer_verified"]:
        if path not in allowed:
            add("E_ISSUER_VERIFIED_FIELD", f"issuer_verified: {js(path)} is not a field of projection version {js(version)} (MIP-VER-23)")
        elif path in receipt and receipt[path] is None:  # verifier-sweep-1: null, not missing (the JS `=== null`)
            add("E_ISSUER_VERIFIED_FIELD", f"issuer_verified: {js(path)} is null in the receipt (MIP-GIT-25)")
    return issues


def countersign_status(cs, state_of, receipt, receipt_payload_bytes, anchor, policy, check_time):
    """(status, the countersigner row verdict or None, reasons)."""
    deadline = receipt[6] + policy["countersign_deadline"] if policy is not None else None
    late = "pending" if deadline is None or check_time <= deadline else "lapsed"
    if cs is None:
        return late, None, []
    state = None if cs.unknown_signer or cs.kid is None else state_of(cs.kid)
    if cs.structural or cs.payload is None:
        verdict = UNKNOWN_KEY_STATUS if state is None else verdict_row(state, 0, None, False)
        return late, verdict, [_cs("E_COUNTERSIGN_INVALID", "malformed countersignature object (MIP-VER-10)")]
    p = cs.payload
    issues = _countersign_content(cs, receipt_payload_bytes, anchor, receipt)
    cs_anchor = anchor["time"] if p["countersign_time"] == "anchored" and anchor is not None else None
    verdict = verdict_row(state, p[6], cs_anchor, cs.sig_valid and not issues)
    at = (anchor["time"] if anchor is not None else None) if p["countersign_time"] == "anchored" else p[6]
    if deadline is None or at is None or at > deadline:
        issues.append(_cs("E_COUNTERSIGN_LATE", "the countersignature time is past the deadline (MIP-VER-10)"))
    if not accepting(verdict):
        issues.append(_cs("E_COUNTERSIGN_SIGNER", f"the countersigner row verdict is {verdict} (MIP-VER-10)"))
    return ("valid" if not issues else late), verdict, issues


# ---- log completeness (MIP-VER-20) ----

_LOG_KEYS = {"consistency_path", "log", "previous_root", "previous_tree_size"}


def log_completeness(log_anchor, consistency_bytes, checkpoints):
    """('proven' | 'unproven', the reason or None; sweep-1: the JS texts, src/verifier/log.js)."""
    bad = lambda message: ("unproven", {"object": "log-consistency", "code": "E_LOG_CONSISTENCY", "message": message})
    if consistency_bytes is None:
        return "unproven", None
    if log_anchor is None:
        return bad("consistency proof without a valid RFC 9942 anchor")
    try:
        c = decode(consistency_bytes)
    except CborError as e:
        return bad(f"CBOR: {e}")
    if not isinstance(c, dict) or set(c) != _LOG_KEYS:
        return bad("the log-consistency fields are: log, previous_tree_size, previous_root, consistency_path")
    if c["log"] != log_anchor["source"]:
        return bad("the consistency proof is for a different log than the anchor")
    def _hex(h):
        try:
            return bytes.fromhex(h) if isinstance(h, str) else None
        except ValueError:
            return None

    pinned = any(
        isinstance(k, dict) and k.get("log") == c["log"] and is_int(k.get("tree_size")) and is_int(c["previous_tree_size"])
        and k["tree_size"] == c["previous_tree_size"] and _hex(k.get("root")) == c["previous_root"]
        for k in checkpoints or []
    )
    if not pinned:
        return bad("the previous root is not on the log_checkpoints list of the verifier pin material")
    ok = verify_consistency(c["previous_tree_size"], log_anchor["tree_size"], c["previous_root"], log_anchor["root"], c["consistency_path"])
    return ("proven", None) if ok else bad("invalid consistency proof (RFC 9162 §2.1.4.2)")
