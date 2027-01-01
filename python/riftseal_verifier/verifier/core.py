"""Offline verifier (MIP 1.2ao section 5, 5.1 output). Steps in MIP order: pin; envelope and payload;
versions; anchors; signers and key status; mandate; policy; revocation; receipt core; countersignature;
proves ceiling; output (JCS)."""
import base64
import re
from ..anchor import AnchorError, verify_anchor
from ..anchor_tsa import verify_tsa_token
from ..jcs import canonicalize
from ..keys import pinned_keys, key_entry, find_by_kid
from . import rules
from .constants import (
    LEEWAY,
    MALFORMED, UNKNOWN_PROFILE_VERSION, SIGNATURE_OR_PERMIT_INVALID, EXIT_VALID, EXIT_INVALID, EXIT_UNJUDGEABLE,
    EXIT_NO_AS_OF, AS_OF_SOURCES, VERIFIER_VERSION, MIP_VERSIONS, ANCHOR_TYP, RFC3161_CTT, SAFE,
)
from ..spec_version import E_SPEC_VERSION_UNSUPPORTED, SPEC_VERSION_LABEL, SPEC_VERSIONS, unsupported_message
from .objects import State, open_signed
from .status import acceptable_snapshots, snapshot_chains, newest_snapshot, newest_from, revocation_in, retirement_in, state_across, verdict_row, accepting, countersign_status, log_completeness
from .failure_report import failure_report_field
from .sidecar import sidecar_field
from .consume_leaf import consume_leaf_issues, consume_leaf_attempted_at
from .writer_baseline import writer_baseline_issues
from .key_change import key_chain, bind_history
from ..digest import digest
from .chain_head import chain_head_relation
from .decision import reads_decision, decision_issues


def _as_of(a):
    if not isinstance(a, dict):
        return None
    v = a.get("value")
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    if not (isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= SAFE) or a.get("source") not in AS_OF_SOURCES:
        return None
    return {"value": v, "source": a["source"]}


def _pin_version_issue(st, pin):
    """schema-1 (U-196): pin.json's `spec_version`, the bundle format version (the JS pinVersionIssue): absent is 1.2ar, a known
    version is read as that version, an unknown one is E_SPEC_VERSION_UNSUPPORTED (UNKNOWN_PROFILE_VERSION)."""
    if not isinstance(pin, dict) or SPEC_VERSION_LABEL not in pin:
        return False
    v = pin[SPEC_VERSION_LABEL]
    if isinstance(v, str) and v in SPEC_VERSIONS:
        return False
    st.reason("pin", E_SPEC_VERSION_UNSUPPORTED, unsupported_message("pin.json", v))
    st.unsupported_spec = True
    return True


def _recovery_keys(pin, owners):
    """schema-4 (1.2at U-200): the pin field `recovery_keys` of the bundle format 1.2at (one entry; the JS recoveryKeys); schema-4b: in
    the bundle format 1.2at `owner_keys` holds exactly one key, and the recovery key is not that key."""
    if pin.get(SPEC_VERSION_LABEL) != "1.2at":
        return []
    if len(owners) != 1:
        raise ValueError(f"pin: owner_keys holds exactly one key, the root of the owner key chain, not {len(owners)} (bundle format 1.2at, MIP-OBJ-46)")
    if "recovery_keys" not in pin:
        return []
    keys = pinned_keys(pin["recovery_keys"], "recovery_keys")
    if len(keys) != 1:
        raise ValueError(f"pin: recovery_keys holds exactly one key, not {len(keys)} (MIP-OBJ-46)")
    if any(o.kid == keys[0].kid for o in owners):
        raise ValueError("pin: the recovery key is the owner key of owner_keys (MIP-DEF-22, MIP-OBJ-46)")
    return keys


_ABSENT = object()  # a pin field that is not there (a JSON null is there: it is not a list)
_HEX_BYTES = re.compile(r"(?:[0-9a-fA-F]{2})+")
_HEX_ROOT = re.compile(r"[0-9a-fA-F]{64}")


def _hex_list(v, label):
    """verifier-sweep-1 (the JS hexList): absent is none, else a list of hex strings of whole bytes; another shape is E_PIN."""
    if v is _ABSENT:
        return []
    if not isinstance(v, list):
        raise ValueError(f"pin: {label} is not a list")
    out = []
    for i, h in enumerate(v):
        if not isinstance(h, str) or not _HEX_BYTES.fullmatch(h):
            raise ValueError(f"pin: {label}[{i}] is not a hex string of whole bytes")
        out.append(bytes.fromhex(h))
    return out


def _json_int(v):
    """A JSON number that is an integer (JS Number.isSafeInteger after JSON.parse: 2.0 is 2; a bool is not a number)."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, float) and v.is_integer():
        return int(v)
    return None


def _checkpoints(v):
    """verifier-sweep-1 (the JS checkpoints, MIP-VER-20): absent is none, else a list of {log, tree_size, root} objects."""
    if v is _ABSENT:
        return []
    if not isinstance(v, list):
        raise ValueError("pin: log_checkpoints is not a list")
    for i, k in enumerate(v):
        at = f"log_checkpoints[{i}]"
        if not isinstance(k, dict) or sorted(k) != ["log", "root", "tree_size"]:
            raise ValueError(f"pin: {at} is not an object with log, tree_size and root")
        if not isinstance(k["log"], str):
            raise ValueError(f"pin: {at}.log is not a text")
        n = _json_int(k["tree_size"])
        if n is None or not 0 <= n <= 2 ** 53 - 1:
            raise ValueError(f"pin: {at}.tree_size is not an integer from 0 to 2^53 − 1")
        if not isinstance(k["root"], str) or not _HEX_ROOT.fullmatch(k["root"]):
            raise ValueError(f"pin: {at}.root is not 64 hex digits")
    return v


_HEX_DIGEST = re.compile(r"[0-9a-f]{64}")


def _chain_head(v):
    """MIP 1.2av (semakor-a-2, MIP-VER-32; the JS chainHead): the optional pin element `receipt_chain_head`: absent is no head (None),
    else exactly {as_of, receipt_digest, receipt_seq}, two integers from 0 to 2^53 - 1 and 64 lowercase hex digits; another shape is
    E_PIN with the field's path. Not bound to the pin's spec_version."""
    if v is _ABSENT:
        return None
    at = "receipt_chain_head"
    if not isinstance(v, dict) or sorted(v) != ["as_of", "receipt_digest", "receipt_seq"]:
        raise ValueError(f"pin: {at} is not an object with as_of, receipt_digest and receipt_seq")
    seq = _json_int(v["receipt_seq"])
    if seq is None or not 0 <= seq <= 2 ** 53 - 1:
        raise ValueError(f"pin: {at}.receipt_seq is not an integer from 0 to 2^53 − 1")
    if not isinstance(v["receipt_digest"], str) or not _HEX_DIGEST.fullmatch(v["receipt_digest"]):
        raise ValueError(f"pin: {at}.receipt_digest is not 64 lowercase hex digits")
    as_of = _json_int(v["as_of"])
    if as_of is None or not 0 <= as_of <= 2 ** 53 - 1:
        raise ValueError(f"pin: {at}.as_of is not an integer from 0 to 2^53 − 1")
    return {"receipt_seq": seq, "receipt_digest": v["receipt_digest"], "as_of": as_of}


def _pin(st, pin):
    if _pin_version_issue(st, pin):
        return None
    try:
        pin = pin or {}
        owners = pinned_keys(pin.get("owner_keys"), "owner_keys")
        return {
            "owners": owners,
            "recovery": _recovery_keys(pin, owners),
            "issuers": pinned_keys(pin.get("issuer_keys"), "issuer_keys"),
            "mandate_history": _hex_list(pin.get("mandate_history", _ABSENT), "mandate_history"),
            "key_status_snapshots": _hex_list(pin.get("key_status_snapshots", _ABSENT), "key_status_snapshots"),
            "log_checkpoints": _checkpoints(pin.get("log_checkpoints", _ABSENT)),
            "receipt_chain_head": _chain_head(pin.get("receipt_chain_head", _ABSENT)),
        }
    except (ValueError, KeyError, TypeError) as e:
        st.reason("pin", "E_PIN", str(e))
        return None


def _register_keys(st, reg):
    if reg is None or not reg.ok:
        return []
    out = []
    for k in reg.payload["keys"]:
        e = key_entry(k.get("public_key"), extra=k)
        if e is not None and e.kid == k.get("kid"):
            out.append(e)
        else:
            st.reason("key-register", "E_REGISTER_KID", "the entry kid is not the RFC 9679 thumbprint of the key")
    return out


def _chain(st, items, slug, keys, own, to_element):
    out = []
    for data in items:
        o = open_signed(st, slug, data, keys)
        if o.ok:
            out.append({**to_element(o.payload), "own": own, "kid": o.kid, "data": o.payload_bytes})
    return out


def _kss(p):
    return {"id": p["snapshot_id"], "previous": p["previous_snapshot_id"], "iat": p[6], "payload": p}


def _history(p):
    prev = p["previous_mandate_digest"]
    return {"id": p["mandate_digest"].hex(), "previous": prev.hex() if prev is not None else None, "valid_from": p["valid_from"]}


def _unless_revoked(opened, in_use):
    """release-084-prep (U-244): an object of the issuer (the key register, the revocation snapshot) whose signer a key status snapshot in
    use gives as revoked or compromised is not used; what is lost with it fails closed by itself (the JS unlessRevoked)."""
    if opened is not None and opened.ok and revocation_in(in_use, opened.kid) is not None:
        opened.ok = False
    return opened


def _open_all(st, b, pin):
    o = {}
    # schema-4 (1.2at U-200, MIP-OBJ-46): the owner key change chain from the pinned owner key (the JS openAll)
    o["key_chain"] = key_chain(st, b.get("key_changes", []), pin["owners"], pin["recovery"], pin["issuers"])
    o["policy"] = open_signed(st, "policy", b["policy"], o["key_chain"]["end"], unknown_code="E_POLICY_SIGNER") if b.get("policy") is not None else None
    o["register"] = open_signed(st, "key-register", b["key_register"], pin["issuers"]) if b.get("key_register") is not None else None
    o["reg_keys"] = _register_keys(st, o["register"])
    o["snapshots"] = (_chain(st, pin["key_status_snapshots"], "key-status-snapshot", pin["issuers"], True, _kss)
                      + _chain(st, b.get("key_status_snapshots", []), "key-status-snapshot", pin["issuers"], False, _kss))
    in_use, _ = acceptable_snapshots(o["snapshots"])
    o["register"] = _unless_revoked(o["register"], in_use)
    if o["register"] is None or not o["register"].ok:
        o["reg_keys"] = []
    o["history"] = (_chain(st, pin["mandate_history"], "mandate-history", o["key_chain"]["all"], True, _history)
                    + _chain(st, b.get("mandate_history", []), "mandate-history", o["key_chain"]["all"], False, _history))
    bound_issues, keys_of = bind_history(o["history"], o["key_chain"]["eras"])
    # MIP-OBJ-44: a successor key that is a registered issuer-operator key (the pinned ones are refused in the chain itself)
    registered = any(k.kid == r.kid for era in o["key_chain"]["eras"][1:] for k in era["keys"] for r in o["reg_keys"])
    # schema-4b: the issues keep their object and message (the JS reasons), not only the code
    o["key_chain_issues"] = (list(o["key_chain"]["issues"])
                             + ([{"object": "key-change", "code": "E_KEY_CHANGE_SUCCESSOR", "message": "a successor_public_key is a registered issuer-operator key (MIP-OBJ-44, MIP-OBJ-46)"}] if registered else [])
                             + list(bound_issues))
    o["revocation"] = _unless_revoked(open_signed(st, "revocation-snapshot", b["revocation_snapshot"], pin["issuers"]), in_use) if b.get("revocation_snapshot") is not None else None
    o["receipt"] = open_signed(st, "receipt", b["receipt"], o["reg_keys"], unknown_code="E_EXECUTOR_UNKNOWN")
    o["permit"] = open_signed(st, "permit", b["permit"], pin["issuers"], unknown_code="E_ISSUER_UNKNOWN") if b.get("permit") is not None else None
    o["mandate"] = open_signed(st, "mandate", b["mandate"], o["key_chain"]["all"], unknown_code="E_MANDATE_SIGNER") if b.get("mandate") is not None else None
    # MIP-OBJ-46: the mandate opens with the key of its own history element (without one, the current owner key)
    m = o["mandate"]
    if m is not None and m.ok and find_by_kid(keys_of(digest("mandate-digest", m.payload_bytes).hex()), m.kid) is None:
        m.ok = False
        m.out_of_place = True
    o["countersignature"] = open_signed(st, "countersignature", b["countersignature"], pin["issuers"]) if b.get("countersignature") is not None else None
    return o


def _usable(opened):
    return opened is not None and opened.payload is not None and not opened.structural


def _anchors(st, b, o):
    sources = o["policy"].payload["anchor_sources"] if o["policy"] is not None and o["policy"].ok else []
    sig = o["receipt"].signature_field
    found = []

    def attempt(obj, fn):
        try:
            found.append(fn())
        except AnchorError as e:
            st.reason(obj, e.code, e.message)

    if b.get("anchor") is not None:
        st.record(ANCHOR_TYP, b["anchor"])
        if sig is not None:
            attempt("anchor", lambda: verify_anchor(b["anchor"], sig, sources))
    u = o["receipt"].unprotected
    token = u.get(RFC3161_CTT) if isinstance(u, dict) else None
    if isinstance(u, dict) and RFC3161_CTT in u and sig is not None:
        def tsa():
            if not isinstance(token, bytes):
                raise AnchorError("E_ANCHOR_FORMAT", "the 3161-ctt (270) value must be a bstr")
            return verify_tsa_token(token, sig, sources)
        attempt("anchor-tsa", tsa)
    return found


def _choose_anchor(anchors, as_of):
    if as_of["source"] == "anchored":
        for a in anchors:
            if a["time"] == as_of["value"]:
                return a
    ordered = sorted(anchors, key=lambda a: (a["time"], 0 if a["kind"] == "log" else 1))
    return ordered[0] if ordered else None


def _trusted_transition(st, b, o, receipt):
    if o["policy"] is None or not o["policy"].ok:
        return False
    servers = []
    for s in o["policy"].payload["trusted_servers"]:
        e = key_entry(s.get("public_key"), extra=s.get("name")) if isinstance(s, dict) else None
        if e is not None:
            servers.append(e)
    ok = False
    for data in b.get("server_statements", []):
        s = open_signed(st, "server-statement", data, servers, unknown_code="E_SERVER_UNTRUSTED")
        if not s.ok:
            continue
        p = s.payload
        bound = p[1] == s.entry.extra and p["package_digest"] == receipt["package_digest"] and rules._eq(p["binding_index"], receipt["binding_index"])
        if bound and p["transition_observed"] is True:
            ok = True
        else:
            st.reason("server-statement", "E_SERVER_STATEMENT", "the DEF-18 statement is not for this binding, or does not assert a transition")
    return ok


_LOST = "a snapshot that is left out, since its signer is given as revoked or compromised, gives a key as revoked or as retired earlier, and none in use does: no key status is known (MIP-VER-19)"
_FORK = "two snapshots have the same snapshot_id and are not the same: neither of their chains leads to the other (MIP-VER-19)"
_CYCLE = "the chain is a cycle: the previous links of a snapshot lead back to it (MIP-VER-19)"


def _key_status(st, snapshots, mode, T, ttl, named, reg_keys):
    """(evaluation, status lookup kid → dict | None | 'not_evaluated'). fix-084 (U-243): not_evaluated is about the freshness and the
    retirement; a revocation of a snapshot that is used counts whatever the as_of. release-084-prep (U-244): with an anchored as_of a
    retirement counts too when the named snapshot is missing; without a trusted time there is nothing to measure it against."""
    behind = lambda message: st.reason("key-status-snapshot", "E_SNAPSHOT_BEHIND", message)
    no_status = lambda kid: None
    kept, lost = acceptable_snapshots(snapshots)
    if lost:
        behind(_LOST)
        return "not_evaluated" if mode == "none" else "evaluated", no_status
    if mode == "none":
        return "not_evaluated", lambda kid: revocation_in(kept, kid) or "not_evaluated"
    by_id, fork, cycle = snapshot_chains(kept)
    # no order: none of them is taken silently, no key status is known (fail-closed)
    if fork or cycle:
        behind(_FORK if fork else _CYCLE)
        return "evaluated", no_status
    newest = newest_snapshot(by_id) if mode == "nts" else newest_from(by_id, named)

    def registered(kid):
        reg = find_by_kid(reg_keys, kid)
        return reg.extra.get("retired_at") if reg is not None else None

    # the newest one says which keys are active; the other ones, of its chain and of others, add their revocations and retirements
    def merge(kid):
        reg = find_by_kid(reg_keys, kid)
        r = reg.extra if reg is not None else {}
        s = state_across(kept, newest, kid, registered(kid))
        if s is None:
            return None
        return {
            "status": s["status"],
            "retired_at": s["retired_at"] if s["retired_at"] is not None else r.get("retired_at"),
            "compromised_at": s["compromised_at"] if s["compromised_at"] is not None else r.get("compromised_at"),
        }

    if mode == "nts" and (newest is None or T - newest["iat"] > ttl or newest["iat"] - T > LEEWAY):
        st.reason("key-status-snapshot", "E_SNAPSHOT_STALE", "with an nts as_of there is no snapshot fresher than the Permit TTL (MIP-VER-19, MIP-PROTO-21)")
        return "evaluated", no_status
    if newest is None:
        behind("the snapshot used is earlier in the chain than the one named in the countersignature (MIP-VER-19)")
        return "not_evaluated", lambda kid: revocation_in(kept, kid) or retirement_in(kept, kid, registered(kid)) or "not_evaluated"
    return "evaluated", merge


def _permit_content(o, receipt, policy, mode, T, issuer_keys=(), owner_keys=(), attempted_at=None):
    if not _usable(o["permit"]):
        return [{"object": "permit", "code": "E_PERMIT_STRUCTURE" if o["permit"] is not None else "E_PERMIT_MISSING", "message": "no judgeable Permit"}]
    permit = o["permit"].payload
    # schema-4 (1.2at U-200): the owner key change chain and the mandate history bound to it (MIP-OBJ-46)
    out = list(o["key_chain_issues"]) + rules.permit_binding(permit, receipt, o["receipt"].kid, attempted_at)
    out += rules.revocation(permit, o["revocation"].payload if o["revocation"] is not None and o["revocation"].ok else None)
    if o["mandate"] is None or not o["mandate"].ok:
        # schema-4b: the object and the text of the JS reason (src/verifier/index.js permitContentIssues)
        message = ("the mandate is signed with an owner key that is not the key of its place in the owner key change chain (MIP-OBJ-46)"
                   if getattr(o["mandate"], "out_of_place", False) else "no mandate validly signed with the pinned owner key (MIP-DEF-21)")
        return out + [{"object": "mandate", "code": "E_MANDATE_SIGNER" if o["mandate"] is not None else "E_MANDATE_MISSING", "message": message}]
    mandate = o["mandate"].payload
    # MIP 1.2ao OBJ-44: the mandate may not be signed by an issuer-operator key (pinned issuer or registered key)
    if any(k.kid == o["mandate"].kid for k in list(issuer_keys) + list(o["reg_keys"])):
        return out + [{"object": "mandate", "code": "E_MANDATE_ISSUER_SIGNED", "message": "the mandate was signed by an issuer-operator key (MIP-OBJ-44)"}]
    # P5a K-9 (MIP-OBJ-44): a mandate history chain element may not be signed by an issuer-operator key either
    if any(h["kid"] == k.kid for h in o["history"] for k in list(issuer_keys) + list(o["reg_keys"])):
        return out + [{"object": "mandate-history", "code": "E_MANDATE_ISSUER_SIGNED", "message": "a mandate history chain element was signed by an issuer-operator key (MIP-OBJ-44)"}]
    # MIP 1.2ap U-51 (MIP-OBJ-44): an issuer key entry in the owner pin without a signed object is not acceptable
    issuer_kids = [k.kid for k in list(issuer_keys) + list(o["reg_keys"])]
    signed = lambda kid: kid == o["mandate"].kid or any(h["kid"] == kid for h in o["history"])
    if any(k.kid in issuer_kids and not signed(k.kid) for k in owner_keys):
        return out + [{"object": "pin", "code": "E_PIN_UNSIGNED_KEY", "message": "issuer key entry without a signed object in the owner pin (MIP-OBJ-44)"}]
    out += rules.mandate_static(mandate, o["mandate"].payload_bytes, permit, policy)
    if mode != "none":
        out += rules.mandate_at(mandate, permit, o["history"], T)
    # semakor-a-3b (1.2av, MIP-VER-33): a Permit of table version 1.2av or later carries its decision; earlier ones as before
    if reads_decision(o["permit"].spec_version):
        d_issues = decision_issues(permit, receipt, mandate, policy)
        out += d_issues
        if d_issues or permit.get("decision") != "human":
            return out
    out += rules.approvals(mandate, permit, receipt, receipt["decision"])
    return out


def _evaluate(st, b, pin):
    o = _open_all(st, b, pin)
    # P3b: the optional failure report, independent of the verdict (a non-verdict output field)
    if b.get("failure_report") is not None:
        st.failure_report = failure_report_field(st, b["failure_report"], o["reg_keys"], None if o["receipt"].structural else o["receipt"].payload)
    # t6d-sidecar-verify (MIP-VER-34): the optional evidence sidecar given beside the bundle, independent of the verdict as well
    if b.get("sidecar") is not None:
        st.sidecar = sidecar_field(st, b["sidecar"], o["receipt"])
    # schema-1 (U-196, MIP-VER-21): an input with a spec version this verifier does not know: not assessable, not MALFORMED
    if st.unsupported_spec:
        return {"verdict": UNKNOWN_PROFILE_VERSION, "receipt": None if o["receipt"].structural else o["receipt"].payload}
    if o["receipt"].structural:
        return {"verdict": MALFORMED, "receipt": None}
    receipt = o["receipt"].payload
    permit = o["permit"].payload if _usable(o["permit"]) else None
    v = rules.version_issue(receipt, "receipt", st.mip_versions) or (rules.version_issue(permit, "permit", st.mip_versions) if permit is not None else None)
    if v:
        st.reasons.append(v)
        return {"verdict": UNKNOWN_PROFILE_VERSION, "receipt": receipt}
    policy = o["policy"].payload if o["policy"] is not None and o["policy"].ok else None
    anchors = _anchors(st, b, o)
    anchor = _choose_anchor(anchors, st.as_of)
    log_value, log_issue = log_completeness(next((a for a in anchors if a["kind"] == "log"), None), b.get("log_consistency"), pin["log_checkpoints"])
    if log_issue:
        st.reasons.append(log_issue)
    as_of = st.as_of
    if as_of["source"] == "self_asserted":
        mode, T = "none", as_of["value"]
    elif as_of["source"] == "nts":
        mode, T = "nts", as_of["value"]
    elif anchor is not None and anchor["time"] == as_of["value"]:
        mode, T = "anchored", anchor["time"]
    else:
        st.reason("as_of", "E_ASOF_ANCHOR", "anchored as_of without a valid anchor of the same time")
        mode, T = "none", as_of["value"]
    trusted = _trusted_transition(st, b, o, receipt)
    # schema-1 (U-196): the server statements are opened here, after _open_all; a 2.1 object with an unknown spec version among them
    # is UNKNOWN_PROFILE_VERSION as well (any 2.1 object of the bundle, the server statement included, MIP-CONF-867)
    if st.unsupported_spec:
        return {"verdict": UNKNOWN_PROFILE_VERSION, "receipt": receipt}
    policy_content = o["policy"].payload if _usable(o["policy"]) else None
    rctx = {"anchored": anchor is not None, "countersignature_present": o["countersignature"] is not None,
            "policy": policy_content, "trusted_transition": trusted}
    r_issues = rules.receipt_issues(receipt, permit, rctx) + (consume_leaf_issues(st, b["consume_leaf"], receipt, next((a for a in anchors if a["kind"] == "log"), None)) if b.get("consume_leaf") is not None else [])
    if b.get("writer_baseline") is not None:
        r_issues += writer_baseline_issues(st, b["writer_baseline"], receipt, o["key_chain"]["end"])
    if r_issues:
        st.reasons.extend(r_issues)
        return {"verdict": MALFORMED, "receipt": receipt}

    # mip-window-1 (U-205): the Permit window on the consume leaf record's attempted_at (the leaf passed its checks above)
    attempted_at = consume_leaf_attempted_at(b["consume_leaf"]) if b.get("consume_leaf") is not None else None
    p_issues = _permit_content(o, receipt, policy, mode, T, pin["issuers"], pin["owners"], attempted_at)
    permit_valid = not p_issues
    pol_issues = (rules.policy_issues(policy, o["policy"].payload_bytes, permit) if policy is not None
                  else [{"object": "policy", "code": "E_POLICY_MISSING", "message": "no policy valid under the owner pin"}])
    # sweep-1: every issue carries its own object and the JS text (src/verifier/index.js evaluate)
    st.reasons.extend(p_issues + pol_issues)

    cs_payload = o["countersignature"].payload if _usable(o["countersignature"]) else None
    named = cs_payload["key_status_snapshot_id"] if cs_payload is not None else receipt["key_status_snapshot_id"]
    ttl = rules.permit_ttl(permit) if permit is not None else 0
    key_eval, state_of_kid = _key_status(st, o["snapshots"], mode, T, ttl, named, o["reg_keys"])

    def state_of(opened):
        return None if opened.unknown_signer or opened.kid is None else state_of_kid(opened.kid)

    anchor_time = anchor["time"] if anchor is not None else None
    w_issues = rules.writer_epoch(receipt, o["revocation"].payload if o["revocation"] is not None and o["revocation"].ok else None)
    st.reasons.extend(w_issues)
    # MIP 1.2av (MIP-VER-32): the receipt against the pinned receipt chain head; a contradiction makes the receipt not acceptable
    head_field, head_issue = (chain_head_relation(pin["receipt_chain_head"], receipt, o["receipt"].payload_bytes)
                              if pin["receipt_chain_head"] is not None else (None, None))
    if head_issue:
        st.reasons.append(head_issue)
    executor = verdict_row(state_of(o["receipt"]), receipt[6], anchor_time, o["receipt"].sig_valid and permit_valid and not w_issues and not head_issue)
    issuer = (verdict_row(state_of(o["permit"]), permit[6], anchor_time, o["permit"].sig_valid and permit_valid)
              if permit is not None else SIGNATURE_OR_PERMIT_INVALID)
    # MIP 1.2ao VER-29 precedence: an own proves above the row ceiling is MALFORMED only with an accepting executor verdict
    over = rules.overclaim(receipt, rctx) if accepting(executor) else None
    if over:
        st.reasons.append(over)
        return {"verdict": MALFORMED, "receipt": receipt}
    cs_status, countersigner, cs_issues = countersign_status(o["countersignature"], state_of_kid, receipt, o["receipt"].payload_bytes, anchor, policy, as_of["value"])
    st.reasons.extend(cs_issues)
    mandate_eval = "not_evaluated" if mode == "none" else "evaluated"
    proves, ceiling = rules.effective_proves({
        "executor": executor, "issuer": issuer, "countersign": cs_status, "policy_accepted": policy is not None and not pol_issues,
        "policy": policy, "permit": permit, "receipt": receipt, "anchor": anchor, "as_of": as_of,
        "key_status_evaluation": key_eval, "mandate_status_evaluation": mandate_eval, "row": rules.row_ceiling(receipt, rctx),
        # semakor-a-3b (MIP-VER-33): a 1.2av Permit with decision auto proves at most decision (the request is not in the bundle)
        "auto_decision": permit is not None and reads_decision(o["permit"].spec_version) and permit.get("decision") == "auto",
    })
    return {"receipt": receipt, "executor": executor, "issuer": issuer, "countersigner": countersigner, "countersign": cs_status,
            # gate-provision-1: the time basis of a valid countersignature; of one that is not valid nothing is said
            "countersign_time": cs_payload["countersign_time"] if cs_status == "valid" else None,
            "key_status_evaluation": key_eval, "mandate_status_evaluation": mandate_eval, "proves": proves, "ceiling": ceiling,
            "log_completeness": log_value, "anchor": anchor, "receipt_chain_head": head_field}


def _anchor_field(a):
    """gate-provision-1 (MIP 1.2bj U-245, 5.1): the anchor the evaluation used, checked against the policy's anchor_sources, or None;
    source is the name of its entry there (None when that entry carries no text name)."""
    if a is None:
        return None
    return {"kind": a["kind"], "time": a["time"], "source": a["source"] if isinstance(a["source"], str) else None}


def _output(st, r):
    inputs = sorted(st.inputs, key=lambda x: (x["typ"].encode("utf-8"), x["raw"]))
    unjudgeable = "verdict" in r
    executor = r["verdict"] if unjudgeable else r["executor"]
    issuer = r["verdict"] if unjudgeable else r["issuer"]
    out = {
        "mip_version": r["receipt"].get("mip_version") if r["receipt"] is not None else None,
        "verifier_version": VERIFIER_VERSION,
        "as_of": {"value": st.as_of["value"], "source": st.as_of["source"]},
        "inputs": [{"typ": x["typ"], "digest": x["digest"]} for x in inputs],
        "signers": {"countersigner": None if unjudgeable else r["countersigner"], "executor": executor, "issuer": issuer},
        "receipt_verdict": executor,
        "key_status_evaluation": "not_evaluated" if unjudgeable else r["key_status_evaluation"],
        "mandate_status_evaluation": "not_evaluated" if unjudgeable else r["mandate_status_evaluation"],
        "log_completeness": "unproven" if unjudgeable else r["log_completeness"],
        "countersign": "pending" if unjudgeable else r["countersign"],
        "countersign_time": None if unjudgeable else r["countersign_time"],
        "anchor": None if unjudgeable else _anchor_field(r["anchor"]),
        "proves": "none" if unjudgeable else r["proves"],
        "proves_ceiling": "none_unjudgeable" if unjudgeable else r["ceiling"],
    }
    if getattr(st, "failure_report", None) is not None:
        out["failure_report"] = st.failure_report
    if getattr(st, "sidecar", None) is not None:
        out["sidecar"] = st.sidecar
    # MIP 1.2aq U-164 (MIP-SOLO-8, 5.1): the JSON projection of the receipt `solo` field (bstr as base64url, unpadded)
    if not unjudgeable and r["receipt"] is not None and r["receipt"].get("solo") is not None:
        s = r["receipt"]["solo"]
        cid = s["credential_id"]
        out["solo"] = {"profile": s["profile"], "substitutes": list(s["substitutes"]),
                       "credential_id": None if cid is None else base64.urlsafe_b64encode(cid).rstrip(b"=").decode("ascii")}
    # MIP 1.2av (MIP-VER-32, 5.1): only when the pin carries receipt_chain_head and the receipt is placed against it
    if not unjudgeable and r.get("receipt_chain_head") is not None:
        out["receipt_chain_head"] = r["receipt_chain_head"]
    if unjudgeable:
        code = EXIT_UNJUDGEABLE
    else:
        code = EXIT_VALID if accepting(executor) and accepting(issuer) else EXIT_INVALID
    return out, code


def verify_bundle(bundle, mip_versions=MIP_VERSIONS):
    """Verifies a bundle. Result: dict exit_code, output (dict or None), json (JCS text or None), reasons."""
    as_of = _as_of(bundle.get("as_of"))
    if as_of is None:
        return {"exit_code": EXIT_NO_AS_OF, "output": None, "json": None, "reasons": [{"object": "as_of", "code": "E_NO_AS_OF", "message": "as_of is missing"}]}
    st = State(as_of, tuple(mip_versions))
    pin = _pin(st, bundle.get("pin"))
    if st.unsupported_spec:
        r = {"verdict": UNKNOWN_PROFILE_VERSION, "receipt": None}
    elif pin is None or bundle.get("receipt") is None:
        if bundle.get("receipt") is None:
            st.reason("receipt", "E_RECEIPT_MISSING", "no receipt")
        r = {"verdict": MALFORMED, "receipt": None}
    else:
        r = _evaluate(st, bundle, pin)
    out, code = _output(st, r)
    return {"exit_code": code, "output": out, "json": canonicalize(out), "reasons": st.reasons}
