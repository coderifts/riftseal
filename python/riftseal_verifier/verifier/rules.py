"""The content rules: mandate (MIP-DEF-21), approvals (MIP-VER-28, MIP-DEF-20, MIP-OBJ-17/18/19), Permit bindings
(MIP-OBJ-3/4/6), revocation (MIP-PROTO-20, MIP-OBJ-27), policy (MIP-VER-27), receipt core (MIP-OBJ-23/34/41),
row ceiling (MIP-VER-16/17/18) and the minimum composition of `proves` (MIP-OBJ-38, 5.1 `proves_ceiling`).
Every function returns a list of reasons, {object, code, message} as the JS verifier gives them (empty: OK); sweep-1: the object and
the text are the JS ones (src/verifier/mandate.js, approvals.js, permit.js, receipt.js), measured by python/tests/test_parity.py."""
import base64
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ..cbor import encode
from ..digest import digest
from ..thumbprint import thumbprint, public_key_from_cose
from ..cbor import CborError
from ..json_bytes import JsonBytesError, parse_json_bytes
from .constants import (
    PROJECTION_VERSIONS, PROVES, PROVES_CEILINGS, OUTCOMES, DECISIONS, ENFORCEMENT, GIT_ENFORCEMENT, OBSERVED_VIA, INVENTORY, SOLO_SUBSTITUTES,
    PRECONDITIONS, ATTESTATION_STATUS, CLAIMS, PERMIT_MAX_TTL, LEEWAY, MAX_TIME_ERROR_BOUND, min_proves, proves_above,
    is_int, is_safe_uint, SAFE, MISSING, js,
)
from .status import newest_of_chain, accepting

UV = 0x04
def issue(obj, code, message):
    return {"object": obj, "code": code, "message": message}


def _safe_int(v):
    return is_int(v) and -SAFE <= v <= SAFE


# ---- mandate ----

def mandate_static(mandate, mandate_bytes, permit, policy):
    out = []
    add = lambda code, message: out.append(issue("mandate", code, message))
    if digest("mandate-digest", mandate_bytes) != permit["mandate_digest"]:
        add("E_MANDATE_DIGEST", "the Permit mandate_digest is not the digest of the presented mandate (MIP-DEF-21)")
    if mandate["policy_digest"] != permit["policy_digest"]:
        add("E_MANDATE_POLICY", "the mandate policy_digest differs from the Permit")
    nbf, exp = mandate[5], mandate[4]
    if exp < nbf:
        add("E_MANDATE_VALIDITY", "exp < valid_from")
    if policy is not None and exp - nbf > policy["mandate_max_validity"]:
        add("E_MANDATE_VALIDITY", "the validity is longer than the policy mandate_max_validity (MIP-DEF-21)")
    if permit[6] < nbf or permit[6] > exp:
        add("E_MANDATE_EXPIRED_AT_ISSUE", "the mandate was not valid when the Permit was issued (MIP-DEF-21)")
    creds = mandate["credentials"]
    for c in creds:
        if c.get("key_class") not in ("A", "B") or c.get("role") not in ("approver", "owner"):
            cid = c.get("credential_id")
            add("E_MANDATE_CREDENTIAL", f"credential {cid.hex() if isinstance(cid, bytes) else js(c.get('credential_id', MISSING))}: key_class ∉ {{A, B}} or role ∉ {{approver, owner}} (MIP-OBJ-19)")
    mofn = mandate["m_of_n"]
    approvers = sum(1 for c in creds if c.get("role") == "approver")
    m = mofn.get("m", MISSING) if isinstance(mofn, dict) else MISSING
    n = mofn.get("n", MISSING) if isinstance(mofn, dict) else MISSING
    if not isinstance(mofn, dict) or len(mofn) != 2 or not _safe_int(m) or not _safe_int(n) or m < 1 or m > n or n != approvers:
        add("E_MANDATE_M_OF_N", f"m_of_n {{m: {js(m)}, n: {js(n)}}}: 1 ≤ m ≤ n, n = the number of credentials with the approver role ({approvers})")
    if len(mandate["scope"]["workloads"]) == 0:  # MIP-PROTO-7, MIP-DEF-21: at least one SPIFFE ID
        add("E_MANDATE_WORKLOADS", "scope.workloads must hold at least one SPIFFE ID (MIP-PROTO-7, MIP-DEF-21)")
    return out


def mandate_at(mandate, permit, history, T):
    out = []
    add = lambda code, message: out.append(issue("mandate", code, message))
    if T > mandate[4]:
        add("E_MANDATE_EXPIRED", "the mandate had expired at the receipt as_of (MIP-DEF-21)")
    if T < mandate[5]:
        add("E_MANDATE_NOT_YET", "the mandate was not yet valid at the receipt as_of (MIP-DEF-21)")
    if not history:
        add("E_MANDATE_HISTORY_MISSING", "no mandate history in the pin material (MIP-DEF-21)")
        return out
    newest, by_id = newest_of_chain(history)
    chain, seen, e = [], set(), newest
    while e is not None and e["id"] not in seen:
        chain.insert(0, e)
        seen.add(e["id"])
        e = by_id.get(e["previous"]) if e["previous"] is not None else None
    wanted = permit["mandate_digest"].hex()
    current = next((x for x in reversed(chain) if x["valid_from"] <= T), None)
    if current is None or current["id"] != wanted:
        add("E_MANDATE_NOT_CURRENT", "the Permit mandate is not current at the receipt as_of per the mandate history (MIP-DEF-21, MIP-VER-7)")
    own = next((x for x in chain if x["id"] == wanted), None)
    if own is not None and own["valid_from"] != mandate[5]:
        add("E_MANDATE_HISTORY", "the chain element valid_from differs from the mandate nbf (MIP-DEF-21)")
    return out


# ---- approvals ----

_RECORD_KEYS = {"assertion", "content", "iat", "nonce"}
_ASSERTION_KEYS = {"authenticatorData", "clientDataJSON", "credential_id", "signature"}


def _record(rec, mandate, permit, receipt):
    """((code, message) or None, the credential identifier)."""
    if not (isinstance(rec, dict) and set(rec) == _RECORD_KEYS and isinstance(rec["assertion"], dict) and set(rec["assertion"]) == _ASSERTION_KEYS):
        return ("E_APPROVAL_FORMAT", "not a MIP-DEF-20 assertion record"), None
    a, nonce, content = rec["assertion"], rec["nonce"], rec["content"]
    ad, cdj, sig, cid = (a[k] for k in ("authenticatorData", "clientDataJSON", "signature", "credential_id"))
    if not all(isinstance(x, bytes) for x in (ad, cdj, sig, cid)) or not _safe_int(rec["iat"]):
        return ("E_APPROVAL_FORMAT", "field type"), None
    if not isinstance(nonce, bytes) or len(nonce) < 16:
        return ("E_APPROVAL_NONCE", "nonce missing or shorter than 16 bytes (MIP-DEF-20)"), None
    if not (isinstance(content, list) and len(content) == 3 and isinstance(content[0], str) and isinstance(content[1], bytes) and isinstance(content[2], bytes)):
        return ("E_APPROVAL_FORMAT", "content must be [decision, package_digest, display_digest] (MIP-OBJ-17)"), None
    cred = next((c for c in mandate["credentials"] if c.get("credential_id") == cid), None)
    if cred is None:
        return ("E_APPROVAL_CREDENTIAL", "the credential_id is not in the owner-signed mandate (MIP-VER-28, MIP-OBJ-19)"), None
    if cred.get("role") != "approver":
        return ("E_APPROVAL_ROLE", "credential without the approver role (MIP-VER-28)"), None
    if cred.get("key_class") not in ("A", "B"):
        return ("E_APPROVAL_KEY_CLASS", "the credential key_class is missing or not A/B (MIP-OBJ-19)"), None
    if len(ad) < 37 or not ad[32] & UV:
        return ("E_APPROVAL_UV", "the UV bit is not set (MIP-OBJ-18)"), None
    try:
        cd = parse_json_bytes(cdj)  # audit-5 (M19): strict UTF-8, no NaN, as the JS verifier
    except JsonBytesError:
        cd = None
    try:
        challenge = base64.urlsafe_b64encode(hashlib.sha256(nonce + encode(content)).digest()).rstrip(b"=").decode()
    except CborError:
        return ("E_APPROVAL_FORMAT", "content must be [decision, package_digest, display_digest] (MIP-OBJ-17)"), None
    if not isinstance(cd, dict) or cd.get("type") != "webauthn.get" or cd.get("challenge") != challenge:
        return ("E_APPROVAL_CHALLENGE", "the clientDataJSON challenge is not SHA-256(nonce ‖ content CBOR) (MIP-DEF-20)"), None
    key = public_key_from_cose(cred.get("public_key"))
    try:
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise InvalidSignature()
        key.verify(sig, ad + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return ("E_APPROVAL_SIGNATURE", "the WebAuthn signature is invalid under the mandate public key"), None
    if content[0] != "approve":
        return ("E_APPROVAL_DECISION", f"decision ≠ approve ({content[0]})"), None
    if content[1] != permit["package_digest"]:
        return ("E_APPROVAL_PACKAGE", "the content package_digest differs from the Permit (MIP-VER-28)"), None
    if receipt is not None and content[2] != receipt["display_digest"]:
        return ("E_APPROVAL_DISPLAY", "the content display_digest differs from the receipt core (MIP-VER-28)"), None
    return None, cid.hex()


def approvals(mandate, permit, receipt, decision):
    recs = permit["approvals"]
    if decision == "auto":
        return [issue("permit", "E_APPROVAL_UNEXPECTED", "an auto decision carries no assertion (MIP-OBJ-23)")] if recs else []
    if decision != "approve":
        return []
    issues, ok = [], set()
    for i, rec in enumerate(recs):
        bad, cred = _record(rec, mandate, permit, receipt)
        if bad:
            issues.append(issue("permit", bad[0], f"approvals[{i}]: {bad[1]}"))
        else:
            ok.add(cred)
    mofn = mandate["m_of_n"]
    m = mofn.get("m", MISSING) if isinstance(mofn, dict) else MISSING
    if not _safe_int(m) or len(ok) < m:
        issues.append(issue("permit", "E_APPROVALS_THRESHOLD", f"{len(ok)} valid approvals, the threshold is m = {js(m)} (MIP-OBJ-3)"))
    elif permit["approvals_satisfied"] is not True:
        issues.append(issue("permit", "E_APPROVALS_FLAG", "approvals_satisfied ≠ true although the threshold is met"))
    return issues


# ---- Permit, revocation, policy ----

def permit_ttl(permit):
    return permit[4] - permit[6]


def _cnf(permit, receipt_kid):
    cnf = permit[8]
    only = next(iter(cnf)) if len(cnf) == 1 else None
    kid = None
    if is_int(only) and only == 3 and isinstance(cnf[3], bytes) and len(cnf[3]) == 32:
        kid = cnf[3]
    elif is_int(only) and only == 1 and isinstance(cnf[1], dict):
        try:
            kid = thumbprint(cnf[1])
        except CborError:
            kid = None
    if kid is None:
        return [issue("permit", "E_CNF_SCHEMA", "cnf must be exactly a COSE_Key (1) or a kid (3) (MIP-OBJ-6)")]
    if receipt_kid is not None and kid != receipt_kid:
        return [issue("permit", "E_CNF", "the receipt was not signed by the executor key bound in cnf")]
    return []


def permit_binding(permit, receipt, receipt_kid, attempted_at=None):
    """mip-window-1 (MIP 1.2at U-205): the Permit window on the consume leaf record's attempted_at when the bundle carries one, and
    attempted_at <= iat; without a consume leaf the window is measured on the iat (src/verifier/permit.js)."""
    out = []
    add = lambda code, message: out.append(issue("permit", code, message))
    ttl = permit_ttl(permit)
    if ttl > PERMIT_MAX_TTL or ttl < 0:
        add("E_PERMIT_TTL", f"not_after − issued_at = {js(ttl)} s > {PERMIT_MAX_TTL} (MIP-OBJ-4)")
    if permit["inventory_state"] not in INVENTORY or permit["enforcement"] not in ENFORCEMENT:
        add("E_PERMIT_ENUM", "inventory_state or enforcement outside the closed enum")
    out += _cnf(permit, receipt_kid)
    ref = receipt["permit_ref"]
    same = (isinstance(ref, dict) and len(ref) == 5 and ref.get("jti") == permit[7] and ref.get("aud") == permit[3]
            and _eq(ref.get("issued_at"), permit[6]) and _eq(ref.get("not_before"), permit[5]) and _eq(ref.get("not_after"), permit[4]))
    if not same:
        add("E_PERMIT_REF", "the receipt permit_ref is not this Permit (jti, aud, times)")
    if receipt["package_digest"] != permit["package_digest"] or receipt["binding_index"] != permit["binding_index"]:
        add("E_PERMIT_PACKAGE", "the receipt package_digest or binding_index differs from the Permit")
    at = receipt[6] if attempted_at is None else attempted_at
    if at < permit[5] - LEEWAY:
        add("E_PERMIT_NOT_YET", "consumption before not_before, beyond the 30 s leeway (MIP-OBJ-4)")
    if at > permit[4] + LEEWAY:
        add("E_PERMIT_EXPIRED", "consumption after not_after, beyond the 30 s leeway (MIP-OBJ-4)")
    if attempted_at is not None and attempted_at > receipt[6]:
        add("E_ATTEMPTED_AFTER_IAT", "the consume record attempted_at is later than the receipt iat (MIP-OBJ-4)")
    return out


def _eq(a, b):
    """The equivalent of JS `===` for integer values (a bool is not an integer)."""
    return is_int(a) and is_int(b) and a == b


def revocation(permit, rev):
    if rev is None:
        return [issue("permit", "E_REVOCATION_MISSING", "no valid revocation snapshot (fail-closed, MIP-PROTO-20)")]
    out = []
    if any(j == permit[7] for j in rev["revoked_jtis"]):
        out.append(issue("permit", "E_REVOKED_JTI", "the Permit jti is revoked (MIP-OBJ-27)"))
    if permit["policy_epoch"] < rev["policy_epoch"] or permit["mandate_epoch"] < rev["mandate_epoch"]:
        out.append(issue("permit", "E_REVOKED_EPOCH", "the Permit policy or mandate epoch is below that of the snapshot (MIP-OBJ-5, MIP-PROTO-20)"))
    return out


def writer_epoch(receipt, rev):
    if rev is None:
        return [issue("receipt", "E_WRITER_EPOCH_UNVERIFIABLE", "no valid revocation snapshot: the writer epoch cannot be checked (fail-closed, MIP-PROTO-20)")]
    hit = any(isinstance(w, dict) and w.get("store_id") == receipt["store_id"] and _eq(w.get("writer_epoch"), receipt["writer_epoch"])
              for w in rev["revoked_writer_epochs"])
    return [issue("receipt", "E_REVOKED_WRITER_EPOCH", "the writer epoch of the receipt store is revoked (MIP-PROTO-20): the receipt is not acceptable")] if hit else []


def policy_issues(policy, policy_bytes, permit):
    out = []
    add = lambda code, message: out.append(issue("policy", code, message))
    if permit is not None and digest("policy-digest", policy_bytes) != permit["policy_digest"]:
        add("E_POLICY_DIGEST", "the Permit policy_digest is not the digest of this policy")
    ttl = permit_ttl(permit) if permit is not None else 0
    if policy["anchor_grace"] > ttl:
        add("E_POLICY_ANCHOR_GRACE", f"anchor_grace ({js(policy['anchor_grace'])}) > the Permit TTL ({js(ttl)}) (MIP-VER-27)")
    if policy["anchor_batch_max"] > ttl:
        add("E_POLICY_BATCH_MAX", f"anchor_batch_max ({js(policy['anchor_batch_max'])}) > the Permit TTL ({js(ttl)}) (MIP-VER-27)")
    if policy["max_time_error_bound"] > MAX_TIME_ERROR_BOUND:
        add("E_POLICY_TIME_ERROR", "max_time_error_bound > 1000 ms (MIP-PROTO-41)")
    return out


# ---- receipt core ----

def version_issue(payload, obj, registered):
    if payload.get("mip_version") not in registered:
        return issue(obj, "E_UNKNOWN_MIP_VERSION", f"unknown mip_version: {js(payload.get('mip_version', MISSING))}")
    if obj == "receipt" and payload.get("projection_version") not in PROJECTION_VERSIONS:
        return issue(obj, "E_UNKNOWN_PROJECTION_VERSION", f"unknown projection_version: {js(payload.get('projection_version', MISSING))}")
    return None


def _r(code, message):
    return issue("receipt", code, message)


def _enum_issues(r):
    out = []
    for field, allowed in (("decision", DECISIONS), ("outcome", OUTCOMES), ("proves", PROVES), ("enforcement", ENFORCEMENT),
                           ("inventory_state_at_issuance", INVENTORY), ("inventory_state_at_consumption", INVENTORY),
                           ("precondition", PRECONDITIONS)):
        if r[field] not in allowed:
            out.append(_r("E_RECEIPT_ENUM", f"{field} ∉ closed enum ({js(r[field])})"))
    if r["clock_source"] != "nts":
        out.append(_r("E_RECEIPT_ENUM", "clock_source ≠ nts (MIP-OBJ-23)"))
    # schema-3 (table version 1.2as, U-198): the signal of the observed transition
    if r.get("observed_via") is not None and r["observed_via"] not in OBSERVED_VIA:
        out.append(_r("E_RECEIPT_ENUM", f"observed_via ∉ closed enum ({js(r['observed_via'])})"))
    # MIP 1.2aq U-164: the closed enums of the optional `solo` field (MIP-SOLO-8)
    solo = r.get("solo")
    if solo is not None and (solo.get("profile") != "solo" or not all(x in SOLO_SUBSTITUTES for x in solo.get("substitutes", []))):
        out.append(_r("E_RECEIPT_ENUM", "solo.profile ∉ {solo} or solo.substitutes ∉ closed enum (MIP-SOLO-8)"))
    ar = r["attestation_result"]
    # verifier-sweep-1: a missing evidence_digest is not a null one (the JS receipt.js reads undefined, not null): the key is there
    ed = ar.get("evidence_digest")
    if len(ar) != 2 or ar.get("status") not in ATTESTATION_STATUS or "evidence_digest" not in ar or not (ed is None or (isinstance(ed, bytes) and len(ed) == 32)):
        out.append(_r("E_RECEIPT_FIELD", "attestation_result {status, evidence_digest} (2.1)"))
    ie = r["inference_egress_summary"]
    ad = ie.get("allowlist_digest")
    if len(ie) != 3 or not is_safe_uint(ie.get("allowed")) or not is_safe_uint(ie.get("blocked")) or not (isinstance(ad, bytes) and len(ad) == 32):
        out.append(_r("E_RECEIPT_FIELD", "inference_egress_summary {allowed, blocked, allowlist_digest} (2.1)"))
    return out


def _binding_issues(r, permit):
    out = []
    iss, con = r["inventory_state_at_issuance"], r["inventory_state_at_consumption"]
    if permit is not None and iss != permit["inventory_state"]:
        out.append(_r("E_INVENTORY_ISSUANCE", "inventory_state_at_issuance ≠ the Permit inventory_state (MIP-OBJ-23)"))
    if INVENTORY.index(con) < INVENTORY.index(iss):
        out.append(_r("E_INVENTORY_IMPROVED", "the inventory at consumption is better than at issuance (MIP-OBJ-23)"))
    if con != "clean" and r["enforcement"] != "observe":
        out.append(_r("E_INVENTORY_ENFORCEMENT", "a non-clean inventory at consumption requires enforcement: observe (MIP-OBJ-23)"))
    if permit is not None and r["enforcement"] not in (permit["enforcement"], "observe"):
        out.append(_r("E_ENFORCEMENT_ESCALATED", "the enforcement exceeds the one signed in the Permit (MIP-OBJ-23)"))
    tip = r["new_tip_oid"]
    # audit-7 (U-217): the git OID is the 20-byte SHA-1 OID of the 2.2 exceptions (MIP-GIT-2, MIP-GIT-27); a 32-byte one is refused
    bad_tip = not (isinstance(tip, bytes) and len(tip) == 20) if r["enforcement"] in GIT_ENFORCEMENT else tip is not None
    if bad_tip:
        out.append(_r("E_NEW_TIP_OID", "new_tip_oid is required in a git receipt and null elsewhere (MIP-OBJ-23)"))
    # MIP 1.2ao DIV-8: required_check_post only for a single-PR merge group
    mg = r["merge_group_size"]
    if (mg is not None and not (is_safe_uint(mg) and mg >= 1)) or (r["enforcement"] == "required_check_post" and mg != 1):
        out.append(_r("E_MERGE_GROUP_SIZE", "required_check_post only for a single-PR merge group (merge_group_size 1; MIP-DIV-8, MIP-GIT-17)"))
    # MIP 1.2ao OBJ-43: assurance_level / enforcement stronger than the measured (attested) level of the store
    attested = r["attestation_result"]["status"] == "pass"
    if r["assurance_level"] != "observe" and not attested:
        out.append(_r("E_ASSURANCE_ABOVE_STORE", "non-observe assurance_level without an attested store (attestation_result: pass) (MIP-OBJ-43)"))
    if r["enforcement"] != "observe" and not attested:
        out.append(_r("E_ENFORCEMENT_ABOVE_STORE", "non-observe enforcement without an attested store (attestation_result: pass) (MIP-OBJ-43)"))
    # schema-3 (1.2as U-198, MIP-OBJ-41): set only on a git target, together, only with TRANSITION_OBSERVED, and the same tip as
    # new_tip_oid on an enforce receipt (GIT_ENFORCEMENT; schema-3c); at most one E_RECEIPT_FIELD from these (schema-3b), as the JS
    if "observed_tip_oid" in r:
        tip = r["observed_tip_oid"]
        tip_set, via_set = tip is not None, r["observed_via"] is not None
        new_tip = r["new_tip_oid"]
        if (tip_set or via_set) and not is_git_target(permit):
            out.append(_r("E_RECEIPT_FIELD", "observed_tip_oid and observed_via are set only on a git target (a Permit target_scope with ref, MIP-OBJ-40, MIP-OBJ-41)"))
        elif tip_set != via_set or (tip_set and "TRANSITION_OBSERVED" not in r["claims"]):
            out.append(_r("E_RECEIPT_FIELD", "observed_tip_oid and observed_via are both null or both set, and set only with TRANSITION_OBSERVED (MIP-OBJ-41)"))
        elif r["enforcement"] in GIT_ENFORCEMENT and isinstance(tip, bytes) and isinstance(new_tip, bytes) and tip != new_tip:
            out.append(_r("E_RECEIPT_FIELD", "new_tip_oid and observed_tip_oid name different tips (MIP-OBJ-41)"))
    if (r["receipt_seq"] == 0) != (r["previous_receipt_core_digest"] is None):
        out.append(_r("E_RECEIPT_CHAIN", "receipt_seq 0 ↔ previous_receipt_core_digest null (MIP-OBJ-23)"))
    return out


def _claim_issues(r, ctx):
    clean = r["inventory_state_at_issuance"] == "clean" and r["inventory_state_at_consumption"] == "clean"
    policy = ctx["policy"]
    basis = {
        "EFFECT_PERMITTED": lambda: r["decision"] in ("approve", "auto"),
        # schema-3 (1.2as U-198): on a git target the basis is also the observed transition; elsewhere it stays the outcome
        "TRANSITION_OBSERVED": lambda: r["outcome"] == "TRANSITION_OBSERVED" and not ("observed_tip_oid" in r and ctx.get("git_target") and r["observed_tip_oid"] is None),
        "REQUEST_DISPATCHED": lambda: r["outcome"] == "REQUEST_DISPATCHED",
        "NO_DISPATCH_PROVEN": lambda: False,
        "ANCHORED": lambda: ctx["anchored"],
        "COUNTERSIGNED": lambda: ctx["countersignature_present"],
        "STORE_ROOT_ANCHORED": lambda: False,
        "DELAY_BOUNDED": lambda: policy is None or r["time_error_bound"] <= policy["max_time_error_bound"],
        # schema-3 (1.2as U-198): with the writer count field only a measured 0 (null is an unread count, not zero)
        "INVENTORY_CLEAN": lambda: clean and (WRITERS_FIELD not in r or (is_int(r[WRITERS_FIELD]) and r[WRITERS_FIELD] == 0)),
        "ENFORCE_ACTIVE": lambda: r["enforcement"] != "observe" and clean and r["attestation_result"].get("status") == "pass",
        "OBSERVE_ONLY": lambda: r["enforcement"] == "observe",
    }
    out = []
    claims = r["claims"]
    for c in claims:
        if c not in CLAIMS:
            out.append(_r("E_CLAIM_UNKNOWN", f"unknown claims code: {js(c)} (MIP-OBJ-41)"))
        elif not basis[c]():
            out.append(_r("E_CLAIM_BASIS", f"claims code without basis: {c} (MIP-OBJ-41)"))
    if len(set(claims)) != len(claims):
        out.append(_r("E_CLAIM_DUPLICATE", "duplicate claims code"))
    if sum(1 for c in claims if c in ("ENFORCE_ACTIVE", "OBSERVE_ONLY")) != 1:
        out.append(_r("E_CLAIM_ENFORCE_PAIR", "exactly one of ENFORCE_ACTIVE and OBSERVE_ONLY (MIP-OBJ-41)"))
    return out


def row_ceiling(r, ctx):
    """(ceiling, reason code) per the rows of MIP-VER-16; row (9) with the MIP-VER-17 fields and an anchor."""
    if r["assurance_level"] == "observe" or r["enforcement"] == "observe":
        return "decision", "decision_observe"
    atomic = r["outcome"] == "TRANSITION_OBSERVED" and r["precondition"] == "atomic_on_write" and ctx["trusted_transition"]
    if atomic and r["propagation_modeled"] is True and r["egress_closed"] is True and ctx["anchored"]:
        return "complete_effect", "complete_effect"
    # MIP 1.2ap U-117 (MIP-VER-16 (6), MIP-OBJ-26): without an anchor the row (6) ceiling is `request`
    if atomic and not ctx["anchored"]:
        return "request", "request_row"
    if atomic:
        return "resource_transition", "resource_transition_row"
    return "request", "request_row"


WRITERS_FIELD = "writers_outside_executor_at_consumption"


def is_git_target(permit):
    """A git target (MIP-OBJ-40): both git forms of the Permit `target_scope` carry `ref`."""
    return permit is not None and isinstance(permit.get("target_scope"), dict) and "ref" in permit["target_scope"]


def receipt_issues(r, permit, ctx):
    out = _enum_issues(r)
    if out:
        return out
    return _binding_issues(r, permit) + _claim_issues(r, {**ctx, "git_target": is_git_target(permit)})


def overclaim(r, ctx):
    """The receipt's own proves above the row ceiling (MIP-OBJ-38), as a reason, or None; MIP 1.2ao VER-29: counts only with an
    accepting executor verdict."""
    ceiling = row_ceiling(r, ctx)[0]
    if not proves_above(r["proves"], ceiling):
        return None
    return _r("E_PROVES_CEILING", f"proves: {r['proves']} is above the row ceiling ({ceiling}) (MIP-VER-16, MIP-VER-18, MIP-OBJ-38)")


# ---- proves (MIP-OBJ-38, 5.1) ----

def effective_proves(x):
    """(effective proves, proves_ceiling reason code)."""
    caps = []
    if not accepting(x["executor"]):
        caps.append(("none", "none_invalid_receipt"))
    if not accepting(x["issuer"]):
        caps.append(("none", "none_invalid_permit"))
    caps.append(x["row"])
    # semakor-a-3b (1.2av, MIP-VER-33): an automatic decision of a 1.2av Permit: the request is not in the bundle, the ceiling is decision
    if x.get("auto_decision"):
        caps.append(("decision", "decision_auto"))
    if x["countersign"] != "valid":
        caps.append(("decision", "decision_countersign"))
    if not x["policy_accepted"]:
        caps.append(("decision", "decision_policy"))
    permit, policy, receipt, anchor, as_of = x["permit"], x["policy"], x["receipt"], x["anchor"], x["as_of"]
    not_after = permit[4] if permit is not None else 0
    teb = receipt["time_error_bound"]
    if anchor is not None:
        if policy is None or teb > policy["max_time_error_bound"]:
            caps.append(("decision", "decision_time_error_bound"))
        batch = policy["anchor_batch_max"] if policy is not None else None
        if batch is not None and anchor["time"] * 1000 - batch * 1000 > not_after * 1000 + teb:
            caps.append(("decision", "decision_anchor_window"))
    elif as_of["source"] != "nts" or policy is None or as_of["value"] > not_after + policy["anchor_grace"]:
        caps.append(("decision", "decision_grace"))
    if x["key_status_evaluation"] == "not_evaluated":
        caps.append(("request", "request_key_status"))
    if x["mandate_status_evaluation"] == "not_evaluated":
        caps.append(("request", "request_mandate"))
    cap_min = "complete_effect"
    for value, _ in caps:
        cap_min = min_proves(cap_min, value)
    proves = min_proves(receipt["proves"], cap_min)
    if PROVES.index(receipt["proves"]) < PROVES.index(cap_min):
        return proves, "receipt_claim"
    codes = {code for value, code in caps if value == proves}
    return proves, next(c for c in PROVES_CEILINGS if c in codes)
