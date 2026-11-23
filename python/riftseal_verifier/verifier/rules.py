"""The content rules: mandate (MIP-DEF-21), approvals (MIP-VER-28, MIP-DEF-20, MIP-OBJ-17/18/19), Permit bindings
(MIP-OBJ-3/4/6), revocation (MIP-PROTO-20, MIP-OBJ-27), policy (MIP-VER-27), receipt core (MIP-OBJ-23/34/41),
row ceiling (MIP-VER-16/17/18) and the minimum composition of `proves` (MIP-OBJ-38, 5.1 `proves_ceiling`).
Every function returns a list of reason codes (empty: OK)."""
import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ..cbor import encode
from ..digest import digest
from ..thumbprint import thumbprint, public_key_from_cose
from ..cbor import CborError
from .constants import (
    PROJECTION_VERSIONS, PROVES, PROVES_CEILINGS, OUTCOMES, DECISIONS, ENFORCEMENT, GIT_ENFORCEMENT, OBSERVED_VIA, INVENTORY, SOLO_SUBSTITUTES,
    PRECONDITIONS, ATTESTATION_STATUS, CLAIMS, PERMIT_MAX_TTL, LEEWAY, MAX_TIME_ERROR_BOUND, min_proves, proves_above,
    is_int, is_safe_uint, SAFE,
)
from .status import newest_of_chain, accepting

UV = 0x04


def _safe_int(v):
    return is_int(v) and -SAFE <= v <= SAFE


# ---- mandate ----

def mandate_static(mandate, mandate_bytes, permit, policy):
    out = []
    if digest("mandate-digest", mandate_bytes) != permit["mandate_digest"]:
        out.append("E_MANDATE_DIGEST")
    if mandate["policy_digest"] != permit["policy_digest"]:
        out.append("E_MANDATE_POLICY")
    nbf, exp = mandate[5], mandate[4]
    if exp < nbf:
        out.append("E_MANDATE_VALIDITY")
    if policy is not None and exp - nbf > policy["mandate_max_validity"]:
        out.append("E_MANDATE_VALIDITY")
    if permit[6] < nbf or permit[6] > exp:
        out.append("E_MANDATE_EXPIRED_AT_ISSUE")
    creds = mandate["credentials"]
    for c in creds:
        if c.get("key_class") not in ("A", "B") or c.get("role") not in ("approver", "owner"):
            out.append("E_MANDATE_CREDENTIAL")
    mofn = mandate["m_of_n"]
    approvers = sum(1 for c in creds if c.get("role") == "approver")
    m = mofn.get("m") if isinstance(mofn, dict) else None
    n = mofn.get("n") if isinstance(mofn, dict) else None
    if not isinstance(mofn, dict) or len(mofn) != 2 or not _safe_int(m) or not _safe_int(n) or m < 1 or m > n or n != approvers:
        out.append("E_MANDATE_M_OF_N")
    if len(mandate["scope"]["workloads"]) == 0:  # MIP-PROTO-7, MIP-DEF-21: at least one SPIFFE ID
        out.append("E_MANDATE_WORKLOADS")
    return out


def mandate_at(mandate, permit, history, T):
    out = []
    if T > mandate[4]:
        out.append("E_MANDATE_EXPIRED")
    if T < mandate[5]:
        out.append("E_MANDATE_NOT_YET")
    if not history:
        out.append("E_MANDATE_HISTORY_MISSING")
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
        out.append("E_MANDATE_NOT_CURRENT")
    own = next((x for x in chain if x["id"] == wanted), None)
    if own is not None and own["valid_from"] != mandate[5]:
        out.append("E_MANDATE_HISTORY")
    return out


# ---- approvals ----

_RECORD_KEYS = {"assertion", "content", "iat", "nonce"}
_ASSERTION_KEYS = {"authenticatorData", "clientDataJSON", "credential_id", "signature"}


def _record(rec, mandate, permit, receipt):
    """(reason code or None, the credential identifier)."""
    if not (isinstance(rec, dict) and set(rec) == _RECORD_KEYS and isinstance(rec["assertion"], dict) and set(rec["assertion"]) == _ASSERTION_KEYS):
        return "E_APPROVAL_FORMAT", None
    a, nonce, content = rec["assertion"], rec["nonce"], rec["content"]
    ad, cdj, sig, cid = (a[k] for k in ("authenticatorData", "clientDataJSON", "signature", "credential_id"))
    if not all(isinstance(x, bytes) for x in (ad, cdj, sig, cid)) or not _safe_int(rec["iat"]):
        return "E_APPROVAL_FORMAT", None
    if not isinstance(nonce, bytes) or len(nonce) < 16:
        return "E_APPROVAL_NONCE", None
    if not (isinstance(content, list) and len(content) == 3 and isinstance(content[0], str) and isinstance(content[1], bytes) and isinstance(content[2], bytes)):
        return "E_APPROVAL_FORMAT", None
    cred = next((c for c in mandate["credentials"] if c.get("credential_id") == cid), None)
    if cred is None:
        return "E_APPROVAL_CREDENTIAL", None
    if cred.get("role") != "approver":
        return "E_APPROVAL_ROLE", None
    if cred.get("key_class") not in ("A", "B"):
        return "E_APPROVAL_KEY_CLASS", None
    if len(ad) < 37 or not ad[32] & UV:
        return "E_APPROVAL_UV", None
    try:
        cd = json.loads(cdj.decode("utf-8", errors="replace"))
    except ValueError:
        cd = None
    try:
        challenge = base64.urlsafe_b64encode(hashlib.sha256(nonce + encode(content)).digest()).rstrip(b"=").decode()
    except CborError:
        return "E_APPROVAL_FORMAT", None
    if not isinstance(cd, dict) or cd.get("type") != "webauthn.get" or cd.get("challenge") != challenge:
        return "E_APPROVAL_CHALLENGE", None
    key = public_key_from_cose(cred.get("public_key"))
    try:
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise InvalidSignature()
        key.verify(sig, ad + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return "E_APPROVAL_SIGNATURE", None
    if content[0] != "approve":
        return "E_APPROVAL_DECISION", None
    if content[1] != permit["package_digest"]:
        return "E_APPROVAL_PACKAGE", None
    if receipt is not None and content[2] != receipt["display_digest"]:
        return "E_APPROVAL_DISPLAY", None
    return None, cid.hex()


def approvals(mandate, permit, receipt, decision):
    recs = permit["approvals"]
    if decision == "auto":
        return ["E_APPROVAL_UNEXPECTED"] if recs else []
    if decision != "approve":
        return []
    issues, ok = [], set()
    for rec in recs:
        code, cred = _record(rec, mandate, permit, receipt)
        if code:
            issues.append(code)
        else:
            ok.add(cred)
    mofn = mandate["m_of_n"]
    m = mofn.get("m") if isinstance(mofn, dict) else None
    if not _safe_int(m) or len(ok) < m:
        issues.append("E_APPROVALS_THRESHOLD")
    elif permit["approvals_satisfied"] is not True:
        issues.append("E_APPROVALS_FLAG")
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
        return ["E_CNF_SCHEMA"]
    if receipt_kid is not None and kid != receipt_kid:
        return ["E_CNF"]
    return []


def permit_binding(permit, receipt, receipt_kid):
    out = []
    ttl = permit_ttl(permit)
    if ttl > PERMIT_MAX_TTL or ttl < 0:
        out.append("E_PERMIT_TTL")
    if permit["inventory_state"] not in INVENTORY or permit["enforcement"] not in ENFORCEMENT:
        out.append("E_PERMIT_ENUM")
    out += _cnf(permit, receipt_kid)
    ref = receipt["permit_ref"]
    same = (isinstance(ref, dict) and len(ref) == 5 and ref.get("jti") == permit[7] and ref.get("aud") == permit[3]
            and _eq(ref.get("issued_at"), permit[6]) and _eq(ref.get("not_before"), permit[5]) and _eq(ref.get("not_after"), permit[4]))
    if not same:
        out.append("E_PERMIT_REF")
    if receipt["package_digest"] != permit["package_digest"] or receipt["binding_index"] != permit["binding_index"]:
        out.append("E_PERMIT_PACKAGE")
    if receipt[6] < permit[5] - LEEWAY:
        out.append("E_PERMIT_NOT_YET")
    if receipt[6] > permit[4] + LEEWAY:
        out.append("E_PERMIT_EXPIRED")
    return out


def _eq(a, b):
    """The equivalent of JS `===` for integer values (a bool is not an integer)."""
    return is_int(a) and is_int(b) and a == b


def revocation(permit, rev):
    if rev is None:
        return ["E_REVOCATION_MISSING"]
    out = []
    if any(j == permit[7] for j in rev["revoked_jtis"]):
        out.append("E_REVOKED_JTI")
    if permit["policy_epoch"] < rev["policy_epoch"] or permit["mandate_epoch"] < rev["mandate_epoch"]:
        out.append("E_REVOKED_EPOCH")
    return out


def writer_epoch(receipt, rev):
    if rev is None:
        return ["E_WRITER_EPOCH_UNVERIFIABLE"]
    hit = any(isinstance(w, dict) and w.get("store_id") == receipt["store_id"] and _eq(w.get("writer_epoch"), receipt["writer_epoch"])
              for w in rev["revoked_writer_epochs"])
    return ["E_REVOKED_WRITER_EPOCH"] if hit else []


def policy_issues(policy, policy_bytes, permit):
    out = []
    if permit is not None and digest("policy-digest", policy_bytes) != permit["policy_digest"]:
        out.append("E_POLICY_DIGEST")
    ttl = permit_ttl(permit) if permit is not None else 0
    if policy["anchor_grace"] > ttl:
        out.append("E_POLICY_ANCHOR_GRACE")
    if policy["anchor_batch_max"] > ttl:
        out.append("E_POLICY_BATCH_MAX")
    if policy["max_time_error_bound"] > MAX_TIME_ERROR_BOUND:
        out.append("E_POLICY_TIME_ERROR")
    return out


# ---- receipt core ----

def version_issue(payload, obj, registered):
    if payload.get("mip_version") not in registered:
        return "E_UNKNOWN_MIP_VERSION"
    if obj == "receipt" and payload.get("projection_version") not in PROJECTION_VERSIONS:
        return "E_UNKNOWN_PROJECTION_VERSION"
    return None


def _enum_issues(r):
    out = []
    for field, allowed in (("decision", DECISIONS), ("outcome", OUTCOMES), ("proves", PROVES), ("enforcement", ENFORCEMENT),
                           ("inventory_state_at_issuance", INVENTORY), ("inventory_state_at_consumption", INVENTORY),
                           ("precondition", PRECONDITIONS)):
        if r[field] not in allowed:
            out.append("E_RECEIPT_ENUM")
    if r["clock_source"] != "nts":
        out.append("E_RECEIPT_ENUM")
    # schema-3 (table version 1.2as, U-198): the signal of the observed transition
    if r.get("observed_via") is not None and r["observed_via"] not in OBSERVED_VIA:
        out.append("E_RECEIPT_ENUM")
    # MIP 1.2aq U-164: the closed enums of the optional `solo` field (MIP-SOLO-8)
    solo = r.get("solo")
    if solo is not None and (solo.get("profile") != "solo" or not all(x in SOLO_SUBSTITUTES for x in solo.get("substitutes", []))):
        out.append("E_RECEIPT_ENUM")
    ar = r["attestation_result"]
    ed = ar.get("evidence_digest")
    if len(ar) != 2 or ar.get("status") not in ATTESTATION_STATUS or not (ed is None or (isinstance(ed, bytes) and len(ed) == 32)):
        out.append("E_RECEIPT_FIELD")
    ie = r["inference_egress_summary"]
    ad = ie.get("allowlist_digest")
    if len(ie) != 3 or not is_safe_uint(ie.get("allowed")) or not is_safe_uint(ie.get("blocked")) or not (isinstance(ad, bytes) and len(ad) == 32):
        out.append("E_RECEIPT_FIELD")
    return out


def _binding_issues(r, permit):
    out = []
    iss, con = r["inventory_state_at_issuance"], r["inventory_state_at_consumption"]
    if permit is not None and iss != permit["inventory_state"]:
        out.append("E_INVENTORY_ISSUANCE")
    if INVENTORY.index(con) < INVENTORY.index(iss):
        out.append("E_INVENTORY_IMPROVED")
    if con != "clean" and r["enforcement"] != "observe":
        out.append("E_INVENTORY_ENFORCEMENT")
    if permit is not None and r["enforcement"] not in (permit["enforcement"], "observe"):
        out.append("E_ENFORCEMENT_ESCALATED")
    tip = r["new_tip_oid"]
    bad_tip = not (isinstance(tip, bytes) and len(tip) in (20, 32)) if r["enforcement"] in GIT_ENFORCEMENT else tip is not None
    if bad_tip:
        out.append("E_NEW_TIP_OID")
    # MIP 1.2ao DIV-8: required_check_post only for a single-PR merge group
    mg = r["merge_group_size"]
    if (mg is not None and not (is_safe_uint(mg) and mg >= 1)) or (r["enforcement"] == "required_check_post" and mg != 1):
        out.append("E_MERGE_GROUP_SIZE")
    # MIP 1.2ao OBJ-43: assurance_level / enforcement stronger than the measured (attested) level of the store
    attested = r["attestation_result"]["status"] == "pass"
    if r["assurance_level"] != "observe" and not attested:
        out.append("E_ASSURANCE_ABOVE_STORE")
    if r["enforcement"] != "observe" and not attested:
        out.append("E_ENFORCEMENT_ABOVE_STORE")
    # schema-3 (1.2as U-198, MIP-OBJ-41): set only on a git target, together, only with TRANSITION_OBSERVED, and the same tip as
    # new_tip_oid on an enforce receipt (GIT_ENFORCEMENT; schema-3c); at most one E_RECEIPT_FIELD from these (schema-3b), as the JS
    if "observed_tip_oid" in r:
        tip = r["observed_tip_oid"]
        tip_set, via_set = tip is not None, r["observed_via"] is not None
        new_tip = r["new_tip_oid"]
        if (tip_set or via_set) and not is_git_target(permit):
            out.append("E_RECEIPT_FIELD")
        elif tip_set != via_set or (tip_set and "TRANSITION_OBSERVED" not in r["claims"]):
            out.append("E_RECEIPT_FIELD")
        elif r["enforcement"] in GIT_ENFORCEMENT and isinstance(tip, bytes) and isinstance(new_tip, bytes) and tip != new_tip:
            out.append("E_RECEIPT_FIELD")
    if (r["receipt_seq"] == 0) != (r["previous_receipt_core_digest"] is None):
        out.append("E_RECEIPT_CHAIN")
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
            out.append("E_CLAIM_UNKNOWN")
        elif not basis[c]():
            out.append("E_CLAIM_BASIS")
    if len(set(claims)) != len(claims):
        out.append("E_CLAIM_DUPLICATE")
    if sum(1 for c in claims if c in ("ENFORCE_ACTIVE", "OBSERVE_ONLY")) != 1:
        out.append("E_CLAIM_ENFORCE_PAIR")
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
    """The receipt's own proves above the row ceiling (MIP-OBJ-38); MIP 1.2ao VER-29: counts only with an accepting executor verdict."""
    return proves_above(r["proves"], row_ceiling(r, ctx)[0])


# ---- proves (MIP-OBJ-38, 5.1) ----

def effective_proves(x):
    """(effective proves, proves_ceiling reason code)."""
    caps = []
    if not accepting(x["executor"]):
        caps.append(("none", "none_invalid_receipt"))
    if not accepting(x["issuer"]):
        caps.append(("none", "none_invalid_permit"))
    caps.append(x["row"])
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
