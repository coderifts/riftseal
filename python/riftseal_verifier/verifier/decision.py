"""MIP 1.2av (semakor-a-3b, MIP-VER-33; the JS src/verifier/decision.js): the Permit `decision` of table version 1.2av or later,
checked against the receipt's decision, the mandate's auto_permit_allowlist and the policy's interactive pattern; an automatic Permit
proves at most `decision` (the request is not in the bundle). Permits of earlier table versions are checked as before."""
import json

from ..spec_version import SPEC_VERSIONS

E_PERMIT_DECISION = "E_PERMIT_DECISION"
E_PERMIT_AUTO = "E_PERMIT_AUTO"
DECISION_SINCE = "1.2av"
_DECISIONS = ("human", "auto")


def reads_decision(spec_version):
    """Whether a Permit of this table version carries `decision` (None: an object without the field, the 1.2ar table)."""
    return isinstance(spec_version, str) and spec_version in SPEC_VERSIONS and SPEC_VERSIONS.index(spec_version) >= SPEC_VERSIONS.index(DECISION_SINCE)


def _js(v):
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def _decision(message):
    return {"object": "permit", "code": E_PERMIT_DECISION, "message": f"{message} (MIP-VER-33)"}


def _auto_reason(permit, mandate, policy):
    if permit["approvals"]:
        return "an automatic Permit carries no approval assertion"
    if "auto_pattern" not in permit:
        return "an automatic Permit names its auto_pattern"
    name = permit["auto_pattern"]
    scope = mandate.get("scope")
    allowlist = (scope.get("auto_permit_allowlist") if isinstance(scope, dict) else None) or []
    if name not in allowlist:
        return f"the auto_pattern {_js(name)} is not in the mandate's auto_permit_allowlist"
    if policy is None:
        return "no policy valid under the owner pin names the auto_pattern"
    p = next((x for x in (policy.get("interactive_patterns") or []) if isinstance(x, dict) and x.get("name") == name), None)
    if p is None:
        return f"the policy's interactive_patterns has no pattern {_js(name)}"
    if p.get("idempotent") is not True or p.get("reversibility") != "exact" or p.get("translator") != "F2":
        return f"the policy's pattern {_js(name)} is not idempotent true, reversibility exact and translator F2"
    return None


def decision_issues(permit, receipt, mandate, policy):
    """The decision issues of a 1.2av Permit (empty: the decision stands; for human the approval checks follow)."""
    d = permit.get("decision")
    if not (isinstance(d, str) and d in _DECISIONS):
        return [_decision(f"the Permit decision {_js(d)} is not human or auto" if "decision" in permit else "a Permit of table version 1.2av or later carries a decision")]
    if d == "human" and "auto_pattern" in permit:
        return [_decision("a human Permit carries no auto_pattern")]
    if (d == "auto") != (receipt.get("decision") == "auto"):
        return [_decision(f"the receipt decision {_js(receipt.get('decision'))} differs from the Permit decision {_js(d)}")]
    if d == "human":
        return []
    why = _auto_reason(permit, mandate, policy)
    return [{"object": "permit", "code": E_PERMIT_AUTO, "message": f"{why} (MIP-VER-33)"}] if why else []
