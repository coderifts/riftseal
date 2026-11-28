"""schema-4 (MIP 1.2at U-200, MIP-DEF-22, MIP-OBJ-46): the owner key change chain, the counterpart of src/verifier/key-change.js.
Its root is the pinned owner key (`owner_keys`); its elements are the bundle's key change objects (key-change.<generation>.cose,
2.1 table version 1.2at), taken by `generation` from 0. A `planned` key change is signed with the chain's current owner key, a
`compromise` one with the pinned recovery key alone. The end of the valid chain is the current owner key; the mandate history is bound
to the chain by position; a mandate opens with the key of its own history element. Without a key change everything is as before."""
import json

from ..digest import digest
from ..keys import find_by_kid, key_entry
from ..spec_version import KEY_CHANGE_TYP
from .objects import EnvelopeError, peek, open_structure, open_verified
from .status import newest_of_chain

KEY_CHANGE_REASONS = ("planned", "compromise")


def _issue(code, message, obj="key-change"):
    return {"object": obj, "code": code, "message": message}


def _parse(items, issues):
    out = []
    for data in items:
        try:
            kid = peek(data)["kid"]
            payload = open_structure(data, "key-change")["payload"]
        except EnvelopeError as e:
            issues.append(_issue(e.code, e.message))
            continue
        if payload["reason"] not in KEY_CHANGE_REASONS:
            shown = json.dumps(payload["reason"], ensure_ascii=False, separators=(",", ":"))
            issues.append(_issue("E_SCHEMA", f"key-change.reason: {shown} is not one of {', '.join(KEY_CHANGE_REASONS)} (2.1)"))
            continue
        out.append({"data": data, "kid": kid, "payload": payload})
    return out


def _signer_issue(e, g, current, recovery):
    reason = e["payload"]["reason"]
    if reason == "compromise" and not recovery:
        return _issue("E_KEY_CHANGE_RECOVERY_MISSING", f"key change {g} is a compromise key change, and the pin names no recovery key (recovery_keys, MIP-OBJ-46)")
    want = current if reason == "planned" else recovery
    entry = find_by_kid(want, e["kid"])
    if entry is None:
        other = find_by_kid(recovery if reason == "planned" else current, e["kid"])
        if other is not None:
            used, required = ("recovery key", "outgoing owner key") if reason == "planned" else ("outgoing owner key", "pinned recovery key alone")
            return _issue("E_KEY_CHANGE_REASON_SIGNER", f"key change {g} ({reason}) is signed with the {used}; a {reason} key change is signed with the {required} (MIP-DEF-22, MIP-OBJ-46)")
        return _issue("E_KEY_CHANGE_SIGNER", f"key change {g} ({reason}) is signed with a key that is neither the chain's current owner key nor the pinned recovery key (MIP-OBJ-46)")
    try:
        open_verified(e["data"], "key-change", entry.key)
    except EnvelopeError as x:
        return _issue(x.code, f"key change {g}: {x.message}")
    return None


def key_chain(st, items, owners, recovery, issuer_keys):
    """{eras: [{keys, head}], end, all, issues} from the pinned owner keys (the JS keyChain)."""
    issues = []
    for data in items:
        st.record(KEY_CHANGE_TYP, data)
    elements = _parse(items, issues)
    by_generation = {}
    for e in elements:
        by_generation.setdefault(e["payload"]["generation"], []).append(e)
    highest = max(by_generation, default=-1)
    eras = [{"keys": list(owners), "head": None}]
    previous = None
    for g in range(highest + 1):
        at = by_generation.get(g, [])
        if len(at) != 1:
            issues.append(_issue("E_KEY_CHANGE_GENERATION", f"the key change chain skips generation {g} (MIP-OBJ-46)" if not at else f"generation {g} is given {len(at)} times (MIP-OBJ-46)"))
            break
        e = at[0]
        prev = e["payload"]["previous_change_digest"]
        if (prev is not None) if g == 0 else (prev != digest("input", previous)):
            issues.append(_issue("E_KEY_CHANGE_DIGEST", "key change 0 carries a previous_change_digest; it is null on generation 0 (MIP-OBJ-46)" if g == 0
                                 else f"key change {g}: previous_change_digest is not the 2.2 input digest of key change {g - 1} (MIP-OBJ-46)"))
            break
        bad = _signer_issue(e, g, eras[-1]["keys"], recovery)
        if bad is not None:
            issues.append(bad)
            break
        successor = key_entry(e["payload"]["successor_public_key"])
        # verifier-sweep-1 (1.2at U-204): the successor is neither the pinned recovery key nor the owner key it replaces
        what = None
        if successor is None:
            what = "not a supported COSE_Key"
        elif any(k.kid == successor.kid for k in issuer_keys):
            what = "an issuer-operator key (MIP-OBJ-44)"
        elif any(k.kid == successor.kid for k in recovery):
            what = "the pinned recovery key (1.2at U-204)"
        elif any(k.kid == successor.kid for k in eras[-1]["keys"]):
            what = "the owner key it replaces (1.2at U-204)"
        if what is not None:
            issues.append(_issue("E_KEY_CHANGE_SUCCESSOR", f"key change {g}: successor_public_key is {what} (MIP-OBJ-46)"))
            break
        eras[-1] = {**eras[-1], "head": e["payload"]["mandate_history_head"].hex()}
        eras.append({"keys": [successor], "head": None})
        previous = e["data"]
    all_keys = []
    for era in eras:
        for k in era["keys"]:
            if not any(x.kid == k.kid for x in all_keys):
                all_keys.append(k)
    return {"eras": eras, "end": eras[-1]["keys"], "all": all_keys, "issues": issues}


def bind_history(history, eras):
    """The mandate history bound to the chain by position (the JS bindHistory): (issues, keys_of(mandate digest hex))."""
    last = eras[-1]["keys"]
    if len(eras) == 1:
        return [], lambda _id: last
    newest, by_id = newest_of_chain(history)
    chain, seen = [], set()
    e = newest
    while e is not None and e["id"] not in seen:
        chain.insert(0, e)
        seen.add(e["id"])
        e = by_id.get(e["previous"]) if e["previous"] is not None else None
    heads = [x["head"] for x in eras[:-1]]
    # schema-4b: every head is on the chain, in chain order (the history up to the first head); no step over an unseen head
    issues, era_of, era = [], {}, 0
    for e in chain:
        era_of[e["id"]] = era
        if find_by_kid(eras[era]["keys"], e["kid"]) is None:
            issues.append(_issue("E_KEY_CHANGE_ERA", f"the mandate history element {e['id']} is signed with a key that is not the owner key of its place in the key change chain (key {era}, MIP-OBJ-46)", "mandate-history"))
        while era < len(heads) and e["id"] == heads[era]:
            era += 1
    if era < len(heads):
        issues.append(_issue("E_KEY_CHANGE_HEAD", f"the mandate_history_head of key change {era} names no element of the mandate history chain, in chain order (MIP-OBJ-46)"))
    return issues, lambda i: eras[era_of[i]]["keys"] if i in era_of else last
