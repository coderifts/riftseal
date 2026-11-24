# MIP 1.2at: the owner key rotation (schema-4, Peter's decision D12 of 2026-11-23), on top of 1.2as (changes12as.py).
#
# apply() takes the 1.2as text that gen.py composes in memory (changes12as.apply, with the frozen 1.2as annex) and applies the 1.2at
# item U-200 as exact, single-occurrence edits: MIP-DEF-22 leaves the deferral with its fixed fields (the key change object, a new
# 2.1 row, table version 1.2at), the new rule MIP-OBJ-46 (the chain rule, the mandate history bound to the chain by position), the
# MIP-VER-19 and MIP-DIV-21 additions, the 4.1 row, the new tests MIP-CONF-871…MIP-CONF-881 and section 17.4; annex 18 is
# regenerated from the live grep of src/ (the 1.2as annex stays the frozen snapshot, changes12as.frozen_error_codes).
# MIP_LAYER=12as keeps reproducing 1.2as byte for byte.
import changes12aq as AQ
import changes12as as AS

VERSION = "1.2at"
OUT_NAME = "riftseal-mip-v1.2at.md"

HEADER_OLD = AS.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2at — wire identifier riftseal-mip/1.0 — supersedes 1.2as"

NEW_CONF = [f"MIP-CONF-{n}" for n in range(871, 882)]
NEW_CONF_TEXT = ", ".join(NEW_CONF[:-1]) + " and " + NEW_CONF[-1]

LIMIT = ("The binding by position has a limit: the `mandate_history_head` of a `compromise` key change is the claim of the recovery "
         "signer, and an element written with a stolen owner key after the theft but before that head is not told apart by the verifier "
         "(its time is signed by the same key); the recovery key is the root of every `compromise` step, so a second `compromise` key "
         "change with the same recovery key is valid.")

KEY_CHANGE_ROWS = """**Owner key change** — `typ` `application/vnd.riftseal.key-change.v1+cwt` — MIP-DEF-22, MIP-OBJ-46, MIP-VER-19 (table version 1.2at)

| Field | Key | CBOR type | Description |
|---|---|---|---|
| `iat` | 6 | uint | the signer's time, integer seconds (MIP-WIRE-15) |
| `generation` | `generation` (tstr) | uint | 0 for the first key change of the chain; each following one is exactly one more (MIP-OBJ-46) |
| `previous_change_digest` | `previous_change_digest` (tstr) | bstr, 32 / null | null if and only if `generation` is 0; otherwise the 2.2 `input` digest of the COSE bytes of the previous key change (MIP-OBJ-46) |
| `successor_public_key` | `successor_public_key` (tstr) | map | the COSE_Key of the new owner signing key (MIP-OBJ-1, MIP-WIRE-16) |
| `reason` | `reason` (tstr) | tstr ∈ {`planned`, `compromise`} | `planned`: signed with the outgoing owner key; `compromise`: signed with the pinned recovery key alone (MIP-DEF-22) |
| `mandate_history_head` | `mandate_history_head` (tstr) | bstr, 32 | the `mandate_digest` of the last mandate history chain element signed with the outgoing owner key; every later element is signed with the successor key (MIP-OBJ-46) |

"""

OBJ_46 = ("| MIP-OBJ-46 | MUST | The owner key change chain (MIP-DEF-22, 1.2at U-200): its root is the owner signing key of the verifier's "
          "pin (`owner_keys`, MIP-DEF-21), and its elements are the key change objects of the bundle (2.1, table version 1.2at), taken by "
          "`generation` from 0, each exactly one more; a skipped or repeated generation is E_KEY_CHANGE_GENERATION. "
          "`previous_change_digest` is null on generation 0 and otherwise the 2.2 `input` digest of the previous key change's COSE "
          "bytes, else E_KEY_CHANGE_DIGEST. A `planned` key change is signed with the chain's current owner key (on generation 0 the "
          "pinned one), a `compromise` key change with the pinned recovery key alone (`recovery_keys` of the pin): a signer that is "
          "neither is E_KEY_CHANGE_SIGNER, the other of the two for the reason is E_KEY_CHANGE_REASON_SIGNER, and a `compromise` key "
          "change without a pinned recovery key is E_KEY_CHANGE_RECOVERY_MISSING; a `successor_public_key` that is not a supported "
          "COSE_Key or that is an issuer-operator key (MIP-OBJ-44) is E_KEY_CHANGE_SUCCESSOR. The chain ends at its first error. The "
          "end of the valid chain is the current owner key: the policy and the writer baseline open with it. The mandate history is "
          "bound to the chain by position, not by time (the times of a chain element and of a mandate are signed by the same key whose "
          "era they would place it in): the chain elements up to the one that a key change's `mandate_history_head` names are signed "
          "with the outgoing key of that key change, every later one with its successor key, else E_KEY_CHANGE_ERA, and a head that "
          "names no element of the chain, in chain order, is E_KEY_CHANGE_HEAD (the bundle or the pin carries the mandate history up to "
          "the first key change's head); a mandate opens with the key of its own chain element "
          "(the element whose `mandate_digest` is its digest) or, without one, with the current owner key, else E_MANDATE_SIGNER. "
          "Without a key change everything is as before (the pinned owner key). | 1.2at U-200; MIP-DEF-22; TL |")

CONF_ROWS = [
    ("871", "positive", "A `planned` key change (generation 0) signed with the pinned owner key introduces the successor key; the policy "
     "with the same payload (the same `policy_digest`) and the new mandate version with its mandate history chain element are signed "
     "with the successor key, the earlier chain element named by `mandate_history_head` stays signed with the pinned key; a receipt "
     "of the new mandate and a receipt of the earlier one (its as_of before the new element) are both accepted (MIP-OBJ-46)."),
    ("872", "positive", "Two `planned` key changes (generation 0 and 1, the second's `previous_change_digest` the 2.2 `input` digest of "
     "the first): the mandate history has one element per key, each bound by the `mandate_history_head` of its key change; the "
     "mandate of the third key is accepted (MIP-OBJ-46)."),
    ("873", "positive", "A `compromise` key change signed with the pinned recovery key alone (`recovery_keys` of a bundle of format "
     "1.2at) introduces the successor key; the new mandate signed with it is accepted (MIP-DEF-22, MIP-OBJ-46)."),
    ("874", "negative", "A key change chain with a skipped generation (0, then 2): E_KEY_CHANGE_GENERATION; the chain ends at "
     "generation 0, and a mandate signed with a later key is E_MANDATE_SIGNER (MIP-OBJ-46)."),
    ("875", "negative", "A `planned` key change signed with a key that is neither the chain's current owner key nor the pinned "
     "recovery key: E_KEY_CHANGE_SIGNER (MIP-OBJ-46)."),
    ("876", "negative", "The reason and the signer do not pair: a `compromise` key change signed with the outgoing owner key, and a "
     "`planned` key change signed with the recovery key: E_KEY_CHANGE_REASON_SIGNER (a stolen owner key cannot sign its own "
     "replacement, MIP-DEF-22, MIP-OBJ-46)."),
    ("877", "negative", "A broken chain digest: generation 1 whose `previous_change_digest` is not the 2.2 `input` digest of "
     "generation 0, and generation 0 with a non-null `previous_change_digest`: E_KEY_CHANGE_DIGEST (MIP-OBJ-46)."),
    ("878", "negative", "A `compromise` key change in a bundle whose pin names no recovery key: E_KEY_CHANGE_RECOVERY_MISSING; a pin "
     "whose recovery key is its owner key: E_PIN (MIP-OBJ-46)."),
    ("879", "negative", "The mandate history bound by position: a chain element after the `mandate_history_head` of a key change, "
     "signed with the outgoing key (what a stolen key could add, dated before the key change), is E_KEY_CHANGE_ERA; a "
     "`mandate_history_head` that names no element of the chain, also a history that does not reach it (the pin holds only the newest "
     "element), is E_KEY_CHANGE_HEAD (MIP-OBJ-46)."),
    ("880", "negative", "A mandate, a policy and a mandate history chain element signed with another owner key, without a key change "
     "that introduces it: E_MANDATE_SIGNER, as before 1.2at; a pin of the bundle format 1.2at with two owner keys: E_PIN (`owner_keys` "
     "is the chain's root with one key) (MIP-DEF-21, MIP-OBJ-46)."),
    ("881", "negative", "A key change object outside its 2.1 row: without the spec version (the 1.2ar and 1.2as tables have no key "
     "change row), without a field of the row, or with a `reason` outside its enum: E_SCHEMA; the chain ends there (2.1, "
     "MIP-OBJ-46)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | T20 | 1.2at U-200 |" for n, kind, text in CONF_ROWS)

DEF_22_OLD = ("| MIP-DEF-22 | Rotation of the owner signing key: the new key is introduced by a key change object signed with the old "
              "key (the internal rationale does not contain it). | TL; MIP-DEF-21; MIP-VER-19 |\n")
DEF_22 = ("| MIP-DEF-22 | Rotation of the owner signing key: the new key is introduced by a key change object (2.1, table version 1.2at); "
          "a `planned` key change is signed with the outgoing owner key, a `compromise` key change with the owner's pinned recovery "
          "key alone, because the outgoing key would otherwise sign its own replacement (1.2at U-200); the chain rule is MIP-OBJ-46. "
          "| TL; MIP-DEF-21; MIP-VER-19; 1.2at U-200 |")

ITEMS_12AT = [
    ("U-200", "decision (wording, field, test)",
     "MIP-DEF-22, 2.1, MIP-OBJ-46, MIP-VER-19, MIP-DIV-21, 4.1 (schema-4, Peter's decision D12 of 2026-11-23): the owner key rotation. "
     "MIP-DEF-22 leaves the deferral with fixed fields: the key change object, a new 2.1 row and therefore table version 1.2at (the "
     "other rows are those of 1.2as; an object carries its own table version, so a producer writes the key change as 1.2at and every "
     "other object as 1.2as), with `iat`, `generation`, `previous_change_digest`, `successor_public_key`, `reason` and "
     "`mandate_history_head`, all required. The DEF-22 text said the new key is signed with the old key; with `reason: compromise` "
     "the pinned recovery key signs alone, so the text names both signers (Peter's decision). `mandate_history_head` is a field "
     "beyond the five of the decision (Peter's decision after the measurement): the time of a mandate history element and of a mandate "
     "is signed by the key whose era it would select, so a stolen key could sign elements dated before the key change; the head binds "
     "the history to the chain by position. The key register (issuer-signed, `keys[]`) is unchanged; `owner_keys` of the pin stays the "
     "root with one element, and the new pin field `recovery_keys` ({`kid`, `cose_key`}, one element, bundle format 1.2at) names the "
     "recovery key; the policy payload is unchanged at a key change (the `policy_digest` stays), the mandate gets a new version and a "
     "new history element; the receipt fields and the receipt signature are unchanged. With one owner there is no protection against "
     "a compromised recovery key (MIP-DIV-21). " + LIMIT + " New rule MIP-OBJ-46; new tests " + NEW_CONF_TEXT + "; new codes E_KEY_CHANGE_GENERATION, "
     "E_KEY_CHANGE_DIGEST, E_KEY_CHANGE_SIGNER, E_KEY_CHANGE_REASON_SIGNER, E_KEY_CHANGE_RECOVERY_MISSING, E_KEY_CHANGE_SUCCESSOR, "
     "E_KEY_CHANGE_ERA, E_KEY_CHANGE_HEAD, and for the producer (riftseal-provision owner-key rotate) E_KEY_CHANGE_CHAIN, E_RECOVERY_KEY "
     "and E_RECOVERY_NOT_PINNED; code: src/verifier/key-change.js, python/riftseal_verifier/verifier/key_change.py, "
     "src/provision/rotate.js (riftseal-provision owner-key rotate)."),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2as supersedes 1.2ar, the English edition of MIP 1.2aq, and is the first release",
     "MIP 1.2at supersedes 1.2as: the item of section 17.4 (U-200), the owner key rotation, with the key change object of MIP-DEF-22 in "
     "the 2.1 table (table version 1.2at), the new rule MIP-OBJ-46 and the new tests " + NEW_CONF_TEXT + "; the other rules, tests, "
     "fields and codes are those of 1.2as. MIP 1.2as supersedes 1.2ar, the English edition of MIP 1.2aq, and is the first release"),
    ("- **Version.** This file is MIP 1.2as, which supersedes 1.2ar (the English edition of 1.2aq); ",
     "- **Version.** This file is MIP 1.2at, which supersedes 1.2as (1.2as supersedes 1.2ar, the English edition of 1.2aq); "),
    # 2.1: the table version 1.2at, an object's own table version
    ("(a tstr, today `1.2as`)", "(a tstr, today `1.2as`, and `1.2at` on the key change object)"),
    ("marked optional. The same",
     "marked optional. Since 1.2at U-200 the rows below are the table of version 1.2at: the 1.2as rows unchanged and the key change "
     "row of MIP-DEF-22 added. An object carries its own table version, the version in which its row last changed: a producer writes "
     "the key change object as 1.2at and every other object of this table as 1.2as, and the 1.2ar and 1.2as tables have no key change "
     "row (a key change object without the spec version, or of version 1.2ar or 1.2as, is a schema error). The same"),
    ("**Sampling post-verification record** — ", KEY_CHANGE_ROWS + "**Sampling post-verification record** — "),
    (" The key rotation object (MIP-DEF-22) is not in the table because of the deferral.", ""),
    # MIP-OBJ-46
    ("in the decision table); MIP-PROTO-8 |", "in the decision table); MIP-PROTO-8 |\n" + OBJ_46),
    # MIP-VER-19: the chain root and the recovery key of the pin
    ("the ceiling of the receipt is `proves: request`. | internal rationale |",
     "the ceiling of the receipt is `proves: request`; since 1.2at U-200 the pinned owner signing key is the root of the owner key "
     "change chain (MIP-OBJ-46): the owner objects open with the key that the bundle's key change objects (`key-change.<generation>.cose`) "
     "give, the bundle format 1.2at adds the pin field `recovery_keys` (one {`kid`, `cose_key`} entry, the recovery key of a "
     "`compromise` key change; in the bundle format 1.2at `owner_keys` holds exactly one key, the chain's root, and the recovery key is "
     "not that key, else E_PIN), and without a key change the pinned owner key opens them as before. | internal rationale; 1.2at U-200 |"),
    # MIP-DIV-21: the recovery key
    ("(on the model of MIP-SOLO-2, in every profile).",
     "(on the model of MIP-SOLO-2, in every profile). Since 1.2at U-200 the owner signing key can be replaced (MIP-DEF-22, "
     "MIP-OBJ-46); with one owner there is no protection against a compromised recovery key: its holder introduces any owner key with "
     "a `compromise` key change, and the verifier accepts it, since the pinned recovery key is the root of that step; the receipt "
     "cannot claim the contrary. " + LIMIT),
    # MIP-DEF-21 / MIP-DEF-22: out of the deferral
    ("the rotation of the key is deferred (MIP-DEF-22)", "the rotation of the key is the key change chain (MIP-DEF-22, MIP-OBJ-46, 1.2at U-200)"),
    (DEF_22_OLD, ""),
    ("internal rationale (Mandate); RFC 8949 §4.2.1 |", "internal rationale (Mandate); RFC 8949 §4.2.1 |\n" + DEF_22),
    # 4.1: the schema pair and the golden file of the key change
    ("| Mandate history chain element | `schemas/mandate-history",
     "| Owner key change (MIP-DEF-22) | `schemas/key-change.v1.cddl`, `schemas/key-change.v1.schema.json` | "
     "`conformance/vectors/key-change.v1.json` | MIP-CONF-871, MIP-CONF-872, MIP-CONF-873 | " + ", ".join(NEW_CONF[3:]) + " |\n"
     "| Mandate history chain element | `schemas/mandate-history"),
    # the tests, the trace table and the T-matrix
    (AS.CONF_870, AS.CONF_870 + "\n" + CONF_LINES),
    ("| MIP-OBJ-45 | MUST | MIP-CONF-137, MIP-CONF-848 | — | — | — | issuer |",
     "| MIP-OBJ-45 | MUST | MIP-CONF-137, MIP-CONF-848 | — | — | — | issuer |\n| MIP-OBJ-46 | MUST | " + ", ".join(NEW_CONF)
     + " | — | — | T20 | verifier |"),
    ("| T20 | mandate widening without a signature | ", "append:" + ", ".join(NEW_CONF)),
]


def apply(as_text):
    """The 1.2at text from the 1.2as text."""
    text = as_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12at: {n} occurrences of {old[:70]!r}"
        if new.startswith("append:"):
            i = text.index(old)
            j = text.index("\n", i)
            line = text[i:j]
            assert line.endswith(" |") and new[7:] not in line
            text = text[:i] + line[:-2] + ", " + new[7:] + " |" + text[j:]
        else:
            text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.4 1.2as → 1.2at", "", "The item of this release; the class is wording, decision, field or test.",
                    ""] + AS.items_table(ITEMS_12AT)
    return AS.live_annex("\n".join(lines), codes=AQ.error_codes())


def adjust_stats(stats):
    """1.2at adds MIP-OBJ-46 (MUST) and eleven tests."""
    kw = dict(stats["keywords"])
    kw["MUST"] = kw.get("MUST", 0) + 1
    area = dict(stats["per_area"])
    area["OBJ"] = area.get("OBJ", 0) + 1
    return dict(stats, rules=stats["rules"] + 1, keywords=kw, per_area=area, tests=stats["tests"] + len(NEW_CONF),
                must_total=stats["must_total"] + 1, version=VERSION)
