# MIP 1.2bi (fix-083): the items of review-083 on top of 1.2bh (changes12bh.py).
#
# apply() takes the 1.2bh text that gen.py composes in memory (changes12bh.apply, with the frozen 1.2bh annex,
# frozen/error-codes-1.2bh.json, the src/ error codes of the v0.8.3 tag) and changes the version label (the header line, the release
# sentence and the Version item of section 0), the text of MIP-VER-19 (the pinned and the presented chain of key status snapshots),
# MIP-PROTO-21 (whose TTL and whose time bound a snapshot, its identifier), MIP-GIT-3 (the alert's own mark), MIP-FORGE-3, MIP-FORGE-4
# and MIP-TOOL-5, the 2.3 row of POST /v1/countersign, adds the decision U-242, section 17.19 and the tests
# MIP-CONF-1104…MIP-CONF-1116, and regenerates annex 18 from the live grep of src/. No new rule, no new error code, no 2.1 field row,
# no 2.2 label: spec_version stays 1.2av. MIP_LAYER=12bh keeps reproducing 1.2bh byte for byte.
import changes12aq as AQ
import changes12as as AS
import changes12av as AV
import changes12bb as BB
import changes12bh as BH

VERSION = "1.2bi"
OUT_NAME = "riftseal-mip-v1.2bi.md"

HEADER_OLD = BH.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2bi — wire identifier riftseal-mip/1.0 — supersedes 1.2bh"

RELEASE = ("the items of section 17.19: the pinned and the presented chain of key status snapshots, their identifiers and their age (the "
           "decision U-242), in the wording of MIP-VER-19 and MIP-PROTO-21 and in the 2.3 row of `POST /v1/countersign`, the other items of "
           "review-083 in that of MIP-GIT-3, MIP-FORGE-3, MIP-FORGE-4 and MIP-TOOL-5, and the new tests MIP-CONF-1104…MIP-CONF-1116; no "
           "new rule; outside the 2.1 table")

VER_19_OLD = "and an earlier chain element given by the presenter cannot override it (the same applies to the mandate history of MIP-DEF-21);"
VER_19_NEW = (
    "and an earlier chain element given by the presenter cannot override it (the same applies to the mandate history of MIP-DEF-21); (1.2bi) "
    "of a pinned and a presented snapshot chain that have no element in common the one whose end has the later signed time is the newest, "
    "whatever their lengths, and a pinned and a presented snapshot with the same identifier and other payload bytes are E_SNAPSHOT_BEHIND "
    "with the verdict UNKNOWN_KEY_STATUS of both signers (fail-closed, U-242); a key that a validly signed snapshot outside the chain used "
    "gives as revoked or compromised is REVOKED_KEY, also when the evaluation is `not_evaluated`;")
PROTO_21_OLD = "and before the endpoint gives one, and the earlier ones stay in the chain (U-241). |"
PROTO_21_NEW = (
    "and before the endpoint gives one, and the earlier ones stay in the chain (U-241). (1.2bi) The TTL is that of the receipt's own Permit "
    "at the receipt and at its countersignature, and the shortest one of the Permits that are valid then at the endpoint, in each case at "
    "most the issuer's own; the age is counted from the signed time of the snapshot, on the hosted path to the trusted time (MIP-PROTO-41); "
    "and the identifier has a random part of each start of the issuer, so it does not repeat at the next one (U-242). |")
GIT_3_OLD = "(1.2bh) A receipt of an observed transition that is not written is one `merge_receipt_failed` alert per record. |"
GIT_3_NEW = (
    "(1.2bh) A receipt of an observed transition that is not written is one `merge_receipt_failed` alert per record. (1.2bi) The alert follows "
    "the store's COMMITTED record and has a mark of its own next to the store, after whose write it goes out; a file of pending observations "
    "that cannot be written stops neither the receipt's attempts nor the alert. |")
FORGE_3_AT = "| MIP-FORGE-3 | MUST | (Gitea)"
FORGE_3_ADD = " (1.2bi) Two evaluations of one head at the same time make one record: the later one leaves the record it finds as it is."
FORGE_4_A_OLD = "is out and the gate does not hold the merge, so a pull request merged after the window has no valid receipt."
FORGE_4_A_NEW = ("is out and the gate does not hold the merge, so a pull request whose end is observed after the last reading or after the "
                 "Permit's end has no valid receipt.")
FORGE_4_B_OLD = "and a reading that fails is repeated until then."
FORGE_4_B_NEW = "and a reading that fails is repeated until then; (1.2bi) a reading is dated by when it was sent, not by its answer."
TOOL_5_OLD = "(reason `other`); a stop before the refusal is on the disk leaves RECONCILING."
TOOL_5_NEW = ("(reason `other`); a stop before the refusal is on the disk leaves RECONCILING, (1.2bi) and after one that comes later the next "
              "start's tick writes the REJECTED, which the refusal's own write names as open.")
COUNTERSIGN_OLD = "| {`countersignature` bstr (COSE_Sign1), `mip_version`} | MIP-OBJ-21 |"
COUNTERSIGN_NEW = (
    "| {`countersignature` bstr (COSE_Sign1), `key_status_snapshots` array of bstr ((1.2bi) the issuer's chain of signed key status snapshots "
    "from the one the receipt names, or, when the issuer does not hold that one, from the one the countersignature names; U-242), "
    "`mip_version`} | MIP-OBJ-21, MIP-VER-19 |")

U_ROWS = [
    ("| U-242 | decision (wording) | MIP-VER-19, MIP-PROTO-21, MIP-OBJ-21 (fix-083): the two chains of key status snapshots. A bundle carries "
     "the chain from the snapshot its receipt names on (U-241), so a pin that holds earlier snapshots of the issuer may have no element in "
     "common with it, and until 1.2bh the longer of the two was taken: a receipt that is good was read with E_SNAPSHOT_STALE or "
     "E_SNAPSHOT_BEHIND, and a longer, earlier chain of the presenter came before a pinned one. The signed time now orders chains with no "
     "common element; within one chain the order stays that of the links. A revocation in a snapshot outside the chain used counts, so an "
     "unconnected later snapshot of a presenter does not hide one that the pin holds. Every start of the issuer began its identifiers again at `kss-1`, "
     "so a pinned snapshot of another start could replace the bundle's: two snapshots with one identifier and other bytes are now an error "
     "with the existing code E_SNAPSHOT_BEHIND, and the identifier carries 16 random bytes of the start (hexadecimal, then the number). A receipt "
     "written before 1.2bi that names such a repeated identifier is read as before unless the pin holds a snapshot of another start under it. "
     "`POST /v1/countersign` answers with the chain that a client's bundle needs, since a later `GET /v1/snapshots/key-status` gives the latest "
     "one only. |"),
]

CONF_ROWS = [
    (1104, "fault injection", "T24", "The merge queue: the `merge_receipt_failed` alert goes out once while the observations file cannot be written, also at the last attempt; it waits for the write of its own mark, and a restart gives no second one; a receipt that can be written is written and published meanwhile, also after a transition the hosted check saw itself (MIP-GIT-3)."),
    (1105, "fault injection", "T22", "The tool gate stops after the refusal of a consumed call is on the disk: the next start's tick ends the store's record REJECTED, also when the store could not write it before the stop (MIP-TOOL-5)."),
    (1106, "negative", "T16", "A pinned chain of key status snapshots beside the bundle's: with a snapshot missing between them the later one by its signed time is used, in both directions; one identifier with other bytes is E_SNAPSHOT_BEHIND and exit 1, with an `nts` and an `anchored` `as_of`; a revocation the pin holds is exit 1 beside a later presented snapshot with no common element and beside none; the JS and the Python verifier agree (MIP-VER-19, U-242)."),
    (1107, "positive", "T16", "The answer of `POST /v1/countersign` carries the chain from the snapshot the receipt names to the one the countersignature names, also when the half of the TTL passes before the client's next GET (MIP-OBJ-21, MIP-VER-19, U-242)."),
    (1108, "fault injection", "T24", "The deployment gate: a receipt that could not be written at first is read with exit 0 once it is written, and is published once (MIP-GIT-35)."),
    (1109, "fault injection", "T22", "The hook gate restarted with a store RECONCILING that was not written: it is written at the tick, and the restarted gate gives no second `hook_unobserved` alert (MIP-HOOK-4)."),
    (1110, "negative", "T16", "Two starts of the issuer give their first key status snapshot two identifiers (MIP-VER-19, U-242)."),
    (1111, "negative", "T16", "The hosted path with a trusted clock 200 s past the process's: a snapshot older than half of the TTL by its signed time is followed by a new one at the endpoint and at the receipt (MIP-PROTO-21, MIP-PROTO-41, U-242)."),
    (1112, "negative", "T16", "A Permit of 60 s of an issuer whose TTL is 300 s: 61 s after a snapshot neither the endpoint nor the countersignature of its receipt gives it (MIP-PROTO-21, U-242)."),
    (1113, "positive", "T16", "How the chain of key status snapshots grows: one at the first use of a start, none while none is asked for, at most two in a TTL (MIP-PROTO-21, U-241)."),
    (1114, "negative", "T22", "The Gitea gate: a reading sent before the window's end that finds the pull request open and is answered after it does not end the window; a merge between the two has a receipt read with exit 0 (MIP-FORGE-4)."),
    (1115, "negative", "T22", "The Gitea gate: two evaluations of one head at the same time are one record, one Permit and one consumption (MIP-FORGE-3)."),
    (1116, "negative", "T22", "The Gitea gate: a pull request merged after the window's end and before the first reading after it has a receipt read with exit 0; one first read after the Permit's end has none (MIP-FORGE-4)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2bi |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
TRACES = [
    ("| MIP-OBJ-21 | MUST | MIP-CONF-102", [1107]),
    ("| MIP-PROTO-21 | MUST | MIP-CONF-162", [1111, 1112, 1113]),
    ("| MIP-VER-19 | MUST | MIP-CONF-115", [1106, 1107, 1110]),
    ("| MIP-GIT-3 | MUST | MIP-CONF-106", [1104]),
    ("| MIP-GIT-35 | MUST | MIP-CONF-952", [1108]),
    ("| MIP-HOOK-4 | MUST | MIP-CONF-968", [1109]),
    ("| MIP-FORGE-3 | MUST | MIP-CONF-", [1115]),
    ("| MIP-FORGE-4 | MUST | MIP-CONF-1011", [1114, 1116]),
    ("| MIP-TOOL-5 | MUST | MIP-CONF-1030", [1105]),
]
T_PREFIX = BH.T_PREFIX

ITEMS_17_19 = [
    ("Decisions", "wording", "U-242: the pinned and the presented chain of key status snapshots, their identifiers, and the chain in the answer of `POST /v1/countersign`"),
    ("VER", "normative", "MIP-VER-19: which of two chains with no element in common is the newest; one identifier with other bytes is an error"),
    ("PROTO", "normative", "MIP-PROTO-21: whose TTL and whose time bound the age of a snapshot; its identifier"),
    ("Wire", "normative", "2.3: `POST /v1/countersign` answers with `key_status_snapshots` too"),
    ("GIT", "normative", "MIP-GIT-3: the alert's own mark"),
    ("FORGE", "normative", "MIP-FORGE-3: two evaluations at the same time; MIP-FORGE-4: the sentence on a merge after the window, the time of a reading"),
    ("TOOL", "normative", "MIP-TOOL-5: a stop after the refusal of a consumed call"),
    ("Tests", "normative", "MIP-CONF-1104…MIP-CONF-1116: the items of review-083"),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2bh supersedes 1.2bg: ", "MIP 1.2bi supersedes 1.2bh: " + RELEASE + ". MIP 1.2bh supersedes 1.2bg: "),
    ("- **Version.** This file is MIP 1.2bh, which supersedes 1.2bg (1.2bg supersedes 1.2bf, ",
     "- **Version.** This file is MIP 1.2bi, which supersedes 1.2bh (1.2bh supersedes 1.2bg, 1.2bg supersedes 1.2bf, "),
    (VER_19_OLD, VER_19_NEW),
    (PROTO_21_OLD, PROTO_21_NEW),
    (GIT_3_OLD, GIT_3_NEW),
    (FORGE_4_A_OLD, FORGE_4_A_NEW),
    (FORGE_4_B_OLD, FORGE_4_B_NEW),
    (TOOL_5_OLD, TOOL_5_NEW),
    (COUNTERSIGN_OLD, COUNTERSIGN_NEW),
]


def _add_to_rule(text, start, sentence):
    """`sentence` at the end of the text cell of the one rule row that begins with `start`."""
    lines = text.split("\n")
    at = [i for i, line in enumerate(lines) if line.startswith(start)]
    assert len(at) == 1, f"changes12bi: {len(at)} rows begin with {start!r}"
    cells = lines[at[0]].split(" | ")
    assert len(cells) == 4, f"changes12bi: {len(cells)} cells in {start!r}"
    cells[2] += sentence
    lines[at[0]] = " | ".join(cells)
    return "\n".join(lines)


def apply(bh_text):
    """The 1.2bi text from the 1.2bh text."""
    text = bh_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12bi: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    text = _add_to_rule(text, FORGE_3_AT, FORGE_3_ADD)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.19 1.2bh → 1.2bi", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_19)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-CONF-1103 | ", CONF_LINES)
    text = AV._after_line(text, "| U-241 | ", "\n".join(U_ROWS))
    for prefix, numbers in TRACES:
        text = BB._add_to_trace(text, prefix, [f"MIP-CONF-{n}" for n in numbers])
    for t, prefix in T_PREFIX.items():
        ids = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t]
        if ids:
            text = AV._append_to_line(text, prefix, ids)
    return AS.live_annex(text, codes=AQ.error_codes())


def adjust_stats(stats):
    """fix-083: 1.2bi adds 13 tests (MIP-CONF-1104…MIP-CONF-1116) and no rule."""
    return dict(stats, tests=stats["tests"] + len(NEW_CONF))
