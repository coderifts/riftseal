# MIP 1.2bh (fix-082): the age of the key status snapshot a receipt is written with, and the items of review-082, on top of 1.2bg
# (changes12bg.py).
#
# apply() takes the 1.2bg text that gen.py composes in memory (changes12bg.apply, with the frozen 1.2bg annex,
# frozen/error-codes-1.2bg.json, the src/ error codes of the v0.8.2 tag) and changes the version label (the header line, the release
# sentence and the Version item of section 0), the text of MIP-PROTO-21 (one sentence), MIP-GIT-3 and MIP-GIT-35 (the alert of a receipt
# that is not written, the deployment gate's unreadable pending file), MIP-HOOK-4, MIP-FORGE-4, MIP-TOOL-5 and U-240, adds the decision
# U-241, section 17.18 and the tests MIP-CONF-1086…MIP-CONF-1103, and regenerates annex 18 from the live grep of src/. No new rule, no
# new error code, no 2.1 field row, no 2.2 label: spec_version stays 1.2av. MIP_LAYER=12bg keeps reproducing 1.2bg byte for byte.
# fix-083 (1.2bi): the published 1.2bh annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.8.3 tag,
# frozen/error-codes-1.2bh.json), so a new or moved code in src/ changes only the 1.2bi annex (changes12bi.py) and MIP_LAYER=12bh
# keeps reproducing 1.2bh byte for byte.
import os

import changes12as as AS
import changes12av as AV
import changes12bb as BB
import changes12bg as BG

VERSION = "1.2bh"
OUT_NAME = "riftseal-mip-v1.2bh.md"
FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2bh.json")

HEADER_OLD = BG.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2bh — wire identifier riftseal-mip/1.0 — supersedes 1.2bg"

RELEASE = ("the items of section 17.18: the issuer's key status snapshot is made again before it is older than the Permit's TTL allows (the "
           "decision U-241), in the wording of MIP-PROTO-21, and the items of review-082 in that of MIP-GIT-3, MIP-GIT-35, MIP-HOOK-4, "
           "MIP-FORGE-4, MIP-TOOL-5 and U-240, and the new tests MIP-CONF-1086…MIP-CONF-1103; no new rule; outside the 2.1 table")

PROTO_21_OLD = "the snapshot is at most as old as the TTL of the Permit (equality accepted). |"
PROTO_21_NEW = (
    "the snapshot is at most as old as the TTL of the Permit (equality accepted). (1.2bh) The issuer appends a new key status snapshot to its "
    "chain when the latest one is older than half of the Permit's TTL, before a receipt or a countersignature names one and before the "
    "endpoint gives one, and the earlier ones stay in the chain (U-241). |")
GIT_3_OLD = "and an expired observation window is RECONCILING (`outcome: UNCERTAIN`, MIP-GIT-4), never REJECTED (1.2as U-190). |"
GIT_3_NEW = ("and an expired observation window is RECONCILING (`outcome: UNCERTAIN`, MIP-GIT-4), never REJECTED (1.2as U-190). (1.2bh) A receipt "
             "of an observed transition that is not written is one `merge_receipt_failed` alert per record. |")
GIT_35_OLD = "the consumption waits for the record on the disk, and an alert for the write that marks it. | 1.2az;"
GIT_35_NEW = ("the consumption waits for the record on the disk, and an alert for the write that marks it. (1.2bh) A receipt that is not written is "
              "one `deploy_receipt_failed` alert per record, and it is tried again at every tick. A pending file that cannot be read stops the "
              "service (E_STORE_FILE). | 1.2az;")
HOOK_4_OLD = "the consumption and the store's COMMITTED wait for the record on the disk, and an alert for the write that marks it. |"
HOOK_4_NEW = ("the consumption and the store's COMMITTED wait for the record on the disk, and an alert for the write that marks it. (1.2bh) So on a "
              "full disk the alert of a receipt that is not written goes out once the disk takes writes again. A store RECONCILING whose write failed is written again at the tick. |")
FORGE_4_A_OLD = "is out and the gate does not hold the merge, so a pull request merged after the window has no valid receipt."
FORGE_4_A_NEW = (
    "is out and the gate does not hold the merge, so a pull request merged after the window has no valid receipt. (1.2bh) The window is that of "
    "the observation, not of the merge: it ends with the first reading after its last second that finds the pull request open, an end that "
    "this reading or an earlier one finds still gets its receipt until the end of the Permit, and a reading that fails is repeated until then.")
TOOL_5_OLD = "so that after a stop in between the restart's alert is the only one. A response that comes later"
TOOL_5_NEW = (
    "so that after a stop in between the restart's alert is the only one. (1.2bh) So on a full disk the alert of a receipt that is not written goes "
    "out once the disk takes writes again. When a write fails after the consumption and before the call was sent, the gate does not send the "
    "call: the client is told that it was refused and not sent, the record is refused with one `tool_rejected` alert, and the store's record is REJECTED (reason "
    "`other`); a stop before the refusal is on the disk leaves RECONCILING. A response that comes later")
U_240_OLD = "and not below what MIP-PROTO-2 asks for."
U_240_NEW = "and not below what MIP-PROTO-2 asks for ((1.2bh) with the `lease_queue_max` and the `margin` of the loaded policy)."

U_ROWS = [
    ("| U-241 | decision (wording) | MIP-PROTO-21, MIP-VER-19 (fix-082): the issuer renews its key status snapshot. Until 1.2bg the "
     "reference issuer made one snapshot at the first use and named it in every later receipt, countersignature and answer of `GET "
     "/v1/snapshots/key-status` of the same process. With an `nts` `as_of` the verifier takes a snapshot at most as old as the Permit's "
     "TTL, so a receipt written more than that TTL after the first one of its process was read with E_SNAPSHOT_STALE and exit 1. The "
     "issuer now appends a new snapshot, signed with its own key and naming the one before it, when the latest is older than half of the TTL: the "
     "shortest TTL the issuer gives, or the receipt's own Permit's when that is shorter. Half leaves the other half for what comes between "
     "the snapshot and the receipt. A bundle carries the chain from the snapshot the receipt names on, so one that was appended before the "
     "countersignature is in it. The verifier does not change, and a receipt that was already written with a stale snapshot stays as it is. |"),
]

CONF_ROWS = [
    (1086, "positive", "T16", "The hook gate: two receipts of one serve whose times are the Permit's TTL and 1 s apart are both read with exit 0 (MIP-PROTO-21, U-241)."),
    (1087, "positive", "T16", "The tool gate: two receipts of one serve whose times are the Permit's TTL and 1 s apart are both read with exit 0 (MIP-PROTO-21, U-241)."),
    (1088, "positive", "T16", "The Gitea gate: two receipts of one serve whose times are the Permit's TTL and 1 s apart are both read with exit 0 (MIP-PROTO-21, U-241)."),
    (1089, "positive", "T16", "The merge queue: two receipts of one serve whose times are the Permit's TTL and 1 s apart are both read with exit 0 and published (MIP-PROTO-21, U-241)."),
    (1090, "positive", "T16", "The deployment gate: two receipts of one serve whose times are the Permit's TTL and 1 s apart are both read with exit 0 and published (MIP-PROTO-21, U-241)."),
    (1091, "negative", "T16", "The chain of key status snapshots: one as old as half of the TTL is used again, one 1 s older is followed by a new one that names it, and the earlier ones stay; when the half passes between the receipt and its countersignature the bundle carries both (MIP-PROTO-21, MIP-VER-19, U-241)."),
    (1092, "negative", "T22", "The Gitea gate's window is the observation's: a PR merged before its end and read first after it has a receipt read with exit 0, a reading that failed is repeated, an observed end whose receipt was not written gets it later; a PR read open after the end is `receipt_window_passed` (MIP-FORGE-4)."),
    (1093, "fault injection", "T22", "Gitea: a combined status that is not whole and has a foreign creator is one write; after a failed write and a stop the restart's `gitea_context_foreign` alert is the one (MIP-FORGE-4)."),
    (1094, "fault injection", "T22", "The tool gate: the forwarding mark cannot be written: the call is not sent, the client is told that it was refused, the record is refused, the store's record is REJECTED (also when its first write fails), one `tool_rejected` alert (MIP-TOOL-5)."),
    (1095, "negative", "T35", "A short window with a policy whose lease queue is longer: the Permit's TTL follows the loaded policy at the hook and the tool gate, and the gate starts; a queue no Permit can hold is E_TIMING (MIP-PROTO-2, U-240)."),
    (1096, "fault injection", "T22", "The hook gate: a store RECONCILING whose write failed is written again at the tick, also after a restart, with one `hook_unobserved` alert (MIP-HOOK-4)."),
    (1097, "fault injection", "T22", "A disk full for the receipt and for the record: the `hook_receipt_failed` and the `tool_receipt_failed` alert go out once, after the write that marks them (MIP-HOOK-4, MIP-TOOL-5)."),
    (1098, "negative", "T22", "A receipt at the Permit's end: the hook and the tool gate's is read with exit 0 1 s before and 1 s after it, and with exit 1 31 s after it, when the record stays `receipt_pending`; the Gitea gate writes none after the end, and its alert says how the pull request ended (MIP-HOOK-4, MIP-TOOL-5, MIP-FORGE-4)."),
    (1099, "negative", "T24", "A deploy-pending.json that cannot be read stops the start by E_STORE_FILE naming the file, and the file stays (MIP-GIT-35)."),
    (1100, "fault injection", "T24", "The deployment gate: a receipt that is not written is one `deploy_receipt_failed` alert, and it is written and published once it can be (MIP-GIT-35)."),
    (1101, "negative", "T24", "A deployment's receipt at the Permit's end: published 1 s before and 1 s after it; 31 s after it `receipt_invalid` and not published (MIP-GIT-35, U-240)."),
    (1102, "fault injection", "T24", "The merge queue: a receipt that is not written, or whose ingredients are missing, is one `merge_receipt_failed` alert, also across a restart (MIP-GIT-3)."),
    (1103, "negative", "T24", "The merge queue's receipt at the Permit's end: a merge seen 1 s before and 1 s after it has a published receipt read with exit 0; the key status endpoint gives a new snapshot once the last one is older than half of the TTL (MIP-GIT-3, MIP-PROTO-21, U-241)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2bh |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
TRACES = [
    ("| MIP-PROTO-2 | MUST | MIP-CONF-150", [1095]),
    ("| MIP-PROTO-21 | MUST | MIP-CONF-162", [1086, 1087, 1088, 1089, 1090, 1091, 1103]),
    ("| MIP-VER-19 | MUST | MIP-CONF-115", [1091]),
    ("| MIP-GIT-3 | MUST | MIP-CONF-106", [1102, 1103]),
    ("| MIP-GIT-35 | MUST | MIP-CONF-952", [1099, 1100, 1101]),
    ("| MIP-HOOK-4 | MUST | MIP-CONF-968", [1096, 1097, 1098]),
    ("| MIP-FORGE-4 | MUST | MIP-CONF-1011", [1092, 1093, 1098]),
    ("| MIP-TOOL-5 | MUST | MIP-CONF-1030", [1094, 1097, 1098]),
]
T_PREFIX = {**BG.T_PREFIX, "T16": "| T16 | activation after revocation (epoch) |", "T35": "| T35 | "}

ITEMS_17_18 = [
    ("Decisions", "wording", "U-241: the issuer renews its key status snapshot at half of the Permit's TTL; the verifier does not change. U-240: the "
     "lower bound of a gate's TTL is the loaded policy's"),
    ("PROTO", "normative", "MIP-PROTO-21: when a new key status snapshot is appended"),
    ("GIT", "normative", "MIP-GIT-3, MIP-GIT-35: one alert for a receipt that is not written; MIP-GIT-35: a pending file that cannot be read stops the service"),
    ("HOOK", "normative", "MIP-HOOK-4: when the alert goes out on a full disk, a store RECONCILING whose write failed"),
    ("FORGE", "normative", "MIP-FORGE-4: the receipt window is the observation's, with a last reading"),
    ("TOOL", "normative", "MIP-TOOL-5: when the alert goes out on a full disk, a write that fails before the call is sent"),
    ("Tests", "normative", "MIP-CONF-1086…MIP-CONF-1103: two receipts a TTL apart at each of the five gates, the review-082 items and the Permit's end at each gate"),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2bg supersedes 1.2bf: ", "MIP 1.2bh supersedes 1.2bg: " + RELEASE + ". MIP 1.2bg supersedes 1.2bf: "),
    ("- **Version.** This file is MIP 1.2bg, which supersedes 1.2bf (1.2bf supersedes 1.2be, ",
     "- **Version.** This file is MIP 1.2bh, which supersedes 1.2bg (1.2bg supersedes 1.2bf, 1.2bf supersedes 1.2be, "),
    (PROTO_21_OLD, PROTO_21_NEW),
    (GIT_3_OLD, GIT_3_NEW),
    (GIT_35_OLD, GIT_35_NEW),
    (HOOK_4_OLD, HOOK_4_NEW),
    (FORGE_4_A_OLD, FORGE_4_A_NEW),
    (TOOL_5_OLD, TOOL_5_NEW),
    (U_240_OLD, U_240_NEW),
]


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2bh snapshot (the v0.8.3 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)


def apply(bg_text):
    """The 1.2bh text from the 1.2bg text."""
    text = bg_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12bh: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.18 1.2bg → 1.2bh", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_18)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-CONF-1085 | ", CONF_LINES)
    text = AV._after_line(text, "| U-240 | ", "\n".join(U_ROWS))
    for prefix, numbers in TRACES:
        text = BB._add_to_trace(text, prefix, [f"MIP-CONF-{n}" for n in numbers])
    for t, prefix in T_PREFIX.items():
        ids = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t]
        if ids:
            text = AV._append_to_line(text, prefix, ids)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """fix-082: 1.2bh adds 18 tests (MIP-CONF-1086…MIP-CONF-1103) and no rule."""
    return dict(stats, tests=stats["tests"] + len(NEW_CONF))
