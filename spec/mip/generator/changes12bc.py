# MIP 1.2bc (fix-060): the fixes of the 0.6.1 round (the review-060 items of the Claude Code hook gate), on top of 1.2bb
# (changes12bb.py).
#
# apply() takes the 1.2bb text that gen.py composes in memory (changes12bb.apply, with the frozen 1.2bb annex,
# frozen/error-codes-1.2bb.json, the src/ error codes of the v0.6.0 tag) and changes the version label (the header line, the release
# sentence and the Version item of section 0), the text of MIP-HOOK-4 (the exit 0 as the hooks page describes it; the record after a
# stop by the store's record; a receipt read with exit 0; the window's end at the tick; an unreadable pending file; the socket's
# bytes and the hook process's deadline), MIP-HOOK-5 (the Code Mode table; the check's settings and service steps), MIP-HOOK-7 (a
# key class not read is null) and MIP-PROTO-46 (a DB or CI target with another key), adds the decisions U-228 and U-229, section
# 17.13 and the new tests MIP-CONF-995…MIP-CONF-1006, and regenerates annex 18 from the live grep of src/. MIP_LAYER=12bb keeps
# reproducing 1.2bb byte for byte. No rule is added, no 2.1 field row changes: spec_version stays 1.2av.
# gitea-gate-1 (1.2bd): the published 1.2bc annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.6.1 tag,
# frozen/error-codes-1.2bc.json, 488 codes), so a new or moved code in src/ changes only the 1.2bd annex (changes12bd.py) and
# MIP_LAYER=12bc keeps reproducing 1.2bc byte for byte.
import os
import changes12aq as AQ
import changes12as as AS
import changes12av as AV
import changes12bb as BB

VERSION = "1.2bc"
OUT_NAME = "riftseal-mip-v1.2bc.md"

FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2bc.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2bc snapshot (the v0.6.1 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)


HEADER_OLD = BB.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2bc — wire identifier riftseal-mip/1.0 — supersedes 1.2bb"

RELEASE = ("the items of section 17.13: the fixes of the Claude Code hook gate (MIP-HOOK-4: the exit 0 as the hooks page describes "
           "it, a record after a stop by the store's record of its jti, a receipt read with exit 0, the window's end at the tick, an "
           "unreadable pending file, the socket's bytes and the hook process's deadline; MIP-HOOK-5: the Code Mode table, the check's "
           "settings and service steps; MIP-HOOK-7: a key class not read is null), a DB or CI target with another key (MIP-PROTO-46), "
           "the decisions U-228 and U-229 and the new tests MIP-CONF-995…MIP-CONF-1006; no new rule, outside the 2.1 table")

SRC_HOOKS = BB.SRC_HOOKS
SRC_CODE_MODE = BB.SRC_CODE_MODE

HOOK_4_OLD = ("and the hook exits 0 without a decision: it never prints `permissionDecision` `allow` and does not take Claude Code's "
              "own permission prompt away.")
HOOK_4_NEW = ("and the hook exits 0 with no output, which the hooks page describes as no decision to report: the call goes on through "
              "Claude Code's own permission flow, and the gate never prints `permissionDecision` `allow` (1.2bc).")
HOOK_4_END_OLD = "a service that cannot be reached is exit 2 on PreToolUse. | 1.2bb; MIP-PROTO-11; MIP-PROTO-12;"
HOOK_4_END_NEW = ("a service that cannot be reached is exit 2 on PreToolUse. (1.2bc, U-229) The record goes on by the store's record of "
                  "its jti: the consuming record names the jti before the store's write, and after a stop it is attempted with the "
                  "store's ATTEMPTED record and refused, with one `hook_rejected` alert and nothing consumed, without one; a Post's "
                  "observed outcome is written before the store's COMMITTED, so an attempted record whose store record is COMMITTED is "
                  "committed and its receipt written, not RECONCILING; a receipt is written once per call, the next `receipt_seq` "
                  "follows the highest receipt directory, and a committed record without its receipt is written again. A record is "
                  "receipted only when the verifier reads its bundle with exit 0; otherwise it stays `receipt_pending` naming the "
                  "receipt and the verdict, with one `hook_receipt_failed` alert. A pending record past its window at the tick is "
                  "refused with one `hook_rejected` alert. A pending file that cannot be read stops the gate's service (E_STORE_FILE). "
                  "The socket's request and reply are read as bytes and decoded whole, and the hook process waits at most the window "
                  "+ 60 s, then exit 2 on PreToolUse and exit 1 on a Post event. | 1.2bb; 1.2bc; U-229; MIP-PROTO-11; MIP-PROTO-12;")
HOOK_5_OLD = "out does not block the call outside Code Mode. | 1.2bb;"
HOOK_5_NEW = ("out does not block the call outside Code Mode. (1.2bc) In Code Mode (2.1.329 or later) the outcome follows "
              "`onFailure`: unset, a hook that times out is refused and one that fails another way goes on to the permission checks; "
              "`\"block\"` refuses both; `\"continue\"` lets both go on. `riftseal-hook check` (b) reads each handler's command as "
              "shell words (node, the bin, the subcommand, `--hook-dir` and the hook directory, word for word) and wants a handler in "
              "both matcher groups of each event; (c) wants the service's answer to a ping for the configured workspace. | 1.2bb; "
              "1.2bc;")
HOOK_7_OLD = "the receipt is not invalid because of it, and the mode shows in `hook.json`. | 1.2bb;"
HOOK_7_NEW = ("the receipt is not invalid because of it, and the mode shows in `hook.json`. (1.2bc) `key_class` is null when an "
              "approving credential is not in the mandate or carries no class A or B, and `same_machine` is true only for the "
              "statement true. | 1.2bb; 1.2bc;")
PROTO_46_OLD = "`ci_oidc_digest`) is E_MANDATE_SCOPE naming its keys; on a mismatch E_MANDATE_SCOPE"
PROTO_46_NEW = ("`ci_oidc_digest`) is E_MANDATE_SCOPE naming its keys; (1.2bc, U-228) another key beside `dsn_hash` or "
                "`ci_oidc_digest` is not refused here: it is part of the `target_scope_hash`, so a consumption point whose own target "
                "has no such key does not take the Permit (MIP-PROTO-11); on a mismatch E_MANDATE_SCOPE")

U_228 = ("| U-228 | decision (wording) | MIP-PROTO-46, MIP-OBJ-40 (fix-060, review-060 Note 9): the DB and CI target shapes stay open. "
         "The 2.1 table's `target_scope` is a map without a closed key list and the activation reads only `tables`; the issuer names "
         "these targets by `dsn_hash` and `ci_oidc_digest` and does not refuse another key beside them, because every key is part of "
         "the `target_scope_hash` that the consumption point compares with its own target (MIP-PROTO-11). Closing the shapes would "
         "need a 2.1 row; this release keeps the table version 1.2av. |")
U_229 = ("| U-229 | decision (wording) | MIP-HOOK-4 (fix-060, review-060 Low 1 to 3): the hook gate's record follows the store. The pending "
         "file and the store are two files written one after the other, so a stop can fall between them; each write of the record that "
         "leads a store write names what the store will hold (the jti before the consumption, the observed outcome before COMMITTED), "
         "and after a stop the record goes on by the store's record of its jti, as the deployment gate's records do (MIP-GIT-35). The "
         "receipt directories are the receipt chain's record and `chain.json` follows them. |")

ITEMS_17_13 = [
    ("HOOK", "normative", "MIP-HOOK-4: the exit 0 as the hooks page describes it; a record after a stop by the store's record of its jti "
     "(U-229); one receipt per call and the chain from the receipt directories; receipted only with the verifier's exit 0; the window's "
     "end at the tick; an unreadable pending file; the socket's bytes and the hook process's deadline"),
    ("HOOK", "normative", "MIP-HOOK-5: the Code Mode table; the check's settings step reads the command and both matcher groups, its "
     "service step sends a ping"),
    ("HOOK", "normative", "MIP-HOOK-7: a key class not read is null; same_machine only for the statement true"),
    ("Issuer", "wording", "MIP-PROTO-46: a DB or CI target with another key (U-228)"),
    ("Decisions", "normative", "U-228: the DB and CI shapes stay open; U-229: the hook gate's record follows the store"),
    ("Tests", "normative", "MIP-CONF-995…MIP-CONF-1006: the stops between the record and the store, the window at the tick, an "
     "unreadable pending file, the key class, a receipt not read with exit 0, the check's steps (b) and (c), the socket's bytes and "
     "deadline, a DB or CI target with another key, the negative tests of MIP-HOOK-6 and MIP-HOOK-7"),
]

CONF_ROWS = [
    (995, "fault injection", "T22", "A stop between the consuming record and the attempted one: after a restart the tick makes the consuming record attempted with the store's ATTEMPTED record (RECONCILING after the window without a Post), and refused with one `hook_rejected` alert and nothing consumed without a store record; a record a PreToolUse is consuming is left alone (MIP-HOOK-4)."),
    (996, "fault injection", "T22", "A stop between the store's COMMITTED and the committed record, or between the observed outcome and the store's COMMITTED: after a restart the tick commits the record and writes the receipt with the observed outcome, no RECONCILING and no `hook_unobserved` alert (MIP-HOOK-4)."),
    (997, "fault injection", "T22", "A stop after the receipt directory's rename and before chain.json: no second receipt of the call, chain.json finished past the directory, and the next receipt_seq not repeated with the previous core digest of that receipt (MIP-HOOK-4)."),
    (998, "negative", "T22", "A pending record past its window at the tick after a restart: refused with one `hook_rejected` alert; the record of a PreToolUse that is still waiting is left alone (MIP-HOOK-4)."),
    (999, "negative", "T22", "A hook-pending.json that is not a JSON object: the service does not start (E_STORE_FILE naming the file), and riftseal-hook serve stops with it (MIP-HOOK-4)."),
    (1000, "negative", "T13", "The key class of approvals whose credential is not in the mandate, or has no class A or B, is null, not A; one class is that class, A and B are mixed (MIP-HOOK-7)."),
    (1001, "negative", "T23", "A receipt the verifier does not read with exit 0: the record stays receipt_pending naming the receipt and the verdict, one `hook_receipt_failed` alert, no second receipt and no second alert at the next tick (MIP-HOOK-4, MIP-HOOK-6)."),
    (1002, "negative", "T22", "riftseal-hook check (b) and (c): the printed settings of a hook directory with an apostrophe and a space pass; a longer directory, a command with a shell operator and a missing mcp__.* group fail naming it; a socket that does not answer a ping, or a service of another workspace, fails (c) (MIP-HOOK-5)."),
    (1003, "negative", "T22", "A Bash command and a Write content with accented letters sent with a chunk boundary inside a multi-byte character reach the service with the same text and input digest; a reply split so reaches the hook process whole; a service that does not answer is exit 2 on PreToolUse and exit 1 on a Post after the deadline, the window + 60 s (MIP-HOOK-4)."),
    (1004, "negative", "T1", "A DB or CI target with another key beside dsn_hash or ci_oidc_digest gets the Permit; a consumption point whose own DB target has no such key does not take it (MIP-PROTO-46, MIP-PROTO-11)."),
    (1005, "negative", "T23", "A hook receipt signed by the gate's executor key that claims proves request, INVENTORY_CLEAN with an uncounted writer number, or INVENTORY_CLEAN with an unknown inventory is not read with exit 0 (MIP-HOOK-6)."),
    (1006, "negative", "T13", "A same_machine statement that is not true does not reach hook.json as true, and approvals of class A and B are mixed (MIP-HOOK-7)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2bc |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
T_PREFIX = {
    "T1": "| T1 | compromised model, write outside the mandate |",
    "T13": "| T13 | control of the approver app by the agent |",
    "T23": "| T23 | violation of writer-exclusivity (external writer) |",
}
TRACES = [
    ("| MIP-HOOK-4 | MUST | MIP-CONF-968", ["MIP-CONF-995", "MIP-CONF-996", "MIP-CONF-997", "MIP-CONF-998", "MIP-CONF-999", "MIP-CONF-1001", "MIP-CONF-1003"]),
    ("| MIP-HOOK-5 | MUST | MIP-CONF-970", ["MIP-CONF-1002"]),
    ("| MIP-HOOK-6 | MUST NOT | MIP-CONF-986", ["MIP-CONF-1001", "MIP-CONF-1005"]),
    ("| MIP-HOOK-7 | MUST | MIP-CONF-977", ["MIP-CONF-1000", "MIP-CONF-1006"]),
    ("| MIP-PROTO-46 | MUST | MIP-CONF-246", ["MIP-CONF-1004"]),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2bb supersedes 1.2ba: ", "MIP 1.2bc supersedes 1.2bb: " + RELEASE + ". MIP 1.2bb supersedes 1.2ba: "),
    ("- **Version.** This file is MIP 1.2bb, which supersedes 1.2ba (1.2ba supersedes 1.2az, ",
     "- **Version.** This file is MIP 1.2bc, which supersedes 1.2bb (1.2bb supersedes 1.2ba, 1.2ba supersedes 1.2az, "),
    (HOOK_4_OLD, HOOK_4_NEW),
    (HOOK_4_END_OLD, HOOK_4_END_NEW),
    (HOOK_5_OLD, HOOK_5_NEW),
    (HOOK_7_OLD, HOOK_7_NEW),
    (PROTO_46_OLD, PROTO_46_NEW),
]


def apply(bb_text):
    """The 1.2bc text from the 1.2bb text."""
    text = bb_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12bc: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.13 1.2bb → 1.2bc", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_13)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-CONF-994 | ", CONF_LINES)
    text = AV._after_line(text, "| U-227 | ", U_228 + "\n" + U_229)
    for prefix, ids in TRACES:
        text = BB._add_to_trace(text, prefix, ids)
    for t, prefix in T_PREFIX.items():
        ids = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t]
        if ids:
            text = AV._append_to_line(text, prefix, ids)
    t22 = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == "T22"]
    text = AV._append_to_line(text, "| T22 | propagating effect (CI, webhook) unmodeled;", t22)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """fix-060: 1.2bc adds no rule; 12 tests (MIP-CONF-995…MIP-CONF-1006)."""
    return dict(stats, tests=stats["tests"] + len(NEW_CONF))
