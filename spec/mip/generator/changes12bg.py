# MIP 1.2bg (fix-081): the window of a gate's Permit and what a failed record write leaves, on top of 1.2bf (changes12bf.py).
#
# apply() takes the 1.2bf text that gen.py composes in memory (changes12bf.apply, with the frozen 1.2bf annex,
# frozen/error-codes-1.2bf.json, the src/ error codes of the v0.8.1 tag) and changes the version label (the header line, the release
# sentence and the Version item of section 0), the text of MIP-GIT-34 and MIP-GIT-35 (the deployment gate's Permit, the end of its
# callback, a receipt that is not exit 0), MIP-HOOK-4 and MIP-HOOK-5, MIP-FORGE-4, MIP-TOOL-4, MIP-TOOL-5 and MIP-TOOL-7, of U-239 and of
# the tests MIP-CONF-985 and MIP-CONF-1034, adds the decision U-240, section 17.17 and the tests MIP-CONF-1067…MIP-CONF-1085, and
# regenerates annex 18 from the live grep of src/. No new rule, no new error code, no 2.1 field row, no 2.2 label: spec_version stays
# 1.2av. MIP_LAYER=12bf keeps reproducing 1.2bf byte for byte.
# fix-082 (1.2bh): the published 1.2bg annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.8.2 tag,
# frozen/error-codes-1.2bg.json), so a new or moved code in src/ changes only the 1.2bh annex (changes12bh.py) and MIP_LAYER=12bg
# keeps reproducing 1.2bg byte for byte.
import os

import changes12as as AS
import changes12av as AV
import changes12bb as BB
import changes12be as BE
import changes12bf as BF

VERSION = "1.2bg"
OUT_NAME = "riftseal-mip-v1.2bg.md"
FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2bg.json")

HEADER_OLD = BF.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2bg — wire identifier riftseal-mip/1.0 — supersedes 1.2bf"

RELEASE = ("the items of section 17.17: the window of a gate's Permit (the decision U-240) and what a failed record write leaves, in the "
           "wording of MIP-GIT-34, MIP-GIT-35, MIP-HOOK-4, MIP-HOOK-5, MIP-FORGE-4, MIP-TOOL-4, MIP-TOOL-5 and MIP-TOOL-7, and the new "
           "tests MIP-CONF-1067…MIP-CONF-1085; no new rule; outside the 2.1 table")

OWED = "a record write that fails is written at the next tick before anything else is done, and the gate goes on by the record as it means it"

GIT_34_OLD = "is refused before the consumption, and the callback is `rejected` as at the window's end. |"
GIT_34_NEW = ("is refused before the consumption, and the callback is `rejected` as at the window's end. (1.2bg) The TTL of the deployment gate's "
              "Permit is 3600 s (U-240; the merge queue's, from the same issuer, stays 300 s); one offered in its last 60 s is not consumed. |")
GIT_35_OLD = "and any other state leaves the record to the operator without a receipt. |"
GIT_35_NEW = (
    "and any other state leaves the record to the operator without a receipt. (1.2bg) The approved callback is sent again until 60 s before "
    "the end of its Permit (MIP-GIT-34); then the callback is `rejected` with one `deploy_rejected` alert (`callback_window`), the Permit stays consumed "
    "and no receipt is written. A receipt that the verifier does not read with exit 0 is not published: the record is `receipt_invalid` "
    "with one `deploy_receipt_invalid` alert. " + OWED[0].upper() + OWED[1:] + "; the consumption waits for the record on the disk, and an "
    "alert for the write that marks it. |")
HOOK_4_OLD = "The service closes a connection whose request line has not ended within the window + 60 s. |"
HOOK_4_NEW = (
    "The service closes a connection whose request line has not ended within the window + 60 s. (1.2bg) The TTL of the gate's Permit is the "
    "window and 60 s (U-240), so a Post within the window has a receipt inside the Permit's window. " + OWED[0].upper() + OWED[1:] + "; the "
    "consumption and the store's COMMITTED wait for the record on the disk, and an alert for the write that marks it. |")
HOOK_5_OLD = "a pending record lives at most `RIFTSEAL_HOOK_WAIT_S` seconds (default 300, 1 to 3600),"
HOOK_5_NEW = "a pending record lives at most `RIFTSEAL_HOOK_WAIT_S` seconds (default 300, 1 to 3540; (1.2bg) 3600 before),"
FORGE_4_OLD = "until its 201, the decision or the window's end, and none is sent after the decision. |"
FORGE_4_NEW = (
    "until its 201, the decision or the window's end, and none is sent after the decision. (1.2bg) The TTL of the gate's Permit is 3600 s "
    "(U-240), and the receipt has a window: the end of the pull request is observed for `RIFTSEAL_GITEA_OBSERVE_WINDOW_S` seconds (default "
    "3540, 1 to 3540) from the Permit's issuance; past it the record is `receipt_window_passed` with one `gitea_receipt_window` alert, the "
    "observation goes on, and no receipt is written: the status `success` is out and the gate does not hold the merge, so a pull request "
    "merged after the window has no valid receipt. " + OWED[0].upper() + OWED[1:] + ": no status that has its 201 is sent again for it; the "
    "consumption waits for the record on the disk, and an alert for the write that marks it. |")
TOOL_4_PASS_OLD = "nor that of a response is dropped and the log names it."
TOOL_4_PASS_NEW = "nor that of a response is dropped and the log names it; (1.2bg) an id without a result or an error is no response, and the call waits on."
TOOL_4_COMMITTED_OLD = "((1.2bf) when the COMMITTED cannot be written the client waits,"
TOOL_4_COMMITTED_NEW = "((1.2bf) when the COMMITTED, (1.2bg) or the record's outcome before it, cannot be written the client waits,"
TOOL_4_STOP_OLD = "(1.2bf) A service that is stopping takes no new connection and no new call."
TOOL_4_STOP_NEW = ("(1.2bf) A service that is stopping takes no new connection and no new call; (1.2bg) a `tools/call` that comes then gets a "
                   "tool result that names the stop, and a cancel is heard.")
TOOL_5_WINDOW_OLD = "`RIFTSEAL_TOOL_RESPONSE_WAIT_S` (default 1800, 1 to 86400),"
TOOL_5_WINDOW_NEW = ("`RIFTSEAL_TOOL_RESPONSE_WAIT_S` (default 1800, 1 to 3540; (1.2bg) 86400 before: the TTL of the gate's Permit is this window "
                     "and 60 s, U-240, and a response is waited for until the end of the Permit at the latest),")
TOOL_5_WRITE_OLD = ("A record's state changes only with its durable write; when that write fails, the client's answer and the alert go out all the "
                    "same, no later Permit is consumed for a refused call, and the tick writes the record first and then does what is left.")
TOOL_5_WRITE_NEW = ("When a record's write fails, the client's answer to a refusal or an unknown result goes out all the same, no later Permit is "
                    "consumed for a refused call, and the tick writes the record first and then does what is left; (1.2bg) the alert goes out "
                    "after the write that marks it, so that after a stop in between the restart's alert is the only one.")
TOOL_7_OLD = "The seconds of the two windows (MIP-TOOL-5) are settings of the gate and are stated in the log and in a refusal."
TOOL_7_NEW = ("The seconds of the two windows (MIP-TOOL-5) are settings of the gate: they are stated in the log and in a refusal, (1.2bg) and in "
              "the message on the record, in the alert's message and in the result that says the outcome is unknown.")
U_239_OLD = "because the atomicity domain is built from it (U-233): it names a session and authorizes nothing. |"
U_239_NEW = ("because the atomicity domain is built from it (U-233): it names a session and authorizes nothing. (1.2bg) The seconds of the two "
             "windows also come from the environment; they are settings, and stand in the log, on the record, in an alert, in a refusal and in "
             "the result that says the outcome is unknown. |")
CONF_985_OLD = "RIFTSEAL_HOOK_WAIT_S takes 1 to 3600, default 300 (MIP-HOOK-5)."
CONF_985_NEW = "RIFTSEAL_HOOK_WAIT_S takes 1 to 3540 (1.2bg; 3600 before), default 300 (MIP-HOOK-5)."
CONF_1034_OLD = "an end during the consumption and an answer without a result or an error are RECONCILING"
CONF_1034_NEW = "an end during the consumption and an answer whose result is no object (1.2bg; an id alone is no answer, MIP-CONF-1084) are RECONCILING"

U_ROWS = [
    ("| U-240 | decision (wording) | MIP-OBJ-4, MIP-GIT-34, MIP-GIT-35, MIP-HOOK-4, MIP-FORGE-4, MIP-TOOL-5 (fix-081): the window of a "
     "gate's Permit follows the gate's own window. Without a consume leaf the verifier measures the Permit's window on the receipt's `iat` "
     "(U-205), and a gate writes its receipt when the outcome is there; with a TTL of 300 s a receipt more than 330 s after the issuance "
     "read as expired. The TTL is therefore the gate's window and 60 s, at most 3600 s (MIP-OBJ-4 is unchanged): the hook gate's "
     "`RIFTSEAL_HOOK_WAIT_S` and the tool gate's `RIFTSEAL_TOOL_RESPONSE_WAIT_S`, each at most 3540 s; 3600 s for the Gitea gate and the "
     "deployment gate; and not below what MIP-PROTO-2 asks for. The merge queue is the exception: its Permit stays 300 s and "
     "`RIFTSEAL_GITHUB_OBSERVE_WINDOW_S` keeps its default of 1800 s without a ceiling, because the hosted path is reached over the network, "
     "where an unused Permit is to be short, and a late merge is handled there: one seen more than 330 s after the issuance is COMMITTED "
     "and its receipt `receipt_invalid`, not published. What the longer TTL costs at the other gates: a Permit "
     "that is not used can be consumed until its TTL ends, and the age a revocation snapshot may have (MIP-PROTO-21) is that TTL. The "
     "verifier does not change. A signed `attempted_at` in the gates' bundles, which would let the Permit be short again, is left to a "
     "later release. |"),
]

CONF_ROWS = [
    (1067, "fault injection", "T22", "The records of a gate: a write that fails changes the memory, leaves the file and is owed; the next write that succeeds writes every owed record; what waits for the write runs once after it, also beside one that throws; a step that must not come before its record is refused while it is owed (MIP-TOOL-5, MIP-FORGE-4, MIP-HOOK-4, MIP-GIT-35)."),
    (1068, "fault injection", "T22", "Gitea: the write after the 201 of the status `success` fails: no second `success`, the store COMMITTED, the record written at the tick, and the merge gets its receipt (MIP-FORGE-4)."),
    (1069, "fault injection", "T22", "Gitea: the write of the Permit, of the consuming mark or of the refusal fails: nothing is consumed before the mark is on the disk, the tick consumes the same Permit, with no refusal by the window or a restart; a refusal has one `failure` and, after the write, one alert; an ATTEMPTED that the store could not write sends no `success` until it is written; a head superseded while the tick reads the inventory is not consumed (MIP-FORGE-4)."),
    (1070, "fault injection", "T22", "Gitea: the first write of a head fails: the webhook's answer stays, the head is pending with its status, and it is decided and consumed after the tick's write (MIP-FORGE-4)."),
    (1071, "fault injection", "T22", "Gitea: the write of the status read back fails: one `gitea_context_foreign` alert after the tick's write, and the receipt names the foreign creator; after a stop before that write the status is read again (MIP-FORGE-4)."),
    (1072, "fault injection", "T22", "Gitea: a record whose step fails does not end the tick: the records after it go on (MIP-FORGE-4)."),
    (1073, "fault injection", "T22", "Gitea: the write of a merge seen by a push fails: the receipt has `observed_via` `push` (MIP-FORGE-4)."),
    (1074, "fault injection", "T22", "The hook gate: without the consuming record on the disk the Permit is not consumed and the call is denied; an observed outcome is on the disk before the store's COMMITTED; the alert goes out after the write, once, also across a stop (MIP-HOOK-4)."),
    (1075, "fault injection", "T24", "The deployment gate: a failed write after the callback's 204 sends no second callback; without the consuming record on the disk the Permit is not consumed and the deployment stays pending; the alert goes out after the write, once, also across a stop; an ATTEMPTED that the store could not write sends no callback until it is written (MIP-GIT-35)."),
    (1076, "fault injection", "T22", "The tool gate: an end of a call that is owed at a stop has one alert, the restart's; a stop that can write pays what is owed with its alert, and the restart has none (MIP-TOOL-5)."),
    (1077, "negative", "T24", "The deployment gate: a receipt its verifier reads with exit 1 is `receipt_invalid`: not published, one alert, not written again (MIP-GIT-35)."),
    (1078, "negative", "T22", "The hook gate's window and its Permit: a Post 1 s before the window's end has a receipt the verifier reads with exit 0; 1 s after it the call is RECONCILING and has none (MIP-HOOK-4, U-240)."),
    (1079, "negative", "T22", "The tool gate's response window and its Permit: a response 1 s before the window's end, and one 330 s and 331 s after the call, has a receipt the verifier reads with exit 0; 1 s after it the call is RECONCILING; a Permit that waited before the call was sent ends the wait (MIP-TOOL-5, U-240)."),
    (1080, "negative", "T22", "The Gitea gate's receipt window: a merge 1 s before its end has a receipt the verifier reads with exit 0; 1 s after it the record is `receipt_window_passed` with one alert, the merge is observed and no receipt is written (MIP-FORGE-4, U-240)."),
    (1081, "negative", "T24", "The merge queue's Permit stays 300 s whatever the observation window: a merge seen 329 s after the issuance has a published receipt the verifier reads with exit 0; one seen 331 s after it is COMMITTED with a receipt that is `receipt_invalid` and not published; the observation window's default is 1800 s and it has no ceiling (MIP-GIT-3, U-240)."),
    (1082, "negative", "T24", "The deployment gate's Permit and its callback: a callback taken 1 s before its last send has a published receipt the verifier reads with exit 0; 1 s after it the callback is `rejected` with one alert and no receipt (MIP-GIT-35, U-240)."),
    (1083, "negative", "T22", "A tool gate that is stopping: a `tools/call` on an open connection gets a result that names the stop and makes no record, a cancel of a call under consumption is heard, another line is not read (MIP-TOOL-4)."),
    (1084, "negative", "T1", "A server line with an id and neither a result nor an error is dropped and named in the log; the call waits on and gets the server's answer (MIP-TOOL-4)."),
    (1085, "negative", "T1", "An environment file whose mode cannot be read stops the start by E_ENV, whatever the error (MIP-TOOL-7)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2bg |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
TRACES = [
    ("| MIP-GIT-3 | MUST | MIP-CONF-106", [1081]),
    ("| MIP-GIT-35 | MUST | MIP-CONF-952", [1067, 1075, 1077, 1082]),
    ("| MIP-HOOK-4 | MUST | MIP-CONF-968", [1067, 1074, 1078]),
    ("| MIP-FORGE-4 | MUST | MIP-CONF-1011", [1067, 1068, 1069, 1070, 1071, 1072, 1073, 1080]),
    ("| MIP-TOOL-4 | MUST | MIP-CONF-1027", [1083, 1084]),
    ("| MIP-TOOL-5 | MUST | MIP-CONF-1030", [1067, 1076, 1079]),
    ("| MIP-TOOL-7 | MUST | MIP-CONF-1043", [1085]),
]
T_PREFIX = {**BE.T_PREFIX, "T22": "| T22 | propagating effect (CI, webhook) unmodeled;", "T24": "| T24 | lying projection of a hosted issuer |"}

ITEMS_17_17 = [
    ("Decisions", "wording", "U-240: the window of a gate's Permit follows the gate's own window, but the merge queue's stays 300 s; the verifier does not change. U-239: where "
     "the windows' seconds stand"),
    ("GIT", "normative", "MIP-GIT-34, MIP-GIT-35: the deployment gate's Permit of 3600 s, the end of its approved callback 60 s before the "
     "Permit's, a receipt that is not exit 0 is not published, a failed record write"),
    ("HOOK", "normative", "MIP-HOOK-4: the Permit's TTL, a failed record write; MIP-HOOK-5: the window's ceiling is 3540 s"),
    ("FORGE", "normative", "MIP-FORGE-4: the Permit's TTL, the receipt window `RIFTSEAL_GITEA_OBSERVE_WINDOW_S`, a failed record write"),
    ("TOOL", "normative", "MIP-TOOL-4: a call during a stop, a server line with an id alone, an outcome that is not written; MIP-TOOL-5: the "
     "response window's ceiling is 3540 s, the alert after the write; MIP-TOOL-7: where the windows' seconds stand"),
    ("Tests", "normative", "MIP-CONF-1067…MIP-CONF-1085: the review-081 items and the two sides of each gate's window, the merge queue's of its Permit; MIP-CONF-985 and "
     "MIP-CONF-1034 follow the changed texts"),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2bf supersedes 1.2be: ", "MIP 1.2bg supersedes 1.2bf: " + RELEASE + ". MIP 1.2bf supersedes 1.2be: "),
    ("- **Version.** This file is MIP 1.2bf, which supersedes 1.2be (1.2be supersedes 1.2bd, ",
     "- **Version.** This file is MIP 1.2bg, which supersedes 1.2bf (1.2bf supersedes 1.2be, 1.2be supersedes 1.2bd, "),
    (GIT_34_OLD, GIT_34_NEW),
    (GIT_35_OLD, GIT_35_NEW),
    (HOOK_4_OLD, HOOK_4_NEW),
    (HOOK_5_OLD, HOOK_5_NEW),
    (FORGE_4_OLD, FORGE_4_NEW),
    (TOOL_4_PASS_OLD, TOOL_4_PASS_NEW),
    (TOOL_4_COMMITTED_OLD, TOOL_4_COMMITTED_NEW),
    (TOOL_4_STOP_OLD, TOOL_4_STOP_NEW),
    (TOOL_5_WINDOW_OLD, TOOL_5_WINDOW_NEW),
    (TOOL_5_WRITE_OLD, TOOL_5_WRITE_NEW),
    (TOOL_7_OLD, TOOL_7_NEW),
    (U_239_OLD, U_239_NEW),
    (CONF_985_OLD, CONF_985_NEW),
    (CONF_1034_OLD, CONF_1034_NEW),
]


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2bg snapshot (the v0.8.2 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)


def apply(bf_text):
    """The 1.2bg text from the 1.2bf text."""
    text = bf_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12bg: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.17 1.2bf → 1.2bg", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_17)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-CONF-1066 | ", CONF_LINES)
    text = AV._after_line(text, "| U-239 | ", "\n".join(U_ROWS))
    for prefix, numbers in TRACES:
        text = BB._add_to_trace(text, prefix, [f"MIP-CONF-{n}" for n in numbers])
    for t, prefix in T_PREFIX.items():
        ids = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t]
        if ids:
            text = AV._append_to_line(text, prefix, ids)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """fix-081: 1.2bg adds 19 tests (MIP-CONF-1067…MIP-CONF-1085) and no rule."""
    return dict(stats, tests=stats["tests"] + len(NEW_CONF))
