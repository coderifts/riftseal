# MIP 1.2bf (fix-080): the wording of the MCP tool gate's rules after the review of 0.8.0 (review-080), on top of 1.2be (changes12be.py).
#
# apply() takes the 1.2be text that gen.py composes in memory (changes12be.apply, with the frozen 1.2be annex,
# frozen/error-codes-1.2be.json, the src/ error codes of the v0.8.0 tag) and changes the version label (the header line, the release
# sentence and the Version item of section 0), the text of MIP-TOOL-4 (the wait for COMMITTED, the reason of a digest that cannot be
# made, an error of null, the gate's own results under the channel's limit, a server line that is no message, the stop), MIP-TOOL-5 (a
# record's write that fails, one alert), MIP-TOOL-7 (the session id is a value that stands in the record, U-239) and MIP-TOOL-8 (a
# notification with an id), adds section 17.16 and the tests MIP-CONF-1055…MIP-CONF-1066, and regenerates annex 18 from the live grep of
# src/. No new rule, no 2.1 field row, no 2.2 label: spec_version stays 1.2av. MIP_LAYER=12be keeps reproducing 1.2be byte for byte.
# fix-081 (1.2bg): the published 1.2bf annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.8.1 tag,
# frozen/error-codes-1.2bf.json), so a new or moved code in src/ changes only the 1.2bg annex (changes12bg.py) and MIP_LAYER=12bf
# keeps reproducing 1.2bf byte for byte.
import os

import changes12as as AS
import changes12av as AV
import changes12bb as BB
import changes12be as BE

VERSION = "1.2bf"
OUT_NAME = "riftseal-mip-v1.2bf.md"
FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2bf.json")

HEADER_OLD = BE.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2bf — wire identifier riftseal-mip/1.0 — supersedes 1.2be"

RELEASE = ("the items of section 17.16: the wording of the MCP tool gate's rules MIP-TOOL-4, MIP-TOOL-5, MIP-TOOL-7 and MIP-TOOL-8 after the "
           "review of 0.8.0, the decision U-239, and the new tests MIP-CONF-1055…MIP-CONF-1066; no new rule; outside the 2.1 table")

TOOL_4_COMMITTED_OLD = "then the client gets the response as the server wrote it, and the receipt, its bundle,"
TOOL_4_COMMITTED_NEW = (
    "then the client gets the response as the server wrote it ((1.2bf) when the COMMITTED cannot be written the client waits, the tick "
    "writes it, and then the client gets the response; at the end of the response window or of the connection it is told that the result "
    "is unknown, and the record still goes on to COMMITTED), and the receipt, its bundle,")
TOOL_4_DIGEST_OLD = "`outcome`, `response_digest`, `is_error`, `same_machine`, `key_class`) are written"
TOOL_4_DIGEST_NEW = (
    "`outcome`, `response_digest`, `is_error`, `same_machine`, `key_class`; (1.2bf) a response without a JCS form has a null "
    "`response_digest` and beside it, in `tool.json` and on the record, `response_digest_reason`, and the log names it; an `error` of "
    "null is no error: the outcome and the digest are those of the `result`) are written")
TOOL_4_HOLD_OLD = "is not read until that is drained; the windows and the tick do not wait for it."
TOOL_4_HOLD_NEW = (
    "is not read until that is drained; the windows and the tick do not wait for it. (1.2bf) The gate's own results and errors count "
    "too: while the client has more than that it did not take when the gate answers it, the client is not read either.")
TOOL_4_PASS_OLD = "the gate states nothing of an input that reaches the server in such a message. The tasks extension"
TOOL_4_PASS_NEW = (
    "the gate states nothing of an input that reaches the server in such a message. (1.2bf) A line of the server that has neither the "
    "form of a request or a notification nor that of a response is dropped and the log names it. The tasks extension")
TOOL_4_STOP_OLD = "One serve runs per tool directory, and a record file"
TOOL_4_STOP_NEW = "(1.2bf) A service that is stopping takes no new connection and no new call. One serve runs per tool directory, and a record file"
TOOL_5_ALERT_OLD = "Each RECONCILING record has one `tool_unobserved` alert."
TOOL_5_ALERT_NEW = (
    "Each RECONCILING record has one `tool_unobserved` alert, (1.2bf) also when an error of the write to the server is known only after "
    "it. A record's state changes only with its durable write; when that write fails, the client's answer and the alert go out all the "
    "same, no later Permit is consumed for a refused call, and the tick writes the record first and then does what is left.")
TOOL_7_VALUE_OLD = "record); the names may be there."
TOOL_7_VALUE_NEW = (
    "record), (1.2bf) but the value of `CLAUDE_CODE_SESSION_ID`: it is a part of the atomicity domain (U-233) and stands in the record, in "
    "`tool.json` and in the log (U-239). The seconds of the two windows (MIP-TOOL-5) are settings of the gate and are stated in the log and "
    "in a refusal. The names may be there.")
TOOL_8_FRAME_OLD = "field, the id of an open request, a cancelled one until it is answered)"
TOOL_8_FRAME_NEW = "field, the id of an open request, a cancelled one until it is answered, (1.2bf) a notification with an id)"

U_ROWS = [
    ("| U-239 | decision (wording) | MIP-TOOL-7 (fix-080): the value of `CLAUDE_CODE_SESSION_ID` is the one environment value the gate "
     "writes down, because the atomicity domain is built from it (U-233): it names a session and authorizes nothing. |"),
]

CONF_ROWS = [
    (1055, "fault injection", "T22", "A record write that fails after the point where the memory would have changed: for a sent call the client reads that the result is unknown, for a refused one that it was refused; one alert goes out, the call leaves the open calls, the connection and the server end after the client's end of input, no later Permit is consumed for the refused call, and the next tick writes the record and does the store's step; the same for a receipt's failure (MIP-TOOL-5)."),
    (1056, "negative", "T1", "A notification with an id beside an open call: E_MCP_FRAME, under a null id when the id is the open call's, and the line does not reach the server, so the server cannot answer under that id and the call's own response stays the client's; the tasks capability is taken out of every line that goes on, a cancel included (MIP-TOOL-8, MIP-TOOL-4)."),
    (1057, "fault injection", "T22", "An error of the write to the server that is known only after the record is RECONCILING: no second alert, and the outcome stays (MIP-TOOL-5)."),
    (1058, "negative", "T22", "A service that is stopping: a new connection is ended with the reason stopping and starts no server, a new call on an open one is not taken, and the stop does not wait for a decision (MIP-TOOL-4)."),
    (1059, "negative", "T22", "A response with an `error` of null and a `result`: the outcome ok and the digest of the result; an error of null without a result is no response (MIP-TOOL-4)."),
    (1060, "negative", "T22", "A response without a JCS form: `response_digest` null with `response_digest_reason` on the record and in `tool.json`, named in the log; a response with a digest has no such field (MIP-TOOL-4)."),
    (1061, "fault injection", "T22", "The store's COMMITTED cannot be written: the client has no answer until the tick wrote it, durable in the store's files, and then gets the server's response; at the end of the response window it is told that the result is unknown, and the record still goes on to its receipt (MIP-TOOL-4)."),
    (1062, "fault injection", "T22", "A client that calls and does not read the gate's own results is not read above 8 MiB of unsent bytes, and is read again when it took them (MIP-TOOL-4)."),
    (1063, "negative", "T1", "A client line of many control characters, whose form on the channel is longer than the channel takes, is E_MCP_JSON, and the connection goes on (MIP-TOOL-8)."),
    (1064, "negative", "T3", "A session id or a tool use id of more than 256 characters is not cut: the domain is the gate's own, the record has null in its place and the log names the length (MIP-TOOL-2)."),
    (1065, "negative", "T1", "A server line whose method is not a string, one with a method and a result, a batch in a batch and a scalar are dropped and named in the log; a request, a notification, a response and an error without an id pass (MIP-TOOL-4)."),
    (1066, "positive", "T1", "The value of CLAUDE_CODE_SESSION_ID stands in the record, in `tool.json` and in the log; no other value of the shim's environment does (MIP-TOOL-7)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2bf |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
TRACES = [
    ("| MIP-TOOL-2 | MUST | MIP-CONF-1027", [1064]),
    ("| MIP-TOOL-4 | MUST | MIP-CONF-1027", [1056, 1058, 1059, 1060, 1061, 1062, 1065]),
    ("| MIP-TOOL-5 | MUST | MIP-CONF-1030", [1055, 1057]),
    ("| MIP-TOOL-7 | MUST | MIP-CONF-1043", [1066]),
    ("| MIP-TOOL-8 | MUST | MIP-CONF-1028", [1056, 1063]),
]

ITEMS_17_16 = [
    ("TOOL", "normative", "MIP-TOOL-4: the client waits for COMMITTED, `response_digest_reason`, an `error` of null, the gate's own results "
     "under the channel's limit, a server line that is no message, the stop; MIP-TOOL-5: a record write that fails, one alert; MIP-TOOL-8: a "
     "notification with an id is a framing error (review-080)"),
    ("TOOL", "wording", "MIP-TOOL-7: the value of CLAUDE_CODE_SESSION_ID stands in the record, in `tool.json` and in the log"),
    ("Decisions", "wording", "U-239: the session id is the one environment value the gate writes down"),
    ("Tests", "normative", "MIP-CONF-1055…MIP-CONF-1066: the review-080 items"),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2be supersedes 1.2bd: ", "MIP 1.2bf supersedes 1.2be: " + RELEASE + ". MIP 1.2be supersedes 1.2bd: "),
    ("- **Version.** This file is MIP 1.2be, which supersedes 1.2bd (1.2bd supersedes 1.2bc, ",
     "- **Version.** This file is MIP 1.2bf, which supersedes 1.2be (1.2be supersedes 1.2bd, 1.2bd supersedes 1.2bc, "),
    (TOOL_4_COMMITTED_OLD, TOOL_4_COMMITTED_NEW),
    (TOOL_4_DIGEST_OLD, TOOL_4_DIGEST_NEW),
    (TOOL_4_HOLD_OLD, TOOL_4_HOLD_NEW),
    (TOOL_4_PASS_OLD, TOOL_4_PASS_NEW),
    (TOOL_4_STOP_OLD, TOOL_4_STOP_NEW),
    (TOOL_5_ALERT_OLD, TOOL_5_ALERT_NEW),
    (TOOL_7_VALUE_OLD, TOOL_7_VALUE_NEW),
    (TOOL_8_FRAME_OLD, TOOL_8_FRAME_NEW),
]


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2bf snapshot (the v0.8.1 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)


def apply(be_text):
    """The 1.2bf text from the 1.2be text."""
    text = be_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12bf: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.16 1.2be → 1.2bf", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_16)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-CONF-1054 | ", CONF_LINES)
    text = AV._after_line(text, "| U-238 | ", "\n".join(U_ROWS))
    for prefix, numbers in TRACES:
        text = BB._add_to_trace(text, prefix, [f"MIP-CONF-{n}" for n in numbers])
    for t, prefix in {**BE.T_PREFIX, "T22": "| T22 | propagating effect (CI, webhook) unmodeled;"}.items():
        ids = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t]
        if ids:
            text = AV._append_to_line(text, prefix, ids)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """fix-080: 1.2bf adds 12 tests (MIP-CONF-1055…MIP-CONF-1066) and no rule."""
    return dict(stats, tests=stats["tests"] + len(NEW_CONF))
