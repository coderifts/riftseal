# MIP 1.2bj (gate-provision-1, release-085-prep): what it takes to set the hook gate and the tool gate up with the released commands, and an anchor that is
# seen, on top of 1.2bi (changes12bi.py).
#
# apply() takes the 1.2bi text that gen.py composes in memory (changes12bi.apply, with the frozen 1.2bi annex,
# frozen/error-codes-1.2bi.json, the src/ error codes of the v0.8.4 tag) and changes the version label (the header line, the release
# sentence and the Version item of section 0), the text of MIP-HOOK-4, MIP-HOOK-5, MIP-HOOK-7, MIP-TOOL-1, MIP-TOOL-7, MIP-DIV-21,
# MIP-PROTO-43, MIP-PROTO-50 and MIP-VER-29, the 5.1 table (two fields, `countersign_time` and `anchor`) and the output for input that
# is not assessable, adds the decisions U-245 and U-246, section 17.20 and the tests MIP-CONF-1130…MIP-CONF-1141, and regenerates annex 18 from
# the live grep of src/. No new rule, no 2.1 field row, no 2.2 label: spec_version stays 1.2av. Two new error codes, E_STORE_IDS and
# E_SIGN_SCOPE, both of riftseal-provision. MIP_LAYER=12bi keeps reproducing 1.2bi byte for byte.
import changes12aq as AQ
import changes12as as AS
import changes12av as AV
import changes12bb as BB
import changes12bi as BI

VERSION = "1.2bj"
OUT_NAME = "riftseal-mip-v1.2bj.md"

HEADER_OLD = BI.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2bj — wire identifier riftseal-mip/1.0 — supersedes 1.2bi"

RELEASE = ("the items of section 17.20: the setting up of the hook gate and of the tool gate without a GitHub deployment (the decision U-245), in "
           "the wording of MIP-HOOK-4, MIP-HOOK-5, MIP-HOOK-7, MIP-TOOL-1, MIP-TOOL-7, MIP-DIV-21 and MIP-PROTO-43, the log of an anchoring in that of "
           "MIP-PROTO-50, the fields `countersign_time` and `anchor` of the verifier output in MIP-VER-29 and the 5.1 table, what the loss of a gate's "
           "store leaves (the decision U-246), and the new tests MIP-CONF-1130…MIP-CONF-1141; no new rule; outside the 2.1 table")

FIELDS_OLD = "`log_completeness`, `countersign`, `proves`, `proves_ceiling`; and with the optional, non-verdict `failure_report` field"
FIELDS_NEW = "`log_completeness`, `countersign`, (1.2bj) `countersign_time`, `anchor`, `proves`, `proves_ceiling`; and with the optional, non-verdict `failure_report` field"
TABLE_OLD = "| `countersign` | `valid`, `pending` or `lapsed` | MIP-OBJ-22, MIP-VER-10 |\n"
TABLE_NEW = TABLE_OLD + (
    "| `countersign_time` | (1.2bj) non-verdict: the `countersign_time` of the countersignature object, ∈ {`anchored`, `self_asserted`}, when `countersign` is "
    "`valid`; else null | MIP-OBJ-21, MIP-VER-29 |\n"
    "| `anchor` | (1.2bj) non-verdict: the anchor the evaluation used, {`kind` ∈ {`log`, `tsa`}, `source` tstr / null (the `name` of its `anchor_sources` element), "
    "`time` uint (the anchor's time)}; null without an anchor that verifies against the policy | MIP-OBJ-28, MIP-DEF-23, MIP-VER-27 |\n")
UNJUDGEABLE_OLD = "`countersign` is `pending`, `proves` is `none`, `proves_ceiling` is `none_unjudgeable`, `mip_version` is null if the receipt is not readable."
UNJUDGEABLE_NEW = "`countersign` is `pending`, (1.2bj) `countersign_time` and `anchor` are null, `proves` is `none`, `proves_ceiling` is `none_unjudgeable`, `mip_version` is null if the receipt is not readable."

RULE_ADDS = [
    ("| MIP-HOOK-4 | MUST |",
     " (1.2bj) The gate is set up without a GitHub deployment (U-245): its `init` provisions the store and writes the store's two ids into the unsigned "
     "`store-ids.json` of the hook directory (MIP-PROTO-43), which a serve writes again when it is missing or names another store, and the gate's issuer "
     "key into `pin.json`; the owner's side signs the policy and the mandate for the gates' workloads, completes that `pin.json` with the owner's keys and the mandate "
     "history, and signs the store's re-attestation. The gate trusts neither file."),
    ("| MIP-HOOK-5 | MUST |",
     " (1.2bj) The check keeps wanting the matcher `mcp__.*` when a tool gate (MIP-TOOL-4) stands before one of the MCP servers too: a call to that server then has two "
     "decisions, and the documentation says so."),
    ("| MIP-HOOK-7 | MUST |",
     " (1.2bj) The class is the authenticator's and not the mode's: with an attested hardware key on the same machine `hook.json` says `key_class` `A` and "
     "`same_machine` true (MIP-SOLO-2 is not met there either), and `B` is the class of a software credential."),
    ("| MIP-TOOL-1 | MUST |",
     " (1.2bj) So a mandate for the gates alone has an empty `repo` and `branch` and empty `hosts` and `visible_paths`, and no git, deploy or HTTP target is in its scope (U-245)."),
    ("| MIP-TOOL-7 | MUST |",
     " (1.2bj) The gate is set up as the hook gate is (MIP-HOOK-4, 1.2bj): `store-ids.json` and `pin.json` are in the tool directory, neither holds a secret and neither "
     "is trusted by the gate."),
    ("| MIP-DIV-21 | MUST NOT |",
     " (1.2bj) The re-attestation of a gate's store (MIP-PROTO-43) keeps to this: the ids leave the gate's machine in the unsigned `store-ids.json`, the owner compares them "
     "with the ones the gate's serve prints and signs them where the owner signing key is, and only the signed object goes back (U-245)."),
    ("| MIP-PROTO-43 | MUST |",
     " (1.2bj) The ids of a hook gate's and a tool gate's store are handed to the owner in `store-ids.json` (`format` `riftseal-store-ids/1`, `iat`, `counter_id`, `chain_id`, "
     "`predecessor_chain_id` null); it is not signed, and the gate starts only when the signed re-attestation names the ids of the store itself (U-245)."),
    ("| MIP-PROTO-50 | MUST |",
     " (1.2bj) A token that is had is named too: one `receipt.anchored` step and one log line with the source's name in the policy and the token's time, without the "
     "URL or a key."),
]

U_ROWS = [
    ("| U-245 | decision (wording) | MIP-HOOK-4, MIP-HOOK-5, MIP-HOOK-7, MIP-TOOL-1, MIP-TOOL-7, MIP-DIV-21, MIP-PROTO-43, MIP-PROTO-50, MIP-VER-29 (gate-provision-1): what "
     "the setting up of a gate on a real machine lacked. (1) The owner's re-attestation of a gate's store had no command: the store's ids are now in `store-ids.json`, and "
     "`riftseal-provision store-attest --dir` signs them with the owner key after an explicit answer. The file is not signed because nothing rests on it: wrong ids give a "
     "re-attestation the gate refuses. (2) `riftseal-provision sign` wanted the GitHub Apps and writers also for a mandate that only gates read. In a base without them and "
     "with an approved agent it signs a mandate whose scope has the agents' workloads alone; an empty list of paths and hosts puts nothing in scope, so such a mandate opens "
     "no git, deploy or HTTP target. The hosted path is as before, and does not take such a mandate for its own. (3) A gate had no pin of its own, and the one in a receipt's "
     "bundle says only that the bundle agrees with itself: `pin.json` in the gate's directory is the pin to publish. (4) The class of a credential and the machine it is on "
     "are two statements: a hardware key on the hook's machine is `A` with `same_machine` true. (5) The verifier's output names the anchor it used and the time basis of the "
     "countersignature, which a reader had to take from the objects; both are statements of the evaluation made before and change no verdict. |"),
    ("| U-246 | decision (no change) | MIP-PROTO-9, MIP-PROTO-43, MIP-HOOK-4, MIP-FORGE-4, MIP-TOOL-5, MIP-GIT-35, MIP-DEF-21, MIP-DEF-23, MIP-OBJ-28 (release-085-prep): what was "
     "measured before the release and stays. (1) The loss of a gate's store after a Permit was consumed: a start on an empty store directory gives the store new ids, and "
     "the re-attestation of the lost one does not name them (E_REATTESTATION_REQUIRED). After the owner signed the new ids the Permit is refused by the issuer: the "
     "issuer of the hook, tool and Gitea gates is in the gate's own process and keeps its Permits in memory, so a Permit from before the start is not one it issued; the "
     "hosted issuer's book (U-208) is in the store directory and is lost with it, or says `activated` when it is left. The gates therefore need no book of issued Permits. "
     "A store directory put back to an earlier copy is not this case. (2) A token in header 270 signed by a key that `anchor_sources` does not pin is E_ANCHOR_SOURCE "
     "(MIP-CONF-918), and the receipt is read as an unanchored one: the `anchor` is null and the ceiling is that of the same receipt without the token. It is not an "
     "error of the receipt, which is valid without an anchor. (3) The `m_of_n` of a mandate counts credentials and not persons: no field says whose a credential is. (4) "
     "The binding of a tool call is over its input; a file that the input names is not in it. |"),
]

CONF_ROWS = [
    (1130, "positive", "T20", "The hook gate set up with the released commands: `init` leaves `store-ids.json`, a serve stops with E_REATTESTATION_REQUIRED and has the file name its store, `store-attest` signs the ids with the owner key, and the serve starts (MIP-HOOK-4, MIP-PROTO-43, U-245)."),
    (1131, "positive", "T20", "The tool gate set up with the released commands: the same way from `init` to a serve that starts (MIP-TOOL-7, MIP-PROTO-43, U-245)."),
    (1132, "negative", "T20", "`store-attest` signs nothing without a readable `store-ids.json` (E_STORE_IDS), without the owner key or for a directory with another owner's key (E_OWNER_KEY), without an explicit yes, or over the re-attestation of another store (E_STORE_EXISTS), and writes nothing into the provisioning journal; a re-attestation over other ids does not start the gate (MIP-PROTO-43, MIP-DIV-21)."),
    (1133, "positive", "T20", "`sign` in a base without GitHub and with approved gate workloads signs the policy, the mandate and the history without a network call; the mandate's scope has the workloads, an empty repository and branch and empty hosts and paths, the gates' checks of the mandate pass, and no git target is in its scope (MIP-HOOK-4, MIP-TOOL-1, U-245)."),
    (1134, "negative", "T20", "The hosted `sign` refuses a base without the Apps and the writers as before (E_STEP_ORDER), also when it is asked for by name; the gates' one refuses a hosted base, a base without an approved agent and a directory whose workload is not in the mandate (E_SIGN_SCOPE), and a mandate for gates is not the hosted deployment's sign step (U-245)."),
    (1135, "positive", "T16", "The hook gate's `pin.json`: with the issuer key alone it accepts no receipt, and completed by `sign --dir` the receipt of the gate verifies under it with exit 0 in both verifiers (MIP-HOOK-4, U-245)."),
    (1136, "positive", "T16", "The tool gate's `pin.json`: the same for the receipt of a tool call (MIP-TOOL-7, U-245)."),
    (1137, "positive", "T22", "`riftseal-hook serve` prints each alert of the hook gate on its error output as the tool gate's serve does, once per alert (MIP-HOOK-4)."),
    (1138, "positive", "T19", "A receipt anchored by the hosted runtime gives one `receipt.anchored` step and one log line with the source's name and the token's time, without the URL of the TSA; a receipt that is not anchored gives neither (MIP-PROTO-50)."),
    (1139, "positive", "T24", "The verifier output has `countersign_time` and `anchor` for every bundle: the time basis of a valid countersignature and the kind, the source and the time of the anchor used, null where there is none or the input is not assessable, byte for byte the same in the JS and the Python verifier, and no verdict differs by them (MIP-VER-29)."),
]
CONF_ROWS += [
    (1140, "fault injection", "T51", "The hook, tool and Gitea gates with the store directory deleted, moved away, or without its two store files after a Permit was consumed: the next serve stops with E_REATTESTATION_REQUIRED on other ids, and after the owner's signature the same Permit inside its TTL is not activated and has no effect (MIP-PROTO-43, U-246)."),
    (1141, "fault injection", "T51", "The same for the deployment gate of the hosted runtime, also with the issued-Permit book left in the directory: the event and the same Permit again approve nothing a second time and write no second receipt (MIP-PROTO-43, MIP-GIT-35, U-246)."),
]
NEW_CONF = [n for n, _, _, _ in CONF_ROWS]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | {VERSION} |" for n, kind, t, text in CONF_ROWS)
TRACES = [
    ("| MIP-HOOK-4 | MUST | MIP-CONF-968", [1130, 1133, 1135, 1137]),
    ("| MIP-TOOL-1 | MUST | MIP-CONF-1027", [1133]),
    ("| MIP-TOOL-7 | MUST | MIP-CONF-1043", [1131, 1136]),
    ("| MIP-PROTO-43 | MUST | MIP-CONF-462", [1130, 1131, 1132, 1140, 1141]),
    ("| MIP-PROTO-50 | MUST | MIP-CONF-913", [1138]),
    ("| MIP-VER-29 | MUST | MIP-CONF-116", [1139]),
    ("| MIP-DIV-21 | MUST NOT | MIP-CONF-767", [1132, 1134]),
]
T_PREFIX = {**BI.T_PREFIX, "T19": "| T19 | time manipulation (anchor) |", "T20": "| T20 | mandate widening without a signature |",
            "T51": "| T51 | restoring the consume store from an old backup |"}

ITEMS_17_20 = [
    ("Decisions", "wording", "U-245: the setting up of a gate without a GitHub deployment, its pin, the class of a key on the same machine, the anchor in the output"),
    ("Decisions", "wording", "U-246: a gate's store lost after a consumption, a token of an unpinned TSA, what `m_of_n` counts, what a tool call's binding covers; no change"),
    ("HOOK", "normative", "MIP-HOOK-4: `store-ids.json`, `pin.json` and the owner's side; MIP-HOOK-5: the matcher beside a tool gate; MIP-HOOK-7: a hardware key on the same machine"),
    ("TOOL", "normative", "MIP-TOOL-1: the scope of a mandate for the gates alone; MIP-TOOL-7: the same two files"),
    ("DIV", "normative", "MIP-DIV-21: the re-attestation of a gate's store"),
    ("PROTO", "normative", "MIP-PROTO-43: the format of `store-ids.json`; MIP-PROTO-50: the step and the log line of an anchoring"),
    ("VER", "normative", "MIP-VER-29 and 5.1: the fields `countersign_time` and `anchor`"),
    ("Codes", "normative", "E_STORE_IDS and E_SIGN_SCOPE, both of riftseal-provision"),
    ("Tests", "normative", "MIP-CONF-1130…MIP-CONF-1141: the three commands on both gates, the alert output, the anchor, the loss of a gate's store"),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2bi supersedes 1.2bh: ", "MIP 1.2bj supersedes 1.2bi: " + RELEASE + ". MIP 1.2bi supersedes 1.2bh: "),
    ("- **Version.** This file is MIP 1.2bi, which supersedes 1.2bh (1.2bh supersedes 1.2bg, ",
     "- **Version.** This file is MIP 1.2bj, which supersedes 1.2bi (1.2bi supersedes 1.2bh, 1.2bh supersedes 1.2bg, "),
    (FIELDS_OLD, FIELDS_NEW),
    (TABLE_OLD, TABLE_NEW),
    (UNJUDGEABLE_OLD, UNJUDGEABLE_NEW),
]


def _add_to_rule(text, start, sentence):
    """`sentence` at the end of the text cell of the one four-cell rule row that begins with `start`."""
    lines = text.split("\n")
    # the traceability rows of section 16 begin the same way: theirs have more cells
    at = [i for i, line in enumerate(lines) if line.startswith(start) and len(line.split(" | ")) == 4]
    assert len(at) == 1, f"changes12bj: {len(at)} rows begin with {start!r}"
    cells = lines[at[0]].split(" | ")
    cells[2] += sentence
    lines[at[0]] = " | ".join(cells)
    return "\n".join(lines)


def apply(bi_text):
    """The 1.2bj text from the 1.2bi text."""
    text = bi_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12bj: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    for start, sentence in RULE_ADDS:
        text = _add_to_rule(text, start, sentence)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.20 1.2bi → 1.2bj", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_20)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-CONF-1129 | ", CONF_LINES)
    text = AV._after_line(text, "| U-244 | ", "\n".join(U_ROWS))
    for prefix, numbers in TRACES:
        text = BB._add_to_trace(text, prefix, [f"MIP-CONF-{n}" for n in numbers])
    for t, prefix in T_PREFIX.items():
        ids = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t]
        if ids:
            text = AV._append_to_line(text, prefix, ids)
    return AS.live_annex(text, codes=AQ.error_codes())


def adjust_stats(stats):
    """1.2bj adds 12 tests (gate-provision-1: MIP-CONF-1130…MIP-CONF-1139, release-085-prep: MIP-CONF-1140, MIP-CONF-1141) and no rule."""
    return dict(stats, tests=stats["tests"] + len(NEW_CONF))
