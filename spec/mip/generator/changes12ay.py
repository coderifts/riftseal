# MIP 1.2ay (fix-041): the fixes of the 0.4.1 round, on top of 1.2ax (changes12ax.py).
#
# apply() takes the 1.2ax text that gen.py composes in memory (changes12ax.apply, with the frozen 1.2ax annex,
# frozen/error-codes-1.2ax.json) and changes the version label (the header line, the release sentence and the Version item of
# section 0), adds section 17.9, and regenerates annex 18 from the live grep of src/. MIP_LAYER=12ax keeps reproducing 1.2ax byte for
# byte.
# fix-041: the sentence of MIP-VER-34 on what a sidecar changes (it adds one entry to `inputs`, and changes neither the verdict,
# `proves`, the reasons, the other 5.1 fields nor the exit code); in the same rule, `receipt_seq` matches only as an integer on both
# sides (a bool is not one) and a payload that does not decode is E_SIDECAR; MIP-DEF-23: an EC key of the token's certificate whose
# point is not on its curve is E_ANCHOR_FORMAT. The new tests MIP-CONF-942…MIP-CONF-946 (12.1 after MIP-CONF-941, in the trace of
# MIP-VER-34, MIP-PROTO-51, MIP-GIT-31 and MIP-OBJ-28, in the T24 and T19 rows). No rule is added, no 2.1 field row changes:
# spec_version stays 1.2av. No U identifier is introduced.
# deploy-gate-1 (1.2az): the published 1.2ay annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.4.1
# tag, frozen/error-codes-1.2ay.json, 488 codes), so a new or moved code in src/ changes only the 1.2az annex (changes12az.py) and
# MIP_LAYER=12ay keeps reproducing 1.2ay byte for byte.
import os
import changes12as as AS
import changes12av as AV
import changes12aq as AQ
import changes12ax as AX

VERSION = "1.2ay"
OUT_NAME = "riftseal-mip-v1.2ay.md"

HEADER_OLD = AX.HEADER

FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2ay.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2ay snapshot (the v0.4.1 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)

HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2ay — wire identifier riftseal-mip/1.0 — supersedes 1.2ax"

RELEASE = ("the items of section 17.9: the fixes of the sidecar check (MIP-VER-34: the sidecar adds one entry to `inputs` and changes "
           "nothing else of the output; `receipt_seq` matches only as an integer on both sides; a payload that does not decode is "
           "E_SIDECAR), an EC key off its curve in the token's certificate (MIP-DEF-23, E_ANCHOR_FORMAT), and the new tests "
           "MIP-CONF-942…MIP-CONF-946; no new rule, outside the 2.1 table")

# the sentence of MIP-VER-34 on what a sidecar changes
VER_34_OLD = ("As with the failure report (MIP-VER-29), an invalid sidecar is a value of that field, not a reason and not an exit code: "
              "the sidecar changes neither the verdict, `proves`, the other 5.1 fields nor the exit code.")
VER_34_NEW = ("As with the failure report (MIP-VER-29), an invalid sidecar is a value of that field, not a reason and not an exit code: "
              "the sidecar adds one entry to `inputs` and changes neither the verdict, `proves`, the reasons, the other 5.1 fields nor "
              "the exit code.")
# MIP-VER-34: the type of receipt_seq on both sides, and a payload that does not decode
SEQ_OLD = "`receipt_seq` the receipt's, and every evidence value"
SEQ_NEW = "`receipt_seq` the receipt's (both integers: a bool on either side is not one), and every evidence value"
DECODE_OLD = "and a failed content check E_SIDECAR."
DECODE_NEW = "and a failed content check, a payload that does not decode included, E_SIDECAR."
# MIP-DEF-23: the certificate's EC point on its curve
DEF_23_OLD = "no matching certificate or more than one is E_ANCHOR_FORMAT. The certificate only names"
DEF_23_NEW = ("no matching certificate or more than one is E_ANCHOR_FORMAT; (1.2ay) an EC key (P-256, P-384) of that certificate whose "
              "point is not on its curve is E_ANCHOR_FORMAT as well. The certificate only names")

ITEMS_17_9 = [
    ("Verifier", "wording", "MIP-VER-34: the sidecar adds one entry to `inputs` and changes neither the verdict, `proves`, the "
     "reasons, the other 5.1 fields nor the exit code (1.2ax named the `inputs` entry in its first sentences only)"),
    ("Verifier", "normative", "MIP-VER-34: `receipt_seq` of the sidecar and of the receipt match only as integers (a bool on either "
     "side is not one); a payload that does not decode is E_SIDECAR in both verifiers"),
    ("Verifier", "normative", "MIP-DEF-23: an EC key (P-256, P-384) of the token's certificate whose point is not on its curve is "
     "E_ANCHOR_FORMAT"),
    ("Tests", "normative", "MIP-CONF-942…MIP-CONF-946: receipt_seq of another type, a payload that does not decode, an evidence value "
     "JSON cannot carry (the receipt without a sidecar, one alert per jti), the sidecar on the receipt ref over 1 MB, and a certificate "
     "point off its curve; 942 and 943 in the trace of MIP-VER-34, 944 in that of MIP-PROTO-51, 945 in that of MIP-GIT-31 (all in "
     "T24), 946 in that of MIP-OBJ-28 (T19)"),
]

FIX_ROWS = [
    (942, "negative", "T24", "The sidecar's `receipt_seq` and the receipt's of another type (a bool on either side: true with true, false with 0, 0 with false, 1 with true, true with 1): `status` `invalid`, E_SIDECAR, in both verifiers with the same bytes; both 0 is valid (MIP-VER-34)."),
    (943, "negative", "T24", "A sidecar whose payload does not decode (trailing bytes, a tag, a float, a truncated map, an empty payload): `status` `invalid`, E_SIDECAR, never an exception, in both verifiers with the same bytes (MIP-VER-34)."),
    (944, "fault injection", "T24", "An evidence value the JSON of `evidence.json` cannot carry: the receipt is written without `evidence.json` and `sidecar.cose` and its bundle is published; one `sidecar_unpublished` alert with the cause `not signed` for the jti, also after a failed write is retried (MIP-PROTO-51)."),
    (945, "positive", "T24", "A contents answer without the bytes (encoding none, a file over 1 MB): the sidecar at the path is read from its blob; the same bytes are the published sidecar (no commit, no difference), other bytes add no commit and are named as a difference, a blob that cannot be read is a failure (MIP-GIT-31)."),
    (946, "negative", "T19", "An issuerAndSerialNumber token whose certificate carries a P-256 point off its curve: E_ANCHOR_FORMAT in both verifiers; with the certificate's own point the token verifies (MIP-DEF-23, MIP-OBJ-28)."),
]
FIX_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2ay |" for n, kind, t, text in FIX_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in FIX_ROWS]
T24_CONF = [f"MIP-CONF-{n}" for n, _, t, _ in FIX_ROWS if t == "T24"]
T19_CONF = [f"MIP-CONF-{n}" for n, _, t, _ in FIX_ROWS if t == "T19"]
TRACES = [
    ("| MIP-VER-34 | MUST | MIP-CONF-932", ["MIP-CONF-942", "MIP-CONF-943"]),
    ("| MIP-PROTO-51 | MUST | MIP-CONF-927", ["MIP-CONF-944"]),
    ("| MIP-GIT-31 | MUST | MIP-CONF-928", ["MIP-CONF-945"]),
    ("| MIP-OBJ-28 | MUST | MIP-CONF-111", ["MIP-CONF-946"]),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2ax supersedes 1.2aw: the items of section 17.8:",
     "MIP 1.2ay supersedes 1.2ax: " + RELEASE + ". MIP 1.2ax supersedes 1.2aw: the items of section 17.8:"),
    ("- **Version.** This file is MIP 1.2ax, which supersedes 1.2aw (1.2aw supersedes 1.2av, ",
     "- **Version.** This file is MIP 1.2ay, which supersedes 1.2ax (1.2ax supersedes 1.2aw, 1.2aw supersedes 1.2av, "),
    (VER_34_OLD, VER_34_NEW),
    (SEQ_OLD, SEQ_NEW),
    (DECODE_OLD, DECODE_NEW),
    (DEF_23_OLD, DEF_23_NEW),
]


def _add_to_trace(text, prefix, ids):
    """Appends `ids` to the test cell (the third) of the one trace row that starts with `prefix`."""
    lines = text.split("\n")
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    assert len(hits) == 1, f"changes12ay: {len(hits)} lines start with {prefix[:70]!r}"
    cells = lines[hits[0]].split(" | ")
    cells[2] = cells[2] + ", " + ", ".join(ids)
    lines[hits[0]] = " | ".join(cells)
    return "\n".join(lines)


def apply(ax_text):
    """The 1.2ay text from the 1.2ax text."""
    text = ax_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12ay: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.9 1.2ax → 1.2ay", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_9)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-CONF-941 | ", FIX_LINES)
    for prefix, ids in TRACES:
        text = _add_to_trace(text, prefix, ids)
    text = AV._append_to_line(text, "| T24 | lying projection of a hosted issuer |", T24_CONF)
    text = AV._append_to_line(text, "| T19 | time manipulation (anchor) |", T19_CONF)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """fix-041: 1.2ay adds five tests (MIP-CONF-942…MIP-CONF-946) and no rule."""
    return dict(stats, tests=stats["tests"] + len(NEW_CONF))
