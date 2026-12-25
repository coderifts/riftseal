# MIP 1.2aw (semakor-b-1): the empty layer of the sémakör B series, on top of 1.2av (changes12av.py).
#
# apply() takes the 1.2av text that gen.py composes in memory (changes12av.apply, with the frozen 1.2av annex,
# frozen/error-codes-1.2av.json) and changes only the version label (the header line, the release sentence and the Version item of
# section 0), adds section 17.7 with its one item, and regenerates annex 18 from the live grep of src/. No rule, test, field, code
# row of the 2.1 table or keyword changes yet: the 2.1 field tables are unchanged and spec_version stays 1.2av. No new CONF or U
# identifier is introduced. MIP_LAYER=12av keeps reproducing 1.2av byte for byte.
import changes12aq as AQ
import changes12as as AS
import changes12av as AV

VERSION = "1.2aw"
OUT_NAME = "riftseal-mip-v1.2aw.md"

HEADER_OLD = AV.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2aw — wire identifier riftseal-mip/1.0 — supersedes 1.2av"

ITEM_17_7 = "this layer is being built; the normative changes of 1.2aw land in the following commits of the sémakör B series"

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2av supersedes 1.2au: the items of section 17.6:",
     "MIP 1.2aw supersedes 1.2av: the item of section 17.7, " + ITEM_17_7 + ". MIP 1.2av supersedes 1.2au: the items of section "
     "17.6:"),
    ("- **Version.** This file is MIP 1.2av, which supersedes 1.2au (1.2au supersedes 1.2at, ",
     "- **Version.** This file is MIP 1.2aw, which supersedes 1.2av (1.2av supersedes 1.2au, 1.2au supersedes 1.2at, "),
]


def apply(av_text):
    """The 1.2aw text from the 1.2av text."""
    text = av_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12aw: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.7 1.2av → 1.2aw", "", "The item of this release.", ""] + AS.items_table(
        [("in progress", "wording", ITEM_17_7)])
    return AS.live_annex("\n".join(lines), codes=AQ.error_codes())


def adjust_stats(stats):
    """1.2aw adds no rule, test or keyword yet: the stats of 1.2av pass through unchanged."""
    return stats
