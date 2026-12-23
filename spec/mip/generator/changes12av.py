# MIP 1.2av (semakor-a-1): the empty layer of the sémakör A series, on top of 1.2au (changes12au.py).
#
# apply() takes the 1.2au text that gen.py composes in memory (changes12au.apply, with the frozen 1.2au annex,
# frozen/error-codes-1.2au.json) and changes only the version label (the header line, the release sentence and the Version item of
# section 0), adds section 17.6 with its one item, and regenerates annex 18 from the live grep of src/. No rule, test, field, code
# row of the 2.1 table or keyword changes yet: the 2.1 field table is unchanged and spec_version stays 1.2at. No new CONF or U
# identifier is introduced. MIP_LAYER=12au keeps reproducing 1.2au byte for byte.
import changes12aq as AQ
import changes12as as AS
import changes12au as AU

VERSION = "1.2av"
OUT_NAME = "riftseal-mip-v1.2av.md"

HEADER_OLD = AU.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2av — wire identifier riftseal-mip/1.0 — supersedes 1.2au"

ITEM_17_6 = ("this layer is being built; the normative changes of 1.2av (receipt chain head in the pin, anchor on the receipt, "
             "Permit decision field, the E_NTS codes in MIP-PROTO-8) land in the following commits of this series")

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2au supersedes 1.2at: the item of section 17.5,",
     "MIP 1.2av supersedes 1.2au: the item of section 17.6, " + ITEM_17_6 + ". MIP 1.2au supersedes 1.2at: the item of section "
     "17.5,"),
    ("- **Version.** This file is MIP 1.2au, which supersedes 1.2at (1.2at supersedes 1.2as, ",
     "- **Version.** This file is MIP 1.2av, which supersedes 1.2au (1.2au supersedes 1.2at, 1.2at supersedes 1.2as, "),
]


def apply(au_text):
    """The 1.2av text from the 1.2au text."""
    text = au_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12av: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.6 1.2au → 1.2av", "", "The item of this release.", ""] + AS.items_table(
        [("in progress", "wording", ITEM_17_6)])
    return AS.live_annex("\n".join(lines), codes=AQ.error_codes())


def adjust_stats(stats):
    """1.2av adds no rule, test or keyword yet: the stats of 1.2au pass through unchanged."""
    return stats
