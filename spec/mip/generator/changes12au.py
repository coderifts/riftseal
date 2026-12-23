# MIP 1.2au (hotfix-011-b2): the annex 18 regeneration only, on top of 1.2at (changes12at.py).
#
# apply() takes the 1.2at text that gen.py composes in memory (changes12at.apply, with the frozen 1.2at annex,
# frozen/error-codes-1.2at.json) and changes only the version label (the header line, the release sentence and the Version item of
# section 0), adds section 17.5 with its one item, and regenerates annex 18 from the live grep of src/ (the 0.1.1 source tree). No
# rule, test, field, code row of the 2.1 table or keyword changes: the 2.1 field table is unchanged and spec_version stays 1.2at.
# No new CONF or U identifier is introduced. MIP_LAYER=12at keeps reproducing 1.2at byte for byte.
# semakor-a-1 (1.2av): the published 1.2au annex now comes from a frozen snapshot of the grep (the src/ error codes as of commit
# 6be2d26, frozen/error-codes-1.2au.json, 482 codes), so a new or moved code in src/ changes only the 1.2av annex (changes12av.py)
# and MIP_LAYER=12au keeps reproducing 1.2au byte for byte.
import os
import changes12aq as AQ
import changes12as as AS
import changes12at as AT

VERSION = "1.2au"
OUT_NAME = "riftseal-mip-v1.2au.md"

HEADER_OLD = AT.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2au — wire identifier riftseal-mip/1.0 — supersedes 1.2at"

ITEM_17_5 = ("annex 18 regenerated from the 0.1.1 source tree; no normative change; the 2.1 field table is unchanged and "
             "`spec_version` stays `1.2at`.")

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2at supersedes 1.2as: the items of section 17.4, U-200,",
     "MIP 1.2au supersedes 1.2at: the item of section 17.5, " + ITEM_17_5 + " MIP 1.2at supersedes 1.2as: the items of section "
     "17.4, U-200,"),
    ("- **Version.** This file is MIP 1.2at, which supersedes 1.2as (1.2as supersedes 1.2ar, the English edition of 1.2aq); ",
     "- **Version.** This file is MIP 1.2au, which supersedes 1.2at (1.2at supersedes 1.2as, 1.2as supersedes 1.2ar, the English "
     "edition of 1.2aq); "),
]

FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2au.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2au snapshot (commit 6be2d26), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)


def apply(at_text):
    """The 1.2au text from the 1.2at text."""
    text = at_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12au: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.5 1.2at → 1.2au", "", "The item of this release.", ""] + AS.items_table([("Annex 18", "wording", ITEM_17_5)])
    return AS.live_annex("\n".join(lines), codes=frozen_error_codes())


def adjust_stats(stats):
    """1.2au adds no rule, test or keyword: the stats of 1.2at pass through unchanged."""
    return stats
