# MIP 1.2av (semakor-a-1, semakor-a-2): the sémakör A series, on top of 1.2au (changes12au.py).
#
# apply() takes the 1.2au text that gen.py composes in memory (changes12au.apply, with the frozen 1.2au annex,
# frozen/error-codes-1.2au.json), changes the version label (the header line, the release sentence and the Version item of
# section 0), applies the items of section 17.6 as exact, single-occurrence edits and regenerates annex 18 from the live grep of src/.
# semakor-a-2: MIP-PROTO-8 lists the time-error codes of MIP-PROTO-41; the optional pin element `receipt_chain_head` (2.1, beside
# `log_checkpoints[]`), the population of a pin, the new rule MIP-VER-32, the new tests MIP-CONF-899…MIP-CONF-903 and the optional
# 5.1 field `receipt_chain_head`. The 2.1 object tables are unchanged and spec_version stays 1.2at. No U identifier is introduced.
# MIP_LAYER=12au keeps reproducing 1.2au byte for byte.
import changes12aq as AQ
import changes12as as AS
import changes12au as AU

VERSION = "1.2av"
OUT_NAME = "riftseal-mip-v1.2av.md"

HEADER_OLD = AU.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2av — wire identifier riftseal-mip/1.0 — supersedes 1.2au"

NEW_CONF = [f"MIP-CONF-{n}" for n in range(899, 904)]
TIME_CODES = ["E_NTS_SOURCES", "E_NTS_INDEPENDENCE", "E_NTS_UNREACHABLE", "E_NTS_AUTH", "E_TIME_ERROR_BOUND"]

RELEASE = ("the items of section 17.6: the receipt chain head of the pin (the optional pin element `receipt_chain_head`, the new rule "
           "MIP-VER-32, the new tests MIP-CONF-899…MIP-CONF-903, the new code E_RECEIPT_CHAIN_HEAD and the optional `receipt_chain_head` "
           "field of the 5.1 output) and the time-error codes of MIP-PROTO-41 in the closed list of MIP-PROTO-8; the 2.1 object tables are "
           "unchanged and `spec_version` stays `1.2at`")

ITEMS_17_6 = [
    ("Pin", "normative", "receipt_chain_head element of the pin material; the population of a pin"),
    ("Verifier", "normative", "the receipt is placed against the pinned head; E_RECEIPT_CHAIN_HEAD on a contradiction"),
    ("Output", "normative", "the conditional receipt_chain_head object of the 5.1 output"),
    ("Issuer", "normative", "MIP-PROTO-8 lists the time-error codes of MIP-PROTO-41"),
]

PROTO_8_CODES_OLD = (" and `E_SEAL_REJECTED` (the pre-seal rejection of the sealer, MIP-SEAL-17; beside the `field_path` the `rule` field is "
                     "the identifier of the violated MIP rule, for example `MIP-SEAL-1`), where E_PRECONDITION_FAILED")
PROTO_8_CODES = (", `E_SEAL_REJECTED` (the pre-seal rejection of the sealer, MIP-SEAL-17; beside the `field_path` the `rule` field is "
                 "the identifier of the violated MIP rule, for example `MIP-SEAL-1`) and the time-error codes of MIP-PROTO-41, "
                 + ", ".join(TIME_CODES[:-1]) + " and " + TIME_CODES[-1] + " (1.2av), where E_PRECONDITION_FAILED")
PROTO_8_END_OLD = ("and the `retry: allowed \\| human` indication (MIP-PROTO-14). | internal rationale (the lowercase codes brought to the "
                   "E_ form) |")
PROTO_8_END = ("and the `retry: allowed \\| human` indication (MIP-PROTO-14). A Permit request that arrives while the issuer's trusted "
               "time cannot be read is rejected with the code of the time error (MIP-PROTO-41); the rejection is retryable. | internal "
               "rationale (the lowercase codes brought to the E_ form); 1.2av |")

PIN_HEAD = """**`receipt_chain_head` element of the pin material (JSON)** — MIP-VER-32 (1.2av)

receipt_chain_head element of the pin material (JSON): receipt_seq, an unsigned integer up to 2^53-1; receipt_digest, 64 lowercase hexadecimal characters, the receipt-core digest of the receipt that carries that receipt_seq; as_of, an unsigned integer, Unix seconds, informational and not compared by the verifier. The element is optional; a pin without it is read as before.

| Field | Key | Type | Description |
|---|---|---|---|
| `receipt_seq` | `receipt_seq` (JSON text) | integer, ≤ 2^53 − 1 | the `receipt_seq` of the head receipt (MIP-OBJ-23) |
| `receipt_digest` | `receipt_digest` (JSON text) | text, 64 lowercase hex digits | the 2.2 `receipt-core` digest of the receipt that carries that `receipt_seq` |
| `as_of` | `as_of` (JSON text) | integer, ≤ 2^53 − 1 | Unix seconds; informational, not compared by the verifier |

The population of a pin is the set of receipts whose receipt_seq is at most receipt_chain_head.receipt_seq in the chain that ends in receipt_digest.

"""

VER_32 = ("| MIP-VER-32 | MUST | When the pin carries receipt_chain_head, the verifier compares the receipt's receipt_seq and receipt-core "
          "digest with the head. Equal receipt_seq and equal digest is the relation at_head and membership proven. Equal receipt_seq and "
          "a different digest is E_RECEIPT_CHAIN_HEAD and the bundle is invalid. A smaller receipt_seq is below_head and a larger one is "
          "beyond_head; in both, membership is unproven by the head alone. This rule does not change log_completeness. A head that does "
          "not decode is E_PIN. | 1.2av; MIP-VER-20; MIP-OBJ-23 |")

CONF_ROWS = [
    ("899", "positive", "A pin whose `receipt_chain_head` names the `receipt_seq` and the 2.2 `receipt-core` digest of the bundle's "
     "receipt: the 5.1 output carries `receipt_chain_head` {`relation`: `at_head`, `membership`: `proven`}; the verdict and "
     "`log_completeness` are those of the same bundle without the head, and a pin without the element is read as before (MIP-VER-32)."),
    ("900", "positive", "A receipt whose `receipt_seq` is below the head's: `below_head`, `membership` `unproven`; another `as_of` of the "
     "head gives the same output (the verifier does not compare it) (MIP-VER-32)."),
    ("901", "positive", "A receipt whose `receipt_seq` is beyond the head's (a receipt with `receipt_seq` 2 and a "
     "`previous_receipt_core_digest`, MIP-OBJ-23): `beyond_head`, `membership` `unproven` (MIP-VER-32)."),
    ("902", "negative", "A head that names the receipt's `receipt_seq` with another digest: E_RECEIPT_CHAIN_HEAD, the executor verdict "
     "SIGNATURE_OR_PERMIT_INVALID (exit 1), and no `receipt_chain_head` field in the output (MIP-VER-32)."),
    ("903", "negative", "A head that does not decode (not an object, a missing or an extra key, a `receipt_seq` or an `as_of` that is not "
     "an integer from 0 to 2^53 − 1, a `receipt_digest` that is not 64 lowercase hex digits): E_PIN, MALFORMED, exit 2 (MIP-VER-32)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | T18 | 1.2av |" for n, kind, text in CONF_ROWS)

OUT_51 = ("| `receipt_chain_head` | present only when the pin carries the element; an object with relation (at_head, "
          "below_head, beyond_head) and membership (proven, unproven). | MIP-VER-32 |")

VER_31_TRACE = "| MIP-VER-31 | MUST | MIP-CONF-888, MIP-CONF-889 | — | — | T34 | verifier |"
VER_32_TRACE = "| MIP-VER-32 | MUST | " + ", ".join(NEW_CONF) + " | — | — | T18 | verifier |"

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2au supersedes 1.2at: the item of section 17.5,",
     "MIP 1.2av supersedes 1.2au: " + RELEASE + ". MIP 1.2au supersedes 1.2at: the item of section 17.5,"),
    ("- **Version.** This file is MIP 1.2au, which supersedes 1.2at (1.2at supersedes 1.2as, ",
     "- **Version.** This file is MIP 1.2av, which supersedes 1.2au (1.2au supersedes 1.2at, 1.2at supersedes 1.2as, "),
    (PROTO_8_CODES_OLD, PROTO_8_CODES),
    (PROTO_8_END_OLD, PROTO_8_END),
    ("**TSA pin (JSON)** — MIP-OBJ-28, MIP-DEF-23", PIN_HEAD + "**TSA pin (JSON)** — MIP-OBJ-28, MIP-DEF-23"),
    (VER_31_TRACE, VER_31_TRACE + "\n" + VER_32_TRACE),
    ("| T18 | forging log completeness (checkpoint) | MIP-CONF-211, MIP-CONF-333 |",
     "| T18 | forging log completeness (checkpoint) | MIP-CONF-211, MIP-CONF-333, " + ", ".join(NEW_CONF) + " |"),
]


def _after_line(text, prefix, insert):
    """Inserts `insert` after the one line that starts with `prefix`."""
    lines = text.split("\n")
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    assert len(hits) == 1, f"changes12av: {len(hits)} lines start with {prefix[:70]!r}"
    lines[hits[0] + 1:hits[0] + 1] = insert.split("\n")
    return "\n".join(lines)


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
    lines[at:at] = ["", "### 17.6 1.2au → 1.2av", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_6)
    text = "\n".join(lines)
    text = _after_line(text, "| MIP-VER-31 | MUST | The bundle has two forms", VER_32)
    text = _after_line(text, "| MIP-CONF-898 | ", CONF_LINES)
    text = _after_line(text, "| `solo` | optional, non-verdict field", OUT_51)
    return AS.live_annex(text, codes=AQ.error_codes())


def adjust_stats(stats):
    """semakor-a-2: 1.2av adds MIP-VER-32 (MUST) and five tests (MIP-CONF-899…MIP-CONF-903); spec_version stays 1.2at."""
    kw = dict(stats["keywords"])
    kw["MUST"] = kw.get("MUST", 0) + 1
    area = dict(stats["per_area"])
    area["VER"] = area.get("VER", 0) + 1
    return dict(stats, rules=stats["rules"] + 1, keywords=kw, per_area=area, tests=stats["tests"] + len(NEW_CONF),
                must_total=stats["must_total"] + 1)
