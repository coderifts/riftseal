# MIP 1.2av (semakor-a-1, semakor-a-2): the sémakör A series, on top of 1.2au (changes12au.py).
#
# apply() takes the 1.2au text that gen.py composes in memory (changes12au.apply, with the frozen 1.2au annex,
# frozen/error-codes-1.2au.json), changes the version label (the header line, the release sentence and the Version item of
# section 0), applies the items of section 17.6 as exact, single-occurrence edits and regenerates annex 18 from the live grep of src/.
# semakor-a-2: MIP-PROTO-8 lists the time-error codes of MIP-PROTO-41; the optional pin element `receipt_chain_head` (2.1, beside
# `log_checkpoints[]`), the population of a pin, the new rule MIP-VER-32, the new tests MIP-CONF-899…MIP-CONF-903 and the optional
# 5.1 field `receipt_chain_head`. No U identifier is introduced.
# semakor-a-3b: the 2.1 Permit rows `decision` and `auto_pattern`, the policy `interactive_patterns` element with its idempotent,
# reversibility and translator fields, the new rule MIP-VER-33 with the proves ceiling `decision_auto`, the new tests
# MIP-CONF-904…MIP-CONF-909; the 2.1 Permit and policy tables change and spec_version steps to 1.2av.
# semakor-a-4: the new rules MIP-PROTO-49 (the signed receipt-chain checkpoint of the hosted runtime) and MIP-PROTO-50 (the RFC 3161
# token on the receipt before it is written), the new tests MIP-CONF-910…MIP-CONF-914.
# MIP_LAYER=12au keeps reproducing 1.2au byte for byte.
# semakor-b-1 (1.2aw): the published 1.2av annex now comes from a frozen snapshot of the grep (the src/ error codes as of commit
# 4b065de, release 0.2.1, frozen/error-codes-1.2av.json, 487 codes), so a new or moved code in src/ changes only the 1.2aw annex
# (changes12aw.py) and MIP_LAYER=12av keeps reproducing 1.2av byte for byte.
import os
import changes12aq as AQ
import changes12as as AS
import changes12au as AU

VERSION = "1.2av"
OUT_NAME = "riftseal-mip-v1.2av.md"

HEADER_OLD = AU.HEADER

FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2av.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2av snapshot (commit 4b065de), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)

HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2av — wire identifier riftseal-mip/1.0 — supersedes 1.2au"

NEW_CONF = [f"MIP-CONF-{n}" for n in range(899, 904)]
TIME_CODES = ["E_NTS_SOURCES", "E_NTS_INDEPENDENCE", "E_NTS_UNREACHABLE", "E_NTS_AUTH", "E_TIME_ERROR_BOUND"]

RELEASE = ("the items of section 17.6: the receipt chain head of the pin (the optional pin element `receipt_chain_head`, the new rule "
           "MIP-VER-32, the new tests MIP-CONF-899…MIP-CONF-903, the new code E_RECEIPT_CHAIN_HEAD and the optional `receipt_chain_head` "
           "field of the 5.1 output), the time-error codes of MIP-PROTO-41 in the closed list of MIP-PROTO-8, and the Permit `decision` "
           "(the new rule MIP-VER-33, the new tests MIP-CONF-904…MIP-CONF-909, the new codes E_PERMIT_DECISION and E_PERMIT_AUTO, the "
           "proves ceiling `decision_auto`), and the hosted runtime's signed receipt-chain checkpoint and RFC 3161 anchoring before the "
           "receipt is written (the new rules MIP-PROTO-49 and MIP-PROTO-50, the new tests MIP-CONF-910…MIP-CONF-914); the 2.1 Permit and "
           "policy tables change and spec_version steps to 1.2av")

ITEMS_17_6 = [
    ("Pin", "normative", "receipt_chain_head element of the pin material; the population of a pin"),
    ("Verifier", "normative", "the receipt is placed against the pinned head; E_RECEIPT_CHAIN_HEAD on a contradiction"),
    ("Output", "normative", "the conditional receipt_chain_head object of the 5.1 output"),
    ("Issuer", "normative", "MIP-PROTO-8 lists the time-error codes of MIP-PROTO-41"),
    ("Permit", "normative", "decision and auto_pattern in the 2.1 Permit table; the interactive pattern's idempotent, reversibility and "
     "translator fields; table version 1.2av"),
    ("Verifier", "normative", "MIP-VER-33: the automatic decision is checked against the mandate and the policy; its proves ceiling is "
     "decision; E_PERMIT_DECISION and E_PERMIT_AUTO"),
    ("Issuer", "normative", "a signed receipt-chain checkpoint after every receipt; the source of the pin's receipt_chain_head"),
    ("Issuer", "normative", "RFC 3161 anchoring of the receipt before it is written, when the policy names a tsa source"),
    # release-020-prep: the identifiers and names of the items above, in one row (the rows above stay as their rounds wrote them)
    ("Identifiers", "wording", "the rules and names of the items above: MIP-VER-32 (the receipt against the pin's receipt_chain_head element; "
     "at_head, below_head, beyond_head), MIP-VER-33 (the Permit decision; the proves ceiling decision_auto), MIP-PROTO-8 (E_NTS_SOURCES, "
     "E_NTS_INDEPENDENCE, E_NTS_UNREACHABLE, E_NTS_AUTH, E_TIME_ERROR_BOUND), MIP-PROTO-49 (the signed receipt-chain checkpoint), "
     "MIP-PROTO-50 (the RFC 3161 token on the receipt); the Permit fields decision and auto_pattern; the policy element "
     "interactive_patterns[] (2.1)"),
]

# semakor-a-4 (T4a, T4b): the hosted runtime's receipt-chain checkpoint and its RFC 3161 anchoring before the receipt is written
T4_CONF = [f"MIP-CONF-{n}" for n in range(910, 915)]
PROTO_49 = ("| MIP-PROTO-49 | MUST | After every receipt the hosted runtime appends a signed checkpoint of the receipt chain to an append-only "
            "record next to the store: receipt_count, chain_head (the receipt-core digest of the last receipt), prev_checkpoint (the digest of "
            "the previous checkpoint's message, zero for the first) and issued_at (a reading of the trusted clock), signed by the issuer key. "
            "The runtime refuses to start when the record does not verify or does not match the chain. The last checkpoint is the source of "
            "the pin's receipt_chain_head element (MIP-VER-32). | 1.2av; MIP-VER-32; MIP-OBJ-23 |")
PROTO_50 = ("| MIP-PROTO-50 | MUST | When the policy names an anchor source of kind tsa, the hosted runtime requests an RFC 3161 token over the "
            "receipt's signature before the receipt is written, carries it in the receipt's 270 header (MIP-OBJ-28) and countersigns in "
            "anchored mode; when the token cannot be obtained or does not verify against the pinned source, the receipt is written without "
            "it, the countersignature is self_asserted, one alert names the cause, and consumption is not affected (MIP-PROTO-27). | 1.2av; "
            "MIP-OBJ-28; MIP-OBJ-21; MIP-DEF-23 |")
T4_ROWS = [
    ("910", "positive", "T18", "After every receipt of the hosted runtime one line of the checkpoint record: `receipt_count`, `chain_head` "
     "(the receipt-core digest of the last receipt), `prev_checkpoint` (the SHA-256 of the previous line's message, 64 zeros for the "
     "first) and `issued_at` (the receipt's trusted reading), signed by the issuer key over the domain-separated message; the last line "
     "equals the receipt chain record (MIP-PROTO-49)."),
    ("911", "negative", "T18", "A checkpoint record with a changed field, a broken `prev_checkpoint` chain, a signature that is not the "
     "issuer's, or a last line that does not match the receipt chain: the runtime does not start (E_RECEIPT_CHECKPOINT); a record one "
     "checkpoint behind the chain (a stop between the two writes) is continued from the last receipt's `iat` (MIP-PROTO-49)."),
    ("912", "positive", "T18", "The pin's `receipt_chain_head` taken from the last checkpoint (`receipt_seq` = `receipt_count` − 1, "
     "`receipt_digest` = `chain_head`, `as_of` = `issued_at`): the deployment's last receipt is `at_head` and `proven` under that pin, an "
     "earlier one `below_head` (MIP-PROTO-49, MIP-VER-32)."),
    ("913", "positive", "T19", "With a policy tsa source the hosted receipt carries the RFC 3161 token over its signature field in header "
     "270 before it is written (the TimeStampReq with a nonce, the token's nonce the request's, the token verified against the pinned "
     "key), the countersignature is `anchored` with the same token, and the bundle of the receipt directory verifies with exit 0 "
     "(MIP-PROTO-50, MIP-OBJ-28)."),
    ("914", "negative", "T19", "An unreachable TSA, a token of another key and a token with another nonce: the receipt is written without "
     "a token, the countersignature is `self_asserted`, one `anchor_unavailable` alert per cause, and the consumption is COMMITTED "
     "(MIP-PROTO-50)."),
]
T4_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2av |" for n, kind, t, text in T4_ROWS)
PROTO_48_TRACE = "| MIP-PROTO-48 | MUST | MIP-CONF-890 | — | — | T1 | issuer |"
PROTO_49_TRACE = "| MIP-PROTO-49 | MUST | MIP-CONF-910, MIP-CONF-911, MIP-CONF-912 | — | — | T18 | issuer |"
PROTO_50_TRACE = "| MIP-PROTO-50 | MUST | MIP-CONF-913, MIP-CONF-914 | — | — | T19 | issuer |"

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

OUT_51 = ("| `receipt_chain_head` | optional; present only when the pin carries the element and the receipt is placed against it; an "
          "object with relation (at_head, below_head, beyond_head) and membership (proven, unproven). | MIP-VER-32 |")

# semakor-a-3b (MIP-VER-33): the Permit decision, the interactive pattern's three fields, the auto proves ceiling
DEC_CONF = [f"MIP-CONF-{n}" for n in range(904, 910)]
PERMIT_ROWS = ("| `decision` | `decision` (tstr) | tstr ∈ {`human`, `auto`}, optional | required (1.2av); human or auto: how the Permit "
               "was decided. MIP-UI-1, MIP-VER-33 |\n"
               "| `auto_pattern` | `auto_pattern` (tstr) | tstr, optional | present if and only if decision is auto (1.2av); the name of "
               "the auto_permit_allowlist entry of the mandate under which the Permit was issued. MIP-UI-1, MIP-VER-33 |")
PATTERN_OLD = ("the classification by the broker and the disjunction of MIP-SEAL-18 are based on the `host` / `route_template` pair "
               "(1.2aq U-142) |")
PATTERN_NEW = ("the classification by the broker and the disjunction of MIP-SEAL-18 are based on the `host` / `route_template` pair "
               "(1.2aq U-142); idempotent (bool), reversibility (tstr, exact or other), translator (tstr, the translator type the "
               "pattern is bound to); normative since 1.2av; read by MIP-UI-1 and MIP-VER-33 |")
PATTERN_ROWS = "\n".join([
    "| `interactive_patterns[].name` | `name` (tstr) | tstr | the name of the pattern, the name the mandate's `auto_permit_allowlist` and a request's `interactive.pattern` use (MIP-UI-1) |",
    "| `interactive_patterns[].count_limit` | `count_limit` (tstr) | uint, optional | the Permits per pattern and task (MIP-UI-2) |",
    "| `interactive_patterns[].task_seconds` | `task_seconds` (tstr) | uint, optional | the time budget of the task from its first interactive Permit, integer seconds (MIP-UI-2) |",
    "| `interactive_patterns[].host` | `host` (tstr) | tstr, optional | the host of the pattern (1.2aq U-142) |",
    "| `interactive_patterns[].method` | `method` (tstr) | tstr, optional | the method of the pattern (1.2aq U-142) |",
    "| `interactive_patterns[].route_template` | `route_template` (tstr) | tstr, optional | the route template of the pattern (1.2aq U-142) |",
    "| `interactive_patterns[].idempotent` | `idempotent` (tstr) | bool, optional | whether the operation is idempotent; normative since 1.2av; an automatic Permit requires true (MIP-UI-1, MIP-VER-33) |",
    "| `interactive_patterns[].reversibility` | `reversibility` (tstr) | tstr, optional | `exact` or other; normative since 1.2av; an automatic Permit requires `exact` (MIP-UI-1, MIP-VER-33) |",
    "| `interactive_patterns[].translator` | `translator` (tstr) | tstr, optional | the translator type the pattern is bound to; normative since 1.2av; an automatic Permit requires `F2` (MIP-UI-1, MIP-VER-33) |",
])
VER_33 = ("| MIP-VER-33 | MUST | For a Permit of table version 1.2av or later the verifier reads decision. A Permit without decision, a "
          "human Permit with auto_pattern, or a receipt whose decision differs from the Permit's is E_PERMIT_DECISION and the bundle is "
          "invalid. For decision auto the verifier requires no approval assertions, auto_pattern named in the mandate's "
          "auto_permit_allowlist, and the named pattern present in the policy's interactive_patterns with idempotent true, "
          "reversibility exact and translator F2; any of these failing is E_PERMIT_AUTO and the bundle is invalid. The bundle does not "
          "carry the request and the issuer does not match the request's content to the pattern (MIP-UI-1 reads the name the request "
          "itself names), so for decision auto the proves ceiling is decision, not request, until a later profile carries the request "
          "and its classification in the bundle (the broker, the broker round). For decision human the approval checks of MIP-VER-20 "
          "apply unchanged. Permits of earlier table versions are checked as before. | 1.2av; MIP-UI-1; MIP-VER-28; MIP-OBJ-38 |")
CEILING_OLD = "`decision_observe` → `decision` (MIP-VER-16 (1), MIP-VER-18); "
CEILING_NEW = ("`decision_observe` → `decision` (MIP-VER-16 (1), MIP-VER-18); `decision_auto` → `decision` (a Permit of table version "
               "1.2av or later with `decision` `auto`, MIP-VER-33); ")
DEC_ROWS = [
    ("904", "positive", "T26", "A Permit of table version 1.2av with `decision` `auto` and `auto_pattern` a name of the mandate's "
     "`auto_permit_allowlist`, the policy's pattern of that name with `idempotent` true, `reversibility` `exact` and `translator` `F2`, "
     "no approval assertion and a receipt with `decision` `auto`: valid, `proves` at most `decision` with `proves_ceiling` "
     "`decision_auto` (MIP-VER-33)."),
    ("905", "negative", "T26", "A Permit of table version 1.2av with `decision` `auto` whose `auto_pattern` is not in the mandate's "
     "`auto_permit_allowlist` (the hotfix-011 bundle whose allowlist names another pattern): E_PERMIT_AUTO, invalid (exit 1) "
     "(MIP-VER-33)."),
    ("906", "negative", "T37", "A Permit of table version 1.2av with `decision` `auto` whose `auto_pattern` is listed, but the policy's "
     "pattern of that name is not `idempotent` true, `reversibility` `exact` and `translator` `F2`: E_PERMIT_AUTO, invalid (exit 1) "
     "(MIP-VER-33)."),
    ("907", "negative", "T26", "A Permit of table version 1.2av without `decision`: E_PERMIT_DECISION, invalid (exit 1) (MIP-VER-33)."),
    ("908", "negative", "T26", "A Permit of table version 1.2av with `decision` `human` and an `auto_pattern`: E_PERMIT_DECISION, invalid "
     "(exit 1) (MIP-VER-33)."),
    ("909", "negative", "T26", "A Permit of table version 1.2av with `decision` `human` and a receipt with `decision` `auto`: "
     "E_PERMIT_DECISION, invalid (exit 1) (MIP-VER-33)."),
]
DEC_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2av |" for n, kind, t, text in DEC_ROWS)
VER_33_TRACE = "| MIP-VER-33 | MUST | " + ", ".join(DEC_CONF) + " | — | — | T26, T37 | verifier |"
T26_OLD = "| T26 | interactive mode, request outside the pattern | MIP-CONF-251, MIP-CONF-261, MIP-CONF-262, MIP-CONF-424, MIP-CONF-425 |"
T37_OLD = ("| T37 | interactive mode for a non-idempotent or non-`exact` operation | MIP-CONF-129, MIP-CONF-261, MIP-CONF-380, "
           "MIP-CONF-403, MIP-CONF-404 |")
VERSION_OLD = "1.2as supersedes 1.2ar, the English edition of 1.2aq); the document revision is not the wire version"
VERSION_NEW = ("1.2as supersedes 1.2ar, the English edition of 1.2aq); the 2.1 Permit and policy tables change and spec_version steps "
               "to 1.2av; the document revision is not the wire version")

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
    (VERSION_OLD, VERSION_NEW),
    (PATTERN_OLD, PATTERN_NEW),
    ("| `interactive_patterns` | `interactive_patterns` (tstr) | array | the table of interactive patterns",
     "| `interactive_patterns` | `interactive_patterns` (tstr) | array (map) | the table of interactive patterns"),
    (CEILING_OLD, CEILING_NEW),
    (VER_32_TRACE, VER_32_TRACE + "\n" + VER_33_TRACE),
    (T26_OLD, T26_OLD[:-2] + ", " + ", ".join(d for d in DEC_CONF if d != "MIP-CONF-906") + " |"),
    (T37_OLD, T37_OLD[:-2] + ", MIP-CONF-906 |"),
    (PROTO_48_TRACE, PROTO_48_TRACE + "\n" + PROTO_49_TRACE + "\n" + PROTO_50_TRACE),
]


def _after_line(text, prefix, insert):
    """Inserts `insert` after the one line that starts with `prefix`."""
    lines = text.split("\n")
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    assert len(hits) == 1, f"changes12av: {len(hits)} lines start with {prefix[:70]!r}"
    lines[hits[0] + 1:hits[0] + 1] = insert.split("\n")
    return "\n".join(lines)


def _append_to_line(text, prefix, ids):
    """Appends `ids` to the list cell of the one line that starts with `prefix` (a T row)."""
    lines = text.split("\n")
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    assert len(hits) == 1 and lines[hits[0]].endswith(" |"), f"changes12av: {len(hits)} lines start with {prefix[:70]!r}"
    lines[hits[0]] = lines[hits[0]][:-2] + ", " + ", ".join(ids) + " |"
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
    text = _after_line(text, "| `approvals_satisfied` | `approvals_satisfied` (tstr) | bool |", PERMIT_ROWS)
    text = _after_line(text, "| `interactive_patterns` | `interactive_patterns` (tstr) | array (map) |", PATTERN_ROWS)
    text = _after_line(text, VER_32[:60], VER_33)
    text = _after_line(text, "| MIP-CONF-903 | ", DEC_LINES)
    # semakor-a-4: MIP-PROTO-49, MIP-PROTO-50 after MIP-PROTO-48, their tests after MIP-CONF-909, the T rows
    text = _after_line(text, "| MIP-PROTO-48 | MUST | The path scope", PROTO_49 + "\n" + PROTO_50)
    text = _after_line(text, "| MIP-CONF-909 | ", T4_LINES)
    text = _append_to_line(text, "| T18 | forging log completeness (checkpoint) |", T4_CONF[:3])
    text = _append_to_line(text, "| T19 | time manipulation (anchor) |", T4_CONF[3:])
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """semakor-a-2: 1.2av adds MIP-VER-32 (MUST) and five tests (MIP-CONF-899…MIP-CONF-903); semakor-a-3b: MIP-VER-33 (MUST) and six
    tests (MIP-CONF-904…MIP-CONF-909). The stats' version stays the label of the rule data (1.2at)."""
    kw = dict(stats["keywords"])
    kw["MUST"] = kw.get("MUST", 0) + 4
    area = dict(stats["per_area"])
    area["VER"] = area.get("VER", 0) + 2
    area["PROTO"] = area.get("PROTO", 0) + 2  # semakor-a-4: MIP-PROTO-49, MIP-PROTO-50
    return dict(stats, rules=stats["rules"] + 4, keywords=kw, per_area=area, tests=stats["tests"] + len(NEW_CONF) + len(DEC_CONF) + len(T4_CONF),
                must_total=stats["must_total"] + 4)
