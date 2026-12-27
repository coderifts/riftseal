# MIP 1.2ax (t6b-sidecar, t6b-sidecar-f1): the evidence sidecar of the hosted receipt, on top of 1.2aw (changes12aw.py).
#
# apply() takes the 1.2aw text that gen.py composes in memory (changes12aw.apply, with the frozen 1.2aw annex,
# frozen/error-codes-1.2aw.json) and changes the version label (the header line, the release sentence and the Version item of
# section 0), adds section 17.8, and regenerates annex 18 from the live grep of src/. MIP_LAYER=12aw keeps reproducing 1.2aw byte for
# byte.
# t6b-sidecar: the new rules MIP-PROTO-51 (MUST, after MIP-PROTO-50) and MIP-GIT-31 (MUST, after MIP-GIT-30), the new tests
# MIP-CONF-927…MIP-CONF-931 (12.1 after MIP-CONF-926, in the trace of the two rules and in the T24 row). The sidecar is outside the
# 2.1 table, no 2.1 field row changes: spec_version stays 1.2av. No U identifier is introduced. t6b-sidecar-f1 moved these items here
# from the 1.2aw layer, word for word except the release label (1.2aw → 1.2ax) and the section number (17.7 → 17.8).
# t6d-sidecar-verify: the verifier's optional reading of the sidecar beside the bundle, the new rule MIP-VER-34 (MUST, after
# MIP-VER-33), the optional `sidecar` row of the 5.1 output, the new code E_SIDECAR (annex 18 from src/), the new tests
# MIP-CONF-932…MIP-CONF-941 (12.1 after MIP-CONF-931, in the trace of MIP-VER-34 and in the T24 row); the two "before T6d" sentences of
# MIP-PROTO-51 and the Issuer item of 17.8 now say what the verifier reads.
# fix-041 (1.2ay): the published 1.2ax annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.4.0 tag,
# frozen/error-codes-1.2ax.json, 488 codes), so a new or moved code in src/ changes only the 1.2ay annex (changes12ay.py) and
# MIP_LAYER=12ax keeps reproducing 1.2ax byte for byte.
import os
import changes12aq as AQ
import changes12as as AS
import changes12av as AV
import changes12aw as AW

VERSION = "1.2ax"
OUT_NAME = "riftseal-mip-v1.2ax.md"

HEADER_OLD = AW.HEADER

FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2ax.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2ax snapshot (the v0.4.0 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)

HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2ax — wire identifier riftseal-mip/1.0 — supersedes 1.2aw"

RELEASE = ("the items of section 17.8: the evidence sidecar of the hosted receipt and its reading by the verifier (the new rules "
           "MIP-PROTO-51, MIP-GIT-31 and MIP-VER-34, the new tests MIP-CONF-927…MIP-CONF-941, the new code E_SIDECAR and the optional "
           "`sidecar` field of the 5.1 output; outside the 2.1 table)")
ITEMS_17_8 = [
    ("Issuer", "normative", "MIP-PROTO-51: the evidence sidecar of the hosted receipt, `sidecar.cose` in the receipt directory, a "
     "COSE_Sign1 of the executor key over the receipt's jti, receipt-core digest and receipt_seq and the fields of the evidence; one-way "
     "binding, outside the 2.1 table, read by the verifier only as a non-verdict field (MIP-VER-34)"),
    ("GIT", "normative", "MIP-GIT-31: the sidecar on the receipt ref at receipts/<jti>/sidecar.cose, once per jti, after the bundle, "
     "and the reading path of a consumer from the CodeRifts-Permit trailer of the merge commit's second parent"),
    ("Tests", "normative", "MIP-CONF-927…MIP-CONF-931: the sidecar's signature and payload, its publication and reading path, once "
     "per jti, a failed publication and the takeover; 927, 930 and 931 in the trace of MIP-PROTO-51, 928 and 929 in that of MIP-GIT-31, "
     "all in T24"),
    ("Verifier", "normative", "MIP-VER-34: the optional sidecar beside the bundle (`riftseal-verify --sidecar`), checked against the "
     "receipt's signer key, jti, receipt-core digest and receipt_seq; the non-verdict `sidecar` field of the 5.1 output with the 13 "
     "evidence fields; E_SIDECAR for a failed content check; the verdict, `proves` and the exit code unchanged"),
    ("Tests", "normative", "MIP-CONF-932…MIP-CONF-941: the valid sidecar, the output without one, another key, another receipt, "
     "another typ, format and jti, a missing evidence field, a sidecar file inside the bundle directory, and the hosted runtime's "
     "published sidecar; all in the trace of MIP-VER-34 and in T24"),
]

# t6b-sidecar: the evidence sidecar of the hosted receipt (MIP-PROTO-51, MIP-GIT-31)
SIDECAR_CONF = [f"MIP-CONF-{n}" for n in range(927, 932)]
EVIDENCE_FIELDS = ("`pr_number`, `pr_url`, `pr_source`, `pr_reason`, `check_run_id`, `head_oid`, `pr_head_oid`, `parent_oid`, `tree_oid`, "
                   "`other_checks`, `writer_keys`, `observed_at_ms` and `time_error_bound`")
PROTO_51 = ("| MIP-PROTO-51 | MUST | The evidence sidecar of the hosted receipt (1.2ax): after every receipt written with its evidence, the "
            "hosted runtime writes `sidecar.cose` into the receipt directory, in the same temporary directory and rename as the receipt. "
            "It is an untagged COSE_Sign1 signed by the executor key with the receipt's alg, protected header {1: alg, 4: kid, 16: typ} "
            "with the typ `application/vnd.riftseal.sidecar.v1+cbor` and no spec version. Its payload is the deterministic CBOR map of "
            "`format` (`riftseal-sidecar/1`), `jti` (the receipt's jti), `receipt_core_digest` (the 2.2 `receipt-core` digest of the "
            "receipt's payload bytes, as the verifier computes it for the countersignature, MIP-OBJ-21), `receipt_seq` (the receipt's) "
            "and every field of the evidence under its own name and with its value: " + EVIDENCE_FIELDS + ". The binding is one way: "
            "the sidecar names the receipt, and the receipt does not change; the receipt, its bundle and `bundle.cbor` carry the same "
            "bytes with and without a sidecar. More than one sidecar can be signed for one receipt; a reader, and the verifier when it is "
            "given one (MIP-VER-34), takes the one published on the receipt ref (MIP-GIT-31). A retry that takes the receipt directory over publishes its "
            "sidecar and signs no second one. The sidecar is not a 2.1 object and not a bundle element: the 2.1 table and its version "
            "are unchanged. Its content is an observation: the verifier reads it only beside a bundle and only as the non-verdict "
            "`sidecar` field (MIP-VER-34), and it never raises `proves`. `evidence.json` stays beside it in the receipt directory as the "
            "unsigned copy. A sidecar that is not signed or not published is one `sidecar_unpublished` "
            "alert for its jti; the receipt and the publication of its bundle do not stop. | 1.2ax; MIP-GIT-30; MIP-PROTO-49; MIP-VER-31 |")
GIT_31 = ("| MIP-GIT-31 | MUST | The evidence sidecar on the receipt ref (1.2ax): after the receipt's bundle is published (MIP-GIT-30), the "
          "hosted runtime publishes the receipt's `sidecar.cose` (MIP-PROTO-51) on the same branch `refs/heads/coderifts/receipts` of the "
          "Permit repository, at `receipts/<jti, 32 lowercase hex>/sidecar.cose`, with the pattern and the writer of MIP-GIT-30 (the "
          "tree is the previous one with this entry added, a single parent, `force: false`, rebuilt after HTTP 422 at most 5 times). "
          "A jti has one published sidecar: the same bytes again add no commit, and other bytes for a jti whose sidecar is published add "
          "no commit either, the published one stands. A failed publication is retried with the same bytes, with its own bounded "
          "attempts, while the bundle stays published. The merge group check run summary names the sidecar's URL after the bundle's, "
          "or a fixed sentence while it is not published. The reading path of a consumer: the second parent of the merge commit (the PR "
          "head) carries the `CodeRifts-Permit` trailer (MIP-GIT-12); its jti names `receipts/<jti>/bundle.cbor` and "
          "`receipts/<jti>/sidecar.cose` on the receipt ref, and the sidecar is read as the bundle is. | 1.2ax; MIP-GIT-30; MIP-GIT-12 |")
SIDECAR_ROWS = [
    (927, "positive", "After a hosted receipt written with its evidence, `sidecar.cose` in the receipt directory verifies under the executor key with the verifier's COSE reader (typ `application/vnd.riftseal.sidecar.v1+cbor`, protected header {1, 4, 16}, no spec version); its payload carries the receipt's jti, receipt-core digest and receipt_seq and the fields of `evidence.json` with their values; the receipt and `bundle.cbor` do not name it (MIP-PROTO-51)."),
    (928, "positive", "The sidecar on the receipt ref at `receipts/<jti>/sidecar.cose`, byte for byte the receipt directory's, in a commit after the bundle's (single parent); the summary names its URL after the bundle's; from the merge commit's second parent the `CodeRifts-Permit` trailer leads to it (MIP-GIT-31)."),
    (929, "negative", "Once per jti: the same sidecar bytes again add no commit and name the commit that carries them; other sidecar bytes for that jti add no commit, the published sidecar stands (MIP-GIT-31)."),
    (930, "fault injection", "A failed publication of the sidecar: one `sidecar_unpublished` alert for the jti, the bundle published and the summary with the fixed sentence; the next poll publishes the same bytes without a second receipt, a second bundle commit or a second alert (MIP-PROTO-51)."),
    (931, "fault injection", "A failure after the receipt directory is written: the retry takes the directory over and publishes the sidecar written with it; no second sidecar is signed (MIP-PROTO-51)."),
]
SIDECAR_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | T24 | 1.2ax |" for n, kind, text in SIDECAR_ROWS)
PROTO_51_TRACE = "| MIP-PROTO-51 | MUST | MIP-CONF-927, MIP-CONF-930, MIP-CONF-931 | — | — | T24 | issuer |"
GIT_31_TRACE = "| MIP-GIT-31 | MUST | MIP-CONF-928, MIP-CONF-929 | app | — | T24 | integration |"

# t6d-sidecar-verify: the verifier's optional reading of the sidecar (MIP-VER-34)
VERIFY_CONF = [f"MIP-CONF-{n}" for n in range(932, 942)]
VER_34 = ("| MIP-VER-34 | MUST | The evidence sidecar beside the bundle (1.2ax): the verifier accepts, optionally, the receipt's "
          "`sidecar.cose` (MIP-PROTO-51) beside the bundle (`riftseal-verify --sidecar`); it is not a bundle element, and without it the "
          "output is byte for byte the output without this rule. Given one, the verifier lists it in `inputs` (typ "
          "`application/vnd.riftseal.sidecar.v1+cbor`) and checks it: a COSE_Sign1 with that typ under the key that signed the receipt "
          "(the receipt's kid among the registered keys of the key register, not any registered key), whose payload has exactly the "
          "keys `format`, `jti`, `receipt_core_digest`, `receipt_seq` and the 13 evidence fields of MIP-PROTO-51; `format` is "
          "`riftseal-sidecar/1`, `jti` the receipt's jti, `receipt_core_digest` the 2.2 `receipt-core` digest of the receipt's payload "
          "bytes, `receipt_seq` the receipt's, and every evidence value has the JSON projection (null, bool, an integer of magnitude at "
          "most 2^53 - 1, tstr, array, map with tstr keys). The result is the non-verdict `sidecar` field of the 5.1 output: `status` "
          "`valid` with `code` null and `evidence` the 13 fields, or `status` `invalid` with its `code` and `evidence` null. A failed COSE "
          "check gives its code (E_CBOR, E_STRUCTURE, E_TYP, E_KID, E_SIGNATURE, …), a receipt whose signer is not registered "
          "E_EXECUTOR_UNKNOWN, and a failed content check E_SIDECAR. As with the failure report (MIP-VER-29), an invalid sidecar is a "
          "value of that field, not a reason and not an exit code: the sidecar changes neither the verdict, `proves`, the other 5.1 "
          "fields nor the exit code. Both verifiers give the same bytes. | 1.2ax; MIP-PROTO-51; MIP-VER-29; MIP-OBJ-21 |")
OUT_51 = ("| `sidecar` | optional, non-verdict field, only when a sidecar is given beside the bundle (MIP-VER-34): {`digest` (the 2.2 "
          "`input` digest of the sidecar), `status` ∈ {`valid`, `invalid`}, `code` tstr / null, `evidence` (the 13 evidence fields of a "
          "valid sidecar) / null}; it does not affect the verdict, the `proves` and the exit code | MIP-VER-34, MIP-PROTO-51 |")
VERIFY_ROWS = [
    (932, "positive", "A valid sidecar beside the bundle: the `sidecar` field has `status` `valid`, `code` null and the 13 evidence fields with their values; the verdict, `proves`, the reasons and the exit code are the bundle's (MIP-VER-34)."),
    (933, "positive", "Without a sidecar the output is byte for byte the bundle's expected output: no `sidecar` field, the `inputs` unchanged (MIP-VER-34)."),
    (934, "negative", "A sidecar signed by another registered key than the receipt's signer: `status` `invalid`, E_KID; the bundle's verdict unchanged (MIP-VER-34)."),
    (935, "negative", "A sidecar bound to another receipt's receipt-core digest: `status` `invalid`, E_SIDECAR; the bundle's verdict unchanged (MIP-VER-34)."),
    (936, "negative", "A sidecar with another typ: `status` `invalid`, E_TYP; the bundle's verdict unchanged (MIP-VER-34)."),
    (937, "negative", "A sidecar with another `format`: `status` `invalid`, E_SIDECAR; the bundle's verdict unchanged (MIP-VER-34)."),
    (938, "negative", "A sidecar with another `jti`: `status` `invalid`, E_SIDECAR; the bundle's verdict unchanged (MIP-VER-34)."),
    (939, "negative", "A sidecar without one of the 13 evidence fields: `status` `invalid`, E_SIDECAR; the bundle's verdict unchanged (MIP-VER-34)."),
    (940, "positive", "A sidecar file inside the bundle directory, verified without the sidecar option: it is not read, and the output is the bundle's expected output (MIP-VER-34)."),
    (941, "positive", "The sidecar the hosted runtime wrote and published, beside the published bundle: `status` `valid`, its evidence that of `evidence.json`; the exit code, the verdict and `proves` are the bundle's (MIP-VER-34, MIP-PROTO-51)."),
]
VERIFY_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | T24 | 1.2ax |" for n, kind, text in VERIFY_ROWS)
VER_34_TRACE = "| MIP-VER-34 | MUST | " + ", ".join(VERIFY_CONF) + " | — | — | T24 | verifier |"

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2aw supersedes 1.2av: the items of section 17.7:",
     "MIP 1.2ax supersedes 1.2aw: " + RELEASE + ". MIP 1.2aw supersedes 1.2av: the items of section 17.7:"),
    ("- **Version.** This file is MIP 1.2aw, which supersedes 1.2av (1.2av supersedes 1.2au, ",
     "- **Version.** This file is MIP 1.2ax, which supersedes 1.2aw (1.2aw supersedes 1.2av, 1.2av supersedes 1.2au, "),
]


def apply(aw_text):
    """The 1.2ax text from the 1.2aw text."""
    text = aw_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12ax: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.8 1.2aw → 1.2ax", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_8)
    text = "\n".join(lines)
    # t6b-sidecar: the two rules after their predecessors, their tests after MIP-CONF-926, the trace rows, the T24 row
    text = AV._after_line(text, "| MIP-PROTO-50 | MUST | When the policy names", PROTO_51)
    text = AV._after_line(text, "| MIP-GIT-30 | MUST | The receipt bundle on the Permit repository", GIT_31)
    text = AV._after_line(text, "| MIP-CONF-926 | ", SIDECAR_LINES)
    text = AV._after_line(text, "| MIP-PROTO-50 | MUST | MIP-CONF-913", PROTO_51_TRACE)
    text = AV._after_line(text, "| MIP-GIT-30 | MUST | MIP-CONF-882", GIT_31_TRACE)
    text = AV._append_to_line(text, "| T24 | lying projection of a hosted issuer |", SIDECAR_CONF)
    # t6d-sidecar-verify: MIP-VER-34 after MIP-VER-33, the 5.1 row after receipt_chain_head, the tests after MIP-CONF-931, the trace, T24
    text = AV._after_line(text, "| MIP-VER-33 | MUST | For a Permit of table version", VER_34)
    text = AV._after_line(text, "| `receipt_chain_head` | optional;", OUT_51)
    text = AV._after_line(text, "| MIP-CONF-931 | ", VERIFY_LINES)
    text = AV._after_line(text, "| MIP-VER-33 | MUST | MIP-CONF-904", VER_34_TRACE)
    text = AV._append_to_line(text, "| T24 | lying projection of a hosted issuer |", VERIFY_CONF)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """t6b-sidecar: 1.2ax adds MIP-PROTO-51 and MIP-GIT-31 (MUST) and five tests (MIP-CONF-927…MIP-CONF-931); t6d-sidecar-verify:
    MIP-VER-34 (MUST) and ten tests (MIP-CONF-932…MIP-CONF-941)."""
    kw = dict(stats["keywords"])
    kw["MUST"] = kw.get("MUST", 0) + 3
    area = dict(stats["per_area"])
    area["PROTO"] = area.get("PROTO", 0) + 1
    area["GIT"] = area.get("GIT", 0) + 1
    area["VER"] = area.get("VER", 0) + 1
    return dict(stats, rules=stats["rules"] + 3, keywords=kw, per_area=area, tests=stats["tests"] + len(SIDECAR_CONF) + len(VERIFY_CONF),
                must_total=stats["must_total"] + 3)
