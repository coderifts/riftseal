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
import changes12aq as AQ
import changes12as as AS
import changes12av as AV
import changes12aw as AW

VERSION = "1.2ax"
OUT_NAME = "riftseal-mip-v1.2ax.md"

HEADER_OLD = AW.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2ax — wire identifier riftseal-mip/1.0 — supersedes 1.2aw"

RELEASE = ("the items of section 17.8: the evidence sidecar of the hosted receipt (the new rules MIP-PROTO-51 and MIP-GIT-31, the new "
           "tests MIP-CONF-927…MIP-CONF-931; outside the 2.1 table)")
ITEMS_17_8 = [
    ("Issuer", "normative", "MIP-PROTO-51: the evidence sidecar of the hosted receipt, `sidecar.cose` in the receipt directory, a "
     "COSE_Sign1 of the executor key over the receipt's jti, receipt-core digest and receipt_seq and the fields of the evidence; one-way "
     "binding, outside the 2.1 table, read by no verifier before T6d"),
    ("GIT", "normative", "MIP-GIT-31: the sidecar on the receipt ref at receipts/<jti>/sidecar.cose, once per jti, after the bundle, "
     "and the reading path of a consumer from the CodeRifts-Permit trailer of the merge commit's second parent"),
    ("Tests", "normative", "MIP-CONF-927…MIP-CONF-931: the sidecar's signature and payload, its publication and reading path, once "
     "per jti, a failed publication and the takeover; 927, 930 and 931 in the trace of MIP-PROTO-51, 928 and 929 in that of MIP-GIT-31, "
     "all in T24"),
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
            "bytes with and without a sidecar. More than one sidecar can be signed for one receipt; a reader, and the verifier from T6d "
            "on, takes the one published on the receipt ref (MIP-GIT-31). A retry that takes the receipt directory over publishes its "
            "sidecar and signs no second one. The sidecar is not a 2.1 object and not a bundle element: the 2.1 table and its version "
            "are unchanged. Its content is an observation: no verifier reads it before T6d, and it never raises `proves`. `evidence.json` "
            "stays beside it as the unsigned copy until T6d. A sidecar that is not signed or not published is one `sidecar_unpublished` "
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
    return AS.live_annex(text, codes=AQ.error_codes())


def adjust_stats(stats):
    """t6b-sidecar: 1.2ax adds MIP-PROTO-51 and MIP-GIT-31 (MUST) and five tests (MIP-CONF-927…MIP-CONF-931)."""
    kw = dict(stats["keywords"])
    kw["MUST"] = kw.get("MUST", 0) + 2
    area = dict(stats["per_area"])
    area["PROTO"] = area.get("PROTO", 0) + 1
    area["GIT"] = area.get("GIT", 0) + 1
    return dict(stats, rules=stats["rules"] + 2, keywords=kw, per_area=area, tests=stats["tests"] + len(SIDECAR_CONF),
                must_total=stats["must_total"] + 2)
