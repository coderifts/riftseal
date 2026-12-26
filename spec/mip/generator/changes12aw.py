# MIP 1.2aw (semakor-b-1, semakor-b-2, semakor-b-3b, release-030-prep): the sémakör B series, on top of 1.2av (changes12av.py).
#
# apply() takes the 1.2av text that gen.py composes in memory (changes12av.apply, with the frozen 1.2av annex,
# frozen/error-codes-1.2av.json) and changes only the version label (the header line, the release sentence and the Version item of
# section 0), adds section 17.7, and regenerates annex 18 from the live grep of src/. semakor-b-1 opened it empty (one "in progress"
# item, no rule, test or field change); release-030-prep replaced that item by the named items of the layer. MIP_LAYER=12av keeps
# reproducing 1.2av byte for byte.
# semakor-b-2: MIP-DEF-23 reads the issuerAndSerialNumber sid of an RFC 3161 token, matched to exactly one certificate of the token,
# under the pinned key (the certificate itself is not checked); the note after the anchor tests names the three signer profiles
# (ESP256, Ed25519, ES512 P-384); the new tests MIP-CONF-915…MIP-CONF-923 in 12.x, in the trace of MIP-OBJ-28 and MIP-PROTO-50 and in
# the T19 row. No rule row, 2.1 field row or keyword changes: spec_version stays 1.2av. No U identifier is introduced.
# semakor-b-3b: a fourth signer profile, ecdsa-with-SHA384 with a P-384 key and SHA-384 (the note names four profiles, "RSA is not
# read"), the new tests MIP-CONF-924…MIP-CONF-926 (924, 925 in the trace of MIP-OBJ-28, 926 in that of MIP-PROTO-50, all in T19).
# t6b-sidecar-f1 (1.2ax): the published 1.2aw annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.3.1
# tag, frozen/error-codes-1.2aw.json, 487 codes), so a new or moved code in src/ changes only the 1.2ax annex (changes12ax.py) and
# MIP_LAYER=12aw keeps reproducing 1.2aw byte for byte.
import os
import changes12aq as AQ
import changes12as as AS
import changes12av as AV

VERSION = "1.2aw"
OUT_NAME = "riftseal-mip-v1.2aw.md"

HEADER_OLD = AV.HEADER

FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2aw.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2aw snapshot (the v0.3.1 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)

HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2aw — wire identifier riftseal-mip/1.0 — supersedes 1.2av"

# semakor-b-2: the RFC 3161 token of a TSA that names its signer by issuerAndSerialNumber, and the ES512 P-384 signer profile
NEW_CONF = [f"MIP-CONF-{n}" for n in range(915, 927)]
OBJ_28_CONF = [f"MIP-CONF-{n}" for n in (*range(915, 923), 924, 925)]
PROTO_50_CONF = ["MIP-CONF-923", "MIP-CONF-926"]
RELEASE = ("the items of section 17.7: the two sid forms of the RFC 3161 token under the pinned TSA key (MIP-DEF-23: the "
           "subjectKeyIdentifier, and the issuerAndSerialNumber matched to exactly one certificate of the token, whose signature, "
           "validity, extended key usage and chain are not checked), the ES512 P-384 and ES384 P-384 signer profiles in the TSA key role "
           "only, the note on the four signer profiles, and the new tests MIP-CONF-915…MIP-CONF-926")
# release-030-prep: the "in progress" item of semakor-b-1 is replaced by the named items of the layer
ITEMS_17_7 = [
    ("Verifier", "normative", "MIP-DEF-23: the two sid forms of the RFC 3161 token, the subjectKeyIdentifier and the issuerAndSerialNumber; "
     "an issuerAndSerialNumber is matched to exactly one certificate of the token's certificates set (issuer Name byte-equal, "
     "serialNumber equal), the RFC 9679 thumbprint of its key is compared with the pinned key, none or more than one is "
     "E_ANCHOR_FORMAT; the certificate's signature, validity, extended key usage and chain are not checked"),
    ("Verifier", "normative", "the ES512 P-384 signer profile of the RFC 3161 token (ecdsa-with-SHA512, a P-384 key, SHA-512), in the "
     "TSA key role only; the hashes follow the signer's OID"),
    ("Verifier", "normative", "the ES384 P-384 signer profile of the RFC 3161 token (ecdsa-with-SHA384, a P-384 key, SHA-384), in the "
     "TSA key role only"),
    ("Note", "wording", "the note after the anchor tests names the four signer profiles (ESP256, Ed25519, ES384 P-384, ES512 P-384); "
     "any other combination is E_ANCHOR_FORMAT; RSA is not read"),
    ("Tests", "normative", "MIP-CONF-915…MIP-CONF-926: the issuerAndSerialNumber cases, the P-384 profiles, the P-384 key outside the TSA "
     "role and the two hosted runs; MIP-CONF-915…922, 924 and 925 in the trace of MIP-OBJ-28, 923 and 926 in that of MIP-PROTO-50, all in "
     "T19"),
]

DEF_23_OLD = ("| MIP-DEF-23 | “TSA certificate chain”: the reference verifier verifies the RFC 3161 timestamp token with a direct key pin "
              "(the form of the pin is the TSA pin row of 2.1; the key of the `anchor_sources` `kind: tsa` entry of the policy; the `sid` of "
              "the SignerInfo is the RFC 9679 thumbprint of the key as subjectKeyIdentifier); deferred: path validation of the TSA "
              "certificate up to a trusted root, with certificates valid at the genTime, the `id-kp-timeStamping` critical extended key "
              "usage, the binding of the SigningCertificate / ESSCertIDv2 attribute to the TSA certificate, and the revocation status of the "
              "certificate (CRL or OCSP). Until then the token of a real TSA (with a certificate, without a key pin) is not accepted. |")
DEF_23_NEW = ("| MIP-DEF-23 | “TSA certificate chain”: the reference verifier verifies the RFC 3161 timestamp token with a direct key pin "
              "(the form of the pin is the TSA pin row of 2.1; the key of the `anchor_sources` `kind: tsa` entry of the policy). The `sid` "
              "of the SignerInfo is the RFC 9679 thumbprint of the key as subjectKeyIdentifier, or (1.2aw) an issuerAndSerialNumber: then "
              "exactly one certificate of the SignedData `certificates` set has that issuer Name (byte-equal) and that serialNumber, and the "
              "RFC 9679 thumbprint of its subjectPublicKeyInfo is the key compared with the pin; no matching certificate or more than one "
              "is E_ANCHOR_FORMAT. The certificate only names the pinned key: its signature, its validity, its extended key usage and its "
              "chain are not checked. Deferred: path validation of the TSA certificate up to a trusted root, with certificates valid at "
              "the genTime, the `id-kp-timeStamping` critical extended key usage, the binding of the SigningCertificate / ESSCertIDv2 "
              "attribute to the TSA certificate, and the revocation status of the certificate (CRL or OCSP). Until then the token of a "
              "real TSA is accepted only under a pin of its key; a TSA certificate without a pinned key is not accepted. |")
NOTE_OLD = ("Note (1.2ap U-67): the EMILIA timestamp vectors (RSA, issuerAndSerialNumber sid) are measured by a separate interop profile; "
            "the TSA verifier of the MIP path is ESP256 / Ed25519 and SKI pin.")
NOTE_NEW = ("Note (1.2ap U-67, 1.2aw): the EMILIA timestamp vectors (RSA, issuerAndSerialNumber sid, SPKI pin) are measured by a separate "
            "interop profile; the TSA verifier of the MIP path reads the signer profiles ESP256 (ecdsa-with-SHA256, a P-256 key, SHA-256), "
            "Ed25519 (SHA-512, RFC 8419), ES384 P-384 (ecdsa-with-SHA384, a P-384 key, SHA-384) and ES512 P-384 (ecdsa-with-SHA512, a "
            "P-384 key, SHA-512; not the COSE ES512, which is P-521), under a key pin, with a subjectKeyIdentifier sid or an "
            "issuerAndSerialNumber sid matched to a certificate of the token (MIP-DEF-23); any other combination of signature algorithm, "
            "key and digest is E_ANCHOR_FORMAT; RSA is not read.")
CONF_ROWS = [
    (915, "positive", "An RFC 3161 token whose SignerInfo names its signer by issuerAndSerialNumber, with the one certificate of that issuer and serialNumber in its certificates set, carrying the pinned TSA key: the receipt is anchored (MIP-DEF-23)."),
    (916, "negative", "An issuerAndSerialNumber sid and no certificates set: E_ANCHOR_FORMAT, the receipt is unanchored (MIP-DEF-23)."),
    (917, "negative", "An issuerAndSerialNumber sid whose serialNumber no certificate of the token has: E_ANCHOR_FORMAT (MIP-DEF-23)."),
    (918, "negative", "The matching certificate carries a key the policy `anchor_sources` does not pin: E_ANCHOR_SOURCE (MIP-DEF-23)."),
    (919, "negative", "Two certificates of the token match the issuerAndSerialNumber sid: E_ANCHOR_FORMAT, the key is not decided (MIP-DEF-23)."),
    (920, "positive", "An ES512 P-384 token (ecdsa-with-SHA512, SHA-512) of the pinned P-384 TSA key anchors the receipt (MIP-OBJ-28)."),
    (921, "negative", "A P-384 signature over SHA-256 under the ecdsa-with-SHA512 OID: E_ANCHOR_SIGNATURE, the hash follows the OID (MIP-OBJ-28)."),
    (922, "negative", "A P-384 key outside the TSA key role (an `issuer_keys` entry of the pin) is not a supported COSE_Key: E_PIN (MIP-DEF-23)."),
    (923, "positive", "The hosted runtime with a TSA that answers with an issuerAndSerialNumber sid, its certificate and an ES512 P-384 signature: the receipt carries the token before it is written and the countersignature is anchored (MIP-PROTO-50)."),
    (924, "positive", "An ES384 P-384 token (ecdsa-with-SHA384, SHA-384) of the pinned P-384 TSA key anchors the receipt (MIP-OBJ-28)."),
    (925, "negative", "ecdsa-with-SHA384 with a SHA-512 digestAlgorithm, outside the four signer profiles: E_ANCHOR_FORMAT, the receipt is unanchored (MIP-OBJ-28)."),
    (926, "positive", "The hosted runtime with a TSA that answers with an ES384 P-384 token: the receipt carries the token before it is written and the countersignature is anchored (MIP-PROTO-50)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | T19 | 1.2aw |" for n, kind, text in CONF_ROWS)
OBJ_28_TRACE_OLD = "MIP-CONF-315, MIP-CONF-435 | — | — | T19 | anchor |"
OBJ_28_TRACE_NEW = "MIP-CONF-315, MIP-CONF-435, " + ", ".join(OBJ_28_CONF) + " | — | — | T19 | anchor |"
PROTO_50_TRACE_OLD = "| MIP-PROTO-50 | MUST | MIP-CONF-913, MIP-CONF-914 | — | — | T19 | issuer |"
PROTO_50_TRACE_NEW = "| MIP-PROTO-50 | MUST | MIP-CONF-913, MIP-CONF-914, " + ", ".join(PROTO_50_CONF) + " | — | — | T19 | issuer |"

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2av supersedes 1.2au: the items of section 17.6:",
     "MIP 1.2aw supersedes 1.2av: " + RELEASE + ". MIP 1.2av supersedes 1.2au: the items of section 17.6:"),
    (DEF_23_OLD, DEF_23_NEW),
    (NOTE_OLD, NOTE_NEW),
    (OBJ_28_TRACE_OLD, OBJ_28_TRACE_NEW),
    (PROTO_50_TRACE_OLD, PROTO_50_TRACE_NEW),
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
    lines[at:at] = ["", "### 17.7 1.2av → 1.2aw", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_7)
    text = AV._after_line("\n".join(lines), "| MIP-CONF-914 | ", CONF_LINES)
    text = AV._append_to_line(text, "| T19 | time manipulation (anchor) |", NEW_CONF)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """semakor-b-2, semakor-b-3b: 1.2aw adds twelve tests (MIP-CONF-915…MIP-CONF-926) and no rule or keyword."""
    return dict(stats, tests=stats["tests"] + len(NEW_CONF))
