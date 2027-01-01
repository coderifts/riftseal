# MIP 1.2bi (fix-083, fix-084, release-084-prep): the items of review-083, of review-084 and what fix-084 left open, on top of 1.2bh
# (changes12bh.py).
#
# apply() takes the 1.2bh text that gen.py composes in memory (changes12bh.apply, with the frozen 1.2bh annex,
# frozen/error-codes-1.2bh.json, the src/ error codes of the v0.8.3 tag) and changes the version label (the header line, the release
# sentence and the Version item of section 0), the text of MIP-VER-19 (the pinned and the presented chain of key status snapshots),
# MIP-PROTO-21 (whose TTL and whose time bound a snapshot, its identifier), MIP-GIT-3 (the alert's own mark), MIP-FORGE-3, MIP-FORGE-4
# and MIP-TOOL-5, the 2.3 row of POST /v1/countersign, adds the decisions U-242, U-243 and U-244, section 17.19 and the tests
# MIP-CONF-1104…MIP-CONF-1129, and regenerates annex 18 from the live grep of src/. No new rule, no new error code, no 2.1 field row,
# no 2.2 label: spec_version stays 1.2av. MIP_LAYER=12bh keeps reproducing 1.2bh byte for byte.
# gate-provision-1 (1.2bj): the published 1.2bi annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.8.4
# tag, frozen/error-codes-1.2bi.json), so a new or moved code in src/ changes only the 1.2bj annex (changes12bj.py) and MIP_LAYER=12bi
# keeps reproducing 1.2bi byte for byte.
import os

import changes12as as AS
import changes12av as AV
import changes12bb as BB
import changes12bh as BH

VERSION = "1.2bi"
OUT_NAME = "riftseal-mip-v1.2bi.md"
FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2bi.json")

HEADER_OLD = BH.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2bi — wire identifier riftseal-mip/1.0 — supersedes 1.2bh"

RELEASE = ("the items of section 17.19: the pinned and the presented chain of key status snapshots, their identifiers and their age (the "
           "decisions U-242, U-243 and U-244), in the wording of MIP-VER-19 and MIP-PROTO-21 and in the 2.3 row of `POST /v1/countersign`, the other items of "
           "review-083 in that of MIP-GIT-3, MIP-FORGE-3, MIP-FORGE-4 and MIP-TOOL-5, and the new tests MIP-CONF-1104…MIP-CONF-1129; no "
           "new rule; outside the 2.1 table")

VER_19_OLD = "and an earlier chain element given by the presenter cannot override it (the same applies to the mandate history of MIP-DEF-21);"
VER_19_NEW = (
    "and an earlier chain element given by the presenter cannot override it (the same applies to the mandate history of MIP-DEF-21); (1.2bi) "
    "of the snapshots of both, first, one signed by a key that another of them gives as revoked or compromised is left out: it is not in a "
    "chain and says nothing (what a snapshot says of its own signer leaves none out), and if one that is left out gives a key as revoked or "
    "compromised, or as retired earlier, and none in use does, that is E_SNAPSHOT_BEHIND whatever the `as_of`, and no key status is known; of chains that have no element in common the one whose end has the "
    "later signed time is the newest, whatever their lengths, and within one chain the end of the longest, at one length the one with the "
    "later signed time, then the verifier's own, then the first identifier in byte order; two snapshots, pinned or presented, with the "
    "same identifier and other payload bytes, and a chain that is a cycle, are E_SNAPSHOT_BEHIND with an `nts` or an `anchored` `as_of`, and "
    "no key status is known; where none is "
    "known the verdict of both signers is UNKNOWN_KEY_STATUS (fail-closed, U-242, U-243); a key that any of the snapshots not left out, in "
    "the chain used or outside it, gives as revoked or compromised is REVOKED_KEY whatever the source of the `as_of`, also when the "
    "evaluation is `not_evaluated`, and no later snapshot lifts it; where the key status is evaluated the retirement of a key is the "
    "earliest `retired_at` that any of them gives (MIP-VER-4–6), and with an `anchored` `as_of` it counts in the same way when the snapshot "
    "named in the countersignature is missing and the evaluation is `not_evaluated` for that (U-244); a key register and a revocation snapshot "
    "(MIP-PROTO-20) whose signer one of them gives as revoked or compromised are not used, whatever the source of the `as_of` (U-244);")
NTS_OLD = "is at most the TTL of the Permit (MIP-PROTO-21), and with an older or missing snapshot the verdict of both signers"
NTS_NEW = ("is at most the TTL of the Permit (MIP-PROTO-21), (1.2bi) and its signed time is at most 30 s after it, and with an older, a later or a "
           "missing snapshot the verdict of both signers")
ANCHORED_OLD = "if the snapshot used (the verifier's newest chain element, or the presented one if it is newer) is in the chain at least the snapshot named in the countersignature of the issuer (MIP-OBJ-22), without an upper bound,"
ANCHORED_NEW = ("if the snapshot used is in the chain at least the snapshot named in the countersignature of the issuer (MIP-OBJ-22), without an upper "
                "bound ((1.2bi) it is the newest one, pinned or presented, of the chain that has the named snapshot; a chain without it, for "
                "example that of a later start of the issuer, adds its revocations and retirements and does not end the evaluation, U-243),")
JUDGMENT_OLD = "or if this condition is not met, the revocation and the retirement judgment (MIP-VER-3, MIP-VER-4–6) is `key_status_evaluation: not_evaluated`"
JUDGMENT_NEW = ("or if this condition is not met, the judgment of the freshness and of the retirement (MIP-VER-4–6; (1.2bi) not that of a revocation, "
                "U-243, and with a valid anchor at the `as_of` not that of a retirement that a snapshot in use gives, U-244) is `key_status_evaluation: not_evaluated`")
PROTO_21_OLD = "and before the endpoint gives one, and the earlier ones stay in the chain (U-241). |"
PROTO_21_NEW = (
    "and before the endpoint gives one, and the earlier ones stay in the chain (U-241). (1.2bi) The TTL is that of the receipt's own Permit "
    "at the receipt and at its countersignature (of a Permit that the issuer does not hold, that of the receipt's `permit_ref`, U-243), and the shortest one of the Permits that are valid then at the endpoint, in each case at "
    "most the issuer's own; the age is counted from the signed time of the snapshot, on the hosted path to the trusted time (MIP-PROTO-41); "
    "and the identifier has a random part of each start of the issuer, so it does not repeat at the next one (U-242). |")
GIT_3_OLD = "(1.2bh) A receipt of an observed transition that is not written is one `merge_receipt_failed` alert per record. |"
GIT_3_NEW = (
    "(1.2bh) A receipt of an observed transition that is not written is one `merge_receipt_failed` alert per record. (1.2bi) The alert follows "
    "the store's COMMITTED record and has a mark of its own next to the store, after whose write it goes out; a file of pending observations "
    "that cannot be written stops neither the receipt's attempts nor the alert. |")
FORGE_3_AT = "| MIP-FORGE-3 | MUST | (Gitea)"
FORGE_3_ADD = " (1.2bi) Two evaluations of one head at the same time make one record: the later one leaves the record it finds as it is. The PR is read again after the tree of its head: a head that is no longer the PR's ends superseded, without a status and without a Permit, and the gate goes on with the new one; a record is superseded only by a head that a second reading confirms (U-244)."
FORGE_4_A_OLD = "is out and the gate does not hold the merge, so a pull request merged after the window has no valid receipt."
FORGE_4_A_NEW = ("is out and the gate does not hold the merge, so a pull request whose end is observed after the last reading or after the "
                 "Permit's end has no valid receipt.")
FORGE_4_B_OLD = "and a reading that fails is repeated until then."
FORGE_4_B_NEW = "and a reading that fails is repeated until then; (1.2bi) a reading is dated by when it was sent, not by its answer."
TOOL_5_OLD = "(reason `other`); a stop before the refusal is on the disk leaves RECONCILING."
TOOL_5_NEW = ("(reason `other`); a stop before the refusal is on the disk leaves RECONCILING, (1.2bi) and after one that comes later the next "
              "start's tick writes the REJECTED, which the refusal's own write names as open.")
COUNTERSIGN_OLD = "| {`countersignature` bstr (COSE_Sign1), `mip_version`} | MIP-OBJ-21 |"
COUNTERSIGN_NEW = (
    "| {`countersignature` bstr (COSE_Sign1), `key_status_snapshots` array of bstr ((1.2bi) the issuer's chain of signed key status snapshots "
    "from the one the receipt names, or, when the issuer does not hold that one, from the one the countersignature names; U-242), "
    "`mip_version`} | MIP-OBJ-21, MIP-VER-19 |")

U_ROWS = [
    ("| U-242 | decision (wording) | MIP-VER-19, MIP-PROTO-21, MIP-OBJ-21 (fix-083): the two chains of key status snapshots. A bundle carries "
     "the chain from the snapshot its receipt names on (U-241), so a pin that holds earlier snapshots of the issuer may have no element in "
     "common with it, and until 1.2bh the longer of the two was taken: a receipt that is good was read with E_SNAPSHOT_STALE or "
     "E_SNAPSHOT_BEHIND, and a longer, earlier chain of the presenter came before a pinned one. The signed time now orders chains with no "
     "common element; within one chain the order stays that of the links. A revocation in a snapshot outside the chain used counts, so an "
     "unconnected later snapshot of a presenter does not hide one that the pin holds. Every start of the issuer began its identifiers again at `kss-1`, "
     "so a pinned snapshot of another start could replace the bundle's: two snapshots with one identifier and other bytes are now an error "
     "with the existing code E_SNAPSHOT_BEHIND, and the identifier carries 16 random bytes of the start (hexadecimal, then the number). A receipt "
     "written before 1.2bi that names such a repeated identifier is read as before unless the pin holds a snapshot of another start under it. "
     "`POST /v1/countersign` answers with the chain that a client's bundle needs, since a later `GET /v1/snapshots/key-status` gives the latest "
     "one only. |"),
    ("| U-243 | decision (wording) | MIP-VER-19, MIP-PROTO-21 (fix-084): which statements of the key status snapshots count. (1) A revocation is "
     "about the key, not about the freshness: `not_evaluated` leaves the freshness and the retirement open, and a revocation that a snapshot "
     "in the verifier's possession gives is REVOKED_KEY with a `self_asserted` `as_of` and beside E_ASOF_ANCHOR too. There is no exception for "
     "a receipt from before `compromised_at`: MIP-VER-3 has none when the status is evaluated. (2) A retirement outside the chain used counts "
     "as inside it, by the earliest `retired_at`. (3) A key that is revoked cannot speak for itself: until this decision a snapshot signed by "
     "a revoked, still pinned issuer key was the newest by its signed time and gave the key as active again. Nor does the holder of one "
     "issuer key, revoked, retired or not yet reported, take the revocations out that another one signed by giving that one as revoked: "
     "a revocation or an earlier retirement that would be lost with the snapshots left out leaves no key status known. (4) Identifiers: "
     "a pair of two pinned or of two presented snapshots is compared as a pinned and a presented one is, so no reading depends on the order "
     "of the files. (5) A pin that holds a snapshot of a later start of the issuer no longer ends the evaluation of an earlier anchored "
     "receipt. (6) The issuer's key register is in the memory of its process and every key is active at a start; this edition gives the "
     "verifier's side of a revocation, and the reference issuer has no command that closes a key. |"),
    ("| U-244 | decision (wording) | MIP-VER-19, MIP-PROTO-20, MIP-FORGE-3 (release-084-prep): what U-243 left open. (1) With an `anchored` `as_of` a "
     "missing named snapshot leaves the freshness open and not the time: the time of the anchor can be trusted, so a retirement that a snapshot in "
     "use gives is measured as with the named one, and the presenter who leaves a file out does not get a receipt accepted that is rejected with it. "
     "With a `self_asserted` `as_of`, and with an `anchored` one that has no anchor of that time, the retirement stays `not_evaluated`: there is no "
     "trusted time to measure the `retired_at` against, and the ceiling is `proves: request`. (2) The key register and the revocation snapshot are "
     "signed by an issuer key as a key status snapshot is, so a revoked key cannot speak by them either. What is lost with them needs no check of its "
     "own: without the register the key of the executor is unknown (UNKNOWN_KEY_STATUS), and without a revocation snapshot neither the Permit nor the "
     "writer epoch is accepted (MIP-PROTO-20), exit 1 in both cases. An issuer that replaces a revoked key signs the two again with the new one. "
     "(3) The precedence of MIP-VER-29 stands: an envelope or schema error of the receipt is MALFORMED (exit 2) before every key verdict, and an own "
     "`proves` above the row ceiling is MALFORMED only with an accepting executor verdict; since U-243 reads a revocation also when the status is "
     "`not_evaluated`, such a receipt of a revoked key is REVOKED_KEY (exit 1) there too. (4) Two heads of one pull request that the Gitea gate reads at "
     "the same time: neither the order of the events nor the times of the records say which one is the newer, so the gate asks for the head again "
     "before it supersedes a record and before it makes one pending, and goes on with the head it finds. When the pull request cannot be read "
     "again, the evaluation that took its head last goes on with that head. |"),
]

CONF_ROWS = [
    (1104, "fault injection", "T24", "The merge queue: the `merge_receipt_failed` alert goes out once while the observations file cannot be written, also at the last attempt; it waits for the write of its own mark, and a restart gives no second one; a receipt that can be written is written and published meanwhile, also after a transition the hosted check saw itself (MIP-GIT-3)."),
    (1105, "fault injection", "T22", "The tool gate stops after the refusal of a consumed call is on the disk: the next start's tick ends the store's record REJECTED, also when the store could not write it before the stop (MIP-TOOL-5)."),
    (1106, "negative", "T16", "A pinned chain of key status snapshots beside the bundle's: with a snapshot missing between them the later one by its signed time is used, in both directions; one identifier with other bytes is E_SNAPSHOT_BEHIND and exit 1, with an `nts` and an `anchored` `as_of`; a revocation the pin holds is exit 1 beside a later presented snapshot with no common element and beside none; the JS and the Python verifier agree (MIP-VER-19, U-242)."),
    (1107, "positive", "T16", "The answer of `POST /v1/countersign` carries the chain from the snapshot the receipt names to the one the countersignature names, also when the half of the TTL passes before the client's next GET (MIP-OBJ-21, MIP-VER-19, U-242)."),
    (1108, "fault injection", "T24", "The deployment gate: a receipt that could not be written at first is read with exit 0 once it is written, and is published once (MIP-GIT-35)."),
    (1109, "fault injection", "T22", "The hook gate restarted with a store RECONCILING that was not written: it is written at the tick, and the restarted gate gives no second `hook_unobserved` alert (MIP-HOOK-4)."),
    (1110, "negative", "T16", "Two starts of the issuer give their first key status snapshot two identifiers (MIP-VER-19, U-242)."),
    (1111, "negative", "T16", "The hosted path with a trusted clock 200 s past the process's: a snapshot older than half of the TTL by its signed time is followed by a new one at the endpoint and at the receipt (MIP-PROTO-21, MIP-PROTO-41, U-242)."),
    (1112, "negative", "T16", "A Permit of 60 s of an issuer whose TTL is 300 s: 61 s after a snapshot neither the endpoint nor the countersignature of its receipt gives it (MIP-PROTO-21, U-242)."),
    (1113, "positive", "T16", "How the chain of key status snapshots grows: one at the first use of a start, none while none is asked for, at most two in a TTL (MIP-PROTO-21, U-241)."),
    (1114, "negative", "T22", "The Gitea gate: a reading sent before the window's end that finds the pull request open and is answered after it does not end the window; a merge between the two has a receipt read with exit 0 (MIP-FORGE-4)."),
    (1115, "negative", "T22", "The Gitea gate: two evaluations of one head at the same time are one record, one Permit and one consumption (MIP-FORGE-3)."),
    (1116, "negative", "T22", "The Gitea gate: a pull request merged after the window's end and before the first reading after it has a receipt read with exit 0; one first read after the Permit's end has none (MIP-FORGE-4)."),
    (1117, "negative", "T16", "A snapshot signed by a key that another snapshot gives as revoked is not used: neither a later unconnected chain nor the next element of the chain makes the revoked key active, and the reading is that without it (MIP-VER-19, U-243)."),
    (1118, "negative", "T16", "The holder of a revoked, a retired or a not yet reported issuer key signs a snapshot that gives the other issuer key as revoked: the pinned revocation or retirement of the executor is not lost, no key status is known, exit 1, with an `nts`, an `anchored` and a `self_asserted` `as_of` (MIP-VER-19, U-243)."),
    (1119, "negative", "T16", "Two pinned snapshots with one identifier and other bytes: E_SNAPSHOT_BEHIND and exit 1 in both orders; the same bytes twice are one element (MIP-VER-19, U-243)."),
    (1120, "negative", "T16", "Two presented snapshots with one identifier and other bytes: E_SNAPSHOT_BEHIND and exit 1 in both orders of the files (MIP-VER-19, U-243)."),
    (1121, "negative", "T16", "A retirement given only outside the chain used, or by an earlier element of it: the earliest `retired_at` counts, and a receipt signed after it is KEY_RETIRED_AFTER_SIGNING (MIP-VER-4, MIP-VER-19, U-243)."),
    (1122, "negative", "T16", "A revocation in a pinned or a presented snapshot with a `self_asserted` `as_of` and beside E_ASOF_ANCHOR: REVOKED_KEY, exit 1, the evaluation stays `not_evaluated`; a later element of the chain does not lift it (MIP-VER-3, MIP-VER-19, U-243)."),
    (1123, "negative", "T16", "An anchored receipt beside a pinned snapshot of a later start of the issuer: exit 0, evaluated, the receipt's own `proves`; a revocation of the later start is exit 1 (MIP-VER-19, U-243)."),
    (1124, "negative", "T16", "A chain of key status snapshots that is a cycle, also of one element: E_SNAPSHOT_BEHIND and exit 1 in both orders of the files; branches of one length are ordered by the signed time (MIP-VER-19, U-243)."),
    (1125, "negative", "T16", "With an `nts` `as_of` a snapshot dated more than 30 s after it: E_SNAPSHOT_STALE and exit 1 (MIP-VER-19, U-243)."),
    (1126, "negative", "T16", "The countersignature of the receipt of a 60 s Permit that the issuer does not hold, 61 s after a snapshot: it names a new one (MIP-PROTO-21, U-243)."),
    (1127, "negative", "T16", "With an `anchored` `as_of` and without the snapshot the countersignature names, a retirement that a snapshot in use gives: a receipt signed after it is KEY_RETIRED_AFTER_SIGNING and exit 1, the evaluation stays `not_evaluated` with E_SNAPSHOT_BEHIND; with a `self_asserted` `as_of` the retirement is not judged (MIP-VER-4, MIP-VER-19, U-244)."),
    (1128, "negative", "T22", "The Gitea gate: two heads of one pull request read at the same time: the one that is no longer the pull request's ends superseded without a status and without a Permit, whichever has its tree first and in whichever order the answers come; the new head has one Permit, also after a force push back to it (MIP-FORGE-3, U-244)."),
    (1129, "negative", "T16", "A key register or a revocation snapshot whose signer a key status snapshot in use gives as revoked is not used: exit 1 with an `nts`, an `anchored` and a `self_asserted` `as_of`; that of a retired signer is (MIP-VER-19, MIP-PROTO-20, U-244)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2bi |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
TRACES = [
    ("| MIP-OBJ-21 | MUST | MIP-CONF-102", [1107]),
    ("| MIP-PROTO-21 | MUST | MIP-CONF-162", [1111, 1112, 1113, 1126]),
    ("| MIP-VER-3 | MUST | MIP-CONF-200", [1122]),
    ("| MIP-PROTO-20 | MUST | MIP-CONF-", [1129]),
    ("| MIP-VER-4 | MUST | MIP-CONF-201", [1121, 1127]),
    ("| MIP-VER-19 | MUST | MIP-CONF-115", [1106, 1107, 1110, *range(1117, 1126), 1127, 1129]),
    ("| MIP-GIT-3 | MUST | MIP-CONF-106", [1104]),
    ("| MIP-GIT-35 | MUST | MIP-CONF-952", [1108]),
    ("| MIP-HOOK-4 | MUST | MIP-CONF-968", [1109]),
    ("| MIP-FORGE-3 | MUST | MIP-CONF-", [1115, 1128]),
    ("| MIP-FORGE-4 | MUST | MIP-CONF-1011", [1114, 1116]),
    ("| MIP-TOOL-5 | MUST | MIP-CONF-1030", [1105]),
]
T_PREFIX = BH.T_PREFIX

ITEMS_17_19 = [
    ("Decisions", "wording", "U-242: the pinned and the presented chain of key status snapshots, their identifiers, and the chain in the answer of `POST /v1/countersign`"),
    ("Decisions", "wording", "U-243: which statements of the key status snapshots count: a revocation whatever the `as_of`, a retirement outside the chain used, nothing signed by a revoked key"),
    ("Decisions", "wording", "U-244: a retirement without the named snapshot, the key register and the revocation snapshot of a revoked signer, two heads of one pull request at the same time"),
    ("VER", "normative", "MIP-VER-19: which of two chains with no element in common is the newest; one identifier with other bytes and a cycle are an error; the snapshots that are left out; revocation, retirement and the chain of the named snapshot; a snapshot dated after the `as_of`; the key register and the revocation snapshot of a revoked signer"),
    ("PROTO", "normative", "MIP-PROTO-21: whose TTL and whose time bound the age of a snapshot, also for a Permit the issuer does not hold; its identifier"),
    ("Wire", "normative", "2.3: `POST /v1/countersign` answers with `key_status_snapshots` too"),
    ("GIT", "normative", "MIP-GIT-3: the alert's own mark"),
    ("FORGE", "normative", "MIP-FORGE-3: two evaluations at the same time, of one head and of two; MIP-FORGE-4: the sentence on a merge after the window, the time of a reading"),
    ("TOOL", "normative", "MIP-TOOL-5: a stop after the refusal of a consumed call"),
    ("Tests", "normative", "MIP-CONF-1104…MIP-CONF-1129: the items of review-083 and of review-084, and what fix-084 left open"),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2bh supersedes 1.2bg: ", "MIP 1.2bi supersedes 1.2bh: " + RELEASE + ". MIP 1.2bh supersedes 1.2bg: "),
    ("- **Version.** This file is MIP 1.2bh, which supersedes 1.2bg (1.2bg supersedes 1.2bf, ",
     "- **Version.** This file is MIP 1.2bi, which supersedes 1.2bh (1.2bh supersedes 1.2bg, 1.2bg supersedes 1.2bf, "),
    (VER_19_OLD, VER_19_NEW),
    (NTS_OLD, NTS_NEW),
    (ANCHORED_OLD, ANCHORED_NEW),
    (JUDGMENT_OLD, JUDGMENT_NEW),
    (PROTO_21_OLD, PROTO_21_NEW),
    (GIT_3_OLD, GIT_3_NEW),
    (FORGE_4_A_OLD, FORGE_4_A_NEW),
    (FORGE_4_B_OLD, FORGE_4_B_NEW),
    (TOOL_5_OLD, TOOL_5_NEW),
    (COUNTERSIGN_OLD, COUNTERSIGN_NEW),
]


def _add_to_rule(text, start, sentence):
    """`sentence` at the end of the text cell of the one rule row that begins with `start`."""
    lines = text.split("\n")
    at = [i for i, line in enumerate(lines) if line.startswith(start)]
    assert len(at) == 1, f"changes12bi: {len(at)} rows begin with {start!r}"
    cells = lines[at[0]].split(" | ")
    assert len(cells) == 4, f"changes12bi: {len(cells)} cells in {start!r}"
    cells[2] += sentence
    lines[at[0]] = " | ".join(cells)
    return "\n".join(lines)


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2bi snapshot (the v0.8.4 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)


def apply(bh_text):
    """The 1.2bi text from the 1.2bh text."""
    text = bh_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12bi: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    text = _add_to_rule(text, FORGE_3_AT, FORGE_3_ADD)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.19 1.2bh → 1.2bi", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_19)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-CONF-1103 | ", CONF_LINES)
    text = AV._after_line(text, "| U-241 | ", "\n".join(U_ROWS))
    for prefix, numbers in TRACES:
        text = BB._add_to_trace(text, prefix, [f"MIP-CONF-{n}" for n in numbers])
    for t, prefix in T_PREFIX.items():
        ids = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t]
        if ids:
            text = AV._append_to_line(text, prefix, ids)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """1.2bi adds 26 tests (fix-083: MIP-CONF-1104…MIP-CONF-1116, fix-084: …MIP-CONF-1126, release-084-prep: …MIP-CONF-1129) and no rule."""
    return dict(stats, tests=stats["tests"] + len(NEW_CONF))
