# MIP 1.2ba (fix-050): the fixes of the 0.5.1 round, on top of 1.2az (changes12az.py).
#
# apply() takes the 1.2az text that gen.py composes in memory (changes12az.apply, with the frozen 1.2az annex,
# frozen/error-codes-1.2az.json) and changes the version label (the header line, the release sentence and the Version item of
# section 0), adds section 17.11, and regenerates annex 18 from the live grep of src/. MIP_LAYER=12az keeps reproducing 1.2az byte for
# byte.
# fix-050: the deployment gate's sentences (MIP-GIT-32: the commit is the protected branch's head, the callback URL's origin, the
# deploy translator's base and an unreadable deployments list; MIP-GIT-34: a Permit after the window; MIP-GIT-35: one send at a time,
# a consuming record after a restart, a run that is gone; MIP-GIT-37: a report counts once taken), the deploy target of MIP-PROTO-46
# (the three keys and no ref), MIP-DEF-23 (an EC point not in the uncompressed form), the text of MIP-CONF-953 (Deployments write
# too), the decision U-224 (an unreadable base is no material, the deploy translator unchanged), and the new tests
# MIP-CONF-957…MIP-CONF-967. No rule is added, no 2.1 field row changes: spec_version stays 1.2av.
# hook-gate-1 (1.2bb): the published 1.2ba annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.5.1 tag,
# frozen/error-codes-1.2ba.json, 488 codes), so a new or moved code in src/ changes only the 1.2bb annex (changes12bb.py) and
# MIP_LAYER=12ba keeps reproducing 1.2ba byte for byte.
import os
import changes12aq as AQ
import changes12as as AS
import changes12av as AV
import changes12az as AZ

VERSION = "1.2ba"
OUT_NAME = "riftseal-mip-v1.2ba.md"

FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2ba.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2ba snapshot (the v0.5.1 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)

HEADER_OLD = AZ.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2ba — wire identifier riftseal-mip/1.0 — supersedes 1.2az"

RELEASE = ("the items of section 17.11: the fixes of the deployment gate (MIP-GIT-32: the commit is the head of the protected branch, the "
           "callback URL names the configured GitHub API, the deploy translator's base by `created_at` and an unreadable deployments "
           "list as no material; MIP-GIT-34: no consumption after the window; MIP-GIT-35: one send at a time, the consuming record after "
           "a restart and a run that is gone; MIP-GIT-37: a status report counts once taken), the deploy target of MIP-PROTO-46, an EC "
           "point not in the uncompressed form (MIP-DEF-23, E_ANCHOR_FORMAT), the decision U-224 and the new tests "
           "MIP-CONF-957…MIP-CONF-967; no new rule, outside the 2.1 table")

GIT_32_OLD = "unsigned in `deploy.json` beside them, once per jti. | 1.2az; U-223;"
GIT_32_NEW = ("unsigned in `deploy.json` beside them, once per jti. (1.2ba) The event's commit is the head of `refs/heads/<scope.branch>`, "
              "read with a GET at the event (not the event's `ref`): another commit makes no pending record, and the callback is `state` "
              "`rejected` with one `deploy_rejected` alert. The callback URL names the origin of the GitHub API the consumption point "
              "calls (`https`, its host and port, no userinfo); another one is ignored and the log names its host. The deploy "
              "translator's base is the newest deployment of the environment at another commit, by `created_at` over at most three "
              "pages of 100, whose latest status by `created_at` is `success`; a deployments list or a statuses answer that cannot be "
              "read gives no canonical material, named (U-224). | 1.2az; 1.2ba; U-223; U-224;")
GIT_34_OLD = "The Permit's TTL (MIP-OBJ-4) counts only from its issuance after the decision. | 1.2az; MIP-OBJ-4 |"
GIT_34_NEW = ("The Permit's TTL (MIP-OBJ-4) counts only from its issuance after the decision. (1.2ba) A Permit offered after the window, "
              "also before the step that ends it, is refused before the consumption, and the callback is `rejected` as at the window's "
              "end. | 1.2az; 1.2ba; MIP-OBJ-4 |")
GIT_35_OLD = "and no second Permit is issued for the run. | 1.2az; MIP-PROTO-12 |"
GIT_35_NEW = ("and no second Permit is issued for the run. (1.2ba) One send at a time per run and environment: two retry steps, or a "
              "retry step beside the consumption, post the callback once, and the COMMITTED record and the receipt are written once; a "
              "send that ends after another one decided the record does not write over it. The consuming record and its callback body "
              "are one durable write; after a restart a consuming record without the store's ATTEMPTED record is pending again, and one "
              "with it sends the callback. When the callback is not taken and the run is gone (GET actions/runs/{run_id}: `completed`, "
              "or 404), the record is `rejected` and terminal with one `deploy_rejected` alert and nothing is sent again; the Permit "
              "stays consumed and no receipt is written. | 1.2az; 1.2ba; MIP-PROTO-12 |")
GIT_37_OLD = "each at most 1024 characters (GitHub takes at most 10). | 1.2az |"
GIT_37_NEW = ("each at most 1024 characters (GitHub takes at most 10). (1.2ba) A report counts once GitHub took it (204); one not taken "
              "is sent again by the next retry step, within the two. | 1.2az; 1.2ba |")
PROTO_46_OLD = "the environment is not a mandate field (U-223); on a mismatch E_MANDATE_SCOPE"
PROTO_46_NEW = ("the environment is not a mandate field (U-223); (1.2ba) a target_scope is a deploy target only with `repository_id`, "
                "`installation_id` and `environment` and without a `ref`, and the pending deployment's ref is read for that one request "
                "only; on a mismatch E_MANDATE_SCOPE")
DEF_23_OLD = "(1.2ay) an EC key (P-256, P-384) of that certificate whose point is not on its curve is E_ANCHOR_FORMAT as well."
DEF_23_NEW = ("(1.2ay) an EC key (P-256, P-384) of that certificate whose point is not on its curve is E_ANCHOR_FORMAT as well; (1.2ba) "
              "so is a point that is not in the uncompressed form (0x04 and the two coordinates of the curve's length).")
CONF_953_OLD = ("| MIP-CONF-953 | negative | The check App without Actions: read and without the `deployment_protection_rule` event: the "
                "preflight fails naming the permission and the event (MIP-GIT-36). |")
CONF_953_NEW = ("| MIP-CONF-953 | negative | The check App without Actions: read, with Deployments: read only instead of read and write, or "
                "without the `deployment_protection_rule` event: the preflight fails naming each missing permission and the event "
                "(MIP-GIT-36). |")

U_224 = ("| U-224 | decision (wording) | MIP-GIT-32 (fix-050): the deploy translator's base. When the environment's deployments or "
         "the statuses of one cannot be read, the issuer has no canonical material for the deployment and names the read that failed "
         "(the Permit request and the agent's view of the deployment alike), instead of rendering the whole tree as if no deployment "
         "were known. The deploy translator's text stays as in 1.2az: its digest covers its source (MIP-XLT-9), and a new render would "
         "need every mandate that pins it signed again. |")

ITEMS_17_11 = [
    ("GIT", "normative", "MIP-GIT-32: the event's commit is the protected branch's head (a GET at the event), the callback URL's origin, "
     "the deploy translator's base by `created_at` over at most three pages, an unreadable list as no material (U-224)"),
    ("GIT", "normative", "MIP-GIT-34: a Permit after the window is refused before the consumption"),
    ("GIT", "normative", "MIP-GIT-35: one send at a time, the consuming record and its callback in one durable write, the restart, a run "
     "that is gone as a terminal rejection"),
    ("GIT", "normative", "MIP-GIT-37: a status report counts once taken, one not taken is sent again"),
    ("Issuer", "normative", "MIP-PROTO-46: a deploy target has the three keys and no ref; the pending deployment's ref for one request"),
    ("Verifier", "normative", "MIP-DEF-23: an EC point not in the uncompressed form is E_ANCHOR_FORMAT"),
    ("Tests", "wording", "MIP-CONF-953 names Deployments: read and write as well"),
    ("Decisions", "normative", "U-224: an unreadable base is no material; the deploy translator unchanged"),
    ("Tests", "normative", "MIP-CONF-957…MIP-CONF-967: the restart before and after the consumption, overlapping sends, a Permit after "
     "the window, a commit that is not the head, a foreign callback URL, a run that is gone, the status report count, the base and an "
     "unreadable list, the consumption point's aud, the deploy target and its ref, the EC point form"),
]

CONF_ROWS = [
    (957, "fault injection", "T24", "A restart with a consuming record: without the store's ATTEMPTED record of its jti it is pending again and no callback is sent; with it the next step sends the approved callback once, commits once and writes the receipt (MIP-GIT-35)."),
    (958, "fault injection", "T24", "Overlapping retry steps and a retry step beside the consumption, with a callback GitHub answers slowly and once with 502: the approved callback is taken once, two approved POSTs in all, one COMMITTED record and one receipt (MIP-GIT-35)."),
    (959, "negative", "T24", "A Permit offered after the gate's window and before the step that ends it: refused, nothing consumed, the callback `rejected` \"no decision within N s\" with one alert (MIP-GIT-34)."),
    (960, "negative", "T23", "A deployment of a commit that is not the head of the protected branch: no pending record, the callback `rejected` naming both commits, one `deploy_rejected` alert `not_branch_head`; the head itself is pending (MIP-GIT-32)."),
    (961, "negative", "T23", "A callback URL of another host, port or protocol, or with a userinfo: the event is ignored, the log names the host, nothing is posted (MIP-GIT-32)."),
    (962, "fault injection", "T24", "A callback not taken for a run that is completed or not there (404): the record `rejected` and terminal, one `deploy_rejected` alert, the Permit consumed, no receipt, nothing sent again (MIP-GIT-35)."),
    (963, "fault injection", "T24", "Status reports GitHub does not take (502): not counted, sent again by the next step, and taken once afterwards, within the two (MIP-GIT-37)."),
    (964, "negative", "T24", "The deploy translator's base: a success on the second page of the environment's deployments, behind 150 newer ones whose latest status by `created_at` is a failure, is the base; an unreadable list or statuses answer is a refusal naming it (MIP-GIT-32, U-224)."),
    (965, "negative", "T43", "The deployment gate's consumption point carries the check App's aud: a Permit of the issuer with another aud is denied at the consumption (E_AUDIENCE_MISMATCH), the record stays pending (MIP-PROTO-24)."),
    (966, "negative", "T1", "A target_scope with an environment and a git ref is no deploy target; the pending deployment's ref of a request is gone with its material (MIP-PROTO-46)."),
    (967, "negative", "T19", "An issuerAndSerialNumber token whose certificate carries a P-256 point of the form 0x00, 0x02 or 0x03 with the full length: E_ANCHOR_FORMAT in both verifiers, not E_ANCHOR_SOURCE (MIP-DEF-23, MIP-OBJ-28)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2ba |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
T_PREFIX = {
    "T1": "| T1 | compromised model, write outside the mandate |",
    "T19": "| T19 | time manipulation (anchor) |",
    "T23": "| T23 | violation of writer-exclusivity (external writer) |",
    "T24": "| T24 | lying projection of a hosted issuer |",
    "T43": "| T43 | `aud` is not the consumer on hosted git |",
}
TRACES = [
    ("| MIP-GIT-32 | MUST | MIP-CONF-947", ["MIP-CONF-960", "MIP-CONF-961", "MIP-CONF-964"]),
    ("| MIP-GIT-34 | MUST | MIP-CONF-948", ["MIP-CONF-959"]),
    ("| MIP-GIT-35 | MUST | MIP-CONF-952", ["MIP-CONF-957", "MIP-CONF-958", "MIP-CONF-962"]),
    ("| MIP-GIT-37 | MUST | MIP-CONF-947", ["MIP-CONF-963"]),
    ("| MIP-PROTO-24 | MUST | MIP-CONF-123", ["MIP-CONF-965"]),
    ("| MIP-PROTO-46 | MUST | MIP-CONF-246", ["MIP-CONF-966"]),
    ("| MIP-OBJ-28 | MUST | MIP-CONF-111", ["MIP-CONF-967"]),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2az supersedes 1.2ay: the items of section 17.10:",
     "MIP 1.2ba supersedes 1.2az: " + RELEASE + ". MIP 1.2az supersedes 1.2ay: the items of section 17.10:"),
    ("- **Version.** This file is MIP 1.2az, which supersedes 1.2ay (1.2ay supersedes 1.2ax, ",
     "- **Version.** This file is MIP 1.2ba, which supersedes 1.2az (1.2az supersedes 1.2ay, 1.2ay supersedes 1.2ax, "),
    (GIT_32_OLD, GIT_32_NEW),
    (GIT_34_OLD, GIT_34_NEW),
    (GIT_35_OLD, GIT_35_NEW),
    (GIT_37_OLD, GIT_37_NEW),
    (PROTO_46_OLD, PROTO_46_NEW),
    (DEF_23_OLD, DEF_23_NEW),
    (CONF_953_OLD, CONF_953_NEW),
]


def _add_to_trace(text, prefix, ids):
    """Appends `ids` to the test cell (the third) of the one trace row that starts with `prefix`."""
    lines = text.split("\n")
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    assert len(hits) == 1, f"changes12ba: {len(hits)} lines start with {prefix[:70]!r}"
    cells = lines[hits[0]].split(" | ")
    cells[2] = cells[2] + ", " + ", ".join(ids)
    lines[hits[0]] = " | ".join(cells)
    return "\n".join(lines)


def apply(az_text):
    """The 1.2ba text from the 1.2az text."""
    text = az_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12ba: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.11 1.2az → 1.2ba", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_11)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-CONF-956 | ", CONF_LINES)
    text = AV._after_line(text, "| U-223 | ", U_224)
    for prefix, ids in TRACES:
        text = _add_to_trace(text, prefix, ids)
    for t, prefix in T_PREFIX.items():
        ids = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t]
        if ids:
            text = AV._append_to_line(text, prefix, ids)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """fix-050: 1.2ba adds eleven tests (MIP-CONF-957…MIP-CONF-967) and no rule."""
    return dict(stats, tests=stats["tests"] + len(NEW_CONF))
