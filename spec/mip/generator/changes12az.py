# MIP 1.2az (deploy-gate-1): the deployment gate, the custom deployment protection rule of a GitHub environment as the second hosted
# consumption point, on top of 1.2ay (changes12ay.py).
#
# apply() takes the 1.2ay text that gen.py composes in memory (changes12ay.apply, with the frozen 1.2ay annex,
# frozen/error-codes-1.2ay.json) and changes the version label (the header line, the release sentence and the Version item of
# section 0), adds section 17.10, and regenerates annex 18 from the live grep of src/. MIP_LAYER=12ay keeps reproducing 1.2ay byte for
# byte.
# deploy-gate-1: MIP-OBJ-40 names the deploy target_scope {repository_id, installation_id, environment}; MIP-PROTO-46 its branch (the
# repo is scope.repo, the run came from refs/heads/<scope.branch>); the new rules MIP-GIT-32…MIP-GIT-37 (MUST, after MIP-GIT-31); the
# decision U-223 (the environment travels in the target_scope and beside the receipt, not in the mandate scope and not in the receipt:
# the 2.1 table is closed); the new tests MIP-CONF-947…MIP-CONF-956 (12.1 after MIP-CONF-946, in the trace of the new rules and of
# MIP-PROTO-46, in the T22, T23 and T24 rows); the T22 row's text. No 2.1 field row changes: spec_version stays 1.2av.
# fix-050 (1.2ba): the published 1.2az annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.5.0 tag,
# frozen/error-codes-1.2az.json, 488 codes), so a new or moved code in src/ changes only the 1.2ba annex (changes12ba.py) and
# MIP_LAYER=12az keeps reproducing 1.2az byte for byte.
import os
import changes12as as AS
import changes12av as AV
import changes12ay as AY

VERSION = "1.2az"
OUT_NAME = "riftseal-mip-v1.2az.md"

FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2az.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2az snapshot (the v0.5.0 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)

HEADER_OLD = AY.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2az — wire identifier riftseal-mip/1.0 — supersedes 1.2ay"

RELEASE = ("the items of section 17.10: the deployment gate, the custom deployment protection rule of a GitHub environment as a second "
           "consumption point of the hosted path (the deploy target of MIP-OBJ-40 and MIP-PROTO-46, the new rules MIP-GIT-32…MIP-GIT-37, "
           "the decision U-223 and the new tests MIP-CONF-947…MIP-CONF-956; outside the 2.1 table)")

OBJ_40_OLD = "); for an MCP/HTTP target {`provider`, `host`, `route_template`};"
OBJ_40_NEW = ("); for a deploy target (1.2az, U-223: a workflow job that waits on a GitHub environment's custom deployment protection rule) "
              "{`repository_id`, `installation_id`, `environment`} (the `target_scope_hash` input is these three; `repository_full_name` "
              "is informational as for a git target); for an MCP/HTTP target {`provider`, `host`, `route_template`};")
PROTO_46_OLD = "for an MCP/HTTP target the `host` ∈ `scope.hosts` (lowercase, exact match); on a mismatch E_MANDATE_SCOPE"
PROTO_46_NEW = ("for an MCP/HTTP target the `host` ∈ `scope.hosts` (lowercase, exact match); for a deploy target (1.2az) the repo is the "
                "`scope.repo` (`repository_full_name`) and the run the deployment waits in came from `refs/heads/<scope.branch>` (the ref "
                "of the consumption point's pending deployment the binding names), so another branch or a tag gets no Permit; the "
                "environment is not a mandate field (U-223); on a mismatch E_MANDATE_SCOPE")

GIT_RULES = [
    ("| MIP-GIT-32 | MUST | The deployment gate (1.2az): on hosted git a workflow job that references an environment with the "
     "consumption point's App as its custom deployment protection rule waits, with the environment's secrets, until the App answers "
     "(GitHub: the `deployment_protection_rule` event; the callback POST /repos/{owner}/{repo}/actions/runs/{run_id}/deployment_protection_rule "
     "with `environment_name` and `state` `approved` or `rejected`, 204). The event makes a pending record without a Permit (the "
     "commit `sha`, the `tree_sha256` of its tree per MIP-GIT-9 read through the check App, the `ref`, the run and the environment), kept "
     "next to the store so that it survives a restart. The binding of a deployment is the deploy binding: its `action_digest` is the "
     "2.2 `action-digest` of ['deploy', `repository_id`, `environment`, `sha`, `tree_sha256`] and its `atomicity_domain` names the run "
     "(`github:<owner>/<repo>#deploy-<run_id>-<environment>`), so the package of one run is not another run's. The consumption is the "
     "activation (MIP-PROTO-42, the consumption point's own kind: a fresh nonce, no git OIDs, `run_id` `deploy-<run_id>-<environment>`) "
     "whose effect is the callback with `state` `approved`; the callback is sent only after a successful activation. One run and "
     "environment have one jti: a second event for the pair reads the record, a second Permit for it is refused, a new run is a new "
     "record and needs a new Permit. The receipt is `enforcement: observe`, `outcome: REQUEST_DISPATCHED`, `new_tip_oid` and the "
     "`observed_*` fields null, and its `proves` ceiling is `decision`; its bundle and sidecar are published as MIP-GIT-30 and "
     "MIP-GIT-31 say, and the deployment's data (run, environment, sha, ref, the deployment's id or null, the callback's status) "
     "unsigned in `deploy.json` beside them, once per jti. | 1.2az; U-223; MIP-GIT-30; MIP-GIT-31; MIP-PROTO-42; docs.github.com "
     "(custom deployment protection rules, measured 2026-12-27) |"),
    ("| MIP-GIT-33 | MUST | The decision on a deployment is human, through the approvals of MIP-DEF-20: a deploy target takes no "
     "automatic Permit, also under an interactive pattern the mandate allows, because the callback is neither idempotent nor reversible "
     "(MIP-UI-1); a request without the approvals is E_HUMAN_PENDING. | 1.2az; MIP-UI-1; MIP-UI-3 |"),
    ("| MIP-GIT-34 | MUST | The gate's own window: a pending record lives at most `RIFTSEAL_RUNTIME_DEPLOY_WAIT_S` seconds (default "
     "3600, 1 to 86400, below GitHub's 30 days), then the callback is `state` `rejected` with the comment \"RiftSeal: no decision within "
     "<N> s\"; when the approvers give no Permit the callback is `state` `rejected` with \"RiftSeal: no Permit (the approvers gave "
     "none)\". Either way nothing is consumed, no receipt is written, and one `deploy_rejected` alert names the run and the cause. The "
     "Permit's TTL (MIP-OBJ-4) counts only from its issuance after the decision. | 1.2az; MIP-OBJ-4 |"),
    ("| MIP-GIT-35 | MUST | A callback that fails (an HTTP status other than 204, or no answer) is one `deploy_callback_failed` alert "
     "for the run, and the callback is sent again with the same body until GitHub takes it; the Permit stays consumed (the record "
     "ATTEMPTED until the callback's 204, then COMMITTED and the receipt), and no second Permit is issued for the run. | 1.2az; "
     "MIP-PROTO-12 |"),
    ("| MIP-GIT-36 | MUST | The check App carries Actions: read and Deployments: read and write and is subscribed to the "
     "`deployment_protection_rule` event; the preflight measures both (a missing permission or event fails it by name). A deployment "
     "obligation, as MIP-GIT-8: the environment names the App as its custom deployment protection rule, and the bypass of the "
     "environment's protection rules by administrators is disabled. | 1.2az; MIP-GIT-8; docs.github.com (measured 2026-12-27) |"),
    ("| MIP-GIT-37 | MUST | The status reports (a callback without `state`): at most two per run and environment, \"RiftSeal: "
     "awaiting an operator decision\" when the pending record is made and the receipt bundle's URL after the receipt, each at most 1024 "
     "characters (GitHub takes at most 10). | 1.2az |"),
]
GIT_TRACE = [
    "| MIP-GIT-32 | MUST | MIP-CONF-947, MIP-CONF-950, MIP-CONF-954, MIP-CONF-955 | app | — | T22, T23 | integration |",
    "| MIP-GIT-33 | MUST | MIP-CONF-956 | app | — | T24 | issuer |",
    "| MIP-GIT-34 | MUST | MIP-CONF-948, MIP-CONF-949 | app | — | T24 | integration |",
    "| MIP-GIT-35 | MUST | MIP-CONF-952 | app | — | T24 | integration |",
    "| MIP-GIT-36 | MUST | MIP-CONF-953 | app | — | T23 | integration |",
    "| MIP-GIT-37 | MUST | MIP-CONF-947, MIP-CONF-952 | app | — | T24 | integration |",
]
CONF_ROWS = [
    (947, "positive", "T22", "The deployment gate, approved: the deployment_protection_rule event makes a pending record without a Permit and one status report; the Permit for it, with two approvals, is consumed with the run_id `deploy-<run_id>-<environment>`, the callback is `approved` (204), the receipt is `observe`, `REQUEST_DISPATCHED`, `proves` `decision`, its bundle, sidecar and `deploy.json` are on the receipt ref, a second status report names the bundle, and the verifier reads the bundle with exit 0 (MIP-GIT-32, MIP-GIT-37)."),
    (948, "negative", "T24", "The approvers give no Permit: the callback is `rejected` with the fixed comment, nothing is consumed, no receipt, one `deploy_rejected` alert (MIP-GIT-34)."),
    (949, "negative", "T24", "The gate's own window: a pending record past `RIFTSEAL_RUNTIME_DEPLOY_WAIT_S` is answered `rejected` \"no decision within N s\" with one alert; the variable takes 1 to 86400, default 3600 (MIP-GIT-34)."),
    (950, "negative", "T22", "One run and environment, one jti: a second event for the run reads the record, a second Permit for it is refused, the first run's Permit for a re-run of the same commit is refused (its atomicity domain names the other run), a re-run with a new run_id needs a new Permit (MIP-GIT-32)."),
    (951, "negative", "T23", "A deployment from another branch or from a tag: the Permit request is E_MANDATE_SCOPE, `target_scope`, naming the ref (MIP-PROTO-46)."),
    (952, "fault injection", "T24", "A callback answered HTTP 502: one `deploy_callback_failed` alert, the Permit consumed and the record ATTEMPTED, the next tick sends the same body; then COMMITTED and the receipt, and the status reports stay two (MIP-GIT-35, MIP-GIT-37)."),
    (953, "negative", "T23", "The check App without Actions: read and without the `deployment_protection_rule` event: the preflight fails naming the permission and the event (MIP-GIT-36)."),
    (954, "negative", "T24", "A policy and mandate signed before the deploy translator: the Permit request for a deploy binding is refused, the translator is not pinned (MIP-GIT-32, MIP-DEF-21)."),
    (955, "positive", "T24", "The pending record survives a restart: the event in one serve, the Permit and the consumption in the next, the callback approved once (MIP-GIT-32)."),
    (956, "negative", "T24", "A deploy Permit request without approvals: E_HUMAN_PENDING naming that a deploy target takes no automatic Permit (MIP-GIT-33)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2az |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
T_ROWS = {t: [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t] for t in ("T22", "T23", "T24")}

T22_OLD = "| T22 | propagating effect (CI, webhook) unmodeled |"
T22_NEW = ("| T22 | propagating effect (CI, webhook) unmodeled; the deployment gate's consumption point is modeled (1.2az, MIP-GIT-32), the "
           "propagation after the deployment's job is not |")

U_223 = ("| U-223 | decision (wording) | MIP-OBJ-40, MIP-PROTO-46, MIP-GIT-32 (deploy-gate-1): the deploy target. The environment a "
         "deployment waits on travels in the Permit's `target_scope` {`repository_id`, `installation_id`, `environment`} and in the "
         "unsigned `deploy.json` beside the receipt, not in the mandate's scope and not in the receipt: both are 2.1 objects whose field "
         "lists are closed, and this release keeps the table version 1.2av. The mandate binds the repo and the branch the run came from "
         "(MIP-PROTO-46); which environments may be deployed is bound by the approved package and the environment's own protection "
         "rule, not by a mandate field. The receipt says `REQUEST_DISPATCHED` with `enforcement: observe`: it does not say that the "
         "job ran, and the propagation after the job stays unmodeled (T22). |")

ITEMS_17_10 = [
    ("Objects", "normative", "MIP-OBJ-40: the deploy target_scope {`repository_id`, `installation_id`, `environment`} (1.2az, U-223)"),
    ("Issuer", "normative", "MIP-PROTO-46: the deploy branch, the repo `scope.repo` and the run from `refs/heads/<scope.branch>`"),
    ("GIT", "normative", "MIP-GIT-32…MIP-GIT-37: the deployment protection rule's callback as a consumption point, one jti per run "
     "and environment, the human decision, the gate's own window and the refusal, the callback's retry, the App's permissions, event "
     "and the environment's deployment obligations, the status reports"),
    ("Decisions", "normative", "U-223: the environment in the target_scope and beside the receipt, not in the mandate or the receipt"),
    ("Threats", "wording", "T22: the deployment gate's consumption point is modeled, the propagation after the job is not"),
    ("Tests", "normative", "MIP-CONF-947…MIP-CONF-956: the approved path, the refusal, the window, one jti per run, another ref, a "
     "failed callback, the preflight, the unpinned translator, the restart, the human decision"),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2ay supersedes 1.2ax: the items of section 17.9:",
     "MIP 1.2az supersedes 1.2ay: " + RELEASE + ". MIP 1.2ay supersedes 1.2ax: the items of section 17.9:"),
    ("- **Version.** This file is MIP 1.2ay, which supersedes 1.2ax (1.2ax supersedes 1.2aw, ",
     "- **Version.** This file is MIP 1.2az, which supersedes 1.2ay (1.2ay supersedes 1.2ax, 1.2ax supersedes 1.2aw, "),
    (OBJ_40_OLD, OBJ_40_NEW),
    (PROTO_46_OLD, PROTO_46_NEW),
    (T22_OLD, T22_NEW),
]


def _add_to_trace(text, prefix, ids):
    """Appends `ids` to the test cell (the third) of the one trace row that starts with `prefix`."""
    lines = text.split("\n")
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    assert len(hits) == 1, f"changes12az: {len(hits)} lines start with {prefix[:70]!r}"
    cells = lines[hits[0]].split(" | ")
    cells[2] = cells[2] + ", " + ", ".join(ids)
    lines[hits[0]] = " | ".join(cells)
    return "\n".join(lines)


def apply(ay_text):
    """The 1.2az text from the 1.2ay text."""
    text = ay_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12az: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.10 1.2ay → 1.2az", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_10)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-GIT-31 | MUST | The evidence sidecar on the receipt ref", "\n".join(GIT_RULES))
    text = AV._after_line(text, "| MIP-GIT-31 | MUST | MIP-CONF-928", "\n".join(GIT_TRACE))
    text = AV._after_line(text, "| MIP-CONF-946 | ", CONF_LINES)
    text = AV._after_line(text, "| U-222 | ", U_223)
    text = _add_to_trace(text, "| MIP-PROTO-46 | MUST | MIP-CONF-246", ["MIP-CONF-951"])
    for t, ids in T_ROWS.items():
        prefix = T22_NEW[:-2] if t == "T22" else {"T23": "| T23 | violation of writer-exclusivity (external writer) |", "T24": "| T24 | lying projection of a hosted issuer |"}[t]
        text = AV._append_to_line(text, prefix, ids)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """deploy-gate-1: 1.2az adds MIP-GIT-32…MIP-GIT-37 (MUST) and ten tests (MIP-CONF-947…MIP-CONF-956)."""
    kw = dict(stats["keywords"])
    kw["MUST"] = kw.get("MUST", 0) + len(GIT_RULES)
    area = dict(stats["per_area"])
    area["GIT"] = area.get("GIT", 0) + len(GIT_RULES)
    return dict(stats, rules=stats["rules"] + len(GIT_RULES), keywords=kw, per_area=area, tests=stats["tests"] + len(NEW_CONF),
                must_total=stats["must_total"] + len(GIT_RULES))
