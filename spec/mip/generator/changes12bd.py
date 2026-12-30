# MIP 1.2bd (gitea-gate-1): the Gitea required status check gate, a commit status context of a branch protection as a decision-side
# consumption point (cp-gitea-1), on top of 1.2bc (changes12bc.py), and the four review-061 notes of the Claude Code hook gate.
#
# apply() takes the 1.2bc text that gen.py composes in memory (changes12bc.apply, with the frozen 1.2bc annex,
# frozen/error-codes-1.2bc.json, the src/ error codes of the v0.6.1 tag) and changes the version label (the header line, the release
# sentence and the Version item of section 0), adds the area FORGE to the identifier list, adds section 6.2 (the new rules
# MIP-FORGE-1…MIP-FORGE-8) after the HOOK rules, their trace rows after MIP-HOOK-9's, the text of MIP-OBJ-40 (the Gitea repository as a
# self-hosted git target), MIP-DEF-19 (cp-gitea-1), the T22 row, MIP-GIT-23 (the Gitea gate's count), MIP-HOOK-4 and MIP-HOOK-5
# (review-061), the decisions U-230, U-231 and U-232, section 17.14 and the new tests MIP-CONF-1007…MIP-CONF-1026, and regenerates
# annex 18 from the live grep of src/. MIP_LAYER=12bc keeps reproducing 1.2bc byte for byte.
# The section is 6.2, a subsection of 6 (GIT) after 6.1 (HOOK), for the reason changes12bb.py gives: a new `## N.` would renumber
# sections 7 to 18. No 2.1 field row changes: spec_version stays 1.2av; no 2.2 label is added; the target is the self-hosted shape
# of MIP-OBJ-40, the binding the git binding of MIP-GIT-9 and the translator git/3, all unchanged.
# tool-gate-1 (1.2be): the published 1.2bd annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.7.0 tag,
# frozen/error-codes-1.2bd.json, 488 codes), so a new or moved code in src/ changes only the 1.2be annex (changes12be.py) and
# MIP_LAYER=12bd keeps reproducing 1.2bd byte for byte.
import os

import changes12aq as AQ
import changes12as as AS
import changes12av as AV
import changes12bb as BB
import changes12bc as BC

VERSION = "1.2bd"
OUT_NAME = "riftseal-mip-v1.2bd.md"
FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2bd.json")

HEADER_OLD = BC.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2bd — wire identifier riftseal-mip/1.0 — supersedes 1.2bc"

RELEASE = ("the items of section 17.14: the Gitea required status check gate, a commit status context of a branch protection as a "
           "decision-side consumption point (the new area FORGE, section 6.2, the rules MIP-FORGE-1…MIP-FORGE-8; the Gitea repository as a "
           "self-hosted git target of MIP-OBJ-40; MIP-DEF-19; MIP-GIT-23; the decisions U-230, U-231 and U-232), the review-061 notes of "
           "the hook gate (MIP-HOOK-4: one serve per hook directory, a consuming record whose store record is in another state, the "
           "service side's deadline of a request line; MIP-HOOK-5: the first word of the command is node), and the new tests "
           "MIP-CONF-1007…MIP-CONF-1026; outside the 2.1 table")

SRC_SWAGGER = "gitea.com/swagger.v1.json, info.version 29.0.0+dev-661-gf2968818eb (measured 2026-12-29)"
SRC_PROTECT = "docs.gitea.com/usage/access-control/protected-branches (measured 2026-12-29)"
SRC_WEBHOOKS = "docs.gitea.com/usage/repository/webhooks (measured 2026-12-29)"
SRC_FORGEJO = "forgejo.org/docs/latest/user/repository/webhooks (measured 2026-12-29)"
SRC_API = "docs.gitea.com/development/api-usage (measured 2026-12-29)"
SRC_OAUTH = "docs.gitea.com/development/oauth2-provider (measured 2026-12-29)"

FORGE_INTRO = [
    "",
    "### 6.2 FORGE: the Gitea required status check gate (1.2bd)",
    "",
    "A pull request head on a Gitea repository whose protected branch requires the status context `riftseal` is a binding, decided by "
    "the approvers and consumed at the gate's consumption point `cp-gitea-1`; the issuer runs in the gate's own process. Each rule names "
    "its platform: Gitea is measured from the swagger and the documentation pages named in its reference column; Forgejo and GitLab are "
    "not measured. The routes are named by their swagger operationId and the line of that operationId in the measured swagger.",
    "",
    "| Identifier | Keyword | Rule | Reference |",
    "|---|---|---|---|",
]

FORGE_RULES = [
    ("| MIP-FORGE-1 | MUST | (Gitea) The target: the Permit's `target_scope` is the self-hosted git target of MIP-OBJ-40 {`repo_url_hash` "
     "over the canonical form of the repository URL `<server>/<owner>/<repo>`, `server_identity_hash` over the DER SPKI of the Gitea "
     "server's pinned TLS key, `ref` `refs/heads/<protected branch>`}; the `clone_url` of GET /repos/{owner}/{repo} (`repoGet`, line "
     "6136) is that URL in canonical form, else the gate does not start. The binding's `repository_id` is `Repository.id` (U-232). The "
     "gate's REST client sends the bot token only over a TLS connection whose server key is the pin; to a server with another key "
     "nothing is sent. A Permit is issued only when the canonical form of the mandate's `scope.repo` gives the `repo_url_hash` and the "
     f"`ref` is `refs/heads/<scope.branch>` (MIP-PROTO-46, its git branch, unchanged). | 1.2bd; MIP-OBJ-40; MIP-PROTO-46; U-232; {SRC_SWAGGER} |"),
    ("| MIP-FORGE-2 | MUST | (Gitea) The binding: the git binding of MIP-GIT-9, its `action_digest` the 2.2 `action-digest` of ['git', "
     "`repository_id`, `ref`, `parent_oid`, `tree_sha256`]: `parent_oid` is the protected branch's head at the event (GET "
     "git/refs/heads/{branch}, `repoListGitRefs`, line 10576), `tree_sha256` the canonical tree of the PR's head commit (GET git/commits, "
     "`repoGetSingleCommit`, line 10370; GET git/trees recursive, `GetTree`, line 10662, read over its pages while `truncated` is true; "
     "GET git/blobs, `GetBlob`, line 10327). A listing still truncated after 100 pages, or a page without the `truncated` flag, is "
     "refused by name and nothing is asked of the approvers. The git/3 material carries the changed paths against the parent's tree. "
     "The `atomicity_domain` is `gitea:<host>/<owner>/<repo>#pr-<number>-<head_sha>`. A new head sha is a new binding with its own "
     "record and decision: the earlier record is superseded, its status stays on the old sha, and an earlier record already consumed "
     f"ends with a `REQUEST_DISPATCHED` receipt. | 1.2bd; MIP-GIT-9; MIP-XLT-12; {SRC_SWAGGER} |"),
    ("| MIP-FORGE-3 | MUST | (Gitea) The webhook: a delivery is taken only when `X-Gitea-Signature` is the HMAC-SHA256 of the raw body "
     "under the configured secret in lowercase hex without a prefix, compared in constant time; when `X-Forgejo-Signature` or "
     "`X-Forgejo-Event` is there beside the Gitea name, the two values are equal, else the delivery is refused (HTTP 401, no record). A "
     "delivery of another repository (`repository.full_name`) or of another host is IGNORED and the log names it. A `pull_request` "
     "event with `action` `opened`, `reopened` or `edited`, and a push to the head branch of a PR the gate has a record of, start an "
     "evaluation; a `pull_request` `closed` and a push to the protected ref are observations (MIP-FORGE-4). The head sha is read with "
     "GET pulls/{index} (`repoGetPullRequest`, line 17265, `head.sha`), not from the payload (U-231); a PR whose `base.ref` is not the "
     "protected branch, or that is not open, is ignored; an edited PR with the head of its record is the same record. | 1.2bd; U-231; "
     f"{SRC_WEBHOOKS}; {SRC_FORGEJO}; {SRC_SWAGGER} |"),
    ("| MIP-FORGE-4 | MUST | (Gitea) The flow: the evaluation makes a record written durably before any other step, and a commit status "
     "(POST statuses/{sha}, `repoCreateStatus`, line 19675) `pending` with `context` `riftseal` and the description \"RiftSeal: awaiting "
     "an operator decision\" (`target_url` the configured receipt URL when one is named); the package is sealed over the binding, the "
     "approver service renders it with git/3 and the approvers decide; the Permit of the issuer in the gate's process is a human "
     "decision (the gate sends no interactive pattern; the issuer's rule is unchanged); its consumption at `cp-gitea-1` (activation, "
     "then ATTEMPTED, MIP-PROTO-11) has the status `success` as its effect, whose HTTP 201 is written on the record before the store's "
     "COMMITTED with `REQUEST_DISPATCHED`. Then the gate reads the status back (GET commits/{ref}/status, `repoGetCombinedStatusByRef`, "
     "line 9444): a `riftseal` status whose creator is not the bot user is one `gitea_context_foreign` alert. Without a Permit, or at the "
     "window's end, the status is `failure` (\"RiftSeal: no Permit\", \"RiftSeal: no decision within N s\") with one `gitea_rejected` "
     "alert, and nothing is consumed. The merge is observed by a push to the protected ref whose `after` is the PR's `merge_commit_sha` "
     "(`observed_via` `push`) or by GET pulls/{index} at the tick with `merged` true (`observed_via` `poll`): the receipt's `outcome` is "
     "TRANSITION_OBSERVED with the merge commit as `observed_tip_oid`, while the store keeps the consumption's `REQUEST_DISPATCHED`; a "
     "PR closed without a merge, or a new head, gives a receipt with `REQUEST_DISPATCHED`. The receipt, its bundle, the sidecar "
     "(`pr_source` `gitea_pull_request`) and the unsigned `gitea.json` (format `riftseal-gitea/1`: `host`, `owner`, `repo`, "
     "`repository_id`, `pr_number`, `head_sha`, `base_ref`, `context`, `status_creator`, `merged`, `merge_commit_sha`, `observed_via`) "
     "are written to the gate's local `receipts/` directory; no receipt ref is written. After a stop the record goes on by the store's "
     "record of its jti (the pattern of U-229): ATTEMPTED with the 201 on the record is committed without a second status, ATTEMPTED "
     "without it sends the success again, and no store record or another state is refused with the `failure` status. | 1.2bd; "
     f"MIP-PROTO-11; MIP-PROTO-12; MIP-OBJ-39; U-229; {SRC_SWAGGER} |"),
    ("| MIP-FORGE-5 | MUST | (Gitea) The window and the fail-closed path: a record lives at most `RIFTSEAL_GITEA_WAIT_S` seconds (default "
     "3600, 1 to 86400, the bounds of MIP-GIT-34) and the tick runs every 15 s; a Permit that comes after the window is not consumed. "
     "The protection page says that each pattern must match at least one context on the pull request's head commit and that all "
     "matches must pass, so without the gate's `success` the merge does not go. The gate does not start, naming the reason, when the "
     "protected branch has no protection (GET branch_protections/{name}, `repoGetBranchProtection`, line 8645, HTTP 404), when "
     "`enable_status_check` is not true, or when `status_check_contexts` does not name `riftseal`. The bypasses stay and are counted "
     "by MIP-FORGE-6: the repository admins unless `block_admin_merge_override` is true (the page: remove the automatic bypass for "
     "repository admins), and with `enable_bypass_allowlist` the users and teams of `bypass_allowlist_usernames` and "
     "`bypass_allowlist_teams` (the page: they bypass approvals, status checks and protected file rules when merging). One serve runs "
     f"per gate directory. | 1.2bd; MIP-GIT-34; {SRC_PROTECT}; {SRC_SWAGGER} |"),
    ("| MIP-FORGE-6 | MUST NOT | (Gitea) The Gitea gate's receipt does not claim more than the decision: `enforcement` is `observe` "
     "(`required_check_post` is of the GitHub merge queue with an attesting store, MIP-GIT-17), `proves` at most `decision` (MIP-VER-16 "
     "(1)), OBSERVE_ONLY. Its inventory is read with the bot token: collaborators whose permission is write, admin or owner "
     "(`repoGetRepoPermissions`, line 9303), teams whose permission is write, admin or owner (`repoListTeams`, line 20253), deploy keys "
     "with `read_only` false (`repoListKeys`, line 14642), the protection's bypass users and teams with `enable_bypass_allowlist`, its "
     "push allowlist with `enable_push` and `enable_push_whitelist`, and `block_admin_merge_override` false as one writer; the bot user "
     "is not counted. `writers_outside_executor_at_consumption` is that count; a read that fails is `unknown`, a transient refusal at "
     "the activation as on the hosted path (the hook gate's exception of MIP-HOOK-6 is not the Gitea gate's), and the record keeps its "
     "Permit within the window; INVENTORY_CLEAN only with 0 writers, so only with `block_admin_merge_override` true. | 1.2bd; "
     f"MIP-GIT-17; MIP-GIT-23; MIP-VER-16; MIP-OBJ-41; {SRC_SWAGGER}; {SRC_PROTECT} |"),
    ("| MIP-FORGE-7 | MUST | (Gitea) The identity: the status context is not bound to an identity (U-230): whoever may write commit "
     "statuses on the repository writes the `riftseal` context too, so the gate reads its status back, `gitea.json` names the creator, "
     "and the ceiling is `decision`. The bot token is on the gate's machine and the sandbox does not reach it (the counterpart of "
     "MIP-GIT-8); the gate's configuration holds the token file's path, never the token, and no output of the gate prints the token or "
     "the webhook secret. The token sends `Authorization: token`; its scopes are `write:commitstatus` for the status (the scope page: "
     "report commit statuses, included in `write:repository`) and `read:repository` for the reads (view files, releases and "
     "collaborators); the scope that the branch protection, hooks and teams reads need is not named by the pages and is not measured. "
     f"| 1.2bd; U-230; MIP-GIT-8; {SRC_API}; {SRC_OAUTH} |"),
    ("| MIP-FORGE-8 | MUST | (Forgejo: not measured; GitLab: not measured) The Forgejo header pair is handled as MIP-FORGE-3 says; the "
     "Forgejo API is not measured and the gate states nothing of a Forgejo server beyond its webhook headers. The GitLab path (the "
     f"commit status and the \"Pipelines must succeed\" setting) is not part of this release. | 1.2bd; {SRC_FORGEJO} |"),
]
N_MUST = sum(1 for r in FORGE_RULES if " | MUST | " in r[:26])
N_MUST_NOT = sum(1 for r in FORGE_RULES if " | MUST NOT | " in r[:30])

FORGE_TRACE = [
    "| MIP-FORGE-1 | MUST | MIP-CONF-1011, MIP-CONF-1018, MIP-CONF-1025 | gitea-gate | — | T1, T24 | consumption point |",
    "| MIP-FORGE-2 | MUST | MIP-CONF-1011, MIP-CONF-1014, MIP-CONF-1021 | gitea-gate | — | T3, T12 | consumption point |",
    "| MIP-FORGE-3 | MUST | MIP-CONF-1011, MIP-CONF-1015, MIP-CONF-1016, MIP-CONF-1024 | gitea-gate | — | T1 | consumption point |",
    "| MIP-FORGE-4 | MUST | MIP-CONF-1011, MIP-CONF-1012, MIP-CONF-1022, MIP-CONF-1023 | gitea-gate | — | T1, T22 | consumption point |",
    "| MIP-FORGE-5 | MUST | MIP-CONF-1013, MIP-CONF-1018, MIP-CONF-1026 | gitea-gate | — | T22 | consumption point |",
    "| MIP-FORGE-6 | MUST NOT | MIP-CONF-1011, MIP-CONF-1019, MIP-CONF-1020, MIP-CONF-1026 | gitea-gate | — | T23 | consumption point |",
    "| MIP-FORGE-7 | MUST | MIP-CONF-1017, MIP-CONF-1025, MIP-CONF-1026 | gitea-gate | — | T23 | consumption point |",
    "| MIP-FORGE-8 | MUST | MIP-CONF-1024 | gitea-gate | — | T1 | consumption point |",
]

CONF_ROWS = [
    (1007, "negative", "T22", "One serve per hook directory: while a serve runs a second serve on the directory stops by name and starts nothing; after the first one closes its pid file is gone and a serve starts again; the pid file of a process that is gone is taken over (MIP-HOOK-4)."),
    (1008, "fault injection", "T22", "A consuming hook record whose store record is RECONCILING after a stop: the tick refuses it with one `hook_rejected` alert naming the store state, and a second tick writes nothing more (MIP-HOOK-4)."),
    (1009, "negative", "T22", "riftseal-hook check (b): the printed entries pass with the node path they name and with a path to the same file; a relative node, another program, or a path that names no file fail naming the node path the check wants (MIP-HOOK-5)."),
    (1010, "negative", "T22", "A connection that sends part of a request line without a newline is closed by the hook service after its deadline (the window + 60 s by default); a line that ends before it is answered (MIP-HOOK-4)."),
    (1011, "positive", "T22", "The Gitea gate's full path on the mock: pull_request opened, the head sha from GET pulls/{index} and not from the payload, the status pending, the git/3 render, the Permit with the self-hosted target consumed by the status success (201, COMMITTED), the push of the merge commit TRANSITION_OBSERVED via push; the receipt observe, proves decision, verifier exit 0, the sidecar valid, INVENTORY_CLEAN with 0 writers, gitea.json with its thirteen fields (MIP-FORGE-1, MIP-FORGE-2, MIP-FORGE-3, MIP-FORGE-4, MIP-FORGE-6)."),
    (1012, "negative", "T1", "The approvers veto: the status failure \"RiftSeal: no Permit\", the record refused, one `gitea_rejected` alert, nothing consumed, no receipt (MIP-FORGE-4)."),
    (1013, "negative", "T22", "No decision within RIFTSEAL_GITEA_WAIT_S: the status failure \"RiftSeal: no decision within N s\", nothing consumed; a pending record past its window after a restart is refused at the tick the same way; the window takes 1 to 86400, default 3600 (MIP-FORGE-5)."),
    (1014, "negative", "T3", "A new head after the consumption: the old record ends superseded with a REQUEST_DISPATCHED receipt (merged false), its status stays on the old sha; the new head gets its own record, decision and Permit; an edited event with the same head is the same record (MIP-FORGE-2)."),
    (1015, "negative", "T1", "A webhook delivery with a wrong signature, without one, or signed over other bytes is HTTP 401 with no record; the signed delivery makes the pending record (MIP-FORGE-3)."),
    (1016, "negative", "T1", "An event of another repository, or of the same name on another host, is IGNORED with a log line naming it, and nothing is read or written (MIP-FORGE-3)."),
    (1017, "negative", "T23", "A riftseal status on the head written by another user: read back after the consumption, one `gitea_context_foreign` alert names the creator, and gitea.json's status_creator names it; the receipt stays proves decision (MIP-FORGE-7)."),
    (1018, "negative", "T22", "riftseal-gitea serve without a branch protection, with enable_status_check false, or without the context riftseal stops by name before the store is opened; with it the serve starts after the re-attestation, a second serve stops by name, and a signed delivery to its listener makes the record (MIP-FORGE-5, MIP-FORGE-1)."),
    (1019, "measurement", "T23", "The inventory's writers: block_admin_merge_override false, a write collaborator, a write team and a deploy key not read only are counted, the bot and a read-only key are not; the receipt's writer count is 4 and it carries no INVENTORY_CLEAN (MIP-FORGE-6)."),
    (1020, "fault injection", "T23", "An inventory read that fails is unknown: the Permit says unknown, the activation is refused with retry allowed, nothing is consumed and the record keeps its Permit; once the inventory reads, the tick consumes within the window (MIP-FORGE-6)."),
    (1021, "negative", "T12", "A tree listing that stays truncated is refused at the event by name (the status failure names the tree, no package, no approval request); a tree listed over several pages is read whole (MIP-FORGE-2)."),
    (1022, "fault injection", "T22", "A status success not taken leaves the store ATTEMPTED and the restarted gate sends it again and commits; a stop after the 201 and before the store's COMMITTED commits without a second status; a consuming record without a store record is refused with the status failure and one alert (MIP-FORGE-4)."),
    (1023, "positive", "T22", "The merge observed without a webhook: a PR read merged at the tick is TRANSITION_OBSERVED via poll with the merge commit as observed_tip_oid; a PR closed without a merge ends with a REQUEST_DISPATCHED receipt, merged false; one receipt chain (MIP-FORGE-4)."),
    (1024, "negative", "T1", "X-Forgejo-Signature or X-Forgejo-Event with a value other than the Gitea header's is refused; the same values, or the Forgejo names alone, are taken (MIP-FORGE-8, MIP-FORGE-3)."),
    (1025, "negative", "T24", "The client over a real TLS connection: the request with the token reaches a server whose key is the pin; a server with another key gets no request and the client names the key's sha256; an http URL is refused; the server identity is the SHA-256 of the pin's SPKI (MIP-FORGE-1, MIP-FORGE-7)."),
    (1026, "negative", "T22", "riftseal-gitea init writes a new gate directory (0700, the webhook secret 0600 and not printed, the token file's path and never the token) and refuses an existing one; check (a) to (g) PASS with the webhook and the admins' override removed, (h) SKIP; block_admin_merge_override false FAILs (e), no webhook FAILs (f), an unreadable inventory FAILs (g) (MIP-FORGE-5, MIP-FORGE-6, MIP-FORGE-7)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2bd |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
T_PREFIX = {
    "T1": "| T1 | compromised model, write outside the mandate |",
    "T3": "| T3 | Permit replay |",
    "T12": "| T12 | translator manipulation, rendering ≠ signed hash |",
    "T23": "| T23 | violation of writer-exclusivity (external writer) |",
    "T24": "| T24 | lying projection of a hosted issuer |",
}
TRACES = [
    ("| MIP-HOOK-4 | MUST | MIP-CONF-968", ["MIP-CONF-1007", "MIP-CONF-1008", "MIP-CONF-1010"]),
    ("| MIP-HOOK-5 | MUST | MIP-CONF-970", ["MIP-CONF-1009"]),
    ("| MIP-GIT-23 | MUST | MIP-CONF-227", ["MIP-CONF-1019"]),
]

AREAS_OLD = "areas: OBJ, WIRE, PROTO, SEAL, VER, GIT, HOOK, MCP,"
AREAS_NEW = "areas: OBJ, WIRE, PROTO, SEAL, VER, GIT, HOOK, FORGE, MCP,"
OBJ_40_OLD = "`repo_url_hash`, `server_identity_hash`, `ref` on a self-hosted server); for a deploy target"
OBJ_40_NEW = ("`repo_url_hash`, `server_identity_hash`, `ref` on a self-hosted server; (1.2bd, MIP-FORGE-1) a Gitea repository behind the "
              "Gitea gate is a self-hosted git target of this shape, its `server_identity_hash` over the pinned TLS key of the Gitea "
              "server); for a deploy target")
DEF_19_OLD = "the Claude Code hook gate (`cp-hook-1`, on the developer's machine, part of the executor side);"
DEF_19_NEW = ("the Claude Code hook gate (`cp-hook-1`, on the developer's machine, part of the executor side) and (1.2bd, MIP-FORGE-4) "
              "the Gitea gate (`cp-gitea-1`, on the gate's machine, part of the executor side);")
T22_OLD = "the hook gate's consumption point is a decision-side point (1.2bb, MIP-HOOK-4), the tool's effect after it is not modeled |"
T22_NEW = ("the hook gate's consumption point is a decision-side point (1.2bb, MIP-HOOK-4), the tool's effect after it is not modeled; "
           "the Gitea gate's consumption point is a decision-side point (1.2bd, MIP-FORGE-4), the merge after it is observed, not "
           "consumed |")
GIT_23_OLD = ("`writers_outside_executor` = 0 at consumption (1.2as U-194). | internal rationale (step (b) of the observation phase); "
              "1.2as U-194 |")
GIT_23_NEW = ("`writers_outside_executor` = 0 at consumption (1.2as U-194). (1.2bd) The Gitea gate (MIP-FORGE-6) counts its writers "
              "from the Gitea inventory and writes the count into its receipt; it is a decision-side point whose receipt is `observe` "
              "with `proves` at most `decision`, so a count above 0 does not stop its consumption, and its receipt carries "
              "`INVENTORY_CLEAN` only with the count 0. | internal rationale (step (b) of the observation phase); 1.2as U-194; 1.2bd |")
HOOK_4_OLD = "| 1.2bb; 1.2bc; U-229; MIP-PROTO-11; MIP-PROTO-12;"
HOOK_4_NEW = ("(1.2bd) One serve runs per hook directory: a second serve on it stops by name (the serve's pid file). A consuming "
              "record whose store record is in another state than ATTEMPTED after a stop is refused with one `hook_rejected` alert. "
              "The service closes a connection whose request line has not ended within the window + 60 s. | 1.2bb; 1.2bc; 1.2bd; "
              "U-229; MIP-PROTO-11; MIP-PROTO-12;")
HOOK_5_OLD = "(c) wants the service's answer to a ping for the configured workspace. | 1.2bb; 1.2bc;"
HOOK_5_NEW = ("(c) wants the service's answer to a ping for the configured workspace. (1.2bd) (b) wants the command's first word to be "
              "the absolute path of node, the one the check runs with or a path to the same file. | 1.2bb; 1.2bc; 1.2bd;")

U_230 = ("| U-230 | decision (wording) | MIP-FORGE-7, MIP-FORGE-4, MIP-FORGE-6 (gitea-gate-1): the Gitea status context is not bound "
         "to an identity. The status schema names the context the unique context identifier of the status and records its creator, "
         "and the request schema sends no creator; nothing in the measured swagger or pages binds a context to a user or an app, as "
         "GitHub's required check binds the app-id (MIP-GIT-15). A token that may write statuses writes the `riftseal` context too, so "
         "the gate reads its own status back, names a foreign creator in an alert and in `gitea.json`, and its receipt stays at "
         "`decision`. |")
U_231 = ("| U-231 | decision (wording) | MIP-FORGE-3 (gitea-gate-1): the head sha comes from GET pulls/{index}. The webhooks page does not "
         "break the `pull_request` object down to `head.sha` (its text has no `head.sha`), while the swagger's `PullRequest` schema "
         "has `head` of type `PRBranchInfo` with `sha` (\"The commit SHA of the branch head\"); the gate binds the head it reads with "
         "the bot token over the pinned key, not a payload field whose schema is not measured. |")
U_232 = ("| U-232 | decision (wording) | MIP-FORGE-1 (gitea-gate-1): `Repository.id` is the binding's `repository_id`, the "
         "`repo_url_hash` the target's primary identifier. The swagger gives `id` as an int64 without a description, and whether it "
         "stays the same across a rename or a transfer is not measured; the `target_scope_hash` covers the `repo_url_hash` and the "
         "server's pinned key, so a Permit is bound to the repository's URL on that server whatever its id, and the id in the binding "
         "is the one the gate read at its start. |")

ITEMS_17_14 = [
    ("FORGE", "normative", "MIP-FORGE-1…MIP-FORGE-8 (section 6.2): the Gitea target, the binding, the webhook, the flow (status pending, "
     "Permit, ATTEMPTED, status success 201, COMMITTED; failure; the merge observed by push or poll; the receipt and gitea.json), the "
     "window and the fail-closed protection, the ceiling and the inventory, the identity, Forgejo and GitLab not measured"),
    ("Objects", "wording", "MIP-OBJ-40: a Gitea repository is a self-hosted git target"),
    ("Definitions", "wording", "MIP-DEF-19: the Gitea gate is a consumption point"),
    ("GIT", "normative", "MIP-GIT-23: the Gitea gate's count and its receipt"),
    ("HOOK", "normative", "MIP-HOOK-4: one serve per hook directory, a consuming record whose store record is in another state, the "
     "service side's deadline; MIP-HOOK-5: the first word of the command is node (review-061)"),
    ("Threats", "wording", "T22: the Gitea gate's point is decision-side, the merge after it is observed"),
    ("Decisions", "normative", "U-230: the status context is not bound to an identity; U-231: the head sha from GET; U-232: "
     "Repository.id and the repo_url_hash"),
    ("Tests", "normative", "MIP-CONF-1007…MIP-CONF-1026: the four review-061 notes; the Gitea gate's path, refusals, window, new head, "
     "signature, foreign repository, foreign creator, protection, inventory, tree, stops, poll, Forgejo headers, TLS pin, init and check"),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2bc supersedes 1.2bb: ", "MIP 1.2bd supersedes 1.2bc: " + RELEASE + ". MIP 1.2bc supersedes 1.2bb: "),
    ("- **Version.** This file is MIP 1.2bc, which supersedes 1.2bb (1.2bb supersedes 1.2ba, ",
     "- **Version.** This file is MIP 1.2bd, which supersedes 1.2bc (1.2bc supersedes 1.2bb, 1.2bb supersedes 1.2ba, "),
    (AREAS_OLD, AREAS_NEW),
    (OBJ_40_OLD, OBJ_40_NEW),
    (DEF_19_OLD, DEF_19_NEW),
    (T22_OLD, T22_NEW),
    (GIT_23_OLD, GIT_23_NEW),
    (HOOK_4_OLD, HOOK_4_NEW),
    (HOOK_5_OLD, HOOK_5_NEW),
]


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2bd snapshot (the v0.7.0 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)


def apply(bc_text):
    """The 1.2bd text from the 1.2bc text."""
    text = bc_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12bd: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.14 1.2bc → 1.2bd", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_14)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-HOOK-9 | MUST | The material source", "\n".join(FORGE_INTRO + FORGE_RULES))
    text = AV._after_line(text, "| MIP-HOOK-9 | MUST | MIP-CONF-987", "\n".join(FORGE_TRACE))
    text = AV._after_line(text, "| MIP-CONF-1006 | ", CONF_LINES)
    text = AV._after_line(text, "| U-229 | ", U_230 + "\n" + U_231 + "\n" + U_232)
    for prefix, ids in TRACES:
        text = BB._add_to_trace(text, prefix, ids)
    for t, prefix in T_PREFIX.items():
        ids = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t]
        if ids:
            text = AV._append_to_line(text, prefix, ids)
    t22 = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == "T22"]
    text = AV._append_to_line(text, "| T22 | propagating effect (CI, webhook) unmodeled;", t22)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """gitea-gate-1: 1.2bd adds MIP-FORGE-1…MIP-FORGE-8 (seven MUST, one MUST NOT) and 20 tests (MIP-CONF-1007…MIP-CONF-1026)."""
    kw = dict(stats["keywords"])
    kw["MUST"] = kw.get("MUST", 0) + N_MUST
    kw["MUST NOT"] = kw.get("MUST NOT", 0) + N_MUST_NOT
    area = dict(stats["per_area"])
    area["FORGE"] = area.get("FORGE", 0) + len(FORGE_RULES)
    return dict(stats, rules=stats["rules"] + len(FORGE_RULES), keywords=kw, per_area=area, tests=stats["tests"] + len(NEW_CONF),
                must_total=stats["must_total"] + len(FORGE_RULES))
