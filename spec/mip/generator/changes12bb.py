# MIP 1.2bb (hook-gate-1): the Claude Code hook gate, a PreToolUse command hook as a consumption point on the developer's machine, on
# top of 1.2ba (changes12ba.py).
#
# apply() takes the 1.2ba text that gen.py composes in memory (changes12ba.apply, with the frozen 1.2ba annex,
# frozen/error-codes-1.2ba.json) and changes the version label (the header line, the release sentence and the Version item of
# section 0), adds the area HOOK to the identifier list, adds section 6.1 (the new rules MIP-HOOK-1…MIP-HOOK-9) after the GIT rules,
# their trace rows after MIP-GIT-37's, the text of MIP-OBJ-40 (the hook target), MIP-PROTO-46 (the hook branch and the shape that is no
# target), MIP-DEF-19 (the new consumption point), the T22 row, MIP-GIT-32 and MIP-GIT-35 (review-051), the decisions U-225 and U-226,
# section 17.12 and the new tests MIP-CONF-968…MIP-CONF-988, and regenerates annex 18 from the live grep of src/. MIP_LAYER=12ba keeps
# reproducing 1.2ba byte for byte.
# The section is 6.1, a subsection of 6 (GIT), not a new numbered section: a new `## N.` would renumber sections 7 to 18, and the
# section numbers 12.1…12.9, 17.x and 18 are anchors of the generator layers and of the meta tests; the README's rule count reads the
# `## N.` headings, so the HOOK rows count under 1–12.0. No 2.1 field row changes: spec_version stays 1.2av; no 2.2 label is added
# (the two path digests are 2.2 `input` digests).
# fix-060 (1.2bc): the published 1.2bb annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.6.0 tag,
# frozen/error-codes-1.2bb.json, 488 codes), so a new or moved code in src/ changes only the 1.2bc annex (changes12bc.py) and
# MIP_LAYER=12bb keeps reproducing 1.2bb byte for byte.
import os
import changes12aq as AQ
import changes12as as AS
import changes12av as AV
import changes12az as AZ
import changes12ba as BA

VERSION = "1.2bb"
OUT_NAME = "riftseal-mip-v1.2bb.md"

FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2bb.json")


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2bb snapshot (the v0.6.0 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)


HEADER_OLD = BA.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2bb — wire identifier riftseal-mip/1.0 — supersedes 1.2ba"

RELEASE = ("the items of section 17.12: the Claude Code hook gate, a PreToolUse command hook as a consumption point on the developer's "
           "machine (the new area HOOK, section 6.1, the rules MIP-HOOK-1…MIP-HOOK-9; the hook target of MIP-OBJ-40 and MIP-PROTO-46; "
           "MIP-DEF-19; the decisions U-225, U-226 and U-227; the gate's own approver instance, init and check), the review items of the deployment gate (MIP-GIT-32: the event's ref and the "
           "statuses' pages; MIP-GIT-35: a dispatched record by the store's record), the issuer's refusal of a target_scope that is no "
           "MIP-OBJ-40 shape (MIP-PROTO-46), and the new tests MIP-CONF-968…MIP-CONF-994; outside the 2.1 table")

SRC_HOOKS = "code.claude.com/docs/en/hooks (measured 2026-12-27 and 2026-12-28)"
SRC_CODE_MODE = "code.claude.com/docs/en/code-mode (measured 2026-12-27 and 2026-12-28)"
SRC_SETTINGS = "code.claude.com/docs/en/settings-reference (measured 2026-12-28)"

HOOK_INTRO = [
    "",
    "### 6.1 HOOK: the Claude Code hook gate (1.2bb)",
    "",
    "A Claude Code tool call that a PreToolUse command hook hands to the gate is a binding, decided by the approvers and consumed at "
    "the gate's consumption point `cp-hook-1` on the developer's machine; the issuer runs in the gate's own process. The rules below "
    "name the hook's stdin fields as the hooks page names them (session_id, cwd, permission_mode, hook_event_name, tool_name, "
    "tool_input, tool_use_id; tool_response; error, is_interrupt).",
    "",
    "| Identifier | Keyword | Rule | Reference |",
    "|---|---|---|---|",
]

HOOK_RULES = [
    ("| MIP-HOOK-1 | MUST | The hook target (U-225): the `target_scope` of a tool call is {`workspace_hash`, `tool_name`}: `workspace_hash` "
     "is the 2.2 `input` digest of the UTF-8 bytes of the canonical path of `CLAUDE_PROJECT_DIR` (its realpath, the symlinks resolved, "
     "without a trailing `/`), `tool_name` the stdin's `tool_name`; these are the hook target's only keys (no `repository_id`, `host`, "
     "`tables`, `ref` or any other key: a map with another key is no hook target), and the `target_scope_hash` input is both. The gate "
     "serves one workspace: a `CLAUDE_PROJECT_DIR` whose canonical path is another one is E_INPUT. | 1.2bb; U-225; MIP-OBJ-40; "
     f"{SRC_HOOKS} |"),
    ("| MIP-HOOK-2 | MUST | The hook binding: `form` `request`, `effect_class` `MUTATE`, `reversibility` `none`, `precondition` "
     "`atomic_on_write`; its `action_digest` is the 2.2 `action-digest` of the array ['hook', `tool_name`, `input_digest`, `cwd_digest`], "
     "`input_digest` the 2.2 `input` digest of the JCS bytes (RFC 8785) of the stdin's `tool_input`, `cwd_digest` the 2.2 `input` digest "
     "of the UTF-8 bytes of the canonical path of the stdin's `cwd`; its `atomicity_domain` is `claude-code:<session_id>#<tool_use_id>` "
     "(each id 1 to 256 printable ASCII characters without `#` and space, else E_INPUT). One `tool_use_id` of a session has one "
     f"decision: a second PreToolUse of it is refused and consumes nothing. | 1.2bb; MIP-WIRE-2; {SRC_HOOKS} |"),
    ("| MIP-HOOK-3 | MUST | The hook translator `hook/1` is F1 and built in (its digest enters the owner-signed list as any translator's, "
     "MIP-XLT-9): after the blast radius it renders the tool's name and the canonical cwd, then per tool: Bash `command` (each line) and "
     "the optional `description`, `timeout` and `run_in_background`; Edit `file_path`, `old_string` and `new_string` (each line) and "
     "`replace_all`; Write `file_path` and `content` (each line); REPL `code` (each line); an `mcp__` tool every field of its "
     "`tool_input` as path = JSON (the generic render); the text with the escape of MIP-XLT-16. Every other field, a field of the wrong "
     "type and every field of a tool it does not render is `unrendered`, so the binding is not approvable (MIP-XLT-2). A hook target "
     "takes no automatic Permit, also under an interactive pattern the mandate allows (MIP-UI-1, the pattern of MIP-GIT-33); without the "
     f"approvals E_HUMAN_PENDING. | 1.2bb; MIP-XLT-2; MIP-XLT-16; MIP-UI-1; MIP-GIT-33; {SRC_HOOKS}; {SRC_CODE_MODE} |"),
    ("| MIP-HOOK-4 | MUST | The flow of one call: the PreToolUse stdin makes a pending record without a Permit, written durably before "
     "any other step; the package is sealed over the hook binding, the approver service renders it with `hook/1` and the approvers "
     "decide; the Permit of the issuer in the gate's process is consumed at `cp-hook-1` (activation, then ATTEMPTED, MIP-PROTO-11), and "
     "the hook exits 0 without a decision: it never prints `permissionDecision` `allow` and does not take Claude Code's own permission "
     "prompt away. Without a Permit (no approvals, a veto, a refusal) the hook exits 2 and prints `permissionDecision` `deny` with the "
     "reason (the same text on stderr); nothing is consumed, no receipt is written, and one `hook_rejected` alert names the call. A "
     "PostToolUse or PostToolUseFailure with the same `session_id` and `tool_use_id` makes the record COMMITTED (`outcome` "
     "`REQUEST_DISPATCHED`) and the receipt is written; without one within the window after the consumption the record is RECONCILING "
     "(`outcome` `UNCERTAIN`) with one `hook_unobserved` alert. A stdin that is not one JSON object with the fields of its event is "
     "E_INPUT: exit 2 on PreToolUse, exit 1 on a Post event; a service that cannot be reached is exit 2 on PreToolUse. | 1.2bb; "
     f"MIP-PROTO-11; MIP-PROTO-12; {SRC_HOOKS} |"),
    ("| MIP-HOOK-5 | MUST | The gate's window: a pending record lives at most `RIFTSEAL_HOOK_WAIT_S` seconds (default 300, 1 to 3600), "
     "then the hook exits 2 as MIP-HOOK-4 says, and a Permit that comes after the window is not consumed. The window is shorter than the "
     "approver service's request lifetime (900 s), which stays as it is. The PreToolUse settings entry is `type` `command`, `onFailure` "
     "`\"block\"`, `timeout` at least the window + 30 s and not `async`, with PostToolUse and PostToolUseFailure entries of the same hook; "
     "its matchers are `Bash|Edit|Write|REPL` and, as a second group, `mcp__.*` (a matcher with a regular-expression character is "
     "not anchored, so one group would also match other tools); the documentation says that without `onFailure` a hook that times "
     f"out does not block the call outside Code Mode. | 1.2bb; {SRC_HOOKS}; {SRC_CODE_MODE} |"),
    ("| MIP-HOOK-6 | MUST NOT | The hook gate's receipt does not claim more than the decision: the hook runs with the developer's rights "
     "and from the developer's settings file, the developer can turn it off (`disableAllHooks`, the entry removed), and the gate does "
     "not measure that. Its receipt is `enforcement: observe` with `proves` at most `decision`, "
     "`writers_outside_executor_at_consumption` null and never INVENTORY_CLEAN; the gate reads no inventory of the machine (its "
     "`unknown` does not stop the activation, and the Permit and the receipt say it). MIP-GIT-23 is of the git hook and the required "
     f"check, not of the hook gate. | 1.2bb; MIP-PROTO-19; MIP-OBJ-41; MIP-VER-18; {SRC_SETTINGS} |"),
    ("| MIP-HOOK-7 | MUST | The same-machine mode: when the approvers' authenticator is on the machine the hook runs on (the "
     "operator's statement in the gate's configuration), the unsigned `hook.json` beside the receipt says `same_machine` true and "
     "`key_class` the class of the approving credentials (MIP-OBJ-19; `mixed` when they differ). MIP-SOLO-2 is not met in this mode; "
     "the receipt is not invalid because of it, and the mode shows in `hook.json`. | 1.2bb; MIP-SOLO-2; MIP-SOLO-11; MIP-OBJ-19 |"),
    ("| MIP-HOOK-8 | MUST | Code Mode: the REPL call and each tool call inside its code are separate bindings with their own "
     "`tool_use_id`, and the gate consumes each one separately; the Permit of the REPL call does not cover a call inside it. The gate "
     f"does not state the order of the calls inside a REPL. | 1.2bb; {SRC_CODE_MODE} |"),
    ("| MIP-HOOK-9 | MUST | The material source of the hook gate (U-226): the gate writes the pending record from the PreToolUse stdin, "
     "and the issuer reads the binding's material from it (MIP-XLT-10); a package no pending record names has no material "
     "(E_NO_TRANSLATOR naming the source), and the package of a consumed call is no material again. This source runs with the "
     "developer's rights; there is no independent read. | 1.2bb; U-226; MIP-XLT-10 |"),
]
N_MUST = sum(1 for r in HOOK_RULES if r.startswith("| MIP-HOOK-") and " | MUST | " in r[:24])
N_MUST_NOT = sum(1 for r in HOOK_RULES if " | MUST NOT | " in r[:28])

HOOK_TRACE = [
    "| MIP-HOOK-1 | MUST | MIP-CONF-968, MIP-CONF-983 | hook-gate | — | T1, T22 | issuer |",
    "| MIP-HOOK-2 | MUST | MIP-CONF-968, MIP-CONF-973, MIP-CONF-974 | hook-gate | — | T3 | consumption point |",
    "| MIP-HOOK-3 | MUST | MIP-CONF-975, MIP-CONF-976, MIP-CONF-983, MIP-CONF-994 | hook-gate | — | T12 | issuer |",
    "| MIP-HOOK-4 | MUST | MIP-CONF-968, MIP-CONF-969, MIP-CONF-971, MIP-CONF-972, MIP-CONF-979, MIP-CONF-984, MIP-CONF-988, MIP-CONF-989, MIP-CONF-992 | hook-gate | — | T1, T22 | consumption point |",
    "| MIP-HOOK-5 | MUST | MIP-CONF-970, MIP-CONF-985, MIP-CONF-990, MIP-CONF-991 | hook-gate | — | T1, T22 | consumption point |",
    "| MIP-HOOK-6 | MUST NOT | MIP-CONF-986, MIP-CONF-988 | hook-gate | — | T23 | consumption point |",
    "| MIP-HOOK-7 | MUST | MIP-CONF-977 | hook-gate | — | T13 | consumption point |",
    "| MIP-HOOK-8 | MUST | MIP-CONF-974 | hook-gate | — | T1 | consumption point |",
    "| MIP-HOOK-9 | MUST | MIP-CONF-987, MIP-CONF-993 | hook-gate | — | T12 | issuer |",
]

CONF_ROWS = [
    (968, "positive", "T22", "The hook gate, approved (Bash): the PreToolUse stdin makes a pending record, the approvers decide on the hook/1 render (the command and the three optional fields), the Permit with the hook target {workspace_hash, tool_name} is consumed (ATTEMPTED) and the hook exits 0 with no stdout; the PostToolUse of the same tool_use_id commits (REQUEST_DISPATCHED), the receipt is `observe`, `proves` `decision`, the verifier reads its bundle with exit 0, and hook.json carries the eleven fields (MIP-HOOK-1, MIP-HOOK-2, MIP-HOOK-4)."),
    (969, "negative", "T1", "The approvers veto: exit 2, permissionDecision deny with the issuer's reason on stdout and stderr, nothing consumed, no receipt, one `hook_rejected` alert (MIP-HOOK-4)."),
    (970, "negative", "T1", "The gate's window: no decision within RIFTSEAL_HOOK_WAIT_S is exit 2 \"no decision within N s\"; a Permit that comes after the window is refused, issued but never activated (MIP-HOOK-5)."),
    (971, "fault injection", "T22", "A Post that does not come: after the window the consumed call is RECONCILING with one `hook_unobserved` alert; a late PostToolUse writes nothing (MIP-HOOK-4)."),
    (972, "negative", "T22", "PostToolUseFailure of a consumed call: COMMITTED and the receipt, hook.json outcome `failed` with the digest of the error; a stdin of another event under the failure event is E_INPUT, exit 1 (MIP-HOOK-4)."),
    (973, "negative", "T3", "One tool_use_id twice: the second PreToolUse is refused (exit 2) without an approval request and consumes nothing, also after a refusal; the same id in another session is another call (MIP-HOOK-2)."),
    (974, "negative", "T1", "Code Mode: the REPL call and a Bash call inside its code have two digests, two domains and two decisions; the REPL's Permit does not let the vetoed inner call through (MIP-HOOK-2, MIP-HOOK-8)."),
    (975, "negative", "T12", "The Edit and Write renders show every line of their text; a field outside the render, a field of the wrong type, and a tool hook/1 does not render are unrendered, and such a call is not approvable: exit 2, nothing asked of the approvers (MIP-HOOK-3)."),
    (976, "positive", "T12", "An mcp__ tool: every field of its input is rendered as path = JSON, nested objects by path, and the call goes through (MIP-HOOK-3)."),
    (977, "measurement", "T13", "The same-machine mode with the approvers' software keys (key_class B): hook.json says same_machine true and key_class B, and the receipt stays valid (MIP-HOOK-7)."),
    (978, "negative", "T1", "The hook service's workload outside the mandate's scope.workloads: no Permit, E_MANDATE_SCOPE `workload_id`, exit 2 (MIP-PROTO-46)."),
    (979, "negative", "T1", "A cut-off or malformed stdin (not JSON, empty, a missing or malformed id, another hook_event_name, tool_input not an object, a relative cwd, an unknown permission_mode) and a CLAUDE_PROJECT_DIR that is not the served workspace: E_INPUT, exit 2 on PreToolUse and exit 1 on a Post, nothing recorded (MIP-HOOK-4)."),
    (980, "fault injection", "T24", "A dispatched deployment record whose store record is still ATTEMPTED (a restart between the callback's 204 and the commit): the next tick commits first, then writes the receipt; without a store record no receipt is written (MIP-GIT-35)."),
    (981, "negative", "T24", "The deploy translator's base: a deployment whose latest status by created_at is a success on the second page of 100 statuses, behind 100 failures, is the base (MIP-GIT-32)."),
    (982, "negative", "T23", "A deployment whose event ref is a tag or another branch, its commit the branch's head: rejected at the event, the callback `rejected` naming the ref, one `deploy_rejected` alert `not_branch_ref`, no pending record (MIP-GIT-32)."),
    (983, "negative", "T1", "A target_scope that is none of the MIP-OBJ-40 shapes (an unknown map, an empty map, a hook target with another key or a short workspace_hash) is E_MANDATE_SCOPE `target_scope` naming its keys; the DB and CI targets by name, the MCP/HTTP and the hook target go on; a hook target takes no automatic Permit (MIP-PROTO-46, MIP-HOOK-1, MIP-HOOK-3)."),
    (984, "negative", "T1", "bin/riftseal-hook.js over a real unix socket as a child process: an approved call exits 0 with no stdout, a vetoed one exits 2 with permissionDecision deny, a cut-off stdin is exit 2 E_INPUT, an unreachable service exit 2 (PreToolUse) and exit 1 (Post), a wrong usage exit 2 (MIP-HOOK-4)."),
    (985, "negative", "T22", "The settings entry: type command, onFailure \"block\", a timeout of at least the window + 30 s and not async, else the reason named; RIFTSEAL_HOOK_WAIT_S takes 1 to 3600, default 300 (MIP-HOOK-5)."),
    (986, "measurement", "T23", "The receipt's ceiling with a clean inventory at issuance and at consumption: writers_outside_executor_at_consumption null, no INVENTORY_CLEAN, OBSERVE_ONLY, assurance and enforcement observe, proves decision (MIP-HOOK-6)."),
    (987, "negative", "T12", "A hook package no pending tool call names gets no Permit (E_NO_TRANSLATOR naming the material source), and the package of a consumed call is no material again (MIP-HOOK-9)."),
    (988, "positive", "T22", "The runner from a hook directory: an invalid configuration or window stops it by name, a fresh store until the owner signs the re-attestation; then a PreToolUse through the bin is consumed (exit 0), the Permit's inventory_state unknown (MIP-HOOK-4, MIP-HOOK-6)."),
    (989, "positive", "T22", "The real approver path, every part its own process: the runner and the gate's approver service, the PreToolUse in a child process waits while the approvers decide on the approver page with software keys (the nonce from the runner's /v1/approval on loopback, the records over the agent API's mTLS), exits 0; the PostToolUse writes the receipt, the verifier reads its bundle with exit 0, hook.json says same_machine true and key_class B (MIP-HOOK-4, U-227)."),
    (990, "negative", "T22", "riftseal-hook init: a new hook directory (0700, keys 0600), hook-config.json, approver.env, no settings file written; the printed hooks: three events, two matcher groups each, type command with the bin's absolute path, onFailure \"block\", timeout RIFTSEAL_HOOK_WAIT_S + 30; an existing directory or one inside the project is exit 2 and nothing is written (MIP-HOOK-5)."),
    (991, "negative", "T22", "riftseal-hook check (b): the printed settings pass; a PreToolUse handler without onFailure \"block\", with a short timeout or async, a missing PostToolUse or PostToolUseFailure entry, or another bin, fail naming it (MIP-HOOK-5)."),
    (992, "negative", "T22", "riftseal-hook check on the real path: (a) to (e) PASS, (f) --live gates a real call decided on the approver page and the receipt is read with exit 0, the two optional steps SKIP without their option; with the services down (c) and (d) FAIL and (f) is not run (MIP-HOOK-4)."),
    (993, "negative", "T12", "riftseal-hook check (e) and (a): a mandate without the hook workload or a signed list without hook/1 FAILs naming riftseal-provision sign; a CLAUDE_PROJECT_DIR that is not the workspace FAILs (MIP-HOOK-9)."),
    (994, "negative", "T12", "A policy and mandate signed by 0.5.1 (ten translator digests, no hook/1) on this code: the git/3 and deploy/1 bindings render and the hosted deploy Permit is issued as before; a hook binding has no translator and a PreToolUse is refused, exit 2 (MIP-HOOK-3, MIP-XLT-9)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2bb |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
T_PREFIX = {
    "T1": "| T1 | compromised model, write outside the mandate |",
    "T3": "| T3 | Permit replay |",
    "T12": "| T12 | translator manipulation, rendering ≠ signed hash |",
    "T13": "| T13 | control of the approver app by the agent |",
    "T23": "| T23 | violation of writer-exclusivity (external writer) |",
    "T24": "| T24 | lying projection of a hosted issuer |",
}
T22_OLD = "the propagation after the deployment's job is not |"
T22_NEW = ("the propagation after the deployment's job is not; the hook gate's consumption point is a decision-side point (1.2bb, "
           "MIP-HOOK-4), the tool's effect after it is not modeled |")
TRACES = [
    ("| MIP-GIT-32 | MUST | MIP-CONF-947", ["MIP-CONF-981", "MIP-CONF-982"]),
    ("| MIP-GIT-35 | MUST | MIP-CONF-952", ["MIP-CONF-980"]),
    ("| MIP-PROTO-46 | MUST | MIP-CONF-246", ["MIP-CONF-978", "MIP-CONF-983"]),
]

OBJ_40_OLD = "is informational as for a git target); for an MCP/HTTP target"
OBJ_40_NEW = ("is informational as for a git target); for a hook target (1.2bb, MIP-HOOK-1, U-225: a Claude Code tool call that a "
              "PreToolUse command hook hands to the gate) {`workspace_hash`, `tool_name`} (the `target_scope_hash` input is both); for an "
              "MCP/HTTP target")
PROTO_46_OLD = "and the pending deployment's ref is read for that one request only; on a mismatch E_MANDATE_SCOPE"
PROTO_46_NEW = ("and the pending deployment's ref is read for that one request only; (1.2bb) for a hook target (MIP-HOOK-1) the mandate's "
                "`scope.workloads` holds the hook service's workload (MIP-PROTO-7) and no other mandate field binds it; a `target_scope` "
                "that is none of the MIP-OBJ-40 shapes (git, deploy, hook, MCP/HTTP with a `host`, DB with a `dsn_hash`, CI with a "
                "`ci_oidc_digest`) is E_MANDATE_SCOPE naming its keys; on a mismatch E_MANDATE_SCOPE")
GIT_32_OLD = "gives no canonical material, named (U-224). | 1.2az; 1.2ba; U-223; U-224;"
GIT_32_NEW = ("gives no canonical material, named (U-224). (1.2bb) The event's `ref` is `refs/heads/<scope.branch>` as well: another ref "
              "is rejected at the event (`state` `rejected`, one `deploy_rejected` alert `not_branch_ref`, no pending record) also when its "
              "commit is the head; the statuses of a deployment are read over at most three pages of 100 too. | 1.2az; 1.2ba; 1.2bb; "
              "U-223; U-224;")
GIT_35_OLD = "the Permit stays consumed and no receipt is written. | 1.2az; 1.2ba; MIP-PROTO-12 |"
GIT_35_NEW = ("the Permit stays consumed and no receipt is written. (1.2bb) A record whose callback was taken goes on by the store's "
              "record of its jti: ATTEMPTED is committed before the receipt is written, COMMITTED writes the receipt, and any other "
              "state leaves the record to the operator without a receipt. | 1.2az; 1.2ba; 1.2bb; MIP-PROTO-12 |")
DEF_19_OLD = "the executor, the self-hosted hook, the broker, the DB adapter and the hosted check (`app`);"
DEF_19_NEW = ("the executor, the self-hosted hook, the broker, the DB adapter, the hosted check (`app`) and (1.2bb, MIP-HOOK-4) the Claude "
              "Code hook gate (`cp-hook-1`, on the developer's machine, part of the executor side);")
AREAS_OLD = "areas: OBJ, WIRE, PROTO, SEAL, VER, GIT, MCP, DB,"
AREAS_NEW = "areas: OBJ, WIRE, PROTO, SEAL, VER, GIT, HOOK, MCP, DB,"

U_225 = ("| U-225 | decision (wording) | MIP-HOOK-1…MIP-HOOK-9, MIP-OBJ-40, MIP-PROTO-46 (hook-gate-1): the hook target outside the 2.1 "
         "table. The tool call's data travel in the Permit's `target_scope` {`workspace_hash`, `tool_name`} and in the unsigned "
         "`hook.json` beside the receipt (format `riftseal-hook/1`: `session_id`, `tool_use_id`, `tool_name`, `cwd`, `permission_mode`, "
         "`outcome` ok, failed or unobserved, `tool_response_digest`, `same_machine`, `key_class`, `hook_source` `unknown`), not in the "
         "mandate and not in the receipt: both are 2.1 objects whose field lists are closed, and this release keeps the table version "
         "1.2av. The mandate binds a hook target only through `scope.workloads` (MIP-PROTO-46); which tools and directories may be "
         "decided is bound by the approved package, not by a mandate field. |")
U_226 = ("| U-226 | decision (wording) | MIP-HOOK-9, MIP-XLT-10 (hook-gate-1): the material comes from the consumer. The issuer of the "
         "hook gate has no source of the tool call other than the PreToolUse stdin, which the gate's service writes into its pending "
         "record with the developer's rights; MIP-XLT-10's configured material source is that record. The render the approvers see is "
         "of the call as the hook received it; that Claude Code then runs this input is not measured by the gate, and the receipt "
         "says `REQUEST_DISPATCHED` with `enforcement: observe`. |")
U_227 = ("| U-227 | decision (wording) | MIP-HOOK-4, MIP-HOOK-9, MIP-SOLO-9 (hook-gate-2): the hook gate's approver. The approver service of "
         "the hook gate is its own instance: its approval nonces come from the gate's issuer (POST /v1/approval on 127.0.0.1, mTLS under "
         "the gate's local CA), and that issuer measures the approvals against the instance's RP ID and page origin. An approver instance "
         "serves one issuer, so a deployment with the GitHub path and the hook gate runs two. `riftseal-hook init` writes the gate's key "
         "and certificate material and the approver's environment file; the owner's objects come from the owner (MIP-DIV-21). A policy "
         "and a mandate signed before 1.2bb keep serving the git and deploy targets; only the hook target needs them signed again with "
         "hook/1's digest and the hook workload. |")

ITEMS_17_12 = [
    ("HOOK", "normative", "MIP-HOOK-1…MIP-HOOK-9 (section 6.1): the hook target, the hook binding, the hook/1 translator and no automatic "
     "Permit, the flow (PreToolUse, Permit, ATTEMPTED, exit 0 without a decision; exit 2 deny; Post, COMMITTED, receipt; RECONCILING), the "
     "window and the settings entry, the ceiling, the same-machine mode, Code Mode, the material source"),
    ("Objects", "normative", "MIP-OBJ-40: the hook target {`workspace_hash`, `tool_name`} (U-225)"),
    ("Issuer", "normative", "MIP-PROTO-46: the hook branch (scope.workloads only); a target_scope that is no MIP-OBJ-40 shape is "
     "E_MANDATE_SCOPE"),
    ("Definitions", "wording", "MIP-DEF-19: the hook gate is a consumption point"),
    ("GIT", "normative", "MIP-GIT-32: the event's ref, the statuses' pages; MIP-GIT-35: a dispatched record by the store's record"),
    ("Threats", "wording", "T22: the hook gate's point is decision-side, the tool's effect after it is not modeled"),
    ("Decisions", "normative", "U-225: the hook target and hook.json outside the 2.1 table; U-226: the material from the consumer; "
     "U-227: the gate's own approver instance and the signing for the hook target only"),
    ("Tests", "normative", "MIP-CONF-968…MIP-CONF-994: the hook gate's paths, refusals, window, renders, same-machine mode, scope, "
     "stdin, bin, settings, ceiling, material source and runner; the three deployment gate review items; the target_scope shapes; "
     "the real approver path, init, check, a mandate signed by 0.5.1"),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2ba supersedes 1.2az: the items of section 17.11:",
     "MIP 1.2bb supersedes 1.2ba: " + RELEASE + ". MIP 1.2ba supersedes 1.2az: the items of section 17.11:"),
    ("- **Version.** This file is MIP 1.2ba, which supersedes 1.2az (1.2az supersedes 1.2ay, ",
     "- **Version.** This file is MIP 1.2bb, which supersedes 1.2ba (1.2ba supersedes 1.2az, 1.2az supersedes 1.2ay, "),
    (AREAS_OLD, AREAS_NEW),
    (OBJ_40_OLD, OBJ_40_NEW),
    (PROTO_46_OLD, PROTO_46_NEW),
    (GIT_32_OLD, GIT_32_NEW),
    (GIT_35_OLD, GIT_35_NEW),
    (DEF_19_OLD, DEF_19_NEW),
    (T22_OLD, T22_NEW),
]


def _add_to_trace(text, prefix, ids):
    """Appends `ids` to the test cell (the third) of the one trace row that starts with `prefix`."""
    lines = text.split("\n")
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    assert len(hits) == 1, f"changes12bb: {len(hits)} lines start with {prefix[:70]!r}"
    cells = lines[hits[0]].split(" | ")
    cells[2] = cells[2] + ", " + ", ".join(ids)
    lines[hits[0]] = " | ".join(cells)
    return "\n".join(lines)


def apply(ba_text):
    """The 1.2bb text from the 1.2ba text."""
    text = ba_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12bb: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.12 1.2ba → 1.2bb", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_12)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-GIT-37 | MUST | The status reports", "\n".join(HOOK_INTRO + HOOK_RULES))
    text = AV._after_line(text, "| MIP-GIT-37 | MUST | MIP-CONF-947", "\n".join(HOOK_TRACE))
    text = AV._after_line(text, "| MIP-CONF-967 | ", CONF_LINES)
    text = AV._after_line(text, "| U-224 | ", U_225 + "\n" + U_226 + "\n" + U_227)
    for prefix, ids in TRACES:
        text = _add_to_trace(text, prefix, ids)
    for t, prefix in T_PREFIX.items():
        ids = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t]
        if ids:
            text = AV._append_to_line(text, prefix, ids)
    t22 = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == "T22"]
    text = AV._append_to_line(text, "| T22 | propagating effect (CI, webhook) unmodeled;", t22)
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """hook-gate-1: 1.2bb adds MIP-HOOK-1…MIP-HOOK-9 (eight MUST, one MUST NOT); with hook-gate-2, 27 tests (MIP-CONF-968…MIP-CONF-994)."""
    kw = dict(stats["keywords"])
    kw["MUST"] = kw.get("MUST", 0) + N_MUST
    kw["MUST NOT"] = kw.get("MUST NOT", 0) + N_MUST_NOT
    area = dict(stats["per_area"])
    area["HOOK"] = area.get("HOOK", 0) + len(HOOK_RULES)
    return dict(stats, rules=stats["rules"] + len(HOOK_RULES), keywords=kw, per_area=area, tests=stats["tests"] + len(NEW_CONF),
                must_total=stats["must_total"] + len(HOOK_RULES))
