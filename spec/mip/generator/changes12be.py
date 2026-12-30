# MIP 1.2be (tool-gate-1): the MCP tool gate, a decision-side consumption point (cp-tool-1) between an MCP client and one stdio MCP
# server, on top of 1.2bd (changes12bd.py), and the review-070 notes of the Gitea gate.
#
# apply() takes the 1.2bd text that gen.py composes in memory (changes12bd.apply, with the frozen 1.2bd annex,
# frozen/error-codes-1.2bd.json, the src/ error codes of the v0.7.0 tag) and changes the version label (the header line, the release
# sentence and the Version item of section 0), adds the area TOOL to the identifier list, adds section 6.3 (the new rules
# MIP-TOOL-1…MIP-TOOL-8) after the FORGE rules, their trace rows after MIP-FORGE-8's, the text of MIP-OBJ-40 (the tool target),
# MIP-PROTO-46 (its tool branch), MIP-DEF-19 (cp-tool-1), MIP-WIRE-2 (the tool binding's array), the T22 row, MIP-FORGE-3, MIP-FORGE-4,
# MIP-FORGE-7 and MIP-CONF-1024 (review-070), the decisions U-233…U-237, section 17.15 and the new tests MIP-CONF-1027…MIP-CONF-1048, and
# regenerates annex 18 from the live grep of src/. tool-gate-2 (the edition is still open): the tasks extension and the held channel in
# MIP-TOOL-4 and MIP-TOOL-8, U-238, and MIP-CONF-1049…MIP-CONF-1054 (1054 and the client's own statement of tasks: release-080-prep). MIP_LAYER=12bd keeps reproducing 1.2bd byte for byte.
# The section is 6.3, a subsection of 6 (GIT) after 6.2 (FORGE), for the reason changes12bb.py gives: a new `## N.` would renumber
# sections 7 to 18. Section 7 (MCP, the library broker) does not change. No 2.1 field row changes: spec_version stays 1.2av; no 2.2
# label is added.
# fix-080 (1.2bf): the published 1.2be annex now comes from a frozen snapshot of the grep (the src/ error codes of the v0.8.0 tag,
# frozen/error-codes-1.2be.json), so a new or moved code in src/ changes only the 1.2bf annex (changes12bf.py) and MIP_LAYER=12be
# keeps reproducing 1.2be byte for byte.
import os

import changes12as as AS
import changes12av as AV
import changes12bb as BB
import changes12bd as BD

VERSION = "1.2be"
OUT_NAME = "riftseal-mip-v1.2be.md"
FROZEN_CODES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frozen", "error-codes-1.2be.json")

HEADER_OLD = BD.HEADER
HEADER = "RiftSeal Minimal Integration Profile (MIP) — version 1.2be — wire identifier riftseal-mip/1.0 — supersedes 1.2bd"

RELEASE = ("the items of section 17.15: the MCP tool gate, a decision-side consumption point between an MCP client and one stdio MCP server "
           "(the new area TOOL, section 6.3, the rules MIP-TOOL-1…MIP-TOOL-8; the tool target of MIP-OBJ-40 and its branch in "
           "MIP-PROTO-46; MIP-DEF-19; the exception of MIP-WIRE-2; the decisions U-233…U-238), the review-070 notes of the Gitea gate "
           "(MIP-FORGE-3: a delivery with the Forgejo signature alone is refused; MIP-FORGE-4: the pending status sent again, a "
           "COMMITTED store record after a stop; MIP-FORGE-7: the combined status over its pages), and the new tests "
           "MIP-CONF-1027…MIP-CONF-1054; outside the 2.1 table")

SPEC = "modelcontextprotocol.io/specification/2026-07-28"
SRC_BASIC = f"{SPEC}/basic (measured 2026-12-30)"
SRC_STDIO = f"{SPEC}/basic/transports/stdio (measured 2026-12-30)"
SRC_TOOLS = f"{SPEC}/server/tools (measured 2026-12-30)"
SRC_CANCEL = f"{SPEC}/basic/patterns/cancellation (measured 2026-12-30)"
SRC_PROGRESS = f"{SPEC}/basic/patterns/progress (measured 2026-12-30)"
SRC_VERSIONING = f"{SPEC}/basic/versioning (measured 2026-12-30)"
SCHEMA = "schema/2026-07-28/schema.ts at b01915d4"
SRC_CC = "code.claude.com/docs/en/mcp (measured 2026-12-30)"
SRC_LOG = "Claude Code 2.1.358 over stdio, two logs (measured 2026-12-30)"
SRC_SEP = "SEP-2643, draft, at df8d661c (measured 2026-12-30)"

TOOL_INTRO = [
    "",
    "### 6.3 TOOL: the MCP tool gate (1.2be)",
    "",
    "A `tools/call` of an MCP client to a stdio MCP server is a binding, decided by the approvers and consumed at the gate's consumption "
    "point `cp-tool-1` before the call reaches the server; the issuer runs in the gate's own process. The client starts the gate's shim "
    "in the place of the server, the gate starts the server. The rules cover the stdio transport and the two protocol eras of the measured "
    "client: the modern one (2026-07-28, `server/discover` and the `_meta` of each request) and the legacy one (`initialize`, "
    "2025-11-25). Streamable HTTP is not part of this release, and the library broker of section 7 is another consumption point.",
    "",
    "| Identifier | Keyword | Rule | Reference |",
    "|---|---|---|---|",
]

TOOL_RULES = [
    ("| MIP-TOOL-1 | MUST | The tool target: the Permit's `target_scope` is {`server_identity_hash`, `tool_name`} and no other key, and the "
     "`target_scope_hash` input is both. `server_identity_hash` is the 2.2 `input` digest of the JCS bytes (RFC 8785) of [the realpath of "
     "the server's command, its arguments as an array, the realpath of its working directory] (U-234); `tool_name` is the `name` of the "
     "`tools/call`. A Permit is issued only when the mandate's `scope.workloads` holds the tool gate's workload (MIP-PROTO-46, its tool "
     "branch); no other mandate field binds the target. A tool target takes no automatic Permit, also under an interactive pattern the "
     "mandate allows (the pattern of MIP-HOOK-3); without the approvals E_HUMAN_PENDING. | 1.2be; U-234; MIP-OBJ-40; MIP-PROTO-46; "
     f"MIP-HOOK-3; {SCHEMA}, lines 1856–1888 |"),
    ("| MIP-TOOL-2 | MUST | The tool binding: `form` `request`, `effect_class` `MUTATE`, `reversibility` `none`, `precondition` "
     "`atomic_on_write`; its `action_digest` is the 2.2 `action-digest` of the array ['mcp', `tool_name`, `arguments_digest`, "
     "`server_identity_hash`], `arguments_digest` the 2.2 `input` digest of the JCS bytes of `arguments` (absent: `{}`). A retry of an "
     "`input_required` result is a new binding: the array has as its fifth element the 2.2 `input` digest of the JCS bytes of "
     "`inputResponses` (null when only `requestState` is there) and, when the request has a `requestState`, as its sixth the same digest "
     "of it; the `input_required` result itself is a consumed call. The same content under a new request is a new binding with its own "
     "decision, and the render says that the gate saw the content before. The `atomicity_domain` is "
     "`claude-code:<session_id>#<tool_use_id>`, the form of MIP-HOOK-2, when the shim's `CLAUDE_CODE_SESSION_ID` and the request's `_meta` "
     "key `claudecode/toolUseId` are both there in the form of MIP-HOOK-2 and that domain has no record yet (U-233), else "
     "`tool:<gate_id>#<128 random bits in hex>`. The JSON-RPC id, the era and the client's name and version are information on the "
     "record. Of the request's `_meta` only `progressToken`, the `io.modelcontextprotocol/` keys and `claudecode/toolUseId` are sent on; "
     "another key is dropped and the log names it (U-235). What is sent to the server is built from the object the gate read, not from the "
     f"client's bytes (MIP-WIRE-6). | 1.2be; U-233; U-235; MIP-WIRE-2; MIP-WIRE-6; MIP-HOOK-2; {SRC_TOOLS}; {SCHEMA}, lines 596–609 and "
     f"1856–1888; {SRC_LOG} |"),
    ("| MIP-TOOL-3 | MUST | The tool translator `mcp/1` is F1 and built in (its digest enters the owner-signed list as any translator's, "
     "MIP-XLT-9; a list without it stays valid for every other target): after the blast radius it renders the server's command, argument "
     "list and working directory, the era, the tool's name, every field of `arguments` as path = JSON, `inputResponses` the same way and "
     "`requestState`, with the escape of MIP-XLT-16, then a warning when the gate saw the same content before. The tool's description and "
     "annotations are the server's statements and are not rendered. A field of the material that it does not know is `unrendered`, so "
     f"the binding is not approvable (MIP-XLT-2). | 1.2be; MIP-XLT-2; MIP-XLT-9; MIP-XLT-16; {SRC_TOOLS} |"),
    ("| MIP-TOOL-4 | MUST | The flow: the client starts the shim (stdio), the shim talks to the gate's service over a unix socket on an "
     "ordered channel of many messages, and the service starts the server, one process per shim connection, on pipes, its stderr carried "
     "to the client. Every message but a `tools/call` and a request of the tasks extension passes in both directions in its order (`server/discover`, `initialize`, "
     "`tools/list`, `ping`, resources, prompts, `subscriptions/listen`, notifications, the server's own requests and the client's answers "
     "to them); the gate states nothing of an input that reaches the server in such a message. The tasks extension is the exception (U-238): the gate "
     "takes the tasks capability (`capabilities.tasks` and the `io.modelcontextprotocol/tasks` entry of `capabilities.extensions`) out of the "
     "server's result of `server/discover` and `initialize`, and under the same two names out of the client's own statement (the "
     "`capabilities` of its `initialize`, the `_meta` key `io.modelcontextprotocol/clientCapabilities` of its requests), whose other keys "
     "go on, named in the log once per connection; and a request of the client whose method begins with `tasks/` is refused "
     "(MIP-TOOL-8), does not reach the server and is named in the log; a `tools/call` result whose `resultType` is not `complete` is a "
     "response like any other, and the record holds its `result_type`. While one side has more than 8 MiB it did not take, the other side "
     "is not read until that is drained; the windows and the tick do not wait for it. While the client's lines wait a cancel may be among "
     "them: a Permit is not consumed before they are read, and a client held for 300 s is disconnected (its end of input, MIP-TOOL-5). A `tools/call` makes a record written durably before any other step; the package is sealed over the binding, the "
     "approver service renders it with `mcp/1` and the approvers decide; the Permit is consumed at `cp-tool-1` (activation, then "
     "ATTEMPTED, MIP-PROTO-11); the record's forwarding mark is durable before the call is written to the server; the response's outcome "
     "and digest are durable on the record before the store's COMMITTED with `REQUEST_DISPATCHED`; then the client gets the response as "
     "the server wrote it, and the receipt, its bundle, the sidecar and the unsigned `tool.json` (format `riftseal-tool/1`: "
     "`server_command_digest`, `server_argv`, `server_cwd`, `server_identity_hash`, `tool_name`, `client_info`, `era`, `session_id`, "
     "`tool_use_id`, `request_id`, `outcome`, `response_digest`, `is_error`, `same_machine`, `key_class`) are written to the gate's "
     "local `receipts/` directory. While the approvers decide the client gets a `notifications/progress` every 30 s on the request's "
     "`progressToken`, its value increasing and below 0, and none when the request has no token (U-237). After a stop each record goes "
     "on by the store's record of its jti (the pattern of U-229): a record not consumed is refused; an ATTEMPTED one without a durable "
     "outcome is RECONCILING and is not sent again, also when the forwarding mark is missing (MIP-WIRE-8); one with a durable outcome is "
     "committed and gets its receipt. One serve runs per tool directory, and a record file that cannot be read stops it (E_STORE_FILE). | "
     f"1.2be; U-229; U-237; U-238; MIP-PROTO-11; MIP-PROTO-12; MIP-WIRE-8; {SRC_STDIO}; {SRC_PROGRESS}; {SRC_LOG} |"),
    ("| MIP-TOOL-5 | MUST | The windows and the cancel: a decision has `RIFTSEAL_TOOL_WAIT_S` seconds (default 300, 1 to 900), the server's "
     "response `RIFTSEAL_TOOL_RESPONSE_WAIT_S` (default 1800, 1 to 86400), and the tick runs every 15 s. A `notifications/cancelled` of "
     "the request, or the client's end of input, before the consumption refuses the record: nothing is consumed, the client gets no "
     "answer, and a Permit that comes later is dropped. A cancel after the call was sent is passed to the server, the store's record is "
     "RECONCILING, and the client gets no answer; a cancel during the consumption is RECONCILING without the call being sent. After the "
     "client's end of input a sent call is still observed to its response. No response within the window, the server's end or a failed "
     "write is RECONCILING at once, and the client gets a tool result that says the call was dispatched and its result is unknown. Each "
     "RECONCILING record has one `tool_unobserved` alert. A response that comes later has its digest written on the record; the store's "
     f"record does not step back. | 1.2be; MIP-PROTO-12; {SRC_CANCEL}; {SRC_TOOLS}; {SCHEMA}, lines 634–651; {SRC_CC} |"),
    ("| MIP-TOOL-6 | MUST NOT | The tool gate's receipt does not claim more than the decision: `enforcement` is `observe`, `proves` at most "
     "`decision` (MIP-VER-16 (1)), OBSERVE_ONLY, `writers_outside_executor_at_consumption` null, never INVENTORY_CLEAN. The gate reads no "
     "inventory: `inventory_state` is `unknown`, and the activation goes on with it for the kinds `hook_gate` and `tool_gate` only "
     "(the exception of MIP-HOOK-6). The gate states nothing of the tool's side effect (T22); the server's response is its own statement "
     f"and not an observed transition. The gate does not send a call again (MIP-MCP-2). | 1.2be; MIP-HOOK-6; MIP-VER-16; MIP-MCP-2; {SRC_TOOLS} |"),
    ("| MIP-TOOL-7 | MUST | The credential and the log: the server's command, arguments and environment file are in the gate's configuration, "
     "and neither the shim nor the client gets them from the gate. The server's environment is `PATH`, `HOME`, `LANG` and `TMPDIR` of the gate's "
     "service and the variables of that file; the shim sends the gate `CLAUDE_CODE_SESSION_ID` and no other variable, and no variable of "
     "the shim reaches the server. No output of the gate has the value of an environment variable (the render, the log, `tool.json`, the "
     "record); the names may be there. The arguments of the server are shown to the approvers and in `tool.json`, so a secret is not "
     "put there. The service warns when the shim says it runs under the service's own uid: then the client can read the configuration and "
     f"start the server without the gate. In this release the service's directory and socket are of its own uid alone, so this is the state of "
     f"every installation. | 1.2be; MIP-GIT-8; {SRC_STDIO}; {SRC_LOG} |"),
    ("| MIP-TOOL-8 | MUST | The era and the refusal: the gate passes `server/discover` and `initialize` and speaks in the era of the request: "
     "a request whose `_meta` has `io.modelcontextprotocol/protocolVersion` gets `resultType` `complete` and the gate's `serverInfo` in "
     "the result's `_meta`, another gets neither. A refusal and the window's end are a tool result with `isError` true whose text names the "
     "gate, with the `_meta` key `io.modelcontextprotocol/authorization` {`reason` `insufficient_authorization`, `remediation` "
     "`unavailable`} (a draft, U-236); a result that is unknown has no such key. A JSON-RPC error answers a framing error and a `tasks/` request only: "
     "E_MCP_JSON (-32700), E_MCP_METHOD (-32601: a `tasks/` request, U-238), E_MCP_FRAME (-32600: no single JSON-RPC 2.0 message, a batch, a nesting deeper than 256, an unknown `params` "
     "field, the id of an open request, a cancelled one until it is answered), E_MCP_NAME and E_MCP_ARGUMENTS (-32602, also a content the "
     "approver service would not take, above 983040 bytes); such a line does not reach the server. A `tools/call` and a `tasks/` message without an id are dropped. "
     f"| 1.2be; U-236; U-238; {SRC_BASIC}; {SRC_VERSIONING}; {SRC_SEP}; {SCHEMA}, lines 257–309 and 1812–1853 |"),
]
N_MUST = sum(1 for r in TOOL_RULES if " | MUST | " in r[:26])
N_MUST_NOT = sum(1 for r in TOOL_RULES if " | MUST NOT | " in r[:30])

TOOL_TRACE = [
    "| MIP-TOOL-1 | MUST | MIP-CONF-1027, MIP-CONF-1039, MIP-CONF-1045 | tool-gate | — | T1 | issuer |",
    "| MIP-TOOL-2 | MUST | MIP-CONF-1027, MIP-CONF-1028, MIP-CONF-1035, MIP-CONF-1036, MIP-CONF-1037, MIP-CONF-1053 | tool-gate | — | T3 | consumption point |",
    "| MIP-TOOL-3 | MUST | MIP-CONF-1038 | tool-gate | — | T12 | issuer |",
    "| MIP-TOOL-4 | MUST | MIP-CONF-1027, MIP-CONF-1028, MIP-CONF-1030, MIP-CONF-1037, MIP-CONF-1040, MIP-CONF-1041, MIP-CONF-1042, MIP-CONF-1043, MIP-CONF-1050, MIP-CONF-1051, MIP-CONF-1054 | tool-gate | — | T22 | consumption point |",
    "| MIP-TOOL-5 | MUST | MIP-CONF-1030, MIP-CONF-1031, MIP-CONF-1032, MIP-CONF-1033, MIP-CONF-1034, MIP-CONF-1042, MIP-CONF-1044 | tool-gate | — | T22 | consumption point |",
    "| MIP-TOOL-6 | MUST NOT | MIP-CONF-1027, MIP-CONF-1033, MIP-CONF-1039 | tool-gate | — | T22, T23 | consumption point |",
    "| MIP-TOOL-7 | MUST | MIP-CONF-1043, MIP-CONF-1044, MIP-CONF-1045, MIP-CONF-1052 | tool-gate | — | T1 | consumption point |",
    "| MIP-TOOL-8 | MUST | MIP-CONF-1028, MIP-CONF-1029, MIP-CONF-1040, MIP-CONF-1050 | tool-gate | — | T1 | consumption point |",
]

CONF_ROWS = [
    (1027, "positive", "T22", "The tool gate's full path in the modern era on the server mock: server/discover and tools/list pass; a tools/call makes a durable record in the domain claude-code:<session>#<toolUseId>, the approvers decide on the mcp/1 render, the store is ATTEMPTED and the forwarding mark durable before the call reaches the server, the response is COMMITTED and goes to the client; the receipt observe, proves decision, writers null, verifier exit 0, the sidecar valid, tool.json with its sixteen fields (MIP-TOOL-1, MIP-TOOL-2, MIP-TOOL-4, MIP-TOOL-6)."),
    (1028, "positive", "T22", "The full path in the legacy era: initialize passes and gives the client info; a call without a session id or a tool use id gets the domain tool:<gate_id>#<random>; a tool's isError and a JSON-RPC error are COMMITTED with the outcome error; a refusal has no resultType and no serverInfo (MIP-TOOL-2, MIP-TOOL-4, MIP-TOOL-8)."),
    (1029, "negative", "T1", "A veto, and an approver service that does not answer: a tool result with isError whose text names the gate, with the denial envelope and the modern shape; the record refused, one `tool_rejected` alert, nothing consumed, no call to the server, no receipt (MIP-TOOL-8)."),
    (1030, "negative", "T22", "No decision within RIFTSEAL_TOOL_WAIT_S: the refusal, nothing consumed; every 30 s of the wait one progress notification on the request's token with an increasing value below 0, none without a token; the tick ends the window of a call whose approver service never answers; the bounds and defaults of the two windows (MIP-TOOL-4, MIP-TOOL-5)."),
    (1031, "negative", "T22", "A cancel or the client's end of input before the Permit: the record refused with the cause cancelled, no answer, no alert, nothing consumed, a later Permit dropped, the cancel not passed on; after the end of input the server is stopped (MIP-TOOL-5)."),
    (1032, "fault injection", "T22", "A cancel after the call was sent is passed to the server: RECONCILING with the outcome cancelled, one `tool_unobserved` alert, no answer; a cancel during the consumption ends RECONCILING and the call is not sent; after the client's end of input a sent call is observed to its receipt (MIP-TOOL-5)."),
    (1033, "fault injection", "T22", "No response within the response window: RECONCILING, one alert, the client is told that the result is unknown without the denial envelope, the call is sent once; a later response leaves its digest on the record and the store stays RECONCILING (MIP-TOOL-5, MIP-TOOL-6)."),
    (1034, "fault injection", "T22", "The server's end and a failed write: a sent call is RECONCILING at once and the client is told; a pending call is refused and nothing is consumed for it; a Permit for a server that is gone is not consumed; an end during the consumption and an answer without a result or an error are RECONCILING and the client is told (MIP-TOOL-5)."),
    (1035, "negative", "T3", "The same content under a new request: a new binding, decision and Permit, the render's warning, another display digest; a tool use id that has a record gets a domain of the gate (MIP-TOOL-2)."),
    (1036, "positive", "T3", "An input_required result is a consumed call with its receipt; the retry with inputResponses and requestState is a new binding whose digest and render cover both; the four forms of the array are four digests (MIP-TOOL-2)."),
    (1037, "negative", "T1", "The closed `_meta` list: a key outside it is dropped and named in the log without its value; the server's progress on the request's token passes and stays above the gate's (MIP-TOOL-2, MIP-TOOL-4)."),
    (1038, "negative", "T12", "The mcp/1 render: the server, the era, the tool, every argument as path = JSON, escaped; an unknown field unrendered; the server's descriptions and annotations not in it; the hook/1 digest that of 0.7.0; a mandate without the mcp/1 digest is E_NO_TRANSLATOR and the call is refused (MIP-TOOL-3)."),
    (1039, "negative", "T1", "The tool target: another workload and another key are E_MANDATE_SCOPE, an interactive pattern gives it no automatic Permit, the consumption point refuses a Permit for another tool; an unknown inventory is let through at the activation for hook_gate and tool_gate and for no other kind (MIP-TOOL-1, MIP-TOOL-6, MIP-PROTO-46)."),
    (1040, "negative", "T1", "Every other message passes in its order in both directions; a line that is not JSON, a batch, an unknown params field, a nesting deeper than 256, a content too large, a bad name or arguments and an open or cancelled id are JSON-RPC errors by name and do not reach the server; a tools/call without an id and a server's response to a call that was not sent are dropped (MIP-TOOL-4, MIP-TOOL-8)."),
    (1041, "fault injection", "T22", "A stop before the consumption: a pending record and a consuming record without a store record, or with another store state, are refused at the first tick with one alert, nothing sent; a record file that cannot be read is E_STORE_FILE (MIP-TOOL-4)."),
    (1042, "fault injection", "T22", "A stop from the consumption on: ATTEMPTED without the forwarding mark, a sent call and a response that was not durable are RECONCILING with one alert and not sent again; a durable outcome is committed and gets its receipt once; a receipt that cannot be written is retried with one `tool_receipt_failed` alert (MIP-TOOL-4, MIP-TOOL-5)."),
    (1043, "positive", "T22", "The real path: two shims through the bin on one serve get two server processes; the server's environment has the four names of the serve and those of the environment file and nothing of the shim's; no value of either is in the log, the records, the receipts or the render; an accented argument comes back whole; the server's exit during a call is RECONCILING (MIP-TOOL-4, MIP-TOOL-7)."),
    (1044, "negative", "T22", "The runner: a second serve on the directory, a window out of range, a bad line of the environment file (its value not shown), a server command that is gone and an unreadable record file stop it by name; the same uid is a warning; after a restart it goes on over its store (MIP-TOOL-5, MIP-TOOL-7)."),
    (1045, "negative", "T1", "riftseal-tool init: a new directory (0700) with the configuration and the key material, the environment file named and its values not printed, the shim's command and the mcp/1 digest printed; an existing directory, one inside the project and a command that is no executable are refused (MIP-TOOL-1, MIP-TOOL-7)."),
    (1046, "fault injection", "T22", "A Gitea pending status that was not taken is sent again at every tick until its 201, also while the approvers decide, not after it, and never once the record is decided (MIP-FORGE-4)."),
    (1047, "negative", "T23", "The combined status is read over its pages: a foreign creator on a later page is found; a read that ends below total_count is named on the record and in the log (MIP-FORGE-7)."),
    (1048, "fault injection", "T22", "A stop after the store's COMMITTED and before the Gitea record's: the record goes on to the merge without a second status, a failure or an alert, and gets its receipt (MIP-FORGE-4)."),
    (1049, "negative", "T12", "The approver page: two calls whose arguments differ in one double space are two different text nodes, and the style sheet keeps the white space and wraps a long value on every line of a request (MIP-XLT-16)."),
    (1050, "negative", "T1", "The tasks extension does not pass: the capability is taken out of the server's answers to server/discover and initialize and nothing else of them; a `tasks/` request is the JSON-RPC error -32601 (E_MCP_METHOD), does not reach the server and is named in the log; a result with another resultType than complete is COMMITTED with its type on the record (MIP-TOOL-4, MIP-TOOL-8)."),
    (1051, "fault injection", "T22", "A side that does not take its bytes holds the other: with a client that does not read, the service keeps at most 8 MiB and the lines of the chunk being read, and the record of a call ends its window all the same; a server that does not read holds the client's lines, a Permit waits for them so that a cancel among them is honored, and a client that goes away, or is held too long, ends the session; the shim holds both ways (MIP-TOOL-4)."),
    (1052, "negative", "T1", "riftseal-tool check: nine steps, exit 0 only when every one is PASS; each fault is a FAIL of its step that names the docs section; no value of the environment file is printed (MIP-TOOL-1, MIP-TOOL-7)."),
    (1053, "positive", "T3", "One tool call seen by the hook gate and the tool gate, in either order: the same domain at each gate's own records and store, two decisions, two Permits, two receipts; a second call under that id is refused at the hook gate and gets a domain of the gate at the tool gate (MIP-TOOL-2)."),
    (1054, "negative", "T1", "The server does not read that the client knows tasks: in both eras the capability is taken out of the client's own statement (the capabilities of initialize, the `_meta` key io.modelcontextprotocol/clientCapabilities of every request, a tools/call included) and nothing else of the message; a statement without it goes on as it came; the log names it once per connection (MIP-TOOL-4)."),
]
CONF_LINES = "\n".join(f"| MIP-CONF-{n} | {kind} | {text} | {t} | 1.2be |" for n, kind, t, text in CONF_ROWS)
NEW_CONF = [f"MIP-CONF-{n}" for n, _, _, _ in CONF_ROWS]
T_PREFIX = {
    "T1": "| T1 | compromised model, write outside the mandate |",
    "T3": "| T3 | Permit replay |",
    "T12": "| T12 | translator manipulation, rendering ≠ signed hash |",
    "T23": "| T23 | violation of writer-exclusivity (external writer) |",
}
TRACES = [
    ("| MIP-PROTO-46 | MUST | MIP-CONF-246", ["MIP-CONF-1039"]),
    ("| MIP-XLT-16 | MUST | MIP-CONF-895", ["MIP-CONF-1049"]),
    ("| MIP-FORGE-4 | MUST | MIP-CONF-1011", ["MIP-CONF-1046", "MIP-CONF-1048"]),
    ("| MIP-FORGE-7 | MUST | MIP-CONF-1017", ["MIP-CONF-1047"]),
]

AREAS_OLD = "areas: OBJ, WIRE, PROTO, SEAL, VER, GIT, HOOK, FORGE, MCP,"
AREAS_NEW = "areas: OBJ, WIRE, PROTO, SEAL, VER, GIT, HOOK, FORGE, TOOL, MCP,"
OBJ_40_OLD = "{`workspace_hash`, `tool_name`} (the `target_scope_hash` input is both); for an MCP/HTTP target"
OBJ_40_NEW = ("{`workspace_hash`, `tool_name`} (the `target_scope_hash` input is both); for a tool target (1.2be, MIP-TOOL-1, U-234: a "
              "`tools/call` to a stdio MCP server behind the tool gate) {`server_identity_hash`, `tool_name`}, here the digest of the "
              "server's command line (the `target_scope_hash` input is both); for an MCP/HTTP target")
PROTO_46_OLD = "and no other mandate field binds it; a `target_scope` that is none of the MIP-OBJ-40 shapes (git, deploy, hook, MCP/HTTP"
PROTO_46_NEW = ("and no other mandate field binds it; (1.2be) for a tool target (MIP-TOOL-1) the mandate's `scope.workloads` holds the tool "
                "gate's workload and no other mandate field binds it; a `target_scope` that is none of the MIP-OBJ-40 shapes (git, "
                "deploy, hook, tool, MCP/HTTP")
DEF_19_OLD = "the Gitea gate (`cp-gitea-1`, on the gate's machine, part of the executor side);"
DEF_19_NEW = ("the Gitea gate (`cp-gitea-1`, on the gate's machine, part of the executor side) and (1.2be, MIP-TOOL-4) the MCP tool gate "
              "(`cp-tool-1`, on the machine of its service, part of the executor side);")
WIRE_2_OLD = "on a self-hosted target the 64-digit lowercase hex form of `repo_url_hash` stands in place of `repository_id`. | internal rationale |"
WIRE_2_NEW = ("on a self-hosted target the 64-digit lowercase hex form of `repo_url_hash` stands in place of `repository_id`. (1.2be) The "
              "exception for MCP: a `tools/call` at the tool gate has the preimage of MIP-TOOL-2, the array ['mcp', `tool_name`, "
              "`arguments_digest`, `server_identity_hash`] with the elements of a retry, not `JCS({method, name, arguments})`; its "
              "arguments use the full RFC 8785 number form. | internal rationale; 1.2be |")
T22_OLD = "the Gitea gate's consumption point is a decision-side point (1.2bd, MIP-FORGE-4), the merge after it is observed, not consumed |"
T22_NEW = ("the Gitea gate's consumption point is a decision-side point (1.2bd, MIP-FORGE-4), the merge after it is observed, not consumed; "
           "the tool gate's consumption point is a decision-side point (1.2be, MIP-TOOL-4), the tool's effect after it is not modeled and "
           "the server's response is its own statement |")
FORGE_3_OLD = "the two values are equal, else the delivery is refused (HTTP 401, no record). A delivery of another"
FORGE_3_NEW = ("the two values are equal, else the delivery is refused (HTTP 401, no record); (1.2be) a delivery with `X-Forgejo-Signature` "
               "and without `X-Gitea-Signature` is refused the same way. A delivery of another")
FORGE_4_OLD = "ATTEMPTED without it sends the success again, and no store record or another state is refused with the `failure` status. | 1.2bd; "
FORGE_4_NEW = ("ATTEMPTED without it sends the success again, and no store record or another state is refused with the `failure` status. "
               "(1.2be) A store record that is COMMITTED is not such another state: the record is finished, it goes on to the merge "
               "without a second status and without a `failure`. A `pending` status that Gitea did not take (no 201) is sent again at every "
               "tick until its 201, the decision or the window's end, and none is sent after the decision. | 1.2bd; 1.2be; ")
FORGE_7_OLD = "so the gate reads its status back, `gitea.json` names the creator, and the ceiling is `decision`."
FORGE_7_NEW = ("so the gate reads its status back, `gitea.json` names the creator, and the ceiling is `decision`. (1.2be) The combined "
               "status is read over its pages; a read that ends below the `total_count` is named on the record and in the log.")
CONF_1024_OLD = "is refused; the same values, or the Forgejo names alone, are taken (MIP-FORGE-8, MIP-FORGE-3). | T1 | 1.2bd |"
CONF_1024_NEW = "is refused; the same values are taken; (1.2be) the Forgejo signature alone is refused (MIP-FORGE-8, MIP-FORGE-3). | T1 | 1.2bd; 1.2be |"

U_ROWS = [
    ("| U-233 | decision (wording) | MIP-TOOL-2 (tool-gate-1): the `_meta` key `claudecode/toolUseId` and the variable "
     "`CLAUDE_CODE_SESSION_ID` of the server process are measured, not documented (the key occurs 0 times on the measured page). With "
     "both the domain is the one the hook gate gives the same tool call; without either, or when the domain has a record already, the gate "
     "makes its own. The decision does not depend on them: they name the call, they do not authorize it. |"),
    ("| U-234 | decision (wording) | MIP-TOOL-1 (tool-gate-1): the server's identity is its command line, not its code. The digest covers "
     "the realpath of the command, the arguments and the working directory; the SHA-256 of the command's file is in `tool.json` as "
     "information, since the file of an interpreter says nothing of the script it runs. A server whose code changed under the same "
     "command line has the same identity, and the render says so. |"),
    ("| U-235 | decision (wording) | MIP-TOOL-2 (tool-gate-1): the closed list of `_meta`. The approvers see the arguments, not the `_meta`; a "
     "key the gate does not know could carry an input to the server that nobody approved, so it is dropped and named. The keys that are sent "
     "on are the protocol's own and the client's tool use id; their values are not rendered. |"),
    ("| U-236 | decision (wording) | MIP-TOOL-8 (tool-gate-1): the denial envelope is the one of SEP-2643, a draft. Its text says that its "
     "presence means the requested operation has not been performed, so a result that is unknown does not carry it; the draft's JSON-RPC "
     "error code is not used, a refusal is a tool result, whose text the model of the measured client sees. When the SEP changes, the key "
     "changes with a release of this profile. |"),
    ("| U-237 | decision (wording) | MIP-TOOL-4 (tool-gate-1): the progress notification is a sign of life, not a promise. Whether it "
     "restarts the client's timeout is the client's choice (the specification allows it); the measured client takes it and does not show "
     "it to the model, and after 120 s it moves the call to the background. Its value is below 0 and increasing, so that a server that "
     "reports its own progress from 0 on the same token keeps it increasing. |"),
    ("| U-238 | decision (wording) | MIP-TOOL-4, MIP-TOOL-8 (tool-gate-2): the tasks extension is not gated, and what gating it needs is not "
     "measured (the extension's page was not read). A `tasks/` request could carry an input to a call after its decision, so the gate does "
     "not pass one, and does not offer the client a capability it refuses. The client's own statement of the extension, in its "
     "`initialize` or in the `_meta` of a request, does not reach the server either, so the server is not told that it may answer with a "
     "task. A server that answers a `tools/call` with a task all the same has its response recorded, and the client cannot ask for the "
     "task's result through the gate. |"),
]

ITEMS_17_15 = [
    ("TOOL", "normative", "MIP-TOOL-1…MIP-TOOL-8 (section 6.3): the tool target, the binding and the closed `_meta` list, the mcp/1 "
     "translator, the flow (shim, service, server; pending, Permit, ATTEMPTED, forwarding, response, COMMITTED; the receipt and "
     "tool.json), the windows and the cancel, the ceiling, the credential and the log, the era and the refusal"),
    ("Objects", "normative", "MIP-OBJ-40: the tool target {server_identity_hash, tool_name}"),
    ("Protocol", "normative", "MIP-PROTO-46: the tool target's branch"),
    ("Wire", "normative", "MIP-WIRE-2: the exception for a tools/call at the tool gate"),
    ("Definitions", "wording", "MIP-DEF-19: the MCP tool gate is a consumption point"),
    ("FORGE", "normative", "MIP-FORGE-3: the Forgejo signature alone is refused; MIP-FORGE-4: a COMMITTED store record after a stop, the "
     "pending status sent again; MIP-FORGE-7: the combined status over its pages; MIP-CONF-1024 (review-070)"),
    ("Threats", "wording", "T22: the tool gate's point is decision-side, the tool's effect after it is not modeled"),
    ("Decisions", "normative", "U-233: the tool use id is measured, not documented; U-234: the identity from the command line; U-235: the "
     "closed `_meta` list; U-236: the denial envelope is a draft; U-237: the progress is a sign of life; U-238: the tasks "
     "extension is not passed"),
    ("Tests", "normative", "MIP-CONF-1027…MIP-CONF-1054: the tool gate's paths in both eras, refusals, windows, cancels, lost responses, "
     "repeat, input_required, `_meta`, render, target, framing, stops, real processes, runner, init and check, the tasks extension, the held channel, the approver page's "
     "white space, the call both gates see; the review-070 notes"),
]

EDITS = [
    (HEADER_OLD, HEADER),
    ("MIP 1.2bd supersedes 1.2bc: ", "MIP 1.2be supersedes 1.2bd: " + RELEASE + ". MIP 1.2bd supersedes 1.2bc: "),
    ("- **Version.** This file is MIP 1.2bd, which supersedes 1.2bc (1.2bc supersedes 1.2bb, ",
     "- **Version.** This file is MIP 1.2be, which supersedes 1.2bd (1.2bd supersedes 1.2bc, 1.2bc supersedes 1.2bb, "),
    (AREAS_OLD, AREAS_NEW),
    (OBJ_40_OLD, OBJ_40_NEW),
    (PROTO_46_OLD, PROTO_46_NEW),
    (DEF_19_OLD, DEF_19_NEW),
    (WIRE_2_OLD, WIRE_2_NEW),
    (T22_OLD, T22_NEW),
    (FORGE_3_OLD, FORGE_3_NEW),
    (FORGE_4_OLD, FORGE_4_NEW),
    (FORGE_7_OLD, FORGE_7_NEW),
    (CONF_1024_OLD, CONF_1024_NEW),
]


def frozen_error_codes(path=FROZEN_CODES):
    """{code: (first file, count)} of the frozen 1.2be snapshot (the v0.8.0 tag), in the same form as AQ.error_codes()."""
    return AS.frozen_error_codes(path)


def apply(bd_text):
    """The 1.2be text from the 1.2bd text."""
    text = bd_text
    for old, new in EDITS:
        n = text.count(old)
        assert n == 1, f"changes12be: {n} occurrences of {old[:70]!r}"
        text = text.replace(old, new)
    lines = text.split("\n")
    at = lines.index("## 18. Annex: error codes by area (not normative)")
    while lines[at - 1] == "":
        at -= 1
    lines[at:at] = ["", "### 17.15 1.2bd → 1.2be", "", "The items of this release.", ""] + AS.items_table(ITEMS_17_15)
    text = "\n".join(lines)
    text = AV._after_line(text, "| MIP-FORGE-8 | MUST | (Forgejo", "\n".join(TOOL_INTRO + TOOL_RULES))
    text = AV._after_line(text, "| MIP-FORGE-8 | MUST | MIP-CONF-1024", "\n".join(TOOL_TRACE))
    text = AV._after_line(text, "| MIP-CONF-1026 | ", CONF_LINES)
    text = AV._after_line(text, "| U-232 | ", "\n".join(U_ROWS))
    for prefix, ids in TRACES:
        text = BB._add_to_trace(text, prefix, ids)
    for t, prefix in T_PREFIX.items():
        text = AV._append_to_line(text, prefix, [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == t])
    t22 = [f"MIP-CONF-{n}" for n, _, tt, _ in CONF_ROWS if tt == "T22"]
    text = AV._append_to_line(text, "| T22 | propagating effect (CI, webhook) unmodeled;", t22)
    assert "{SRC_" not in text and "{SCHEMA}" not in text, "changes12be: a source name that was not filled in"
    return AS.live_annex(text, codes=frozen_error_codes())


def adjust_stats(stats):
    """tool-gate-1: 1.2be adds MIP-TOOL-1…MIP-TOOL-8 (seven MUST, one MUST NOT) and 28 tests (MIP-CONF-1027…MIP-CONF-1054)."""
    kw = dict(stats["keywords"])
    kw["MUST"] = kw.get("MUST", 0) + N_MUST
    kw["MUST NOT"] = kw.get("MUST NOT", 0) + N_MUST_NOT
    area = dict(stats["per_area"])
    area["TOOL"] = area.get("TOOL", 0) + len(TOOL_RULES)
    return dict(stats, rules=stats["rules"] + len(TOOL_RULES), keywords=kw, per_area=area, tests=stats["tests"] + len(NEW_CONF),
                must_total=stats["must_total"] + len(TOOL_RULES))
