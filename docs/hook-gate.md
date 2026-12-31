# The Claude Code hook gate

The hook gate puts a RiftSeal decision in front of a Claude Code tool call, on the developer's machine. A
PreToolUse command hook hands the call to the gate's service; the approvers decide on the call as the
gate renders it; the gate consumes the Permit and lets Claude Code's own permission flow go on. The
receipt proves the decision and not the effect, and the developer can turn the hook off. The rules are
MIP-HOOK-1 to MIP-HOOK-9 (MIP 1.2bg, section 6.1; 1.2bd extended MIP-HOOK-4 with one serve per hook
directory, the consuming record whose store record is in another state and the service's own deadline
of a request line, and MIP-HOOK-5 with node as the first word of the command), with the decisions U-225,
U-226 and U-227.

The hook gate's runner, `riftseal-hook serve`, runs its own issuer, store and consumption point
(`cp-hook-1`) without GitHub. Its approver is a second instance of `riftseal-approver serve` with its own
ports, because an approver instance takes its approval nonces from one issuer (U-227).

## Setting it up

### 1. The hook directory

```
node bin/riftseal-hook.js init --hook-dir <dir> --project-dir <project> [--same-machine]
```

`init` makes `<dir>` (0700) and writes, and refuses (exit 2, nothing written) a directory that exists or
one inside the project:

- `hook-config.json` (`riftseal-hook-config/1`): `workload_id`
  `spiffe://riftseal.com/workload/hook-gate`, `aud` `riftseal:cp-hook-1`, `workspace` (the canonical
  project directory), `same_machine` (`--same-machine`), `approver` { `port` 8447 (the agent API),
  `rp_id` `approve.riftseal.invalid`, `origin` `https://approve.riftseal.invalid:8446` }, `issuer_listen`
  `127.0.0.1:8448`, `profile` `team`.
- `approver.env`: the environment file of the gate's approver instance (`riftseal-approver serve --env
  approver.env`, run from `<dir>`).
- Under `.coderifts/keys/`: the issuer's Ed25519 signing key, the executor's P-256 key, a local CA
  certificate (the CA's key is not kept) and from it the issuer endpoint's certificate for 127.0.0.1 and
  localhost, the approver's client certificate and the hook service's client certificate; the approver
  page's self-signed certificate for its RP ID. Keys are 0600, certificates 0644.

`init` writes no settings file and nothing under `~/.claude`; it prints the hooks entries (step 3).

### 2. The owner's objects

The owner key is not on this machine (MIP-DIV-21), so `init` does not sign. The owner puts into `<dir>`:
`policy.cose` and `mandate.cose`, where the mandate's `scope.workloads` holds
`spiffe://riftseal.com/workload/hook-gate` and the signed translator list holds hook/1's digest (`init`
prints it); `mandate-history.cose`; `owner-public.pem`. `riftseal-provision sign` signs the digests of
the code's built-in translators, hook/1 among them (`src/provision/objects.js`), and puts each approved
agent's SPIFFE ID into `scope.workloads` (`src/provision/steps.js`): `riftseal-provision agent invite
--spiffe spiffe://riftseal.com/workload/hook-gate --out <file>`, the enrollment (`riftseal-agent enroll
--dir <dir> --invite <file>`), `riftseal-provision agent approve --request <file> --out <dir>`, then
`sign`; then copy the four files from its runtime directory. The first `riftseal-hook serve` provisions
the store and stops with `E_REATTESTATION_REQUIRED`, naming the `counter_id` and the `chain_id` the owner
signs into `store-reattestation.cose` (MIP-PROTO-43).

### 3. The settings entries

`init` prints the `hooks` object to paste into a Claude Code settings file (the project's
`.claude/settings.json` or the user settings). Each of PreToolUse, PostToolUse and PostToolUseFailure has
two matcher groups, `Bash|Edit|Write|REPL` and `mcp__.*`, each with one handler:

```json
{
  "type": "command",
  "command": "'<node>' '<repository>/bin/riftseal-hook.js' pre --hook-dir '<dir>'",
  "timeout": 330,
  "onFailure": "block"
}
```

The Post handlers run `post`. The timeout is `RIFTSEAL_HOOK_WAIT_S` + 30 (330 with the default 300). The
two groups are kept apart because a matcher of letters, numbers and `|` is a list of exact names, while a
matcher with a regular-expression character is not anchored: the hooks page's example is that `Edit.*`
also matches NotebookEdit (code.claude.com/docs/en/hooks, measured 2026-12-27). An optional `if` field on
a handler, such as `"if": "Bash(git *)"` on the PreToolUse handler of the first group, narrows it to the
calls a permission rule names; a call it does not name is not gated, and its Post finds no record and
writes nothing.

### 4. Start

From `<dir>`: `riftseal-approver serve --env approver.env`, then `riftseal-hook serve --hook-dir <dir>`,
both with the same `RIFTSEAL_HOOK_WAIT_S` as `init`. Then `riftseal-hook check --hook-dir <dir>
--settings <settings file>` ([The check](#the-check)).

## The path

1. Claude Code starts `riftseal-hook pre` with the call's stdin (session_id, cwd, permission_mode,
   hook_event_name, tool_name, tool_input, tool_use_id). The bin sends it and `CLAUDE_PROJECT_DIR` over
   the unix socket `<dir>/hook.sock`; a stdin that is not one JSON object with these fields is `E_INPUT`
   and exit 2.
2. The service writes a pending record (`store/hook-pending.json`), seals the package over the hook
   binding (`claude-code:<session_id>#<tool_use_id>`) and puts the binding down at the approver's agent
   API over mTLS.
3. The approver page renders the call with the hook/1 translator: the tool, the canonical cwd and the
   fields of Bash, Edit, Write, REPL and the `mcp__` tools. The approvers decide; the approver takes its
   nonces from the runner's `/v1/approval` on 127.0.0.1.
4. The runner's issuer issues the Permit (a human decision: a hook target takes no automatic Permit) and
   the gate consumes it at `cp-hook-1` (ATTEMPTED). The hook exits 0 with no output, which the hooks page
   describes as no decision to report: the call goes on through Claude Code's own permission flow, and
   the gate never prints permissionDecision allow.
5. Without a Permit (no decision within the window, a veto, a refusal), the hook exits 2 and prints
   `permissionDecision` `deny` with the reason, which is also on stderr; nothing is consumed, no receipt
   is written, and one `hook_rejected` alert names the call. A pending record whose window ended while
   the service was stopped gets the same alert at the service's next tick.
6. `riftseal-hook post` with the PostToolUse or PostToolUseFailure of the same tool_use_id commits the
   record (`REQUEST_DISPATCHED`) and writes the receipt under `receipts/`; without either within the
   window after the consumption the record is RECONCILING with one `hook_unobserved` alert. A record is
   receipted only when the verifier reads the receipt's bundle with exit 0; otherwise it stays
   `receipt_pending`, naming the receipt and the verdict, with one `hook_receipt_failed` alert.

## After a stop

The service writes each record to `store/hook-pending.json` before the store's write it leads to, and
after a stop each record goes on by the store's record of its Permit: a record that was consuming is
attempted when the store holds the consumption, and refused with one `hook_rejected` alert when it does
not (the Permit was not consumed); a Post's outcome is written before the store's COMMITTED, so a call
whose Post came is committed and its receipt written, not reported unobserved; a receipt directory is
written once per call, and the next receipt's `receipt_seq` follows the highest directory under
`receipts/`.

When a record cannot be written (a full disk), the gate goes on by the record in its memory, and the tick
writes it first. A Permit is not consumed before its record is on the disk: that call is denied. An
observed outcome is on the disk before the store's COMMITTED, and an alert goes out after the write that
marks it: on a disk that is full for the receipt too, the log alone names the failure until the disk
takes writes again, and then the one `hook_receipt_failed` alert goes out. What is still owed at a
stop is lost with the process, and the rules above hold for the record
on the disk. A `hook-pending.json` that cannot be read stops `riftseal-hook serve` with `E_STORE_FILE`
naming the file, because the consumed calls of the store would not go on.

## The window and the settings entry

The window is `RIFTSEAL_HOOK_WAIT_S`: default 300 s, from 1 to 3540. A Permit that comes after it is not
consumed. The Permit's time to live is the window + 60 s, so a Post within the window after the
consumption has a receipt the verifier accepts (U-240); until then a Permit that is not used can be
consumed. The approver's request lifetime stays 900 s. The settings entry is type command, `onFailure`
`"block"`, a timeout of at least the window + 30 s, and not `async` (MIP-HOOK-5).

Outside Code Mode, the hooks page says that on PreToolUse a command hook that times out does not block
the tool call unless its failure blocks the action, which is what `onFailure` `"block"` sets
(code.claude.com/docs/en/hooks, measured 2026-12-28). In Code Mode, version 2.1.329 or later, the outcome
follows the handler's `onFailure`: unset, a hook that times out is refused and a hook that fails another
way goes on to the permission checks, with rare exceptions the page names; with `"block"` both are
refused; with `"continue"` both go on to the permission checks (code.claude.com/docs/en/code-mode,
measured 2026-12-27 and 2026-12-28). The printed entries set `"block"`.

## What the receipt proves and what it does not

- The receipt is `enforcement: observe` and `proves: decision`, with OBSERVE_ONLY; its
  `writers_outside_executor_at_consumption` is null, so it never carries INVENTORY_CLEAN, and the
  inventory at issuance and at consumption is `unknown`: the gate reads no inventory of the machine
  (MIP-HOOK-6).
- `REQUEST_DISPATCHED` says that the PostToolUse or PostToolUseFailure of the call came; it does not say
  what the tool did.
- The hook runs with the developer's rights and from the developer's settings file. The developer can
  turn it off (`disableAllHooks`, code.claude.com/docs/en/settings-reference, measured 2026-12-28, or the
  entry removed); the gate does not measure that, and `hook.json` says `hook_source` `unknown`.
- The same-machine mode: when the approvers' authenticator is on the machine the hook runs on
  (`--same-machine`), `hook.json` says `same_machine` true and `key_class` the class of the approving
  credentials (`B` for the software authenticator). MIP-SOLO-2 is not met in this mode; the receipt is
  not invalid because of it (MIP-HOOK-7).
- The material the approvers see is the stdin the hook received, written by the gate's service with the
  developer's rights; there is no independent read of it (U-226).

`hook.json`, beside each receipt, unsigned (format `riftseal-hook/1`):

| field | value |
|---|---|
| `session_id`, `tool_use_id`, `tool_name`, `cwd`, `permission_mode` | from the stdin (`cwd` canonical) |
| `outcome` | `ok` (PostToolUse), `failed` (PostToolUseFailure) or `unobserved` |
| `tool_response_digest` | the 2.2 `input` digest of the JCS of `tool_response`, or of `{error, is_interrupt}` |
| `same_machine` | the operator's statement in `hook-config.json` |
| `key_class` | `A`, `B`, `mixed` or null (an approving credential not in the mandate, or without the class A or B) |
| `hook_source` | `unknown` |

## Code Mode

In Code Mode the REPL tool runs the JavaScript, and the calls inside the code reach PreToolUse under
their own names, such as Bash (code.claude.com/docs/en/code-mode, measured 2026-12-27). The REPL call and
each call inside it are separate bindings with their own tool_use_id: the gate renders the REPL's `code`,
decides and consumes each call separately, and the REPL's Permit does not cover a call inside it. The
gate does not state the order of the calls inside a REPL (MIP-HOOK-8).

## Boundaries

- The gate sees the tools its matchers name. The hook/1 translator renders Bash, Edit, Write, REPL and
  the `mcp__` tools; a field it does not render, or a tool it does not render, leaves the call not
  approvable, and the hook exits 2.
- One gate serves one workspace: a `CLAUDE_PROJECT_DIR` whose canonical path is another one is `E_INPUT`.
- One tool_use_id of a session has one decision; a second PreToolUse of it is refused. Whether Claude
  Code reuses a tool_use_id is not measured.
- With [the MCP tool gate](tool-gate.md) behind the same MCP server, an `mcp__` call is decided twice:
  here at PreToolUse and there at the `tools/call`. Each gate has its own records, store, Permit and
  receipt. Measured in the tests, in either order: both records have the domain
  `claude-code:<session_id>#<tool_use_id>`, and neither gate sees the other's record (MIP-CONF-1053).
- The tests run the bin with the stdin fields the hooks page names; a run under a real Claude Code
  session is not measured in this release.

## The check

```
node bin/riftseal-hook.js check --hook-dir <dir> [--settings <path>] [--live]
```

One PASS, FAIL or SKIP line per step, then a SUMMARY; exit 0 only without a FAIL:

| step | PASS when |
|---|---|
| (a) config | `hook-config.json` is valid and its workspace is canonical (and is `CLAUDE_PROJECT_DIR`, when that is set) |
| (b) settings | the settings file has, in both matcher groups, the PreToolUse handler whose command, read as shell words, is node, this bin, `pre`, `--hook-dir` and this directory, with `onFailure` `"block"`, a timeout of at least the window + 30 s and not `async`, and the PostToolUse and PostToolUseFailure handlers of `post`; SKIP without `--settings` (the file is only read) |
| (c) service | `<dir>/hook.sock` answers a ping, for the workspace of `hook-config.json` |
| (d) approver | the approver's agent API answers over mTLS |
| (e) mandate | `scope.workloads` holds the hook workload and hook/1's digest is on the signed list; else a FAIL naming `riftseal-provision sign` |
| (f) live | with `--live`: a real PreToolUse and PostToolUse pair (a synthetic tool_use_id, the Bash command `riftseal-hook check`), decided by a human on the approver page, and the receipt's bundle read by the verifier with exit 0; SKIP without `--live` |

## Upgrading

A policy and a mandate signed for 0.5.1 keep serving the git and the deploy targets on this code; only
the hook gate needs them signed again ([Upgrading a deployment to
0.6.0](operations.md#upgrading-a-deployment-to-060)). From 0.6.0 nothing is signed again, and the records
a 0.6.0 service left go on as [After a stop](#after-a-stop) says ([Upgrading a deployment to
0.6.1](operations.md#upgrading-a-deployment-to-061)).
