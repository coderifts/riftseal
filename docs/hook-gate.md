# The Claude Code hook gate

The hook gate puts a RiftSeal decision in front of a Claude Code tool call, on the developer's machine. A
PreToolUse command hook hands the call to the gate's service; the approvers decide on the call as the
gate renders it; the gate consumes the Permit and lets Claude Code's own permission flow go on. The
receipt proves the decision and not the effect, and the developer can turn the hook off. The rules are
MIP-HOOK-1 to MIP-HOOK-9 (MIP 1.2bj, section 6.1; 1.2bd extended MIP-HOOK-4 with one serve per hook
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
- `store/`, the gate's store, and `store-ids.json` (`riftseal-store-ids/1`): the store's `counter_id` and
  `chain_id` for the owner's `store-attest` (step 2). It is not signed and the gate does not trust it.
- `pin.json`: the verifier's pin of this gate's receipts, with the gate's issuer key. Until
  `riftseal-provision sign --dir` adds the owner's keys it accepts no receipt.
- Under `.coderifts/keys/`: the issuer's Ed25519 signing key, the executor's P-256 key, a local CA
  certificate (the CA's key is not kept) and from it the issuer endpoint's certificate for 127.0.0.1 and
  localhost, the approver's client certificate and the hook service's client certificate; the approver
  page's self-signed certificate for its RP ID. Keys are 0600, certificates 0644.

`init` writes no settings file and nothing under `~/.claude`; it prints the hooks entries (step 3).

### 2. The owner's objects

The owner key is not on this machine (MIP-DIV-21), so `init` does not sign. The gate needs from the owner
`policy.cose`, `mandate.cose`, `mandate-history.cose` and `owner-public.pem`, where the mandate's
`scope.workloads` holds `spiffe://riftseal.com/workload/hook-gate` and the signed translator list holds
hook/1's digest (`init` prints it), and `store-reattestation.cose` over the ids of the gate's store. All
of them come from `riftseal-provision`, in a base directory of the owner's, without a GitHub App and
without a network call:

```
node bin/riftseal-provision.js keys --owner-key <path>
node bin/riftseal-provision.js agent invite \
  --spiffe spiffe://riftseal.com/workload/hook-gate --out <invite>
node bin/riftseal-agent.js enroll --dir <agent dir> --invite <invite>
node bin/riftseal-provision.js agent approve --request <request> --out <approved dir>
node bin/riftseal-provision.js sign --gates --credentials <file> --dir <dir>
node bin/riftseal-provision.js store-attest --dir <dir>
```

- `keys` also asks for the addresses of a hosted deployment, the webhook's among them; in a base for
  gates nothing listens on them, and `127.0.0.1:8787` answers that question.
- For two gates approve both workloads before `sign`, and give `--dir` once for each gate. After a
  signature no further agent is approved in that base (`E_MANDATE_SIGNED`).
- `sign --gates` signs a mandate whose scope has the approved workloads, an empty repository and branch
  and empty lists of hosts and paths. Without `--gates`, `sign` does the same in a base where no GitHub
  value is given, neither `apps` nor `writers` was begun and an agent is approved; `sign --hosted` is
  always the hosted one, which asks for `apps` and `writers` (`E_STEP_ORDER`). `E_SIGN_SCOPE` names a
  base without an approved agent, a hosted base, and a `<dir>` whose workload is not in the mandate.
- `--dir` copies the four files into `<dir>` and completes its `pin.json`. Run again, `sign --dir <dir>`
  copies again, and signs again only when the mandate ends within 7 days, the code's translators changed
  or `--credentials` names another file.
- The mandate is valid for 30 days. After that the gate gives no Permit, so run `sign --dir <dir>` in the
  last week and start the serve again.
- After `owner-key rotate` run `sign --dir <dir>` and `store-attest --dir <dir>` for each gate. The pin
  of the old key is kept beside the new one as `pin.owner-<16 hex>.json`; the earlier receipts verify
  under that file and not under the new `pin.json`, so keep both published.
- `store-attest` shows the two ids of `store-ids.json` and signs them after a typed "yes". Compare them
  with the ones `riftseal-hook serve` prints when it stops with `E_REATTESTATION_REQUIRED`
  (MIP-PROTO-43). Without a readable `store-ids.json` it is `E_STORE_IDS`. It is a command of its own:
  the `store` step is the hosted deployment's, opens that deployment's store and is a step of its
  journal.
- On another machine, take `pin.json` and `store-ids.json` of `<dir>` there in a directory, give that
  directory as `--dir`, and bring the files back. The owner key does not travel (MIP-DIV-21).

After a new signature start the serve again before the next call: a running gate goes on with the mandate
it loaded, and the verifier does not accept a receipt under a mandate that is not the current one at its
time (`E_MANDATE_NOT_CURRENT`).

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

### 4. The approver page

The approver page asks the browser for a WebAuthn authenticator, one signature for each approval. In
this release `riftseal-approver enroll` registers hardware security keys with an attestation (a USB or
NFC key with a PIN, `key_class` `A`). The page itself takes any credential the signed mandate names,
but there is no command that enrolls a platform authenticator such as Touch ID. The software
authenticator (`riftseal-provision credentials --software-authenticator`, `key_class` `B`) is the
self-test's: its key is a file that signs without a person, and the page has no way to use it.

`enroll` reads the signed policy and mandate, so the first signature comes before it, as in a hosted
deployment:

1. In the owner's base, `riftseal-provision credentials --software-authenticator --state <file>`, then
   `sign --gates --dir <dir>` without `--credentials`.
2. From `<dir>`, with the FIDO MDS3 entries in `approver-mds.json`: `riftseal-approver enroll --env
   approver.env`, once for each key. It appends each one to `approver-credentials.json`.
3. Add the owner credential (`role` `owner`) to that file, and sign again: `sign --gates --credentials
   <dir>/approver-credentials.json --dir <dir>`. From here on the software credentials approve nothing.

The page's certificate is self-signed for `approve.riftseal.invalid`, so the browser needs two things
once. The name, in the hosts file (the command is in [The solo approver](approver.md)), and the trust of
this gate's certificate. On macOS, into the login keychain, and back:

```
security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" \
  '<dir>/.coderifts/keys/approver-tls.cert.pem'
security remove-trusted-cert '<dir>/.coderifts/keys/approver-tls.cert.pem'
```

Each gate has a certificate of its own, so each needs its own trust. Remove the trust before you delete
the directory. On Linux the command is the `certutil` one of [The solo approver](approver.md), with this
path; `certutil -d sql:<database> -D -n <name>` takes it back.

### 5. Start

From `<dir>`: `riftseal-approver serve --env approver.env`, then `riftseal-hook serve --hook-dir <dir>`,
both with the same `RIFTSEAL_HOOK_WAIT_S` as `init`. Then `riftseal-hook check --hook-dir <dir>
--settings <settings file>` ([The check](#the-check)).

The serve prints its log and its alerts on the error output, an alert as `ALERT <kind>: <message>`:
`hook_rejected`, `hook_unobserved` and `hook_receipt_failed`.

### 6. The receipt under the gate's pin

```
node bin/riftseal-verify.js --bundle-file <dir>/receipts/<receipt>/bundle.cbor --pin <dir>/pin.json
```

`pin.json` is the file to publish. `--trust-bundle-pin` reads the pin that is inside the bundle: it says
that the bundle agrees with itself, and not whose it is.

## With a hosted deployment and the tool gate on one machine

Each of them has its own issuer and its own approver instance, so its own ports (the defaults):

| what | approver page | approver's agent API | issuer | other |
|---|---|---|---|---|
| hosted deployment | 8444 | 8445 | 8443 | 8787 (webhook) |
| hook gate | 8446 | 8447 | 8448 | `<dir>/hook.sock` |
| Gitea gate | 8449 | 8450 | 8451 | |
| tool gate | 8453 | 8454 | 8455 | `<dir>/tool.sock` |

All the pages have the name `approve.riftseal.invalid`, so one hosts entry serves them, while the port
and the certificate differ. An approver instance takes its nonces from one issuer (U-227): one
`riftseal-approver serve` runs for each row, and a request is on the page of its own gate only. That
the three run together on one machine is not measured.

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
  (`--same-machine`), `hook.json` says `same_machine` true. `key_class` is the class of the approving
  credentials and does not depend on the mode: with a hardware key on the same machine it is `A` beside
  `same_machine` true; `B` is the software authenticator's.
- The ceiling of the same-machine mode: MIP-SOLO-2 wants the approver's key on another machine than the
  agent's, and this mode does not meet it, whatever the class of the key. A hardware key still asks for a
  person's touch and PIN for each signature, but the page that shows the call runs on the machine the
  agent works on, with the developer's rights, so what the person saw rests on that machine. The receipt
  is valid, and it is not weaker in its own fields: the mode shows only in the unsigned `hook.json`
  (MIP-HOOK-7), which the verifier does not read.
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
  here at PreToolUse and there at the `tools/call`, with a question on each gate's page. Each gate has
  its own records, store, Permit and receipt. Measured in the tests, in either order: both records have
  the domain `claude-code:<session_id>#<tool_use_id>`, and neither gate sees the other's record
  (MIP-CONF-1053).
- The binding is over the call's `tool_input` and its `cwd`, not over what they refer to. An approval of
  the Bash call `./deploy.sh` binds that command line; the content of the file is not in the binding, the
  approvers do not see it, and the gate does not notice when it changes between the question and the run.
- Other PreToolUse hooks, of the settings files or of a plugin, run beside this one. What Claude Code
  does when they disagree, and whether a plugin's hook changes the call this gate approved, is not
  measured.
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
| (e) mandate | `scope.workloads` holds the hook workload and hook/1's digest is on the signed list; else a FAIL naming `riftseal-provision sign` ([The owner's objects](#2-the-owners-objects)) |
| (f) live | with `--live`: a real PreToolUse and PostToolUse pair (a synthetic tool_use_id, the Bash command `riftseal-hook check`), decided by a human on the approver page, and the receipt's bundle read by the verifier with exit 0; SKIP without `--live` |

## Upgrading

A policy and a mandate signed for 0.5.1 keep serving the git and the deploy targets on this code; only
the hook gate needs them signed again ([Upgrading a deployment to
0.6.0](operations.md#upgrading-a-deployment-to-060)). From 0.6.0 nothing is signed again, and the records
a 0.6.0 service left go on as [After a stop](#after-a-stop) says ([Upgrading a deployment to
0.6.1](operations.md#upgrading-a-deployment-to-061)).

A hook directory made before 0.8.5 has no `store-ids.json` and no `pin.json`; the
next `riftseal-hook serve` writes both, and `riftseal-provision sign --dir <dir>` completes the pin. It
needs no new signature and no new re-attestation.
