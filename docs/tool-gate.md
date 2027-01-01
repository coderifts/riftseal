# The MCP tool gate

The tool gate puts a RiftSeal decision in front of a `tools/call` of an MCP client to a stdio MCP server.
The client starts the gate's shim in the place of the server; the gate starts the real server and sends
it a call only after the approvers decided on it and the gate consumed the Permit. The receipt proves the
decision and not the effect. The rules are MIP-TOOL-1 to MIP-TOOL-8 (MIP 1.2bj, section 6.3), with the
decisions U-233 to U-240, U-245 and U-246.

The gate's runner, `riftseal-tool serve`, runs its own issuer, store and consumption point (`cp-tool-1`)
without GitHub. Its approver is an instance of `riftseal-approver serve` with its own ports, as for the
hook gate ([The Claude Code hook gate](hook-gate.md)).

## What the gate gates and what it does not

- Gated: every `tools/call` of the client. The approvers see the server's command, arguments and working
  directory, the protocol era, the tool's name and every argument as path = JSON, rendered by mcp/1.
- Not gated, and passed on in order: `server/discover`, `initialize`, `tools/list`, `ping`, resources,
  prompts, `subscriptions/listen`, notifications, the server's own requests and the client's answers to
  them. The gate states nothing of an input that reaches the server in such a message.
- Refused: a request of the MCP tasks extension, that is, a method that begins with `tasks/`. The client
  gets the JSON-RPC error -32601 (`E_MCP_METHOD`), the server does not get the request, and the log names
  it. The gate takes the tasks capability out of the server's answers to `server/discover` and
  `initialize`, and out of the client's own statement in `initialize` and in the `_meta` of each request,
  so the server is not told that the client knows tasks (U-238). When a server answers a `tools/call`
  with a `resultType` other than `complete` all the same, the client gets that answer as it is, the call
  is consumed, and the gate's record holds the type; a task's result cannot be fetched through the gate.
- Refused as well: a notification that has an id. The client gets the JSON-RPC error -32600
  (`E_MCP_FRAME`) and the server does not get the line, so it cannot answer under the id of an open call.
- Dropped, and named in the log: a line of the server that is neither a request, a notification nor a
  response.
- Not covered: Streamable HTTP. The gate stands in front of stdio servers only.
- Not in the way of a server started without the gate: a client that has the real server's command can
  start it itself. The server's credential belongs in the gate's environment file, where the client's
  configuration does not have it.

## What the receipt proves and what it does not

- The receipt is `enforcement: observe` and `proves` at most `decision`, with OBSERVE_ONLY;
  `writers_outside_executor_at_consumption` is null and INVENTORY_CLEAN is never claimed (MIP-TOOL-6).
  The receipt is verifiable without contacting the vendor or the operator, with the operator's published
  keys: `riftseal-verify --bundle-file <receipt dir>/bundle.cbor --pin <the operator's pin.json>
  --sidecar <receipt dir>/sidecar.cose`. The pin to publish is `<dir>/pin.json` (step 2 of the operator
  side); `--trust-bundle-pin` says only that the bundle agrees with itself.
- `same_machine` in `tool.json` is the operator's statement (`init --same-machine`): the approvers'
  authenticator is on the machine the gate runs on. The class of the key and the ceiling of this mode
  are those of the hook gate ([What the receipt
  proves](hook-gate.md#what-the-receipt-proves-and-what-it-does-not)).
- The server's response is the server's statement. The gate writes its digest into `tool.json` and does
  not observe the effect: a response that says "deleted" is not evidence that something was deleted.
  A response that has no JCS form (RFC 8785), for example one with a lone surrogate or a number beyond
  the double range, has no digest: `response_digest` is null, `response_digest_reason` stands beside it
  in `tool.json` and on the record, and the log names it.
- A receipt is made when the response is there. The gate's Permit lives for the response window below and
  60 s, so a response within that window has a receipt the verifier accepts (U-240). When the receipt
  cannot be written until the Permit has ended (a full disk), the verifier does not accept it: the record
  stays `receipt_pending` with one `tool_receipt_failed` alert. That alert waits for the record's own
  write: while the disk is full the gate's log alone names the failure, and the alert goes out once
  the disk takes writes again. The call itself is COMMITTED.
- The server is named by its command line: `server_identity_hash` covers the realpath of the command, the
  arguments and the working directory, not the code (U-234). The SHA-256 of the command's file is in
  `tool.json` as information.
- The tool's description and annotations are the server's statements; the approvers do not see them.
- `tool.json`, beside each receipt, is not signed.

## The flow

The client starts the shim (`riftseal-tool shim`). The shim talks to the service (`riftseal-tool serve`)
over the unix socket `<dir>/tool.sock`; the service starts one real server, the upstream, per shim. One
`tools/call` goes through these steps, and the gate writes each mark to the disk before the step it leads
to:

1. a pending record in `store/tool-pending.json`;
2. the approval request, rendered by the approver service itself, and the decision;
3. the Permit consumed at `cp-tool-1`: ATTEMPTED in the store;
4. the record's forwarding mark, then the call written to the server;
5. the response's outcome and digest on the record, then COMMITTED in the store;
6. the response to the client, then the receipt under `receipts/`.

When the outcome or the COMMITTED of step 5 cannot be written, the client waits and the tick writes it.
At the end of the response window, or when the connection ends, the client reads "dispatched, result
unknown" instead, and the record still goes on to COMMITTED and its receipt. When the write of a refusal
or of an unknown result fails, the client gets that answer all the same, no later Permit is consumed for
a refused call, and the next tick writes the record; its one alert goes out after that write
(MIP-TOOL-5). A Permit whose consumption cannot be written to the record is not consumed. When the
forwarding mark of step 4 cannot be written, the call is not sent: the client reads that it was refused,
and the store's record of the consumed Permit is REJECTED.

A refused call is a tool result with `isError` true whose text names the gate. It carries the denial key
`io.modelcontextprotocol/authorization` of SEP-2643, which is a draft (U-236). A call that was sent and
whose response the gate did not see is RECONCILING with one `tool_unobserved` alert: the client, unless
it cancelled, reads "dispatched, result unknown", and the gate does not send the call again. After a stop
the same rules hold for the records the stop left behind (MIP-TOOL-4). A serve that is stopping takes no
new connection and no new call: a `tools/call` that comes then gets a tool result that says the gate is
stopping, and a cancel is still heard.

When one side has more than 8 MiB it has not read, the gate stops reading the other side until that is
drained: the unsent bytes stay within that limit and the lines of the chunk being read. The gate's own
results and errors count too: a client that calls and does not read them is not read either. While a
client's lines wait, a cancel may be among them, so a Permit that comes then is not consumed until the
gate reads the client again and one second more has passed; new lines do not lengthen that. A client
whose lines waited 300 s is disconnected. The windows below do not wait. A response that
is still unread when the response window ends leaves the call RECONCILING.

## The binding and its domain

The binding's `action_digest` covers the array `mcp`, the tool's name, the digest of the arguments and
`server_identity_hash`. A retry with the answers to an `input_required` result also covers the digests of
`inputResponses` and `requestState`, and is a new decision (MIP-TOOL-2). The same content in a new
request is a new decision, and the approvers read that the gate saw it before.

The atomicity domain has one of two forms:

- `claude-code:<session_id>#<tool_use_id>`, when the shim has `CLAUDE_CODE_SESSION_ID`, the request's
  `_meta` has `claudecode/toolUseId`, and the gate has no record in that domain. Both names were measured
  with Claude Code 2.1.358 on 2026-12-30; they are not documented (U-233).
- `tool:<gate_id>#<128 random bits in hex>` in every other case, also when one of the two ids is longer
  than 256 characters: such an id is not kept, and the log names its length.

So the value of `CLAUDE_CODE_SESSION_ID` stands in the record, in `tool.json` and in the log. It is the
one value of an environment variable the gate writes down (MIP-TOOL-7, U-239); the
seconds of the two windows below are settings: they stand in the log, on the record, in an alert, in a
refusal and in the result that says the outcome is unknown.

Of the request's `_meta` only `progressToken`, the `io.modelcontextprotocol/` keys and
`claudecode/toolUseId` go on to the server. Another key is dropped and the log names it (U-235).

## The windows and the cancel

| variable of the serve | meaning | default | range |
|---|---|---|---|
| `RIFTSEAL_TOOL_WAIT_S` | the time for a decision | 300 | 1 to 900 |
| `RIFTSEAL_TOOL_RESPONSE_WAIT_S` | the time for the server's response | 1800 | 1 to 3540 |

The Permit's time to live is `RIFTSEAL_TOOL_RESPONSE_WAIT_S` + 60 s, at most 3600 s: until then a Permit
that is not used can be consumed, and the revocation snapshot may be that old (U-240). The wait for a
response ends with the Permit at the latest. The tick that ends the windows runs every 15 s. While the
approvers decide, a request with a `progressToken` gets a `notifications/progress` every 30 s; whether
it restarts the client's own timeout is the client's choice (U-237).

- A cancel, or the client's end of input, before the consumption: refused, nothing is consumed, and a
  Permit that comes later is dropped.
- A cancel after the call was sent: passed to the server, and the record is RECONCILING.
- The client's end of input after the call was sent: the response is still read, and the call gets its
  receipt.

## The two protocol eras

The gate passes both handshakes and answers in the era of the request: a request whose `_meta` has
`io.modelcontextprotocol/protocolVersion` is modern (2026-07-28), another is legacy (`initialize`,
2025-11-25). Claude Code 2.1.358 spoke the modern era to a server with a valid discover result and fell
back to `initialize` with the other one (two logs, measured 2026-12-30, without this gate).

With `MCP_PROTOCOL_NEGOTIATION` unset, Claude Code may stop asking a stdio server for the modern era:
"With that variable unset, Claude Code can skip asking a stdio server for 7 days, for example after the
server exits when asked." (https://code.claude.com/docs/en/mcp, read 2026-12-30). For an upgraded stdio
server that still connects on the earlier handshake the same page says to set the variable to `auto`;
`legacy` stops the asking. So a server that learned the modern era can go on in the legacy era until that
time ends or the variable is `auto`; the gate works in both.

## The operator side

Each step of `riftseal-tool check` that fails points here.

### 1. The tool directory

```
node bin/riftseal-tool.js init --tool-dir <dir> --upstream-cmd <command> \
  [--upstream-arg <arg>]... [--upstream-cwd <dir>] [--env-file <file>] --project-dir <project> \
  [--same-machine]
```

`init` makes `<dir>` (0700) and refuses (exit 2) a directory that exists or one inside the project. It
writes `tool-config.json`, the key and certificate material of the gate, `approver.env`, the gate's
store with its two ids in `store-ids.json`, and `pin.json` with the gate's issuer key. Give
`--same-machine` when the approvers' authenticator is on this machine; `tool.json` then says
`same_machine` true. A secret of the server goes into the environment file and not into an argument:
the approvers and `tool.json` show the arguments. The environment file has one `KEY=value` per line,
belongs to the uid of the serve and is 0600 (`chmod 600 <file>`); the serve does not start with a file
of a wider mode (`E_ENV`). `init` does not copy it, and the gate prints the names in it, never a value.

### 2. The owner's objects

The owner key is not on this machine (MIP-DIV-21). The owner puts into `<dir>`: `policy.cose` and
`mandate.cose`, where the mandate's `scope.workloads` holds `spiffe://riftseal.com/workload/tool-gate`
and the signed translator list holds mcp/1's digest (`init` prints it); `mandate-history.cose` and
`owner-public.pem`, and `store-reattestation.cose` over the ids of the gate's store. In the owner's base
of `riftseal-provision`, without a GitHub App:

```
node bin/riftseal-provision.js keys --owner-key <path>
node bin/riftseal-provision.js agent invite \
  --spiffe spiffe://riftseal.com/workload/tool-gate --out <invite>
node bin/riftseal-agent.js enroll --dir <agent dir> --invite <invite>
node bin/riftseal-provision.js agent approve --request <request> --out <approved dir>
node bin/riftseal-provision.js sign --gates --credentials <file> --dir <dir>
node bin/riftseal-provision.js store-attest --dir <dir>
```

With the hook gate too, approve both workloads before `sign` and give `--dir` twice. `sign --dir`
copies the four files and completes `pin.json`; the mandate is valid for 30 days; `store-attest` signs
the two ids after a typed "yes". The questions of `keys`, the refusals and the way over another machine
are at the hook gate ([The owner's objects](hook-gate.md#2-the-owners-objects)). Without
`mandate-history.cose` the verifier does not accept the receipts, and they stay `receipt_pending`.

### 3. The approver

From `<dir>`: `riftseal-approver serve --env approver.env`. It asks for a WebAuthn authenticator the
mandate names, and its page on port 8453 needs the trust of this gate's own certificate once. On macOS,
and back:

```
security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" \
  '<dir>/.coderifts/keys/approver-tls.cert.pem'
security remove-trusted-cert '<dir>/.coderifts/keys/approver-tls.cert.pem'
```

The enrollment of a key, the hosts entry, Linux, and the ports beside a hosted deployment and the hook
gate are at the hook gate ([The approver page](hook-gate.md#4-the-approver-page)).

### 4. The serve

`node bin/riftseal-tool.js serve --tool-dir <dir>`. Without the owner's re-attestation it stops with
`E_REATTESTATION_REQUIRED`, naming the `counter_id` and the `chain_id` that `store-attest` signs
(MIP-PROTO-43). One serve runs per tool directory. After a new signature start it again before the next
call. Its alerts are on the error output, as `ALERT <kind>: <message>`.

### 5. The client

Remove the real server's entry from the client, then add the shim (`init` prints the line with its
absolute paths):

```
claude mcp add --scope project <name> -- node bin/riftseal-tool.js shim --tool-dir <dir>
```

`--scope project` puts the entry into the project's `.mcp.json`; without it the entry is in the user's
own configuration, for this project only.

The shim runs under the uid of the serve, because the directory is 0700 and the socket 0600. A client
under that uid can also read the configuration and the environment file, and the serve warns of it at
each connection (MIP-TOOL-7).

### 6. The check

```
node bin/riftseal-tool.js check --tool-dir <dir>
```

One PASS or FAIL line per step, then a SUMMARY; exit 0 only when every step is PASS. The check starts
nothing and calls no tool.

| step | PASS when |
|---|---|
| (a) config | the tool directory, `tool-config.json` and the gate's own keys and certificates are read |
| (b) upstream | the realpath of the server's command is there and executable, and its working directory is a directory |
| (c) env file | the environment file is 0600, of the uid that runs the check, and is read; or none is configured |
| (d) directory | the tool directory is 0700 |
| (e) approver | the approver's agent API answers over mTLS |
| (f) mandate | the owner-signed policy and mandate load as the serve loads them, and `scope.workloads` holds the tool gate's workload |
| (g) translator | mcp/1's digest is on the signed translator list |
| (h) owner files | `owner-public.pem` and `mandate-history.cose` are there |
| (i) reattestation | `store-reattestation.cose` is signed by the owner over the ids of the store, and the store's `counter.json` is there and at the store's last head; or neither is there yet (a directory of 0.8.4 or earlier before its first start), and the line says what the first start does. After `init` and before `store-attest` the step is a FAIL |

A check with every step PASS is not a start. The serve also stops, by name, in these states, which the
check does not look at:

- the first start of a directory without a store, which provisions it (step (i) says so);
- a value of `RIFTSEAL_TOOL_WAIT_S` or `RIFTSEAL_TOOL_RESPONSE_WAIT_S` outside its range;
- another serve on the directory: a live process in `tool-serve.pid`, a takeover file left behind, or a
  live process that holds the store's write lock;
- a store that is RECONCILING, whose records do not give its last head, or whose interrupted write cannot
  be finished;
- a `store/tool-pending.json` or a `mandate-history.cose` that is there and cannot be read;
- with `issuer_listen`: a key, a certificate or a CA of the issuer endpoint that is not valid, a key and
  a certificate that do not belong together, and a port that is taken or above 65535;
- a `tool.sock` that cannot be made, and a directory that is not writable or a full disk.

The other way round, the serve starts all the same with a FAIL of (d), of (e), of (g), of (c) when only
the file's owner is another uid or its mode is narrower than 0600 and the serve can read it (0400), and
of (h) when only `mandate-history.cose` is missing. With (e) or (g) failing every call is refused;
without `mandate-history.cose` the receipts stay `receipt_pending`.

## Beside the hook gate

The hook gate's matcher `mcp__.*` takes every MCP tool; `mcp__<server>__.*` takes those of one server.
With the hook gate on the same project, Claude Code's PreToolUse hands it the call that the client then
sends to the tool gate. One tool call then has two decisions.

Measured in the tests with one session id and one tool use id, in both orders (MIP-CONF-1053):

- Each gate has its own records and its own store, and neither sees the other's record. Both records have
  the domain `claude-code:<session_id>#<tool_use_id>`.
- The two bindings have different digests, and each call has its own Permit and its own receipt.
- A second call under the same id is refused at the hook gate; the tool gate decides on it again in a
  domain `tool:<gate_id>#...`.

So with both gates a call to this server has two questions, one on each gate's page, and that is the
set-up `riftseal-hook check --settings` passes: its step (b) wants the matcher `mcp__.*` and does not
know which servers stand behind a tool gate. With the server left out of the hook gate's matchers there
is one question, step (b) is a FAIL, and a server of that name started without the gate has no question
at all.

## Boundaries

- The binding is over the tool's name, its `arguments` and the identity of the server, not over what the
  arguments refer to. An approval of a call whose argument is `./deploy.sh` binds that text; the content
  of the file is not in the binding, the approvers do not see it, and the gate does not notice when it
  changes between the question and the call.

## Not measured

- A run of this gate with a real Claude Code. The tests use the shape of its measured traffic, a mock and
  a real child process.
- A hosted deployment, the hook gate and this gate running together on one machine.
- Other hooks and plugins of Claude Code beside the gates.
- Another MCP client.
- A shim under another uid than the serve's.
- The tasks extension: its page was not read, and what gating it would take is not known here (U-238).
- The HTTP transport.
- The order in which a real Claude Code asks the two gates, and what it does when they disagree.
- How the approver page looks in a browser: its style sheet and its text nodes are tested, not a picture.
