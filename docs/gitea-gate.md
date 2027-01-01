# The Gitea gate

The Gitea gate puts a RiftSeal decision in front of a pull request merge on a Gitea server. The protected
branch requires the commit status context `riftseal`; the gate writes that status `success` only after
the approvers decided on the pull request's head and the gate consumed the Permit. The receipt proves
the decision and not the merge: the merge is observed, not consumed. The rules are MIP-FORGE-1 to
MIP-FORGE-8 (MIP 1.2bg, section 6.2), with the decisions U-230, U-231, U-232 and U-240.

The gate's runner, `riftseal-gitea serve`, runs its own issuer, store and consumption point
(`cp-gitea-1`) without GitHub. Its approver is an instance of `riftseal-approver serve` with its own
ports, as for the hook gate ([The Claude Code hook gate](hook-gate.md)).

The Gitea facts below are quoted from the Gitea swagger and documentation pages, each with its URL and
the date it was read (2026-12-29). What those pages do not say is listed under
[Not measured](#not-measured).

## What the receipt proves and what it does not

- The receipt is `enforcement: observe` and `proves` at most `decision`, with OBSERVE_ONLY. The receipt
  is verifiable without contacting the vendor or the operator, with the operator's published keys:
  `riftseal-verify --bundle-file <receipt dir>/bundle.cbor --pin <the operator's pin.json> --sidecar
  <receipt dir>/sidecar.cose`.
- The merge is observed, not consumed. The consumption is the status `success` (its HTTP 201 makes the
  store's record COMMITTED with `REQUEST_DISPATCHED`); the merge that follows is read from a push to the
  protected branch or from the pull request at the gate's tick, and the receipt's `outcome` is then
  TRANSITION_OBSERVED with `observed_via` `push` or `poll` and the merge commit as `observed_tip_oid`
  (MIP-FORGE-4). A pull request closed without a merge, or a new head, gives a receipt with
  `REQUEST_DISPATCHED`.
- The status context is not bound to an identity (U-230): whoever may write commit statuses on the
  repository writes the `riftseal` context too. The gate reads its status back after the `success`
  (GET commits/{ref}/status); a `riftseal` status whose creator is not the bot user is one
  `gitea_context_foreign` alert, and `gitea.json` names the creator in `status_creator` (MIP-FORGE-7).
- The bypasses stay, and the receipt counts them (MIP-FORGE-6): the repository admins merge without the
  status unless `block_admin_merge_override` is true, and with `enable_bypass_allowlist` the users and
  teams of the bypass allowlist merge without it. `writers_outside_executor_at_consumption` counts the
  collaborators and teams with write, admin or owner permission, the deploy keys that are not read only,
  the bypass allowlist, the push allowlist with `enable_push` and `enable_push_whitelist`, and
  `block_admin_merge_override` false as one writer; the bot user is not counted. INVENTORY_CLEAN is
  claimed only with 0 writers, so only with `block_admin_merge_override` true. An inventory read that
  fails is `unknown`: the consumption waits, within the window, for a read that succeeds.
- The approvers see the pull request's head as the gate read it with the bot token over the pinned TLS
  key: the head sha from GET pulls/{index}, not from the webhook payload (U-231), the head commit's tree
  and the paths changed against the protected branch's head, rendered by git/3.

## The gate's machine

### 1. The gate directory

```
node bin/riftseal-gitea.js init --gitea-dir <dir> --server https://<host>:<port> \
  --repo <owner>/<repo> --branch <protected branch> --token-file <path> \
  --tls-key <the server's cert.pem> --listen 127.0.0.1:<port>
```

`init` makes `<dir>` (0700) and refuses (exit 2) a directory that exists. It writes:

- `gitea-config.json` (`riftseal-gitea-config/1`): `workload_id`
  `spiffe://riftseal.com/workload/gitea-gate`, `aud` `riftseal:cp-gitea-1`, `server`, `owner`, `repo`,
  `branch` (default `main`), `token_file` (the path of the bot token's file: the token is not read or
  copied), `listen`, `approver` { `port` 8450, `rp_id` `approve.riftseal.invalid`, `origin`
  `https://approve.riftseal.invalid:8449` }, `issuer_listen` `127.0.0.1:8451`, `profile` `team`.
- `gitea-server.pem`: the `--tls-key` file, the server's certificate or public key in PEM. The gate pins
  its key: the token goes only over a TLS connection whose server key is this one, and the target's
  `server_identity_hash` is the SHA-256 of its DER SPKI (MIP-FORGE-1).
- `.coderifts/keys/gitea-webhook.secret` (0600): a new webhook secret; init does not print it.
- The key and certificate material of the hook gate's layout and `approver.env` (the gate's approver
  instance).

The owner signs, into `<dir>`: `policy.cose` and `mandate.cose` (`scope.repo` the repository URL
`https://<host>:<port>/<owner>/<repo>`, `scope.branch` the protected branch, `scope.workloads` holding
the gate's workload, git/3 on the signed translator list), `mandate-history.cose` and
`owner-public.pem`; after the first serve, `store-reattestation.cose` over the counter_id and chain_id it
prints.

The pin as the gate computes it, from a `cert.pem`:

```
openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

This gives the same SHA-256 as the gate's client for an RSA 3072 and a P-256 certificate (measured with
OpenSSL 4.0.3 on certificates OpenSSL made; a certificate made by `gitea cert` was not measured).

### 2. Start

From `<dir>`: `riftseal-approver serve --env approver.env`, then
`riftseal-gitea serve --gitea-dir <dir>`. Before it serves, `serve` reads Gitea with the bot token: the
bot user (GET /user), the repository (its `Repository.id`, and its `clone_url` is the repository URL of
the configuration), and the protected branch's protection. Without a protection, with
`enable_status_check` not true, or without `riftseal` in `status_check_contexts`, a merge would not wait
on the gate, and `serve` stops naming the reason (MIP-FORGE-5). One serve runs per gate directory
(`gitea-serve.pid`).

The window is `RIFTSEAL_GITEA_WAIT_S`: default 3600 s, from 1 to 86400. A record with no decision within
it gets the status `failure` "RiftSeal: no decision within N s", and a Permit that comes after it is not
consumed; the tick runs every 15 s.

The receipt has a window of its own, `RIFTSEAL_GITEA_OBSERVE_WINDOW_S`: default 3540 s, from 1 to
3540, counted from the Permit's issuance. The Permit's time to live is 3600 s, the most MIP-OBJ-4
allows, and a receipt made after it reads as expired. The window is that of the gate's observation,
not of the merge: a pull request that the gate reads as merged, closed or superseded has a receipt.
The first reading after the window's end (the tick, every 15 s, or an event) is the last one: a
merge from before it that no event told still gets its receipt, and a pull request it finds open
makes the record `receipt_window_passed` with one `gitea_receipt_window` alert. When Gitea cannot be
read then, the reading is repeated until the Permit's end. A reading counts from when it was sent: one
sent inside the window that finds the pull request open does not end it, also when Gitea answers after
the window's end. A pull request whose merge is observed after that last reading has no receipt. The
status `success` is out by then and the gate does not hold the merge; it goes on observing it and keeps
the merge commit on the record (MIP-FORGE-4, U-240).

The setting can make the window shorter than the Permit, not longer: its maximum, 3540 s, is 60 s less
than the Permit's 3600 s. The Permit's end, 3600 s after its issuance, is the bound of every receipt: a
pull request that ended inside the window and is first read after the Permit's end, for example because
`serve` was stopped, has no receipt.

When two events for one head are evaluated at the same time, the one that has read its material later
finds the other's record and leaves it as it is: one head has one package and one Permit (MIP-FORGE-3).
After the tree the gate reads the pull request again: a head that a new one has replaced meanwhile ends
`superseded`, with no status and no Permit, whichever of the two trees is read sooner, and the gate goes
on with the new one (U-244). When that second reading fails, the gate goes on with the head it has.

### 3. The receipts

Each receipt is a directory `receipts/<seq>-<sha256 of the receipt>` under `<dir>` with
`receipt.cose`, `permit.cose`, `countersignature.cose`, `verifier-output.json`, `bundle.cbor`,
`sidecar.cose` and `gitea.json`. No receipt ref is written. `gitea.json`, beside each receipt, unsigned
(format `riftseal-gitea/1`):

| field | value |
|---|---|
| `host`, `owner`, `repo` | the configuration's repository |
| `repository_id` | the `Repository.id` the gate read at its start |
| `pr_number`, `head_sha`, `base_ref` | the pull request's number, its head (from GET pulls/{index}) and `refs/heads/<branch>` |
| `context` | `riftseal` |
| `status_creator` | the creator of the `riftseal` status as read back; a foreign creator when there is one |
| `merged`, `merge_commit_sha` | the merge as observed, or `false` and null |
| `observed_via` | `push`, `poll` or null |

### 4. The check

```
node bin/riftseal-gitea.js check --gitea-dir <dir> [--live]
```

One PASS, FAIL or SKIP line per step, then a SUMMARY; exit 0 only without a FAIL. A FAIL of the token,
the protection or the webhook, or a read answered with HTTP 401 or 403, names
[The Gitea side](#the-gitea-side).

| step | PASS when |
|---|---|
| (a) config | `gitea-config.json` is valid, the token file and the pinned key are read |
| (b) tls | the server answers on the pinned TLS key |
| (c) token | GET /user with the token gives the bot user's login |
| (d) repo | the repository has an integer `Repository.id` and its `clone_url` is the configured URL |
| (e) protect | the protection has `enable_status_check` true, `riftseal` in `status_check_contexts`, and `block_admin_merge_override` true |
| (f) webhook | an active webhook sends `pull_request` and `push` to `http://<listen>/riftseal/gitea` |
| (g) inventory | the writer inventory reads (its writers named) |
| (h) live | SKIP in this release: the check opens no pull request |

## The Gitea side

### The branch protection

The protection of the protected branch has `enable_status_check` true and `status_check_contexts`
holding exactly `riftseal` (the gate does not take a glob in its place). The protection page says that
each pattern must match at least one context on the pull request's head commit and that all matches
must pass (https://docs.gitea.com/usage/access-control/protected-branches/, 2026-12-29).

Two settings of the same page decide the inventory's writers
(https://docs.gitea.com/usage/access-control/protected-branches/, 2026-12-29):

- "Remove the automatic bypass for repository admins": the swagger's `block_admin_merge_override`
  (https://gitea.com/swagger.v1.json, 2026-12-29). Without it the receipts carry no INVENTORY_CLEAN.
- "Allow selected users or teams to bypass branch protection" and "Let them bypass approvals, status
  checks and protected file rules when merging": the swagger's `enable_bypass_allowlist`,
  `bypass_allowlist_usernames` and `bypass_allowlist_teams`. Each user and team in it is a writer.

### The bot user and its token

The gate writes its status as one bot user. Its token is sent as "Authorization: token ..."
(https://docs.gitea.com/development/api-usage/, 2026-12-29), with two scopes
(https://docs.gitea.com/development/oauth2-provider/, 2026-12-29):

- `write:commitstatus`: "Report commit statuses (included in write:repository)".
- `read:repository`: "View files, releases and collaborators".

The token lives in the file `--token-file` names, on the gate's machine; the configuration holds its
path only.

### The webhook

A webhook of the repository with type `gitea` (a value of the swagger's `CreateHookOption.type`) and
content type `json` (the body the gate reads), the secret of
`.coderifts/keys/gitea-webhook.secret`, the events `pull_request` and `push`, sent to
`http://<listen>/riftseal/gitea`. The webhooks page: "Repository admins can set up webhooks at
/:username/:reponame/settings/hooks." (https://docs.gitea.com/usage/repository/webhooks/,
2026-12-29). The swagger's `CreateHookOption` requires `type` and `config`, and its config's description
names `content_type` and `url` as required (https://gitea.com/swagger.v1.json, 2026-12-29). The gate
takes a delivery only when `X-Gitea-Signature` is the HMAC-SHA256 of the body under the secret, which
the webhooks page describes as "HMAC-SHA256 of the JSON payload in lowercase hex, without a prefix"
(https://docs.gitea.com/usage/repository/webhooks/, 2026-12-29).

## A local Gitea for a trial

Only what the Gitea pages say, quoted with their URL and date; the steps between them that the pages do
not name are under [Not measured](#not-measured). These steps start a container; they are the
operator's, and RiftSeal runs none of them.

The rootless Docker Compose file
(https://docs.gitea.com/installation/install-with-docker-rootless/, 2026-12-29), from

```
mkdir -p gitea/{data,config}
cd gitea
touch docker-compose.yml
```

```yaml
networks:
  gitea:
    external: false

services:
  server:
    image: docker.gitea.com/gitea:29.0.0-rootless
    restart: always
    networks:
      - gitea
    volumes:
      - ./data:/var/lib/gitea
      - ./config:/etc/gitea
      - /etc/timezone:/etc/timezone:ro
      - /etc/localtime:/etc/localtime:ro
    ports:
      - "3000:3000"
      - "2222:2222"
```

The HTTPS page: "For the rootless image, persist /var/lib/gitea."
(https://docs.gitea.com/administration/https-setup/, 2026-12-29).

HTTPS with Gitea's own server (https://docs.gitea.com/administration/https-setup/, 2026-12-29):

```ini
[server]
PROTOCOL  = https
ROOT_URL  = https://git.example.com:3000/
HTTP_PORT = 3000
CERT_FILE = cert.pem
KEY_FILE  = key.pem
```

`CERT_FILE` is "HTTPS certificate relative to CustomPath." and `KEY_FILE` "HTTPS private key relative to
CustomPath." (https://docs.gitea.com/administration/config-cheat-sheet/, 2026-12-29). The certificate:
`gitea cert --host [HOST]` (https://docs.gitea.com/administration/https-setup/, 2026-12-29); its output
is "Certificate file (default ./cert.pem)" and "Private key file (default ./key.pem)"
(https://docs.gitea.com/administration/command-line/, 2026-12-29). That `cert.pem` is the gate's
`--tls-key`.

The first admin (https://docs.gitea.com/administration/command-line/, 2026-12-29): the page sets
`INSTALL_LOCK = true` under `[security]` (the cheat sheet: "Block access to the installation page.",
https://docs.gitea.com/administration/config-cheat-sheet/, 2026-12-29), then

```
gitea admin user create --admin --username <name> --password <password> --email <email> \
  --must-change-password=false
```

The page's example is `gitea admin user create --username myname --password asecurepassword --email
me@example.com`; `--admin` ("Grant admin rights") and `--must-change-password=false` are rows of its
table. The combination above is put together from that table and was not run.

The bot's token (https://docs.gitea.com/administration/command-line/, 2026-12-29):

```
gitea admin user generate-access-token --scopes write:commitstatus,read:repository --raw
```

`--raw` is "Print only the token". The flag that names the token's user is not measured.

The webhook to the gate's listen address goes to a loopback address. The cheat sheet says "Private,
loopback, link-local and CGNAT addresses need an allow rule in both modes." and "Restrict webhook
destinations in [egress], or only for webhooks in [egress.scopes.webhook]."
(https://docs.gitea.com/administration/config-cheat-sheet/, 2026-12-29). The allow rule's syntax is
not measured.

The live test, against such a server: `RIFTSEAL_GITEA_URL` (an https URL), `RIFTSEAL_GITEA_TOKEN` and
`RIFTSEAL_GITEA_TLS_KEY` (the `cert.pem`), then `npm run test:gitea-live`. Without the three variables
it is SKIP, naming them and this section.

## After a stop

The gate writes each record to `store/gitea-pending.json` before the store's write it leads to, and
after a stop each record goes on by the store's record of its Permit (MIP-FORGE-4). A record whose
consumption is ATTEMPTED and whose status `success` was taken (its 201 on the record) is committed
without a second status; an ATTEMPTED record without it sends the `success` again; a record whose store
record is COMMITTED is finished: it goes on to the merge without a second status and without a
`failure`; a record with no store record (its Permit was not consumed), or with another state, is
refused with the status `failure` and one `gitea_rejected` alert. A `pending`, `success` or `failure`
status Gitea did not take is sent again at every tick, the `pending` only until the decision or the end
of the window. A combined status that was not read before the stop is read then.

When a record cannot be written (a full disk), the gate goes on by the record in its memory, and the tick
writes it first: a status that has its 201 is not sent again, a Permit is not consumed before its record
is on the disk, and an alert goes out after the write that marks it. What is still owed at a stop is lost
with the process, and the rules above hold for the record on the disk. A `gitea-pending.json` that cannot
be read stops
`riftseal-gitea serve` with `E_STORE_FILE` naming the file.

## Forgejo

A Forgejo delivery carries `X-Forgejo-Signature` and `X-Forgejo-Event` beside the Gitea names; the gate
takes it only when the two values of each pair are the same; a delivery with `X-Forgejo-Signature` and
no `X-Gitea-Signature` is refused (MIP-FORGE-3). It states nothing else of a Forgejo server
(MIP-FORGE-8).

## Not measured

- How a Gitea in a container reaches the host's loopback, where the gate listens (`listen` is
  `127.0.0.1:<port>`).
- The path of the certificate file on the volume: `CERT_FILE` is relative to CustomPath, and the
  CustomPath of the rootless image is not named by the pages read.
- How the `gitea` commands reach the server inside the container (`docker exec` is not on the pages
  read).
- The default of `webhook.ALLOWED_HOST_LIST`, and the syntax of the egress allow rule.
- The API key of the webhook secret in `CreateHookOption.config`, and the values its `content_type`
  takes; the webhook settings page sets them.
- The flag of `gitea admin user generate-access-token` that names the token's user.
- Whether `Repository.id` stays the same after a rename or a transfer (U-232).
- Whether a second status POST on the same sha and context writes over the first.
- The token scope that GET branch_protections, GET hooks and GET teams need.
- The Forgejo API, and the GitLab path.
- A run against a real Gitea: `npm run test:gitea-live` was SKIP in this release.
