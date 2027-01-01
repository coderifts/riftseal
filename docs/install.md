# Install and self-test of a GitHub path solo deployment
Moved from README.md of 47dc614 unchanged; the README links here.

Three facts up front. The agent holds no GitHub credential of its own: for each request the GitHub path runtime issues it an
installation token of the executor PR App, only to a workload of the mandate's `scope.workloads` and narrowed to the work
repository, and the agent revokes it on a failure too ([Install a GitHub path solo deployment](#install-a-github-path-solo-deployment)).
The required `riftseal` check counts only from the check App by its App ID: the rulesets step writes it so and replaces a check
bound to another App, a same-named check of another App leaves the target in observe, a ruleset event since the inventory's last
read makes the inventory unknown until it reads again (the preflight fails when the inventory App is not subscribed to
`repository_ruleset`), and at the consumption the writers are counted again. A receipt bundle carries the signed Permit with its
policy and mandate digests and epochs, the kid of each signing key, the owner-signed mandate and policy and, in the solo profile,
the `solo` descriptor, so the verifier checks the issuance again offline from the bundle (the mandate digest, the epochs against
the issuer's revocation snapshot, each kid against the pin and the key status, the policy's owner signature, the `solo`
descriptor passed through), and the receipt core is to carry no personal data (MIP-SEAL-27, a deployment obligation).

## Install a GitHub path solo deployment

`bin/riftseal-provision.js` (`src/provision/`) installs it in this order; `riftseal-provision status` names the steps left, in the
same order (`steps left, in order: …`, then `next step:`):

1. `keys --owner-key <path>`: the owner and recovery keys, the runtime keys, the deployment CA, the endpoint certificates. It asks
   the issuer endpoint's listen address (`RIFTSEAL_ISSUER_LISTEN`, default `127.0.0.1:8443`) and the names agents on other machines
   reach it under (`RIFTSEAL_ISSUER_SAN`, DNS names and IPv4 addresses, default none) and records both in the journal (installer-2).
   An IPv6 listen address, including the `[::]` wildcard, is refused (`E_OPERATOR_INPUT` at this step and in the env step's record,
   `E_ISSUER_LISTEN` when that address is in the runtime environment): the certificate carries IPv4 addresses and DNS names, and an
   IPv6 listen address is not supported.
2. `apps create` (installer-1): the five GitHub Apps (check, issuer, inventory, executor, pr) from the GitHub App Manifest flow. A
   one-shot page on 127.0.0.1 posts each manifest, with exactly the permissions and events the deployment requires, to
   `github.com/organizations/<org>/settings/apps/new`; you confirm "Create GitHub App" on GitHub, the page takes the code back and
   the step exchanges it (`POST /app-manifests/{code}/conversions`). The private key goes to `.coderifts/keys/github-app-<name>.pem`
   (0600; an existing file is never overwritten) and never to the terminal; the App ID and the slug go to the journal. GitHub has no
   endpoint that installs an App: the step prints the install page with the repositories to select, waits for your Enter, and
   measures the installation and its repositories. The check and the inventory App get their webhook with
   `PATCH /app/hook/config`: the public URL, json, the deployment's webhook secret (created 0600 when the file is missing; the
   journal keeps its sha256 only). GitHub's own webhook secret and the OAuth client secret of the answer are kept nowhere. Apps
   whose IDs you give are adopted. While the step waits for your Enter after a page, its port on 127.0.0.1 stays open (no timer);
   the Enter, an error, or Ctrl-C (SIGINT: the port is closed, then the process ends by the signal) closes it.
3. `run` runs the seven steps keys, apps (measured; with the public URL given, the two webhooks are written again when they
   differ), writers, sign, store, approver and env. `apps create`, `rulesets` and `tunnel` are not part of `run`: each is its own
   command, and `status` lists the ones not done yet.
4. `nts-sources set <name> <name> ...` (provision-nts-1), required: the owner names the two or more independent time sources the
   runtime takes its time from, and signs the policy and the next mandate with them; the sign step alone leaves the list empty, and
   the runtime then issues no Permit and consumes nothing. With the built-in source table: `riftseal-provision nts-sources set
   time.cloudflare.com ptbtime1.ptb.de`; other sources need the deployment's own table
   ([Trusted time on the GitHub path](operations.md#trusted-time-on-the-github-path)). The owner signing key is still needed here;
   `status` does not count this step among the steps left, it warns while the list is empty.
5. `rulesets` (installer-1): the work repo's ruleset on `RIFTSEAL_GITHUB_REF` and the Permit repo's (`refs/heads/coderifts/permits`
   and `refs/heads/coderifts/receipts` by name; non_fast_forward; deletion; no bypass actor), written with the inventory App
   (Administration: write). The work repo's required form is the existing ruleset with riftseal's rules added: the merge queue
   MERGE 1/1, the required check `riftseal` bound to the check App (appended, or replacing a `riftseal` check bound to another
   App), non_fast_forward, deletion, no bypass actor. The step does not delete the repo's other required checks, and it keeps the
   existing strict policy, `do_not_enforce_on_create` and other rules (a new ruleset: strict true). The merge queue's other four
   parameters (`grouping_strategy`, `min_entries_to_merge`, `min_entries_to_merge_wait_minutes`, `check_response_timeout_minutes`)
   are written only when the ruleset lacks them, with riftseal's defaults (ALLGREEN, 1, 0, 60, constants in the code); an existing
   value is kept. The journal records the merge queue parameters riftseal wrote. A ruleset already of the required form is
   adopted and nothing is written. Otherwise the differing fields are printed first (`-` current, `+` written, only the
   differences); the step writes without a question only when the journal's digest is the current form's (riftseal wrote it and
   nobody changed it since) and that form differs from the required one; every other change is asked ("yes"), and a question that
   removes a bypass actor names it. A refused write (HTTP 403) prints the JSON and the settings page for you, and the step measures
   what you saved.
6. `tunnel` (installer-1): `runtime/cloudflared/config.yml` (protocol http2, the public hostname to the webhook listen address, the
   webhook certificate as the origin's CA). The step runs only `cloudflared --version`: it installs nothing and runs nothing with
   sudo; it prints the service install command for you, then probes the public URL (the preflight's webhook probe), and after your
   Enter once more (E_TUNNEL on a second failure).

The RP ID: the approver page runs under `RIFTSEAL_RP_ID` (default `approve.riftseal.invalid`). With a real DNS name instead, the
origin, the page certificate's SAN and the hosts lines move with it, and the hardware keys enrolled for the old name do not sign for
the new one (their assertions carry the hash of the RP ID they were registered for). The approver step says so and prints the
re-enrollment. An enrollment entry names its RP ID (`rp_id`). The sign step refuses (`E_CREDENTIALS_RP_ID`): an entry for another
RP ID than the current one; an entry without `rp_id` (it inherits none; the step names its index and the one-time migration: add
`"rp_id"` to an entry enrolled at the current RP ID's page, enroll any other key again); a signed mandate whose journal record
names another RP ID, or none. The software authenticator's key signs for any RP ID, so its credentials get no RP ID check, and the
sign step says so.

The issuer endpoint and a second machine (installer-2): the journal records the issuer's listen address and its certificate's
extra names; the env step writes the address into `runtime/riftseal.env` as `RIFTSEAL_ISSUER_LISTEN`, and serve listens on that
value only (without the line it stops with `E_ISSUER_LISTEN`, it does not fall back to a loopback address). A malformed listen
value stops with the same code. An IPv6 listen address, including `[::]`, is refused, at the keys step and in the runtime
configuration: the certificate carries IPv4 addresses and DNS names, and an IPv6 listen address is not supported. The certificate
always names 127.0.0.1 and localhost. The listen host is a name of the certificate when it is an IPv4 address or a DNS name; the
`0.0.0.0` wildcard is not, and then the names in `RIFTSEAL_ISSUER_SAN` are what gives the agent its address. When the record and
the certificate differ, the env step shows the difference and, after "yes", issues the certificate again for the same TLS key.
`agent.json` names the first recorded DNS name (else the first recorded address, else the listen host). The agent checks the
certificate against that address, with the deployment CA it holds (measured with a real certificate: one that does not name the
address stops the agent with `E_ISSUER_SAN` on the deployment call, before a request; on `/v1/executor/prepare` the same TLS error
is mapped to `E_ISSUER_SAN`, measured with the error injected into the call). Whether an agent on a
second machine reaches the issuer over the network is not measured. The `tunnel` step's `runtime/cloudflared/config.yml` contains
one ingress hostname, the public hostname of the webhook (`src/provision/tunnel.js` writes that hostname and no issuer hostname);
that is a fact of the file, not a measurement of a path between two machines. A journal of an earlier version adopts the listen
address the deployment runs on, with no extra names (one journal write, named by `status`); the preflight's `issuer-endpoint`
line checks that the environment's address is the journal's and that the certificate names every recorded name: the running
endpoint's certificate when it presents one, the file only when the connection is refused, and a failure when something accepts
the connection and presents no certificate, when the connection fails before it is accepted, or when the probe times out.

The path scope (path-scope-1, MIP-PROTO-48): the sign step asks `RIFTSEAL_VISIBLE_PATHS`, the paths of the tree a Permit may change,
comma-separated, without a default (no answer is `E_OPERATOR_INPUT` with the syntax): an element that ends in `/` is a directory
prefix (`src/` covers `src/a.js`, not `src`), any other element an exact path (`README.md` covers only itself), byte for byte, no
glob, and the single element `/` is the whole tree (it stands alone). The journal records the list; without the variable the
recorded list is used, without a question; a narrowing or a widening signs the mandate again with the next `mandate_version` (a
widening is a new owner signature, MIP-PROTO-36), and the closing line names the signed scope. At the Permit request the issuer
reads the tree of the protected ref's head (the binding's parent) and the requested tree through the check App, and refuses a
changed path outside the scope (added, removed, modified, a mode change, either side of a rename) with `E_MANDATE_SCOPE`, without a
Permit; a tree it cannot read or list completely gives no Permit (under a narrower scope the path check refuses it, under `/` the
missing material does, and the refusal names the failed read). On the path run by you the issuer reads no tree,
so only `/` gives a Permit there. The receipt does not carry the path check and the verifier does not repeat it: what holds it is
the issuer's issuance rule with the tree binding of the required check, run by your deployment. The approver sees the changed paths: the git translator version
3 lists every one after its two lines (sorted, their kind), each bidi and invisible character as `<U+XXXX>` in place and counted
in its first line (render-hardening-1; version 2 listed at most 50 and the count of the rest). Its translator digest is not the
one an earlier mandate pins, so the sign step signs the policy and the mandate again by itself when the mandate on disk pins other
translator digests than the code's, with the next `mandate_version` (until then a serve of this code gives no Permit:
`E_NO_TRANSLATOR`). The agent checks the changed paths against the deployment's mandate before the approvals, with the issuer's
own check and text. The self-test's canary file goes under the first directory prefix of the scope (at the root under `/`); with
exact paths only it stays at the root, outside the scope, and the agent refuses it by name before any approval.
The scope also keeps configuration out of reach: a path left out of it, such as `.github/workflows/` or an agent's instruction
file, is refused like every other changed path outside the scope (MIP-CONF-890 measures the refusal: `E_MANDATE_SCOPE`, no Permit,
no lease).

Manual blocks, counted on the list of the 2026-11-22 process review (18 blocks from an empty organization to the first receipt):
18 before, 16 after. The two ruleset blocks are gone (written and measured by `rulesets`, a manual form only after a 403). The five
App blocks stay as five blocks, each reduced to two confirmations on GitHub (create, install with the named repositories): no
permission or event is entered by hand, no key is moved, no App or installation ID is copied, no webhook URL is set. The tunnel
block stays, reduced to the Cloudflare account steps (`cloudflared tunnel login`, `create`, `route dns`) and the printed sudo
service install. The organization, the two repositories, the owner's token for the writers step, the hosts lines, the browser
trust, starting the two processes, the agent's enrollment, the hardware keys, moving the owner key off the machine, and the
preflight with the first change are as before.

Optional, after the install: anchor the receipts with an RFC 3161 TSA of your choice. With the owner key connected, `node
bin/riftseal-provision.js anchor-sources set-tsa <url> <TSA public key file>` names the TSA in the policy (its key) and in
`runtime/riftseal.env` (its URL, `RIFTSEAL_RUNTIME_TSA_URL`); then the key is removed, the pin is extended with `pin-extend` and
published, and `serve` is started again. Without it the receipts are written as before, unanchored; with it a receipt the TSA does
not answer for is written unanchored too, and `runtime/store/alerts.jsonl` names the cause (docs/operations.md, Anchoring on the
GitHub path).

## Self-test of a GitHub path solo deployment

`bin/riftseal-selftest.js` (`src/selftest/`) runs next to a provisioned `bin/riftseal-github.js serve` and `riftseal-approver serve`
and performs a real merge in the work repository. Its PR part is the agent's own command: `riftseal-agent request` as a child
process with the agent directory only (no App key, no executor or issuer key, no GitHub token; agent-auth-3), the self-test
playing the approvers' browser; then the self-test itself enqueues, waits, verifies and replays: a canary tree (its canary file
inside the mandate's path scope, see the path scope above), the approvals,
the Permit over mutual TLS, the PR and the merge queue,
the verification of the receipt and the refusal of a replay, one PASS / FAIL line per step (`node --test test/selftest.test.js` runs
it against the mock GitHub). The receipt is read with the Python verifier too: `RIFTSEAL_PYTHON` names an interpreter that has the
packages of `python/` (default `python3`); without one the (d) line says `Python not run` with the reason and this variable's
name, and the JavaScript verdict stands alone. The self-test approver is a software key marked `key_class` B with no attestation; such a deployment
is not MIP-SOLO-1 conformant and its receipts say so in the solo descriptor. The whole run has a time limit of 1800 s by default
(`--timeout`; the merge queue may build the merge group minutes after the enqueue, measured once 12 minutes), and on any FAIL, a
timeout included, it closes its unmerged PRs and deletes its branches (`--help` lists the options). The (b) line prints the
Permit's activation window (its lifetime at the issuer, 5 min by default); the waits on the PR head end with it ("the Permit's
activation window has passed"), and when no `riftseal` check run arrived on the PR head the FAIL names the cause from an unsigned
probe of the public webhook URL: another answer than 401 means the deliveries did not reach the runtime, 401 that the runtime is
reachable and the delivery is missing or late. The cleanup line names the jti of a Permit that was issued and not consumed.
