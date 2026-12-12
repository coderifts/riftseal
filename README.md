# RiftSeal

**Status:** 0.1.0, the first release. Implements MIP 1.2at (`spec/mip/riftseal-mip-v1.2at.md`, which supersedes 1.2as, the first release on
the English base; 1.2ar is the English edition of the Hungarian 1.2aq). The wire identifier in receipts and endpoint messages is `riftseal-mip/1.0`.
The earlier editions (1.2ai–1.2aq) and the review copies (`spec/mip/review/`) are frozen history in Hungarian; from 1.2ar on, the
text is in English.

RiftSeal gives every change an automated agent makes a signed receipt: evidence of the approval and the permission behind it,
an audit trail that anyone can verify offline with the operator's published keys, without asking the agent's vendor or the
operator, whichever agent made the change and whichever gate stands beside it.
RiftSeal is the reference implementation of the MIP, a profile for authorizing one side effect of an automated agent and
proving afterwards what was authorized. An executor seals the intended effect into an EffectPackage; the issuer signs a Permit
for one binding of that package only after the approvals, mandate and policy the MIP requires (MIP-PROTO-5, MIP-OBJ-18); a
consumption point consumes the Permit at most once (MIP-PROTO-9, MIP-PROTO-11); the executor writes a signed receipt of what it
observed (MIP-OBJ-39); and two independent verifiers, JavaScript and Python, judge that receipt offline with byte-identical
output (MIP-VER-25). How much a receipt proves is capped by what was measured (MIP-VER-16); see
[What it does NOT prove](#what-it-does-not-prove).

A merge on GitHub is one effect among several. The git hook run by you, the MCP and HTTP broker and the DB adapter are
consumption points of the same chain of mandate, Permit and consumption; in this release a live receipt writer stands only
behind the GitHub path, and the receipts of the other paths are written by the test worlds; the table in
[Run the issuer and an executor locally](#run-the-issuer-and-an-executor-locally) names each one and the test that runs it. The
entry mode is the software authenticator, `key_class` B, the labelled weaker mode: its approvals are not a second hardware key,
and the receipt says so, since the `substitutes` of its `solo` descriptor then omit `second_hardware_key`. The strict mode is the
solo profile with two enrolled hardware keys, `key_class` A ([The solo approver](#the-solo-approver)).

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

## What is open

Everything in this repository: the MIP and its generator (`spec/mip/`), the issuer, the executor-side consumption points and
adapters, both verifiers, the conformance bundles and vectors, the schemas and the test suite, under the Apache License 2.0
(`LICENSE`). The keys under `conformance/keys/` are published test material, not secrets.

The OpenSSF Baseline (version 2026-08-28) and OpenSSF Scorecard (`docs/checks.md`) judge a project's own repository. OSPS-AC-03.01 says that on a direct commit to the primary branch "an enforcement mechanism MUST prevent the change from being applied." and OSPS-BR-06.01 says: "When an official release is created, that release MUST be signed or accounted for in a signed manifest including each asset's cryptographic hashes." Of Scorecard's checks, Branch-Protection says: "This check determines whether a project's default and release branches are protected with GitHub's branch protection or repository rules settings." and Signed-Releases says: "This check tries to determine if the project cryptographically signs release artifacts." This repository's first release is 0.1.0, and this README states no Baseline or Scorecard result for it. For the work repository of a deployment, the `rulesets` step writes and measures the ruleset ([Install a GitHub path solo deployment](#install-a-github-path-solo-deployment)).

## Verify a receipt (3 commands)

The repository `github.com/coderifts/riftseal` is public from the 0.1.0 release.

```
npm install -g riftseal
riftseal-verify --bundle "$(npm root -g)/riftseal/conformance/bundles/valid.v1" --trust-bundle-pin   # JS, Node 20+
```

From a clone of the repository: the `python/` directory is in the clone, not in the npm package.

```
git clone https://github.com/coderifts/riftseal && cd riftseal
node bin/riftseal-verify.js --bundle conformance/bundles/valid.v1 --trust-bundle-pin                # JS, Node 20+
python -m pip install -e python/ && riftseal-verify --bundle conformance/bundles/valid.v1 --trust-bundle-pin   # Python 3.10+
```

The conformance bundles are published test material, so these commands judge them with their own `pin.json`; for a real
receipt the `--pin` is your pin.

Both print the section 5.1 output as JCS (RFC 8785) to standard output (or to `--out <file>`) and exit with 0 (VALID),
1 (INVALID), 2 (MALFORMED or UNKNOWN_PROFILE_VERSION, also a usage error) or 3 (`as_of` missing). The JS verifier has no
runtime dependency; the Python verifier depends only on `cryptography`. Neither makes a network call or fetches a key: the
inputs and the pin material (`pin.json`) are the whole world it judges. `--help` lists the options for loose input files.
Every failure that is not a verdict is exit 2, never 1: a usage error, an input or an `--out` file that cannot be read or written
(the output file is written whole or not at all), and an internal error, each named in one stderr line with nothing on standard
output; exit 1 is the INVALID verdict alone.

A bundle verdict names its pin, one per run (MIP-DEF-21, MIP 1.2at U-203). With `--pin <pin.json>` every field of that file
decides (`spec_version`, `owner_keys`, `issuer_keys`, `recovery_keys`, `mandate_history`, `key_status_snapshots`,
`log_checkpoints`) and the bundle's own `pin.json` is not read for the verdict. Only `--trust-bundle-pin` judges with the
bundle's `pin.json`; with neither switch the run is a usage error (exit 2). The 5.1 output does not carry the pin source; one
line on standard error does:

```
riftseal-verify: pin: configured, sha256 <the --pin file>; bundle pin sha256 <the bundle's pin.json>; compared: same trust-root keys
riftseal-verify: pin: bundle, trusted by --trust-bundle-pin, bundle pin sha256 <…>; log_completeness and freshness rest on the bundle's own pin
```

The comparison covers the trust root, `spec_version`, `owner_keys`, `issuer_keys` and `recovery_keys`, by kid and key material,
not by the JSON text. It says `other trust-root keys` when a key field differs, `other spec_version only` when the keys are the
same and only `spec_version` differs or is absent on one side, and `bundle pin: none` when the bundle has no `pin.json`. When a
`--pin` verdict is INVALID and a key field differs, every reason ends with a sentence naming both sides' kids. No signed object
binds the pin, so the comparison is between the two pin files. A VALID under the bundle's own pin means the bundle is
self-consistent, not that it is genuine: whoever made the bundle also made that pin. And a run configured with an old pin sees
old receipts as valid, genuine ones and, after a leak of a key that pin trusts, forged ones alike.

## Run the conformance suite

From a clone of the repository: the `python/` directory is in the clone, not in the npm package.

```
npm ci
npm run lint && npm test                                            # JS: Node 20 and 24
python -m pip install -e 'python/[test]' && python -m pytest python/tests   # Python parity on every bundle
npm run fixtures                                                    # regenerate every bundle, vector and schema
```

CI (`.github/workflows/ci.yml`): a push to `main` and a pull request run Node 24 and Python 3.12; a tag push and a weekly
schedule run the full matrix (Node 20 and 24, Python 3.10 and 3.12). Node 20 is end of life on nodejs.org (its last release 20.20.2, 2026-03-24); the suite still runs on it, best effort, and engines stays >=20 for this release. Every action is pinned to a commit SHA, with its tag (`v4`,
`v5`) in the line's comment. The swtpm install step has no `continue-on-error`, so a failed install fails the test job instead of
skipping the TPM tests. On Node 24 the test job ends with `npm run fixtures`, `git diff --exit-code` and an empty
`git status --porcelain`, so a generated file that is not its generator's output, or a generated file that is not tracked, fails
the job. `npm test` runs `node --test` with `--test-timeout=600000`
(10 minutes per test: since audit-6 every file a decision rests on is written durably, and on macOS an fsync is an F_FULLFSYNC, about
45 ms a write (audit-7 measured 42.8 ms, the median of 40 writes of `src/durable-file.js`); the longest green test of the Node 24
`npm test` of audit-7, on a Mac, is `test/selftest.test.js` "selftest: provisioned with the software authenticator and a generated
webhook pair" at 88.9 s; a test that holds fails by name after 10 minutes instead of running into the job's limit); every job has a timeout (test 14 minutes, twice its longest green run; e2e and python 5 minutes, room for
the runner-side setup). The test script does not use `--test-force-exit`, because on Node 20 the switch cuts the reported result
short: `test/verifier.test.js` reports between 193 and 208 of its 208 tests with `fail 0` and exit 0 (fewer than 208 in nine of
ten measured runs), and the exit does not need the switch, since the run exits without it. The `test:e2e` script does not use the
switch either. On the push run of `9b821c2` (run 45891968258) the Linux runner once did not exit after the e2e test had printed its
two `measured` lines, and `chrome-headless-shell` was still alive at the runner's cleanup, while six runs on a Mac and a dispatch run
on the runner exited; so the test closes the browser and its servers with a bounded stop (`src/bounded-stop.js`: the browser's own
close, then SIGKILL to its process group after 5 s; each server's connections, then the server, bounded) and fails by name when a
handle is left (e2e-exit-1). The swtpm children have a bounded stop and every file that starts one stops them in an after hook, so a test file whose process
does not exit ends the job at its timeout, not silently. Every test file that starts a server or a child process ends with a bounded
after hook (`test/bounded-after.js`, ci-flake-1): what it opened is closed with a bound, a handle left beyond the baseline fails
the file by name, and as the last resort the file's process exits with 1 after that named failure.

`npm run fixtures` is deterministic: two runs are byte-identical, and `git diff` after it must be empty. The DB adapter tests
need PostgreSQL 16 (they start their own `docker.io/library/postgres:16-alpine` container through Docker, or use `RIFTSEAL_PG_URL`); the TPM store
tests need `swtpm`. Without them those tests are skipped on a local run, never silently passed; in CI the swtpm install must succeed.

What each part contains:

- `conformance/bundles/<name>/`: 203 verifier bundles, each with a hand-written expectation (`expect.json`); the expected
  outputs of both verifiers are in `conformance/expected-outputs/`.
- `conformance/vectors/`: golden vectors for every signed object, the digest prefixes, the rendered approval text and the
  consume record.
- `schemas/`: CDDL and JSON Schema for every object in MIP 2.1, generated from the MIP table (MIP-SEAL-24).
- `docs/reports/conf-coverage.md`: the coverage of the MIP conformance tests, generated by `node src/fixtures/conf-coverage.js`.
- `conformance/RESET-2026-11-15.md`: the one golden change made before publication, file by file.

## Run the issuer and an executor locally

There is no packaged daemon yet. The reference components are libraries that the tests start in-process, and the end-to-end
tests are the runnable examples:

| What | Where | Run |
|---|---|---|
| Issuer over HTTPS with mutual TLS (MIP-WIRE-18, MIP-PROTO-7), executor stub: seal, Permit, activation, consumption, receipt, countersignature, offline verification | `src/issuer/server.js`, `src/executor/stub.js`, test world `test/p2a/` | `node --test test/executor.test.js` |
| Git pre-receive / post-receive hook, run by you, and its hook service (MIP-GIT) | `bin/riftseal-git-hook.js`, `src/git-hook/` | `node --test test/git-hook.test.js` |
| MCP/HTTP broker: outbound bytes checked against the sealed binding (MIP-WIRE-8), egress classification (MIP-MCP). A library: no `serve` or `bin/` command constructs it. Measured (audit-4): a path with CR, LF, a space, `?` or `#` is `E_PATH` before the seal and before the send (nothing sent, the Permit not consumed); an interactive pattern without a Permit is held; the secrets are in no return value, log or error (the sent log keeps header names and the first 8 hex digits of the SHA-256 of each secret value as the vault returns it); the response's set-cookie and secret headers are handles of the broker's vault, the response body is not redacted, only the headers; a forward checks the bytes it sends. Response secrets (Set-Cookie and declared secret response headers) become handles for the agent; in this release a handle is not redeemed back into an outgoing request, so a request that carries one is sent with the handle token, not the secret | `src/broker/`, `src/adapter/mcp/` | `node --test test/broker-e2e.test.js test/mcp-adapter.test.js test/audit-4-broker.test.js` |
| DB adapter on real PostgreSQL: the (b′) path, the pinned TLS transport (MIP-DB-15), the ceiling `proves: request` (MIP-DB-12) | `src/db/` | `node --test test/db-adapter.test.js` (Docker) |

The test CA and client certificates for the mutual TLS endpoints are under `conformance/keys/ca/` and are generated by
`node src/fixtures/make-certs.js`.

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
4. `rulesets` (installer-1): the work repo's ruleset on `RIFTSEAL_GITHUB_REF` and the Permit repo's (`refs/heads/coderifts/permits`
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
5. `tunnel` (installer-1): `runtime/cloudflared/config.yml` (protocol http2, the public hostname to the webhook listen address, the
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
so only `/` gives a Permit there. The receipt does not carry the path check and the verifier does not repeat it: the guarantee is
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

## Self-test of a GitHub path solo deployment

`bin/riftseal-selftest.js` (`src/selftest/`) runs next to a provisioned `bin/riftseal-github.js serve` and `riftseal-approver serve`
and performs a real merge in the work repository. Its PR part is the agent's own command: `riftseal-agent request` as a child
process with the agent directory only (no App key, no executor or issuer key, no GitHub token; agent-auth-3), the self-test
playing the approvers' browser; then the self-test itself enqueues, waits, verifies and replays: a canary tree (its canary file
inside the mandate's path scope, see the path scope above), the approvals,
the Permit over mutual TLS, the PR and the merge queue,
the verification of the receipt and the refusal of a replay, one PASS / FAIL line per step (`node --test test/selftest.test.js` runs
it against the mock GitHub). The self-test approver is a software key marked `key_class` B with no attestation; such a deployment
is not MIP-SOLO-1 conformant and its receipts say so in the solo descriptor. The whole run has a time limit of 1800 s by default
(`--timeout`; the merge queue may build the merge group minutes after the enqueue, measured once 12 minutes), and on any FAIL, a
timeout included, it closes its unmerged PRs and deletes its branches (`--help` lists the options). The (b) line prints the
Permit's activation window (its lifetime at the issuer, 5 min by default); the waits on the PR head end with it ("the Permit's
activation window has passed"), and when no `riftseal` check run arrived on the PR head the FAIL names the cause from an unsigned
probe of the public webhook URL: another answer than 401 means the deliveries did not reach the runtime, 401 that the runtime is
reachable and the delivery is missing or late. The cleanup line names the jti of a Permit that was issued and not consumed.

### The solo approver

In the solo profile the approver is an attested hardware FIDO2 security key with a PIN: `key_class` A, `packed` attestation from
the MIP-SOLO-1 allow list, at least two keys enrolled. A credential that is backup eligible (BE = 1, a passkey synced by a
password manager or a phone) does not approve (MIP-SOLO-3); the phone hybrid path is therefore not supported in the solo profile,
and the code measures the BE bit, not the transport. The software authenticator stays a test and self-test tool, `key_class` B.
A hardware key and its PIN do not create two independent persons: what the solo substitute does is shut out the cloud recovery
path of a synced credential, and the `substitutes` field of the receipt's `solo` descriptor shows which substitute was used.
NIST SP 800-63B-4 (2.3.2) says that "syncable authenticators SHALL NOT be used at AAL3." The solo profile reads that property from
the BE bit of the credential; it makes no claim of an authentication assurance level.

The solo profile is one person with two keys. NIST SP 800-53 Rev. 5 (the OSCAL catalog, version 5.2.0) names dual authorization in CM-5(4) ("Enforce dual authorization for implementing changes to" the components it names) and in AC-3(2), whose discussion says: "Dual authorization mechanisms require the approval of two authorized individuals to execute." One approving person is not two individuals. In the catalog's LOW, MODERATE and HIGH baseline profiles CM-5(4) and AC-3(2) are in none, and CM-3(1) and AU-10 are only in HIGH; CM-3(1)(d) says "Prohibit changes to the system until designated approvals are received" and AU-10 "Provide irrefutable evidence that an individual (or process acting on behalf of an individual) has performed" the actions it names. These are the catalog's words and its baseline memberships, not a compliance statement. NIST SP 800-204D (5.1.2) says that developers with merge approval permissions "cannot approve their own merges."; OSPS-QA-07.01 of the OpenSSF Baseline (version 2026-08-28) says that a project's version control system "MUST require at least one non-author human approval of the changes before merging."; and the Code-Review check of OpenSSF Scorecard says: "Review by bots, including bots powered by artificial intelligence / machine learning (AI/ML), do not count as code review." Anthropic's SLEIGHT-Bench: Finding Blind Spots in AI Monitors (2026-05-19) says: "LLM monitoring is one layer in a broader defense-in-depth approach to AI safety alongside other interventions like egress boundaries, hardware security and other security measures" (alignment.anthropic.com/2026/sleight-bench); in the solo profile the hardware layer of an approval is the approver's security key.

- `bin/riftseal-approver.js enroll` serves the enrollment page. The creation options come from the server: the configured RP ID, a
  server-held challenge, `excludeCredentials` with the keys already enrolled, a discoverable credential, user verification
  required, a cross-platform authenticator, `direct` attestation, ES256 only. The server checks the response (the challenge, the
  origin, the RP ID hash, the UP, UV and AT flags) and the attestation (`packed`, x5c, the FIDO MDS3 root, the AAGUID, a hardware
  key), and appends the key to the credentials file the provision sign step reads. The mandate is re-signed with
  `riftseal-provision run`.
- `bin/riftseal-approver.js serve` serves the approval page and, for the agent, a loopback API with mutual TLS. The agent puts down
  only the binding; the service renders it itself through the owner-pinned translator and shows the sentence, the details and the
  display_digest. One touch per key; the service asks the issuer for a fresh nonce, builds the assertion record, checks it, and
  hands the records to the agent once. A nonce is used once, a request is handed over once, an expired request disappears.
- A binary or multipart http-api body is approved whole or not at all (audit-3). The core names every field outside the rendered
  ones (`binary` and `rendered_sha256`; `multipart`, and `name`, `data` and `rendered_sha256` in each part) unrendered, whatever
  translator renders the body, so the render is not approvable: `approverRequest` refuses it with `E_NOT_APPROVABLE`, the issuer
  with `E_NO_TRANSLATOR`, and the display_digest covers the unrendered list. Measured: with the pinned schemas a body with `role`
  and `delete_all` beside one part was approvable before and is refused now. The approver service and the GitHub path runtime pass no
  operation schemas, so on their path every http-api binding was already unrendered (`no operation schema`); there the agent
  API answered 422 `E_NOT_APPROVABLE` before the change too.
- The render of the newest translators (render-hardening-1, MIP 1.2at U-215, MIP-XLT-16). The file diff version 2, the git
  version 3 and the SQL version 2 show every bidi, invisible and control code point (Cc, Cf, Zl, Zp, Default_Ignorable_Code_Point
  and Bidi_Control of Unicode 16.0, a fixed list) as `<U+XXXX>` in place, a literal `<U+` as `<U+003C>U+`, and count the bidi and
  invisible ones in the first line (`bidi and invisible characters: N in M lines, files: ...`); they are F1, so such a binding
  gets only a human approval, no automatic Permit. Measured on HEAD: 14 of the 33 corpus code points (U+034F, the Hangul fillers,
  the variation selectors, the tags) went raw into the file diff's content lines and the git render, and all 33 went raw into the
  hunk header, which was not escaped at all, a newline in it drawing a line of its own. The file diff head lines also name the diff size (large over 2000 lines or 262144 bytes), each
  opaque file (a line over 1000 characters, a `.min.js`, `.min.css` or `.map` name, a lock file, a `vendor/`, `node_modules/` or
  `third_party/` path), each Git LFS pointer (its text is shown, the object is not read: the approval covers the pointer) and a
  test pairing block (not normative); no line is left out. A pointer names its object by the SHA-256 of its `oid sha256:` line
  (the pointer format of the Git LFS specification, `docs/spec.md`), so the approval binds the object only through that hash, and
  the head line says that the translator does not read the object (render-hardening-1 (2)). The hunk header context is escaped and labelled `context:`; a header
  outside the `@@` form, a line without its marker and a field the version does not render are unrendered. Homoglyphs are not
  handled. The http-api translator version 2 (semakor-1, MIP 1.2at U-218, MIP-XLT-17) escapes and counts the same way; it is F2,
  and a render that counts a bidi or invisible character is F1, so an http-api binding with U+202E in its body gets only a human
  approval, no automatic Permit (the render.v1 case `http-api-2-control-chars`); a body without one keeps F2 and its automatic
  Permit (`http-api-2-f2-full`, `http-api-2-c0-only`). The version 1 still renders such a body F2 with an automatic Permit (the
  render.v1 case `http-api-control-chars`), and a deployment whose mandate pins only the version 1 keeps that; the sign step signs
  the version 2. The older versions stay byte for byte for the render.v1 vectors; the sign step signs the new translator digests
  with the next `mandate_version`.
- The sealer matches a recorded HTTP frame to the binding's `action_digest` (host, port, method, path, the decoded query
  without the transform's secret and time fields, content-type, body); a frame that differs is not SEALED (`MIP-WIRE-3`). Every
  binding of the request form is sealed from its recorded frame: a seal request with such a binding and no frame for it
  (`frames: []` among them) is `E_SEAL_REJECTED` (`MIP-WIRE-3`, semakor-1, MIP 1.2at U-218) before any other check and before the
  seal, also with `requested_decision: auto`; a seal request of diff bindings only carries no frame. Measured before the change:
  the SealRequest vector's valid case sealed an HTTP binding with `frames: []`, with no frame to match.
  Measured on HEAD: a frame with another body, path, host, method, query or content-type was SEALED. The DB adapter and the SQL
  translator compute one SQL `action_digest` ([kind, material]; the adapter wrapped the material's encoding in a byte string, so
  no DB binding matched its material), and the SQL translator version 2 renders the DB material whole.
- The sign step writes the policy, the mandate and its history as one recoverable change: an interrupted sign is rolled back at
  the next sign (the mandate signed before stays valid; the serve's preflight names the open sign until then), and the next
  `mandate_version` is the signed one's plus one, chained to its history. Measured on HEAD: a re-sign cut short after the policy
  signed version 1 again at the next sign, with a second history root.
- A keys or credentials step run again after an interruption does not overwrite the owner key file or the authenticator state
  file it finds (`E_OWNER_KEY_EXISTS`, `E_AUTHENTICATOR_EXISTS`, the step stops, the file keeps its bytes): move the file away
  for the step to write a new one, or name another path; a key already in use is changed with `owner-key rotate` (MIP 1.2at
  U-200), not with the keys step (U-216). Measured on HEAD: the rerun wrote a new key over the file.
- The origin is `https://approve.riftseal.invalid:PORT` (PORT 8444 by default), the RP ID `approve.riftseal.invalid`. The
  `.invalid` name is reserved (RFC 2606) and never resolves in DNS: the hosts file points it at 127.0.0.1 and ::1, and the page
  has a self-signed leaf certificate for that name, not a CA. The service refuses to start (exit 2) unless the origin is https,
  its host is the RP ID and its port is the service's own; a port in use is an error, never another port.
- `riftseal-provision approver` (also part of `run`, before `env`) measures and prepares the service, every part idempotent and
  measured first: the hosts entry (the hosts file and a real lookup, a difference between them named), the page certificate (a
  self-signed P-256 leaf for the RP ID, 398 days, CA:false, at `.coderifts/keys/approver-tls.cert.pem` with its 0600 key; a valid
  one is kept, an expired or wrong-name one replaced with the reason), the browser trust, the service's client certificate for the
  issuer (from the deployment CA, SPIFFE ID `spiffe://riftseal.com/workload/approver`, both files 0600; `POST /v1/approval` asks
  for nothing more, and the Permit request stays the agent's), and then the approver variables in the env file (port 8444 and the
  agent port 8445 by default; a port in use is `E_ENV` with the process that listens on it). It never raises its privileges: the
  two steps that need the operator are printed as one command each, and the step waits for Enter and measures again afterwards
  (on a terminal; without one, stdin not a TTY, it says that it did not wait and stands on its one measurement). These two
  commands are the measured friction of a solo install:
  - the hosts entry (needs sudo; it appends only a line that is missing; the step waits for Enter and measures again):
    ```
    grep -qxF '127.0.0.1 approve.riftseal.invalid' /etc/hosts || echo '127.0.0.1 approve.riftseal.invalid' | sudo tee -a /etc/hosts >/dev/null; grep -qxF '::1 approve.riftseal.invalid' /etc/hosts || echo '::1 approve.riftseal.invalid' | sudo tee -a /etc/hosts >/dev/null
    ```
  - the trust of the page certificate, printed only when the first measurement is not "verified". On macOS, into the user's
    login keychain, no sudo, macOS asks for the user password:
    ```
    security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" '<base>/.coderifts/keys/approver-tls.cert.pem'
    ```
    The trust setting has no host-name restriction (`-s`): the certificate is CA:false and its only SAN is
    `approve.riftseal.invalid`, so the trust does not reach another name, and Chrome does not take a host-name-restricted trust
    setting (measured 2026-11-21: Safari opened the page with the `-s` setting, Chrome answered `net::ERR_CERT_AUTHORITY_INVALID`
    until the setting had no restriction; Chromium's `net/cert/internal/trust_store_mac.cc` skips a trust setting that carries
    `kSecTrustSettingsPolicyString`). `security verify-cert -c <cert> -p ssl -s approve.riftseal.invalid` passes with the
    restricted setting too, so the step also reads the user trust setting of the certificate (`security trust-settings-export`,
    the entry under the certificate's SHA-1). A restricted one is "verified for Safari, restricted by host name: Chrome does not
    take this setting", with `security remove-trusted-cert '<cert>' && security add-trusted-cert …` (the same command as above),
    and the preflight fails on it. Whether Chrome itself accepts the page is measured only in the browser.
    On Linux, into the NSS database of Chromium and Chrome (Firefox keeps its own certificate store, not covered by this command;
    measured with `certutil -L -n`). The step measures which database exists: an existing `$HOME/.pki/nssdb`, else
    `$HOME/.local/share/pki/nssdb`. Chromium's
    [Linux Cert Management](https://chromium.googlesource.com/chromium/src/+/main/docs/linux/cert_management.md) says: "Since M146,
    Chromium defaults to $HOME/.local/share/pki/nssdb for the NSS Shared DB." and "If you still have an existing $HOME/.pki/nssdb
    database, Chromium will use that instead." With the newer default the command is:
    ```
    certutil -d sql:$HOME/.local/share/pki/nssdb -A -t "P,," -n approve.riftseal.invalid -i '<base>/.coderifts/keys/approver-tls.cert.pem'
    ```
    (with `$HOME/.pki/nssdb` when that one exists; when neither exists yet, start Chromium or Chrome once to create it).
    On Windows the trust step is not measured. A trust that is not established does not stop the provisioning; the preflight's
    approver line states the measurement and fails on a certificate the OS measurably does not trust.
  The step ends with the start command (`riftseal-approver serve --env runtime/riftseal.env`), the commands that open the page
  (macOS `open -a "Google Chrome" https://approve.riftseal.invalid:8444` and `open -a Safari https://approve.riftseal.invalid:8444`,
  Linux `xdg-open https://approve.riftseal.invalid:8444`; a `.invalid` name typed by hand into the address bar may be taken as a
  search, measured in Chrome), and the way in for the hardware keys:
  `riftseal-approver enroll`, then `riftseal-provision run --credentials <file>`, which signs the mandate again when the credentials
  file is not the one signed before (the next `mandate_version`; also when the path scope or the pinned translators changed, see
  the path scope above). Until two hardware keys are in the signed mandate,
  `riftseal-provision status` says that the solo approver is still the software authenticator, not a hardware key.
- The operator's inputs and the environment file have two names for the same value. The operator gives `RIFTSEAL_<NAME>` (an
  environment variable, else the question; `riftseal-provision` without arguments lists them): the GitHub names
  (`RIFTSEAL_GITHUB_*`), `RIFTSEAL_ISSUER_LISTEN`, `RIFTSEAL_APPROVAL_ORIGIN`, `RIFTSEAL_RP_ID`, `RIFTSEAL_WORKLOAD_ID` and
  `RIFTSEAL_APPROVER_AGENT_PORT`. The environment file carries the last four as `RIFTSEAL_RUNTIME_APPROVAL_ORIGIN`,
  `RIFTSEAL_RUNTIME_RP_ID`, `RIFTSEAL_RUNTIME_WORKLOAD_ID` and `RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT`, the names the runtime and the
  approver service read. A runtime name in the operator's environment (for example exported by hand from the environment file) is
  `E_OPERATOR_INPUT` naming the operator's name, never taken silently. The env step writes the file again when one of its inputs
  changed: every value it writes, the two header markers, and the sha256 of the files it names or the runtime reads by their fixed
  names (the four approver files, the issuer endpoint certificate and client CA, the mandate, the store re-attestation, the
  approver credentials and MDS files). It names the changed inputs, never their values, and adopts the file when nothing changed.
- The environment file is data, never sourced (audit-3). `riftseal-github preflight` and `serve`, `riftseal-approver serve` and
  `enroll`, and `riftseal-selftest` read it with `--env <file>` by a strict grammar: a line is empty, a `#` comment or
  `KEY=value`, the key of `A-Z`, `0-9` and `_`, the value of `A-Za-z0-9._:/@%+,=-` only, not beginning with `=` (zsh expands
  `KEY==ls` to `/bin/ls`) and at most 64 KiB, so a shell that reads the file after
  all (the old first line of the file said to source it) finds no character it gives a meaning. The env step refuses such a value
  before it writes, and a line of a file edited by hand that does not follow the grammar is `E_ENV` with its line number, without
  the value. Measured: a value with `$(...)`, `;`, `|` or a backtick was read as a value before and is `E_ENV` now. An IPv6
  webhook listen address (`[::1]:8443`) and a public URL with a query (`?`, `&`) cannot be written into the file: the env step
  refuses them with `E_ENV` naming the variable, and the way is an IPv4 or DNS listen address and a public URL without a query.
- An agent enrolls from an invitation (audit-3). `riftseal-provision agent invite --spiffe <id> --out <file>` makes a P-256
  invitation key whose private key stays next to the deployment CA key; the invitation file (no secret) goes to the agent machine.
  `riftseal-agent enroll --dir <dir> --invite <file>` writes the agent key and the request and prints the six-digit pairing
  code; the request carries the code sealed to the invitation key, so the request file is no offline oracle of the code (before,
  the code was the key of a MAC the request carried: the full code space took seconds). `riftseal-provision agent approve` checks
  the code online: three failed pairings or one hour, then the invitation is refused for good (`E_PAIRING_CODE`). Both commands
  print the invitation key fingerprint; compare them, since an invitation swapped on the way to the agent is the one swap the code
  does not catch. A request of the old format is `E_ENROLL_REQUEST`: enroll again from an invitation.
- The issuer checks every assertion with the same function as the service and the approver tool: the challenge, the origin, the
  RP ID hash, the UP and UV bits, the BE bit in the solo profile, `crossOrigin` false and no `topOrigin`, and the sign count: it
  keeps the last one per credential (`sign-counts.json` next to the store) and accepts only a greater one, unless the
  authenticator keeps no counter (0 and 0).
- `npm run test:e2e` runs the enrollment and the approval in Chromium with the CDP WebAuthn virtual authenticator (Playwright; the
  browser download is not part of `npm test`). It does not prove a real hardware key, Safari or Firefox, or that a person read
  the display.

Install list for the self-test and the GitHub path service:

- The check App installation: Checks read and write, Contents read-only, Metadata read-only, Pull requests read-only and Merge
  queues read-only, with the `pull_request`, `merge_group` and `push` events. GitHub delivers `merge_group` only to an App with
  Merge queues read access (measured 2026-11-20: without it the queue built the group and no event arrived); the preflight and
  `riftseal-provision apps` name a missing permission with the App's slug, its settings path and the acceptance on the
  installation.
- The App event subscriptions (App settings, Subscribe to events): the check App `merge_group`, `pull_request` and `push`
  (`merge_queue_entry` is not `merge_group`: with only that one GitHub delivered no merge group event, measured 2026-11-20); the
  inventory App `branch_protection_rule` and `repository_ruleset`. The preflight and `riftseal-provision apps` read them from the
  installation and name a missing one with the App's slug and the settings path.
- The agent's GitHub access (agent-auth-3, Peter's decision D6 b, MIP 1.2as U-195): the agent holds no GitHub credential of its
  own. For each request it gets a one-hour installation token of the executor PR App (below) from the GitHub path runtime over mTLS
  (its client certificate; the runtime issues it only to a workload of the mandate's `scope.workloads`, narrowed to the work
  repository), and it pushes the tree and opens the PR with it; the App's private key stays on the deployment's machine. On one
  machine the path is the same; there is no account token any more (`RIFTSEAL_SELFTEST_GITHUB_TOKEN` is gone, by the code).
  OWASP's ASI10 (Top 10 for Agentic Applications 2026, Rogue Agents) says: "Keys must never be directly available to agents; instead, orchestrators should mediate signing operations so that a compromised agent cannot simply exfiltrate or misuse long-lived keys."
  The agent holds its own client key for mutual TLS and no key of the issuer, the executor, the approvers or the Apps: the
  executor signs the activation evidence, and the App keys stay on the deployment's machine.
  The self-test counts another App's required check as GitHub does (success, skipped or neutral), and the required `riftseal`
  check, run by your deployment, only on success (MIP-GIT-16).
- `riftseal-agent request --agent-dir <dir> --tree <dir> [--message <text>] [--branch <name>]`: the agent's own command. The
  agent directory holds its key, its certificate, the issuer CA and `agent.json` (the issuer address, the work repository and its
  ref, and `github_api`, the GitHub API the agent pushes to: `https://api.github.com` with the system CAs, as the provisioning
  writes it; the address comes from that configuration, never from an environment variable; `riftseal-provision agent approve`
  writes it, `riftseal-provision agent config --out <dir>` writes it for an agent approved earlier). The tree is the directory's full content without `.git` (its files, executable bits and symlinks); its tree_sha256
  is computed locally with the code of the self-test canary. The command reads the deployment over mTLS (the work repository and
  ref must be the ones `agent.json` names), takes a PR token, reads the protected ref's head, pushes the missing blobs and the
  tree, seals the package, puts the approval request down at the approver service and waits for the approvers, requests the
  Permit, has the executor publish the Permit and sign its activation evidence (the agent holds no executor key; the executor signs
  it only for the parent and the tree of the Permit's own binding, reading the tree through the check App), and creates the
  commit with the four trailers (`CodeRifts-Permit`, `CodeRifts-Package`, `CodeRifts-Permit-Digest`, `Permit-Proof`), the branch
  and the PR. It does not enqueue and does not merge. It prints the PR URL, the jti and the end of the activation window; the
  token stays in the process (never printed, never written) and is revoked at the end of the run, after the PR and on every
  failure (`DELETE /installation/token`); a revocation that fails is said in the output, the exit code stays the run's. Exit 0 the PR is open, 1 a refusal or a failure (named), 2 usage
  or an unreadable agent directory, 130 / 143 on SIGINT / SIGTERM (the tokens revoked first, then the line "request: interrupted
  (<signal>); tokens revoked"). The executor hands a token out only when GitHub's answer names exactly the work repository with
  `repository_selection` `selected`, otherwise it revokes it. The self-test runs it as a child process with the agent directory only, then enqueues,
  waits, verifies, replays and cleans up with the PR App's token in its own process.
- The executor PR App (MIP 1.2as U-194, U-195, MIP-GIT-8, MIP-GIT-15): the App whose installation tokens the agent pushes and opens
  the PR with, so the agent acts under the deployment's own identity rather than an account's; optional in the configuration,
  but without it no agent PR can be opened. Exactly Contents read and write, Pull requests read and
  write, Checks read-only, Commit statuses read-only and Metadata read-only, no webhook events; installed on the work repository only (not on the Permit repository); never a
  bypass actor of a ruleset; its private key at `.coderifts/keys/github-app-pr.pem` (0600) on the deployment's machine; its IDs in
  `RIFTSEAL_GITHUB_PR_APP_ID` and `RIFTSEAL_GITHUB_PR_INSTALLATION_ID` (both or neither). `riftseal-provision apps` adopts it when
  the IDs are given and otherwise prints what to create; the preflight measures its permissions, its repositories and, on its
  ninth line (`pr-app`), that it is no bypass actor. It is one of the deployment's own Apps, so it is not a writer outside the
  executor. The self-test takes a one-hour installation token from it for its own calls (the enqueue, the waits, the replay, the
  cleanup), the reads of its PR's check runs and commit statuses included, on a private work repository too (measured on the mock's private repository); a read the
  token is refused (401, 403, 404) is a FAIL with the status and the endpoint, not a wait. Measured live on 2026-11-22
  (`coderifts/demo`, `docs/reports/live-measurements.md`): GitHub names the App as the PR's author (`app/<slug>`), as the author
  of the PR head commit and of the merge commit (`<slug>[bot]`; the merge commit's committer is `GitHub`) and as the merger; the
  owner's login is on none of them; `enqueuePullRequest` passes with its installation token; the preflight's nine lines passed (the tenth, owner-key, came later: hygiene-1).
  `riftseal-provision writers` needs the owner's own token for the repositories of another App's `selected` installation: the gh
  CLI token (an OAuth app token) is refused there, and a personal access token (classic) with only the `read:org` scope passed
  (measured; the GitHub documentation names no scope for it). With the inventory unchanged a later run adopts the signed baseline
  and asks for no token.
- The owner signing key off the machine (MIP-DIV-21, hygiene-1): the preflight's tenth line (`owner-key`) fails while the file the
  keys step wrote is on this machine, and until `riftseal-provision owner-key removed` has measured that it is gone and recorded it
  in the journal (the path, the fingerprint and the time, never the key). `riftseal-provision status` names the same. serve and the
  self-test do not depend on it; a later step that signs needs the key back at its path, and the line fails meanwhile. The writers
  step is in the step order before sign (`keys, apps, writers, sign, store, approver, env`): sign needs the signed writer baseline.
- The mandate history under the pin (ci-hang-1): when the sign step signs the mandate again (other credentials, another path scope,
  another translator digest), the new history element chains to the current one and the current one is archived, as the owner key
  rotation does, so the history stays one chain after an owner key change too (before, a sign after `owner-key rotate` started the
  history again and the next receipt did not verify: `E_MANDATE_NOT_CURRENT`). The preflight's twelfth line (`mandate-history`)
  judges the runtime directory's owner chain as the verifier judges a receipt bundle's (the history bound to the key change chain,
  the mandate current now) and names the reason when it is not.
- The writer count at consumption (MIP-GIT-23, U-194): a writer outside the executor that appears after the Permit was issued is
  counted again when the merge group is consumed. In `observe` the consuming check refuses the consumption by name
  (`E_INVENTORY_WRITERS`); with an attesting store the consumption goes on and the receipt keeps `ENFORCE_ACTIVE`; either way the
  receipt carries `INVENTORY_CLEAN` only when the count is 0 (an unread count is not 0). The count is in the receipt's
  `writers_outside_executor_at_consumption` field (since 1.2as U-198), in the runtime log and in the check run summary.
- `RIFTSEAL_GITHUB_OBSERVE_POLL_S` (default `15`) and `RIFTSEAL_GITHUB_OBSERVE_WINDOW_S` (default `1800`), in seconds, in the
  service environment. The merge queue merges after every required check, after the response of the required check, run by your deployment, so one readback of
  the protected ref is not a verdict (MIP 1.2as U-190). The service records COMMITTED only for an observed transition: the `push`
  event on the protected ref, the `merge_group` `destroyed` event with reason `merged`, or a conditional poll of the ref (ETag,
  every `POLL_S` seconds). A group destroyed for any other reason is REJECTED; nothing observed within `WINDOW_S` seconds of the
  activation is RECONCILING, never REJECTED. Pending observations are kept in `observations.json` in the store directory, and a
  restarted `serve` resumes them with the rest of their window; the store's ATTEMPTED and COMMITTED records decide what goes on,
  the file only carries the receipt ingredients. A merge result tree that GitHub answered transiently (no answer, 404, 408, 429,
  5xx) leaves the record ATTEMPTED with no check run (audit-2); that state is not the process's memory (audit-3): an ATTEMPTED
  record without an observation and without a `riftseal` check run on the group head is read again by the next run for the head,
  the poll of a restarted `serve` included. Measured on a new instance of the required check, run by your deployment, over the same store: the first poll reads the tree
  again (before, it read nothing and the record stayed ATTEMPTED for good), goes the normal way when the tree reads, and is
  REJECTED `other` without a failure report or a revocation when it is still unread after the Permit's window. At its start
  `serve` reads the work repository's id with the check App and refuses to start (`E_ENV`) when the read fails or the id is not
  `RIFTSEAL_GITHUB_REPOSITORY_ID`; a push is the work repository's only by its full name and that id. A COMMITTED record without its receipt goes on at the receipt, also after a crash
  between the store's commit and the file's write; while a receipt directory cannot be read (it may hold that receipt), such a
  record is not resumed and the log names it with that directory. A receipt that fails to write after COMMITTED stays `receipt_pending`: a transient failure is retried on the next poll, then after a growing wait, at most eight times; a named refusal (an `E_` code, or a publication answered with a 4xx that does not change on its own) is not retried, and the entry stops as `receipt_stopped` (or `ref_stopped`), named in the log; a restart tries a stopped entry once more; a receipt whose own verifier verdict is not exit 0 is not published: the entry stops
  as `receipt_invalid` and the receipt directory stays. The `receipt_seq` and the chain head come from `receipt-chain.json` in the
  store directory (a receipt directory that does not continue it stops the receipts, `E_RECEIPT_DIR_DAMAGED`); while the file
  is missing (an older deployment), they come from the receipt directory. The consuming check activates only when its check run
  was created (HTTP 201): a 4xx answer is REJECTED, any other RECONCILING, and a failed creation does not give the Permit back (it
  was used at the activation). The writer epoch steps only after the service's listen succeeds.
- The state files outlive a power cut and a stop (MIP 1.2at U-216, audit-6). Every file a decision rests on (the store's two
  files, `issued-permits.json`, `epochs.json`, `receipt-chain.json`, the receipt directory and its index, the sign counts, the
  observations, the provisioning journal and every file the provisioning writes) is written to a temporary file, fsynced, renamed,
  and its directory fsynced. The store writes its two files as one write around a commit record (`store-commit.json`): a stop
  between the two renames is finished at the next start; before, it left a store that `serve` could not open (`E_STORE_ROLLBACK`,
  or `E_STORE_FILES` at the store's first write). `issued-permits.json` is chained and signed with the issuer key: an entry changed
  or removed without that key (a revocation, an activated bit) stops `serve` by name (`E_EPOCH_FILE`), and so does a book
  written before this release (unsigned). With `serve` stopped, the owner signs such a book once with
  `riftseal-provision book sign --runtime <dir>`: every entry is kept as it is (its revocation and its activated bit included),
  chained and signed with the issuer key, and the unsigned file stays as `issued-permits.json.book.v1`; a book signed already is
  left as it is, and the step refuses to run while a `serve` runs on the store (`E_LEASE_HELD`). The step and `serve` both hold
  `serve.pid` in the store directory for their whole run: each creates it exclusively with its process id (`serve` at its start,
  before it loads the book) and removes it at its end, and a start that finds a living process there stops (`E_LEASE_HELD`,
  nothing written), so a `serve` started while the step signs stops too. A `serve.pid` left by a process that is gone (an
  interrupted step or start) is taken over by the next `serve` or step, by one of them only. The book also keeps the retry count per
  task (`retry_limit`, a count that never goes down) and the interactive pattern use, so a restart, also one after the Permit's
  window, gives no new try. A Permit that is never activated holds its domain's lease until its `not_after` plus the 30 s leeway,
  not longer, and a lease waits in its domain's queue at most the policy's `lease_queue_max` seconds after the veto window: one not
  served by then leaves the queue and its package is refused (`E_PRECONDITION_FAILED`, reseal). The merge
  pairing of a `cas_conflict` release reads every compare page (a compare not read whole keeps the binding held), and the poll
  names an open PR list still full after 10 pages of 100 in the log (`E_POLL`); the preflight's count over that list fails then
  instead of counting part of it.
- The webhook is the primary event source, a poll the fallback (MIP 1.2as U-189; measured 2026-11-21: the tunnel process had
  stopped, every delivery got 530 for hours, and nothing noticed). `RIFTSEAL_GITHUB_POLL_S` (default `300`, at least `60`): the
  service lists the open PRs of the protected branch and the merge queue's group branches (`gh-readonly-queue/<branch>/`) with the
  check App's token, conditionally (a 304 costs nothing), and runs the required check, run by your deployment, on every head that carries no `riftseal` check
  run of the check App, the same check a delivery would run, once per head; a request that fails makes no check run (`E_POLL` in the
  runtime log, the next tick retries). A tick costs two requests when nothing changed (both 304), plus one check-run lookup per
  new head. On an existing repository the first poll looks at every pull request open against the protected branch and, where
  the check App has no riftseal check run, runs the reading check: an old pull request with no Permit gets a denied check, which
  is what the required check is for, at a cost of one App call plus the check per pull request, once, with no limit and no switch.
  The transition of a group stays with the U-190 observation. `RIFTSEAL_GITHUB_PROBE_S` (default `300`, at least `60`):
  the service probes `RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL` with an unsigned POST; the pass is its own 401 with a probe echo keyed from
  the webhook secret (a 401 from another service is `E_WEBHOOK_FOREIGN`, any other answer `E_WEBHOOK_UNREACHABLE`); a failed probe
  logs `webhook.unreachable` and polls at once. While the probe fails, the poll and the probe both run every 60 s (the minimum);
  the first passing probe sets both back to their configured intervals. The probe also runs at every Permit issuance
  (`permit.issued`), so a webhook path that died after the last scheduled probe is found at the issuance: from the issuance to the
  PR head poll at most 60 s, to the group head at most another 60 s, plus the time of the checks and of the merge queue's group
  build, inside the 300 s lifetime of a default Permit (and its 30 s of leeway) even without any delivery. Neither has a setting
  that turns it off. `riftseal-provision env` reads the public
  URL from the check App's webhook configuration (GET /app/hook/config); the preflight's eighth line (`webhook`) compares the two and probes the
  URL once (it answers with its own listener when serve is not running), and on a pass names how many open pull requests on the
  protected branch have no riftseal check run yet.

### Measured on a live deployment (2026-12-07)

One solo deployment of the GitHub path, provisioned again with new keys, the owner key on an external medium. The preflight's
twelve lines passed, re-run on 2026-12-11 against the running deployment
(`docs/reports/live-preflight-2026-12-11.txt`). The self-test passed with a real pull request and a published receipt (jti
`4d2d5fd992b8e44e520e5e0725420d68`). Its approver was the software authenticator, so the receipt's solo `substitutes` field says
`sampling`, not `second_hardware_key`. The Permit request time was not measured finely; a finer timing is the `permit.issued`
row of the 1.2au backlog. The fsync proxy was 43.13 ms (reprovision-1: `writeDurable` 200 times 4096 B, p50 43.13 ms, p90
44.19 ms), in line with the 42.8 ms median of audit-7 (the `npm test` paragraph above). The TLS group was
X25519MLKEM768 on Node 24, inferred from four handshake probes between two Node peers (X25519MLKEM768 forced on
either side connects, X25519 against X25519MLKEM768 is refused), not read from a packet. The cloudflared tunnel ran as a daemon
with the `credentials-file` setting and the config path in its plist, which the installer writes since provision-fix-1.

## Deployment obligations

Five `MUST` / `MUST NOT` rules have no conformance test, because the property sits outside the code. A deployment has to keep
them; a receipt does not show that it did:

- MIP-SEAL-27: no personal data in the receipt core (DPIA).
- MIP-PROTO-47: the personal-data detection used for the harness log.
- MIP-DB-16: no session-mode pooler in front of a DB target.
- MIP-SOLO-2: in the solo profile, the substitute key is not on the machine where the agent or the executor runs.
- MIP-SOLO-11: the approver app runs outside the agent's session (its own device or browser profile and RP domain).

## The Permit chain index

The executor publishes each Permit on the append-only chain ref `refs/heads/coderifts/permits` of the Permit repository
(MIP-GIT-7). Since MIP 1.2as U-199 each element's tree also carries `index/<jti>` for every earlier element (a 99-byte CBOR map:
the element's commit OID and its Permit digest), so the search for a Permit reads the head element and one index path, whatever the
chain's length (on the mock, a chain of 51 elements: 6 reads instead of 201). A chain published before U-199 is searched along
`previous` once more, and its next publication indexes all of it. GitHub's documented limits bound only a recursive listing of the
head tree, which the search does not make: 100,000 entries and 7 MB for such a listing, so up to 99,996 index entries (the three
files and the index directory besides), and the raw git tree of the index (60 bytes an entry) under 7 MB up to 116,666 entries; a
blob may be up to 100 MB.

## The receipt ref

Since MIP 1.2at U-201 the GitHub path runtime publishes each receipt's bundle, as one file `bundle.cbor` (the verifier reads it with
`riftseal-verify --bundle-file`), on a second branch of the Permit repository, `refs/heads/coderifts/receipts`, at
`receipts/<jti>/bundle.cbor`: append-only (a `force: false` update, rebuilt after a concurrent one), one bundle per jti, written by the
executor's publishing App with the `contents: write` it already has on that repository. The merge group check run summary names the
bundle's URL (or says it is not published yet); its conclusion stays the decision, and the receipt is the evidence.

The receipts of an executor form a hash chain (`receipt_seq` and `previous_receipt_core_digest`, MIP-OBJ-23), and the GitHub path
runtime publishes their bundles on this git ref: the receipt chain is a hash chain on a git ref. RFC 9942 (CBOR Object Signing and Encryption (COSE) Receipts, Standards Track, June 2026) says: "This specification enables concise transparency-oriented systems by building on Concise Binary Object Representation"
(rfc-editor.org/rfc/rfc9942.txt). An entry in a transparency log, with a receipt in the form of RFC 9942, is the planned form of
the next MIP edition, and this release has none.

The `rulesets` step writes the Permit repository's ruleset with both ref names, `refs/heads/coderifts/permits` and
`refs/heads/coderifts/receipts` (active, `non_fast_forward` and `deletion`, no bypass actor). After a 403 the manual save remains:
the step prints the JSON and the settings page, and measures what was saved. The preflight's chain-ruleset line reads the exact
names (a pattern such as `coderifts/*` is not evaluated) and fails while the receipt ref is missing; it also fails when the work
repository carries a branch with either name.

### Objects a refused publication leaves

Both refs are updated with `force: false`; a concurrent update refuses the fast-forward (HTTP 422) and the element is rebuilt on the
new head, at most five times (`PUBLISH_RETRIES`). Each refused attempt leaves the objects it created in the Permit repository,
reachable from no ref. The GitHub API deletes no object, so the runtime does not try; they stay until GitHub's own maintenance, which
the API neither exposes nor triggers. The numbers below hold when every refused attempt saw a new head that carries the index (the
code reads the ref again before each attempt); while the ref stands still the same bytes are one object, so fewer remain, and a head
without the index (its migration) or no head at all changes the blob count. After five such attempts: on the chain ref 5 commits, 10 trees (the root and
`index/`; the `index/` tree is 60 bytes per earlier element) and 10 blobs (`previous`, 40 bytes, and the head's index entry, 99 bytes,
per attempt), plus `permit.cose` and `package.cbor` once (the same bytes on every attempt are one object); on the receipt ref
5 commits and 10 trees (the root and `receipts/`, 60 bytes per published receipt), plus `receipts/<jti>/` and the bundle once. A
retry cannot reuse a refused commit with the new head as parent: a commit's OID is the hash of its content, which names its parents
and its tree, the API creates a new commit for every `parents` (`POST /repos/{owner}/{repo}/git/commits`) and changes no stored
commit, and the tree differs as well (it is built on the new head's tree, and `previous` and the index name the new head).

The receipts of the demo deployment are public, on the `coderifts/receipts` branch of the `coderifts/demo-permits` repository, at
`receipts/<jti>/bundle.cbor`; the deployment's pin is in the same repository on the `main` branch, `riftseal-base-2-pin.json`
(SHA-256 `91484ce4325eb6aae5567935ca23f8d2830d723355c6dd8ca62910aeec57377b`, owner key fingerprint
`6ae650f638f97ac5499f7c146f2eb85ed3f03501205290fca0e5302f7912be33`). A ruleset protects the `main` branch and the two `coderifts`
branches with the `non_fast_forward` and `deletion` rules and no bypass actor. The pin is
`https://raw.githubusercontent.com/coderifts/demo-permits/refs/heads/main/riftseal-base-2-pin.json`, and a receipt is
`https://raw.githubusercontent.com/coderifts/demo-permits/refs/heads/coderifts/receipts/receipts/<jti>/bundle.cbor`. The verifier
with `--pin` and this file exits 0 with `proves` `decision`; a receipt of the earlier deployment (`16a8122a`) is
`UNKNOWN_KEY_STATUS` under this pin, as the pin rule requires (a bundle verdict names its pin, MIP-DEF-21). The second public
receipt, beside `4d2d5fd9` (the self-test receipt of the live deployment section), is jti `0c939fc9b7b24b11ce36f0516c3f0e35` of
2026-12-11: `receipt_seq` 1, its `previous_receipt_core_digest` beginning `4747e6b0`, and the verifier judged ten signed inputs,
the nine signed elements of its bundle and the pin's mandate history: exit 0 under this pin, `receipt_verdict` `SIGNATURE_VALID`,
`proves` `decision` (the two receipt fields from the published bundle's receipt payload; the verifier output
`docs/reports/receipt-0c939fc9-verify-2026-12-12.json` and the self-test run, `docs/reports/selftest-2026-12-11.txt`).

## Numbers

| | |
|---|---|
| MIP rules | 319 (`spec/mip/riftseal-mip-v1.2at.md`, the rule rows, identifier and keyword, of sections 1–12.0, 13, 14; not the tests and the trace of 12.1–12.9) |
| MIP conformance tests (CONF) | 792 (`docs/reports/conf-coverage.md`) |
| CONF tests measured by this repository | 788 (`docs/reports/conf-coverage.md`) |
| Verifier bundles | 203 (`conformance/bundles/`) |
| Bundle files | 4 (`conformance/bundle-files/`) |
| JS tests | 1779 (`npm test`, the run of 2026-12-08, receipt-evidence-1-f2, Node 24 and Node 20; a run count, not generated) |
| Python tests | 910 (`pytest python/tests`, the run of 2026-12-05, mip-close-1; a run count, not generated) |

## What it does NOT prove

A verified receipt is evidence about one sealed effect, judged offline against the MIP. Its strength is capped by what was measured. The list holds two kinds: caps that follow from a normative MIP rule, each naming its rule, and the profile's own stated limits, which name no rule. The `proves` value in the verifier output (section
5.1) is the receipt's claim after the ceiling has been applied; nothing in this list is ever raised by a receipt field.

- **No more than the row allows.** The `proves` ceiling comes from a fixed nine-row table (MIP-VER-16). An `observe` receipt
  proves at most `decision` (row 1). A request dispatched to a non-atomic target, or a successful atomic write without a signed
  statement from a trusted resource server, proves at most `request` (rows 3 and 7). A receipt whose own `proves` is above its row's ceiling is judged `MALFORMED` (MIP-OBJ-38),
  and so is one that claims a stronger `assurance_level` or `enforcement` than the registered store measured (MIP-OBJ-43).
- **No resource transition without a trusted server.** `proves: resource_transition` needs a signed statement from a resource
  server the owner's policy names as trusted (MIP-DEF-18) and a valid anchor (MIP-VER-16 row 6). The verifier checks that
  signature offline and fetches nothing. On a PostgreSQL target no such statement source exists today, so a DB write proves at
  most `request`, even over the pinned TLS connection (MIP-DB-12, MIP-DB-15).
- **No complete effect without every condition.** `proves: complete_effect` needs the resource-transition conditions plus an
  `atomic_on_write` target, modelled propagation, closed egress and an anchor, all at once (MIP-VER-17).
- **The outcome is the executor's observation.** `outcome` records what the executor observed (MIP-OBJ-39). It is not a
  provider's account of what happened.
- **No claim outside the closed list.** A receipt asserts assurance only through the eleven codes of the closed `claims` enum,
  each tied to a field or piece of evidence (MIP-OBJ-41). The enum has no code for the residual risks the MIP names, so no
  receipt can claim protection against them. For example:
  - a compromised or lying issuer (MIP-DIV-20, MIP-DIV-22);
  - compromise of the owner's root keys (MIP-DIV-21);
  - a compromised owner recovery key: with one owner its holder introduces any owner key with a `compromise` key change, and the
    verifier accepts it, since the pinned recovery key is the root of that step (MIP-DEF-22, MIP-OBJ-46, MIP-DIV-21). Replacing
    the recovery key is not a key change but a new pin, and a pin without `recovery_keys` has the same path. A new pin stops the
    holder only at the verifiers configured with it; every verifier whose configured pin still holds the leaked key accepts the
    holder's owner key, and verification under that old pin attests genuine old receipts and forged ones with the same fidelity.
    Whether the holder also gets a Permit depends on the issuer, which the verifier does not see. Offline, from one bundle, an
    in-band replacement would need a successor written into the pin before the leak (pre-rotation) or the issuer's
    countersignature as a witness, which would make the issuer the arbiter of owner authority (against MIP-OBJ-44); neither is
    in this release (MIP 1.2at U-203);
  - both NTS time sources lying in the same direction (MIP-DIV-13);
  - an executor that controls both its store and the send, backdating `attempted_at` (MIP-DIV-12). With a consume leaf in the
    bundle the Permit window verdict depends on `attempted_at`, which the executor writes (MIP 1.2at U-205);
  - the canary timing side channel (MIP-DIV-16);
  - a double effect on a provider that signs nothing, after a REJECTED binding's Permit has expired (MIP-DIV-18).
- **Deployment properties are asserted, not measured.** Five obligations sit outside the code and have no conformance test:
  - no personal data in the receipt core (MIP-SEAL-27);
  - personal-data detection for the harness log (MIP-PROTO-47);
  - no session-mode pooler in front of a DB target (MIP-DB-16);
  - the solo substitute key off the agent's machine (MIP-SOLO-2);
  - the approver app outside the agent's session (MIP-SOLO-11).

  A receipt does not show that a deployment kept them.
- **The approver page against the same OS user.** The integrity of the approver page's display against an agent running as the
  same OS user is not proven; what the hardware key still gives is the physical touch, so there is no silent self-approval. What
  a signer sees is the attack surface of an approval; NCC Group's analysis of the Bybit hack says: "The attack compromised the transaction approval process by altering what Bybit’s signers saw when approving a cold wallet transaction, causing them to unknowingly authorize an transaction that resulted in a loss of funds."
- **The approver sees the paths, not the code.** On a merge the approval page shows the git translator's render: the binding's
  two lines and every changed path with its kind (render-hardening-1, U-212), not the contents of the files. The Source track is in
  SLSA v1.2 (slsa.dev/spec/v1.2/source-requirements); the SLSA v1.0 specification page does not name it. The v1.2 source requirements say: "The primary purpose of the SLSA Source track is to provide producers and consumers with increasing levels of trust in the source code they produce and consume."
  The v1.2 example controls say under Informed Review: "The reviewer MUST be presented with a full, meaningful content diff between the proposed revision and the previously reviewed revision."
  The git render is a list of paths, not that diff. OWASP's ASI02 (Top 10 for Agentic Applications 2026) says: "Display a pre-execution plan or dry-run diff before final approval"
  and the issue slsa-framework/source-tool#450, open with no reply when read on 2026-11-29, is titled "REVIEW_ENFORCED shows the gate was configured, not that the final revision was approved".
- **The path scope is the issuer's, not the receipt's.** The receipt does not carry the path check and the verifier does not
  repeat it (see the path scope above), so a verified receipt does not show that the changed paths were inside the mandate's scope.
- **The published test keys make VALID bundles.** The keys under `conformance/keys/` are published, and the conformance bundles
  signed with them are VALID under `--trust-bundle-pin` (`test/cli.test.js`); anyone holding those keys can make such a bundle.
  A VALID under the bundle's own pin is not evidence of origin ([Verify a receipt](#verify-a-receipt-3-commands)).
- **`--as-of` is the caller's.** The verifier judges the time windows at `as_of`; `--as-of <unix>:<source>` overrides the bundle's
  `as-of.json`, and the output's `as_of` is the one given, not the bundle's (`test/cli.test.js`).
- **A render shown is not a render read.** The Technology Radar of Thoughtworks put human-in-the-loop theater in its Caution ring
  on 2026-11-04 (thoughtworks.com/radar/techniques/human-in-the-loop-theater): "Human-in-the-loop theater is keeping a human in an agent's loop as an empty approval step rather than a real check."
  "The human approves actions, prompts or diffs they can't realistically evaluate." "The approval step functions as an accountability sink" and "no one truly owns the decision."
  Cecilia Geraldo writes in The harness is a product (Thoughtworks, 2026-11-04): "An agent acting on someone's behalf needs a clear answer to whose permissions it's using, what it may do without asking and what evidence is left behind."
  Chris Ford's Macro trends in the tech industry, November 2026 (Thoughtworks) names as the failure mode to watch for "unread code that everyone believes was reviewed."
  The phrase approval fatigue occurs 12 times on Anthropic's How we built Claude Code auto mode and 4 times on its How we contain
  Claude across products; the first says: "Over time that leads to approval fatigue, where people stop paying close attention to what they're approving."
  Section 13.9 (Approver Fatigue) of draft-schrock-ep-authorization-receipts-13 says that "rubber-stamping is the empirical failure mode of every human-in-the-loop control under volume".
  The OWASP Top 10 for LLM Applications 2025 names LLM06:2025 Excessive Agency: "Excessive Agency is the vulnerability that enables damaging actions to be performed in response to unexpected, ambiguous or manipulated outputs from an LLM, regardless of what is causing the LLM to malfunction."
  The OWASP Agentic Security Research Initiative (V1, December 2024) lists the task "Analyse the feasibility of human-in-the-loop interventions in critical systems and how to scale in multi-agent settings."
  and its Agentic AI Threats and Mitigations (version 1.1, December 2025) names T10: "Overwhelming Human-in-the-Loop (HITL) occurs when attackers exploit human oversight dependencies in multi-agent AI systems, overwhelming users with excessive intervention requests, decision fatigue, or cognitive overload."
  The render shows what the approver decides on; whether the approver reads it is not something this product can measure.
- **The operator is not a witness against itself.** The operator who runs the issuer, the executor and the store holds every
  key in play except the approvers' keys and the owner's, so a receipt is the operator's own attestation until an outside party
  witnesses it, and this release has no such witness (an RFC 3161 time stamp, where the store is anchored, dates a store head;
  it does not witness the effect). The time stamp is a token of the RFC 3161 Time-Stamp Protocol; the TSA is an `anchor_sources`
  entry (`kind: tsa`) of the owner's policy with a pinned key, and the verifier checks the token's signature against that key. The
  TSA certificate chain, the ESSCertIDv2 of RFC 5816 ("ESSCertIDv2 Update for RFC 3161") and `id-kp-timeStamping` are not checked
  in this release (`src/anchor-tsa.js`). ETSI EN 319 421 V1.3.1 (2025-07) defines a time-stamp as "data in electronic form which binds other electronic data to a particular time establishing evidence that these data existed at that time" and sets conditional requirements for the case "If a time-stamp is declared by the TSA to be a qualified electronic time-stamp as per Regulation (EU) No 910/2014".
  Which TSA a deployment uses is configuration; whether it is a qualified trust service provider's (QTSP) is the owner's choice,
  and since the certificate chain is not checked, this release does not tell a qualified time stamp from another.
- **Policy and mandate are not a wall against the operator.** The policy and the mandate decide what the issuer issues; they do
  not stop the operator who runs the issuer.
- **Two verifiers prove parity, not correctness.** The byte-identical output of the JavaScript and the Python verifier proves
  that the two agree; it does not prove that the profile itself is right, and a gap that both share is not caught.
- **Not the build platform.** A receipt does not prove the integrity of the platform that built the code or ran the executor. In
  OpenSSF's words on the Mini Shai-Hulud attack: "A signed artifact is not necessarily a trustworthy one."
  In the requirements table of SLSA v1.0 the requirement "Provenance is Unforgeable" belongs to Build L3: "Provenance MUST be strongly resistant to forgery by tenants."
  A receipt is not SLSA build provenance and names no SLSA level. The OWASP GenAI exploit roundup for Q3 2026 says: "Valid build provenance or attestation alone is not proof that an artifact is safe."
  NIST SP 800-218 (SSDF version 1.1) keeps the release and the build as practices of their own: PS.2 "Provide a Mechanism for Verifying Software Release Integrity", PS.3 "Archive and Protect Each Software Release" and PW.6 "Configure the Compilation, Interpreter, and Build Processes to Improve Executable Security".
  A receipt is evidence about one effect, not about a release or a build.
- **The `solo` descriptor is information, not a verdict.** In the solo profile the receipt may name the substitutes used. That
  field comes from the issuer's deployment configuration, and the verifier only checks its enum and passes it through
  (MIP-SOLO-8, MIP-VER-29).

## Next to a platform approval

Claude Approvals, part of Anthropic's Claude Ship launch of November 2026, is a required check with a policy that asks people for
approval. Its documentation (read 2026-12-11) says:
"If you use GitHub auto-merge or a merge queue with a policy that doesn't require a person's approval, a change can merge without anyone acting."
(approvals-github-rules) With seats 0, "a pull request can merge without any human review, whether a person or a bot wrote it."
(approvals). If you allow any source, "GitHub accepts a check named" (approvals-setup) Claude Approvals from elsewhere. The same
documentation says: "Approvals is in public beta for Claude organizations on" Team and Enterprise plans (the plan names are the
link text of that sentence), "It works on github.com, including GitHub Enterprise Cloud." (approvals) and
"GitHub can count Claude's approving review as one approval." (approvals-github-rules)
The policy reference (https://code.claude.com/docs/en/approvals-policy.md, read 2026-12-11) says:
"An approval can count when an account with write access gives it in a GitHub review or an" @claude approve comment (the page
links the command), "the author can fill one seat without approving", and when a set's from list includes Claude and every
applicable verdict says approves, "Approvals can count Claude toward that set" and the "check can then pass without human review."
In RiftSeal an approval is an enrolled key's signature over the digest of the rendered content, the approving credential is not the
writing process's, and the receipt can be verified outside the platform.

Anthropic's Review and monitor agent sessions (https://platform.claude.com/docs/en/managed-agents/secure-deployment-monitoring,
read 2026-12-11, beta) says:
"An offline reviewer is a job you run, separate from the sessions it reviews, that reads each session’s events after they are written.",
"Long sessions have too many events for a person to read, so the job has Claude read them.", Session history:
"Kept until you delete the session." and "Verify the signature on each delivery." There the review
runs after the events are written, the operator deletes the record, and the signature binds the webhook delivery. Here the
approval stands before the effect, and the evidence, the receipt, is written at the effect and stands on an append-only branch,
its content signed by the executor's key and its link the digest of that content; a deletion by the operator shows as a missing
link of the chain, but this release does not prove completeness (`log_completeness` unproven).

Two vendors have published measurements of approval prompts and limits of automatic review. Anthropic's How we built Claude Code auto mode (2026-03-25) says of manual prompts: "in practice users accept 93% of them anyway." (anthropic.com/research/claude-code-auto-mode), and its How we contain Claude across products (2026-05-25) says: "Our telemetry showed users approved roughly 93% of permission prompts." and "any probabilistic defense has a non-zero miss rate." (anthropic.com/research/how-we-contain-claude). OpenAI's Auto-review of agent actions without synchronous human oversight (2026-04-30) says: "we do not expect this class of system to become a source of deterministic guarantees.", "it should not be understood as a mechanism for protecting against model scheming." and "Auto-review should not be treated as a guarantee of security." (openai.com/safety-alignment/auto-review)

RiftSeal is not a policy over who approves. It is an issuer that signs a Permit for one sealed tree only after the approvals the
owner's signed mandate names, a check the merge queue consumes once, and a receipt two verifiers judge offline. The required
`riftseal` check is bound to the deployment's check App by its App ID: the ruleset names the App, the rulesets step writes it that
way and the preflight measures it, so a check with that name from another source does not satisfy the ruleset. The approvals are
assertions of enrolled keys over the rendered change, not a comment or a review; the pull request's author is the executor PR App,
which holds no approver key, measured live on 2026-11-22. OWASP's State of Agentic AI Security and Governance (version 2.01,
June 2026) says: "Branch protection rules and required-reviewer policies must be enforced at the repository layer, not at the agent's configuration"
and the `riftseal` check's ruleset is written by the deployment's inventory App, not by the agent. A Permit names the parent it
was requested on: when the merge group's base has moved, the required check, run by your deployment, refuses it (`diff_mismatch`, MIP-CONF-676), and the new
base needs a new package and a new Permit. OWASP's Securing Agentic Applications V2 (6.4.3) says: "An approval is only as fresh as the input it was computed against."
What a receipt does not prove is the list above, and this section adds nothing to it.

## Next to an in-repo signed policy: gittuf

gittuf keeps the security policy of a repository in the repository itself and has changes signed against it with thresholds. Its
documentation says: "gittuf policy metadata is stored in the repository." (design) and "Each rule can also be configured to specify the minimum number of approvals required to satisfy the rule." (gittuf.dev) Verification is open to every reader of the
repository: "any developer who can read from the repository can use the gittuf tool to verify the policies were followed for the repository’s changes." (design) It is licensed Apache-2.0 (the GitHub API's license field), and "gittuf is an incubating project at the" OpenSSF (gittuf.dev). On the four documentation pages read on 2026-11-28 (gittuf.dev, policy, global-rules, design) the
words agent, single-use, one-time, nonce and replay do not occur; that is a count over those pages, not a statement about gittuf.
Read on 2026-12-01, its latest release in the GitHub API is v0.18.0, published 2026-11-12, and gittuf.dev says: "gittuf is currently in beta."
Its design document (`docs/design-document.md` in the repository; the term reference state log is not on the four gittuf.dev pages read) says: "when verifying changes in the repository, a workflow may only verify specific references rather than all state updates in the reference state log"
and "For a change to a branch, `ToTargetID` pre-computes the Git merge tree resulting from the change being approved."
Its list of gaps names Code Review Tool Attestations as gap 6, whose page says: "Using code review tools or apps reintroduces single points of trust to gittuf verification."

What RiftSeal adds is measured in its tests. The consuming check activates a Permit once in the merge queue, and the same Permit
on another pull request is refused as consumed. The mandate is the agent's: a Permit request from a workload outside its
`scope.workloads` is refused (`E_MANDATE_SCOPE`). The receipt states the transition the executor observed, not only the signed
intent. The required `riftseal` check counts only from the deployment's check App, bound by its App ID.

## Next to an approval-binding prototype: ASU

The arXiv paper 2610.21063 (submitted 15 Oct 2026) presents ASU. Its abstract says: "An audit of ten agent runtimes finds no third-party verifiable approval record, no flood limits where measurable, and post-approval argument changes in four of eight runtimes with measurable binding." and "Tamarin proves its binding, single-use and key-level non-repudiation properties under three stated hypotheses (53 lemmas)." and that "the trusted card cuts forged-narration attack success from 0.54 to 0.03" (arXiv 2610.21063, abstract). The abstract page's Comments line gives the code and data at github.com/Sports-Vision-Inc/agent-step-up and names no journal or conference. Read on 2026-11-28, the GitHub API's repository object has a null license field, 0 stars and 0 forks, and was last pushed on 2026-10-15T00:49:45Z. In the main branch README of that repository the words merge, pull request and GitHub (capitalised) do not occur; that is a count over that README, not a statement about the project.

What RiftSeal adds is measured in its tests. The approval record can be checked by a third party: the receipt bundle stands on the `coderifts/receipts` ref of the Permit repository, and two offline verifiers judge it with byte-identical output. The approval is bound to one merge: the Permit names the tree and the parent it covers, a merge result with another tree or a moved parent is refused, the merge queue consumes the Permit once, and the same Permit on another pull request is refused as consumed. The approval is a WebAuthn assertion of an enrolled key over the rendered change, in the solo profile a hardware key's ([The solo approver](#the-solo-approver)), and the rendering is the owner-pinned translator's, not a model's narration. RiftSeal is licensed under the Apache License 2.0 (`LICENSE`).

## Next to a merge receipt: EMILIA Protocol and Permission Protocol

Two other projects sign a receipt around a merge. The EMILIA Protocol's merge gate says: "The Action does not claim one-time receipt consumption." (its merge gate README) and its receipts draft says: "A receipt is evidence, not authorization."
(draft-schrock-ep-authorization-receipts-13) Permission Protocol's deploy gate says: "mode=deploy always redeems the receipt so one approval ships once." (its action.yml) and its receipt specification says: "It proves authorization. It does not prove that the action ran, that it succeeded, or that the decision was wise." (receipt-spec SPEC.md)

By the same measure: RiftSeal consumes the Permit's jti once, at the consumption point's store, before the effect (MIP-PROTO-9,
MIP-PROTO-11); a second use of the same Permit is refused. It observes the effect and writes what it observed into the receipt
(MIP-OBJ-39). What the receipt does not prove is the list in [What it does NOT prove](#what-it-does-not-prove).

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability, the scope, and what is a stated limit of the profile rather than a defect.

## License

Apache License 2.0; see [LICENSE](LICENSE).
