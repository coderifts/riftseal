# Operations of a deployment
Moved from README.md of 47dc614 unchanged; the README links here.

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

## Objects a refused publication leaves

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
(SHA-256 `91484ce4325eb6aae5567935ca23f8d2830d723355c6dd8ca62910aeec57377b`, a value that changes with every mandate history
element the pin gains, see [Upgrading a deployment to 0.1.2](#upgrading-a-deployment-to-012); owner key fingerprint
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

## Trusted time on the GitHub path

Since 0.1.1 (hotfix-011) the GitHub path runtime takes its time from network time sources authenticated with NTS (RFC 8915), as
MIP-PROTO-41 requires: `src/time/nts-client.js` runs the NTS-KE (TLS 1.3, port 4460, ALPN `ntske/1`, AEAD AES-SIV-CMAC-256) and NTPv4
exchanges whose answers carry the NTS Authenticator (extension field `0x0404`), and `src/time/nts.js` turns the samples into the
time and the `time_error_bound` (milliseconds). The consumption's `attempted_at`, the receipt's `iat` and `time_error_bound`, the
bundle's `as_of`, the Permit's `issued_at`, `not_before` and `not_after`, and the countersignature's time are readings of that clock. Before 0.1.1 the runtime wrote the host clock and a fixed `time_error_bound` of 120 (ms)
while `clock_source` read `nts`; those receipts are unchanged and keep saying so.

- The policy names the sources: `nts_sources`, at least two names. The first policy the provisioning signs carries an empty list, and
  until the owner names two sources the runtime consumes nothing (`E_NTS_SOURCES`); the sign step and `riftseal-provision status` say
  so. Since 0.1.2 `riftseal-provision nts-sources set <name> <name> ...` signs the policy with the names, and `nts-sources show` prints
  the signed list with the operator and the ASN each name has in the source table. `set` judges the names with the runtime's own clock
  code before it asks (an unknown name or fewer than two is `E_NTS_SOURCES`, a shared operator or ASN `E_NTS_INDEPENDENCE`), shows the
  policy, the mandate and the history element with a star on every changed line, and signs after "yes"; no option answers for you.
  The mandate names the policy's digest, so the step signs the next `mandate_version` too, valid for 30 days from then, and its
  history element. A later sign step keeps the list (0.1.1 wrote an empty one).
- The source table maps each name to a host and to the operator and ASN that make two sources independent (different operator and
  different ASN, MIP-PROTO-41). It is a JSON file named by `RIFTSEAL_RUNTIME_NTS_SOURCES_FILE` (relative to the base directory):
  `[{ "name": "time.cloudflare.com", "host": "time.cloudflare.com", "operator": "Cloudflare", "asn": "AS…" }, …]`, with an optional
  `port` for the NTS-KE; an `asn` is an AS number or a string. Without the file the runtime uses the demo deployment's two sources,
  `time.cloudflare.com` (Cloudflare, AS13335) and `ptbtime1.ptb.de` (PTB, AS680). The env step does not write this variable of its
  own: a line added by hand to `runtime/riftseal.env` is kept when the step writes the file again, and the step first reads the
  table it names as `serve` does (a missing or malformed table is `E_NTS_TABLE`, the line twice `E_ENV`; nothing is written).
  `riftseal-provision status` prints the line when the file has one.
- An ASN is measured, never assumed. `unmeasured` (or a missing value) proves no difference, so a table without measured ASNs is
  `E_NTS_INDEPENDENCE` and nothing is consumed. The RDAP records of the two demo addresses (read on 2026-12-20: ARIN
  `NET-162-158-0-0-1`, CLOUDFLARENET, an empty `arin_originas0_originautnums`; RIPE `192.53.103.0 - 192.53.103.255`, PTB-IB-LAN)
  name the network's holder but no origin AS; the origin AS of a prefix comes from routing data (a BGP route collector, for example
  RIPE RIS or RouteViews), and the deployment's table records it with where it was read.
- The demo sources' ASNs are measured that way. RIPEstat `prefix-overview` (RIS snapshot 2026-12-19T16:00Z, fetched
  2026-12-20T16:37Z) gives, for the addresses the live measurement resolved: `162.159.200.1` and `162.159.200.123` in
  `162.159.200.0/24`, announced by AS13335 (CLOUDFLARENET - Cloudflare, Inc.); `192.53.103.108` in `192.53.103.0/24`, announced by
  AS680 (DFN Verein zur Foerderung eines Deutschen Forschungsnetzes e.V.). PTB's prefix is announced by the German research network,
  not by PTB itself; the two sources still differ in operator and in ASN. An origin AS can change with routing: a deployment that
  measures other values, or uses other sources, gives its own table in `RIFTSEAL_RUNTIME_NTS_SOURCES_FILE`, which replaces the
  built-in one.
- Fail closed: fewer than two named sources is `E_NTS_SOURCES`, sources that share an operator or ASN `E_NTS_INDEPENDENCE`, a source
  without a fresh authenticated sample `E_NTS_UNREACHABLE`, an answer whose `0x0404` field does not open `E_NTS_AUTH` (that answer is
  not used), a bound above the policy's `max_time_error_bound` `E_TIME_ERROR_BOUND`. Then the consuming check refuses (its check run
  names the code), no receipt is written (an unreachable source or an exceeded bound is retried with the receipt; a configuration code
  is not), and the issuer raises one `trusted_time_unavailable` alert per code until a reading succeeds again.
- The runtime samples every source at its start and then every 300 seconds (a burst of four exchanges, two seconds apart, the
  least-delay one is the sample); a sample older than 900 seconds is none. The process's own steps (log lines, App JWTs, the
  issuer's leases and nonces) use the local clock corrected by the fresh samples' median offset, the local clock while there is none.
- A Permit request while the trusted time cannot be read is refused with the time code itself (for example `E_NTS_UNREACHABLE`;
  the closed code list of MIP-PROTO-8 carries the time codes since MIP 1.2av), the hint `the issuer's trusted time cannot be read;
  MIP-PROTO-41; no Permit is issued`, `retryable` true and `next_action` `retry`; no Permit is issued. A countersignature without a reading leaves the receipt unwritten
  and retried, as a receipt without a reading does.
- The `time_error_bound` includes the measured offset of the host clock (`|θ|`): a host clock far from the sources' time raises it,
  and above `max_time_error_bound` (250 ms in a provisioned policy) nothing is consumed. Keep the host clock synchronized.

## Anchoring on the GitHub path

The GitHub path runtime can anchor each receipt with an RFC 3161 timestamp before the receipt is written (MIP-PROTO-50, MIP-OBJ-28),
so that the bytes it writes into the receipt directory and publishes on the receipt ref are the final ones. The TSA is the
operator's choice: the policy's `anchor_sources` names it by its key (an element of kind `tsa`), and the deployment's environment
file names its address (`RIFTSEAL_RUNTIME_TSA_URL`, an `http://` or `https://` URL; the policy element carries no address).

- `riftseal-provision anchor-sources set-tsa <url> <TSA public key file>` signs the policy with that element (the key of the file,
  a PEM or DER SubjectPublicKeyInfo, Ed25519, P-256 or, since 0.3.0, P-384; the URL's host as its name; a tsa element before is replaced, nothing else
  in the policy changes but its `iat`), and with it the next `mandate_version` and its history element, as `nts-sources set` does:
  every changed line is starred and the signature follows an explicit "yes". It then writes the URL line into
  `runtime/riftseal.env`; the env step keeps that line when it writes the file again, and a later sign step keeps the
  `anchor_sources`. `anchor-sources show` and `riftseal-provision status` print the element and the URL. A URL with a user name or
  password (`https://user:password@host/`) is refused by `set-tsa`, by the env step and by the runtime's start, and the TSA client
  sends nothing to one; `show` and `status` print a hand-written one without them, with a note.
- After a receipt is signed, the runtime sends a TimeStampReq (SHA-256 of the receipt's signature field, a fresh nonce,
  `certReq` true) to the URL, waits at most 5 seconds from the request's start (a TSA that keeps sending a byte now and then is cut
  off there too, beside the 5 seconds without a byte), and takes the token only when the TSA granted it, its nonce is the
  request's, and the verifier's own reader accepts it against the pinned key. The token goes into the receipt's 270 header, and
  the issuer countersigns in `anchored` mode with the same token.
- When there is no token (no URL, the TSA does not answer, a refused status, another nonce, a token the pinned key does not
  verify) the receipt is written without one, the countersignature is `self_asserted` as before, and the issuer writes one
  `anchor_unavailable` line to `runtime/store/alerts.jsonl` per cause until a token is had again. The consumption is never
  stopped by the TSA: the receipt follows the COMMITTED record either way. A policy without a tsa element anchors nothing and
  raises no alert.
- The TSA address may be `http`. A party on the path can drop or alter the reply, which leaves the receipt unanchored and
  writes one `anchor_unavailable` alert, and it cannot place a token on the receipt, because the token is checked against the key
  pinned in the policy before it is written.
- A TSA that asks for HTTP Basic authentication gets it from `RIFTSEAL_RUNTIME_TSA_AUTH=user:password`, a line added by hand to
  `runtime/riftseal.env` (the env step keeps it, `riftseal-provision status` and `anchor-sources show` print only `TSA auth: set` or
  `unset`); the runtime sends it only to an `https://` TSA URL and does not start with it beside an `http://` one, and a 401 or 403
  answer leaves the receipt unanchored with one `anchor_unavailable` alert. The value is read with the environment file's grammar
  (`ENV_VALUE` of `src/provision/env-file.js`: `/^(?!=)[A-Za-z0-9._:/@%+,=-]*$/`) or, for a password with other characters, in
  single quotes, `RIFTSEAL_RUNTIME_TSA_AUTH='user:pass word'`, which takes every printable ASCII character but the single quote and
  is read back as it was written (the commands read the file with this grammar, and it is never sourced); the user name has no
  colon and no space.
- The token pins the TSA's key directly (MIP-DEF-23). The SignerInfo names its signer either by the key's RFC 9679 thumbprint as
  its subjectKeyIdentifier, or by issuer and serial number; in the second form the token's own certificate with that issuer and
  serial number names the key, and that key is compared with the pinned one. The certificate is not checked: its signature, its
  validity, its extended key usage and its chain are not verified, so a token is accepted only under a pin of its key. The
  signers read are ecdsa-with-SHA256 with a P-256 key, Ed25519, ecdsa-with-SHA384 with a P-384 key, and ecdsa-with-SHA512 with a
  P-384 key, each with the digest of its own hash; RSA is not read. A qualified TSA with its certificate chain is the next round's.
- On the hosted path, where the receipts are observe receipts, the token does not raise `proves` above `decision`; it fixes the
  receipt's time by a third party. A reading after the Permit's `not_after` is an anchored one: with an `as_of` of source
  `anchored` at the token's time the receipt is measured at that time. With an `nts` `as_of` later than the Permit's TTL after the
  last key status snapshot the key status is stale: `E_SNAPSHOT_STALE` and exit 1, with the token and without it.
- A successful anchoring is seen in three places (MIP-PROTO-50, since 0.8.5): the runtime's step
  `receipt.anchored`, its log line `receipt anchor: RFC 3161 token of "<source>", token time <time>`, and the output of
  `riftseal-verify`, whose `anchor` field has the `kind`, the `source` (the element's name in the policy) and the `time` of the
  anchor used, or is null, beside `countersign_time` (`anchored` or `self_asserted`; null without a valid countersignature).
- The policy's `anchor_mode` field (`timestamp` in a provisioned policy) is not read by any running path of 0.8.x: whether a
  receipt is anchored follows from a tsa element in `anchor_sources` and from `RIFTSEAL_RUNTIME_TSA_URL`, and the verifier reads
  `anchor_sources`.

The runtime also writes a signed checkpoint of its receipt chain after every receipt (MIP-PROTO-49): one line of
`runtime/store/receipt-checkpoints.jsonl` with the receipt count, the receipt-core digest of the last receipt, the digest of the
previous line and the receipt's trusted time, signed with the issuer key. At its start the runtime checks the record (every
signature, the chain of lines, and the last line against `receipt-chain.json`) and does not start when it does not hold
(`E_RECEIPT_CHECKPOINT`); a record one line behind (a stop between the two writes) is continued from the last receipt's time. A
removed record begins again at the current head (the log says so): the signature does not cover the file's removal. Either
continuation writes one alert to `runtime/store/alerts.jsonl` at that start, `checkpoint_behind` or `checkpoint_missing`, with the
chain's `receipt_count` and `chain_head`, and the start goes on; a fresh deployment, whose chain has no receipt, raises neither.
`riftseal-github pin-head --env runtime/riftseal.env` prints the last checkpoint as the pin's `receipt_chain_head` element
(MIP-VER-32), and `riftseal-provision pin-extend <pin> <new pin> --receipt-chain-head` writes it into the pin you publish.

## The evidence sidecar

Beside each receipt it writes with its evidence, the GitHub path runtime writes `sidecar.cose` into the receipt directory, in the
same temporary directory and rename as the receipt (MIP-PROTO-51), and publishes it after the receipt's bundle on the receipt ref, at
`receipts/<jti>/sidecar.cose` (MIP-GIT-31).

- Signer: the executor key, the key that signs the receipt, with the receipt's algorithm. The file is a COSE_Sign1 with the typ
  `application/vnd.riftseal.sidecar.v1+cbor`; it is not a 2.1 object and not an element of the bundle, so the 2.1 tables, their
  version and the files of `bundle.cbor` are unchanged.
- Binding: the payload names the receipt by its jti, its receipt-core digest (the digest the countersignature covers) and its
  `receipt_seq`, and carries every field of `evidence.json` with the same name and value. The receipt does not name the sidecar:
  the receipt and its bundle are the same bytes with and without it. More than one sidecar can be signed for one receipt; the one
  on the receipt ref is the one to read, and a jti has one there (other bytes for it add no commit).
- Reading path: the merge commit's second parent is the PR head, whose `CodeRifts-Permit` trailer gives the jti; the jti names
  `receipts/<jti>/bundle.cbor` and `receipts/<jti>/sidecar.cose` on `refs/heads/coderifts/receipts` of the Permit repository. The
  merge group check run summary names the sidecar's URL after the bundle's, or says it is not published.
- Boundary: the sidecar's content is an observation of the runtime, signed by the same deployment that writes the receipt. The
  verifier reads it only when it is given beside the bundle, `riftseal-verify --bundle-file bundle.cbor --pin <pin.json> --sidecar
  sidecar.cose` (MIP-VER-34): it checks the sidecar against the receipt's signer key, jti, receipt-core digest and `receipt_seq`,
  and names the result in the non-verdict `sidecar` output field (the 13 evidence fields when it holds, `status` `invalid` and its
  code otherwise). The verdict, `proves` and the exit code stay the bundle's, so the sidecar never raises `proves`.
  `evidence.json` stays beside it in the receipt directory as the unsigned copy.
- A sidecar that is not signed or not published is one `sidecar_unpublished` line in `runtime/store/alerts.jsonl` for its jti; the
  receipt and its bundle's publication go on, and the publication of the sidecar is retried with the same bytes.

## The deployment gate

The GitHub path has two gates: the merge queue, where the hosted check on the merge group consumes the Permit of a merge, and the
deployment protection rule, where the runtime answers a GitHub environment's custom deployment protection rule (MIP-GIT-32) and the
answer `approved` is the consumption of a Permit for that deployment. A workflow job that references the environment waits before it
runs, and GitHub gives it the environment's secrets only after the approval (GitHub's documentation, docs.github.com, read
2026-12-27; not yet measured on a live run). The job stops at that wait: the check App receives the `deployment_protection_rule`
event, and the job goes on only after the callback `approved`, or fails after `rejected`.

### Setting it up

On an existing deployment, in this order:

1. The check App's settings: Permissions, Actions: Read-only and Deployments: Read and write; Subscribe to events, Deployment
   protection rule; save (MIP-GIT-36).
2. Accept the new permissions on the installation. Until the installation carries them the preflight fails, naming
   `check missing actions: read` and the `Deployment protection rule` event.
3. Sign the policy and the mandate again, so that they pin the deploy translator, a new built-in translator: a policy and a mandate
   signed before 0.5.0 do not list its digest, and a deploy Permit request is refused until they do. Connect the medium with the
   owner signing key, then `node <checkout>/bin/riftseal-provision.js sign` (it prints that the signed mandate pins other translator
   digests and signs both again with the next `mandate_version`), `node <checkout>/bin/riftseal-provision.js owner-key removed`, and
   extend and publish the pin as for every new mandate history element:
   `node <checkout>/bin/riftseal-provision.js pin-extend <the published pin.json> <the new pin.json>`.
4. In the work repository, Settings, Environments: the environment the deployments go to (for example `production`).
5. On that environment, Deployment protection rules: enable the check App.
6. On that environment, disable "Allow administrators to bypass configured protection rules" (MIP-GIT-36, a deployment obligation:
   the receipt does not show it).
7. A workflow with a job that names the environment (`environment: production`). For the self-test's step (f) it is the file
   `.github/workflows/riftseal-deploy.yml` with a `workflow_dispatch` trigger (another name with `--deploy-workflow <file>`).

Optional: `RIFTSEAL_RUNTIME_DEPLOY_WAIT_S` in `runtime/riftseal.env`, the gate's own window (below).

### The path

- The event makes a pending record without a Permit: the commit `sha`, the `tree_sha256` of its tree (read through the check App),
  the `ref` the run came from, the run and the environment. It is kept next to the store in `runtime/store/deploy-pending.json`, so
  that it survives a restart of `serve`, and the first status report is sent. The commit must be the head of the protected branch
  (`refs/heads/<scope.branch>`), read with a GET at the event, not taken from the event's `ref`: another commit makes no pending
  record, the callback is `rejected` with "RiftSeal: the commit <sha> is not the head of <ref> (<head>)", and one `deploy_rejected`
  alert names the cause `not_branch_head`.
- The enrolled workload asks for the Permit with `riftseal-agent deploy` (below). A deploy target takes no automatic Permit, also
  under an interactive pattern the mandate allows (MIP-GIT-33): the approvers decide through the approver service, on the deploy
  translator's rendering (the repository, the environment, the ref, the commit and the first line of its message, the tree_sha256,
  the run, and the difference against the commit of the environment's last successful deployment, or a summary of the whole tree
  when none is known).
- The Permit is handed to the gate: the executor publishes it on the Permit chain, the gate consumes it (the activation's `run_id`
  is `deploy-<run_id>-<environment>`), and the effect of the consumption is the callback with `state` `approved`.
- One run and environment have one jti: a second event for the pair reads the record and sends no second status report, a second
  Permit for it is refused by name, and a re-run with a new run_id is a new pending record that needs a new Permit. The binding's
  `atomicity_domain` names the run (`github:<owner>/<repo>#deploy-<run_id>-<environment>`), so a Permit for one run is refused for
  another run of the same commit.
- One tick of the gate runs at a time, and a record that an offer, a decline or a tick works on is left alone by the others until
  it ends; a send reads the record again after GitHub's answer and does not write over a record decided meanwhile. So the approved
  callback is posted once, and the store's COMMITTED record and the receipt are written once.

### The three executor routes and the agent command

The gate adds three routes to the issuer endpoint's executor surface (mTLS, the enrolled workload of the mandate's
`scope.workloads`):

- `POST /v1/executor/deploys`: the pending deployments; with `run_id` and `environment`, that one deployment with the material the
  issuer reads for it (what the approvers are shown; the issuer reads it again at the Permit request).
- `POST /v1/executor/deploy-permit`: the Permit and its package for a run and an environment; the answer names the state
  (`COMMITTED`, or `ATTEMPTED` while the callback is retried), the jti and the bundle's URL.
- `POST /v1/executor/deploy-decline`: the approvers give no Permit; only a pending deployment is declined.

`riftseal-agent deploy` is the agent's command for them, with the agent directory only (no GitHub credential):

```
node <checkout>/bin/riftseal-agent.js deploy --agent-dir <dir>
node <checkout>/bin/riftseal-agent.js deploy --agent-dir <dir> --run <run_id> --environment <env>
node <checkout>/bin/riftseal-agent.js deploy --agent-dir <dir> --run <run_id> --environment <env> --decline
```

The first lists the pending deployments (`deploy: run <run_id> on <env>: <sha> (<ref>) "<message>", the gate's window ends
<time>`). The second checks the deployment's ref against the mandate's `scope.branch` before any approval (`E_MANDATE_SCOPE` for
another branch or a tag), seals the package, waits for the approvals through the approver service, gets the Permit and hands it to
the gate; it prints the `permit:` line and `deploy: run <run_id> on <env> approved under Permit <jti>; receipt bundle <url>`. The
third answers the callback `rejected`. Exit 0 done, 1 a refusal or a failure (named on stderr), 2 usage or an unreadable agent
directory, 130 / 143 on SIGINT / SIGTERM.

### The window, the alerts and the status reports

- The gate's own window: a pending record lives at most `RIFTSEAL_RUNTIME_DEPLOY_WAIT_S` seconds (default 3600, from 1 to 86400;
  another value is refused as a configuration error: "RIFTSEAL_RUNTIME_DEPLOY_WAIT_S must be a whole number of seconds from 1 to
  86400"), checked every 15 s; then the callback is `rejected` with "RiftSeal: no decision within <N> s". A
  decline is `rejected` with "RiftSeal: no Permit (the approvers gave none)". Either way nothing is consumed and no receipt is
  written (MIP-GIT-34). The Permit's TTL (3600 s) counts only from its issuance after the decision.
  A Permit offered in its last 60 s is not consumed.
- The approved callback is sent again until 60 s before the end of its Permit. After that the callback is `rejected` with "RiftSeal:
  the approval was not delivered before the end of its Permit" and one `deploy_rejected` alert (`callback_window`); the Permit stays
  consumed and there is no receipt (MIP-GIT-35, U-240).
- Four alerts in `runtime/store/alerts.jsonl`: `deploy_rejected` (the run, the environment and the cause: `declined`, `window`,
  `commit_unread` when the event's commit could not be read, `ref_unread` or `not_branch_head` for the head of the protected branch,
  `run_completed` or `run_missing` below, `callback_window` above), `deploy_receipt_invalid` (the verifier does not read the receipt with
  exit 0: it is not published and the record is `receipt_invalid`), `deploy_receipt_failed` (the receipt was not written, once per
  record: it is tried again at every tick) and `deploy_callback_failed` (a callback GitHub did not take, once per run; the callback is
  sent again with the same body until GitHub takes it or the end above, and the Permit stays consumed, MIP-GIT-35).
- A callback GitHub does not take for a run that is gone (the GET of the run says `completed`, or answers 404) makes the record
  `rejected` and terminal: one `deploy_rejected` alert (`run_completed` or `run_missing`), and nothing is sent again. A Permit
  consumed for it stays consumed, and no `REQUEST_DISPATCHED` receipt is written.
- A `deploy-pending.json` that cannot be read stops `serve` with `E_STORE_FILE` naming the file (exit 2), because its pending and
  consumed deployments would not go on: restore the file, or move it away to start without them.
- Two status reports per run and environment (a callback without `state`, MIP-GIT-37): "RiftSeal: awaiting an operator decision"
  when the pending record is made, and "RiftSeal: receipt bundle <url>" after the receipt; each at most 1024 characters.

### The receipt and deploy.json

The receipt of a deployment is `enforcement` `observe`, `outcome` `REQUEST_DISPATCHED`, `new_tip_oid` and the `observed_*` fields
null, and its `proves` ceiling is `decision`. Its bundle and its evidence sidecar are published on the receipt ref as for a merge
(`receipts/<jti>/bundle.cbor`, `receipts/<jti>/sidecar.cose`), and beside them the unsigned `receipts/<jti>/deploy.json`, also in
the receipt directory: `format` (`riftseal-deploy/1`), `run_id`, `environment`, `sha`, `ref`, `event`, `deployment_id` (or null),
`deployment_callback_path`, `callback_status` (204) and `pull_requests` (the numbers the event named).

The evidence of a deployment receipt (`evidence.json` and the sidecar) has the 13 fields of a merge receipt with these values:
`pr_source` is `deployment_protection_rule`; `pr_number` and `pr_url` name the first pull request the event named, or are null with
`pr_reason` "the deployment_protection_rule payload names no pull request"; `check_run_id` and `pr_head_oid` are null; `head_oid`
is the deployment's commit, `parent_oid` its first parent and `tree_oid` its tree; `other_checks` is null (the gate reads no other
check runs or commit statuses); `writer_keys` is empty.

### Boundaries

- The mandate binds the repository (`scope.repo`) and the source branch (`scope.branch`: the run's ref must be
  `refs/heads/<scope.branch>`), not the environment: every environment whose rule is the check App is gated under the same mandate,
  and the environment is named in the Permit's `target_scope` and in the approvers' rendering.
- The receipt says that the approval was decided and that GitHub took the callback; it does not say that the job ran or what it
  did.
- On a private or internal repository a custom deployment protection rule needs GitHub Enterprise; custom deployment protection
  rules are in public preview (docs.github.com, 2026-12-27).

### The self-test step

`riftseal-selftest` has a step (f) for the gate. It runs only where the work repository has an environment with the check App as
an enabled custom deployment protection rule (read through the check App); otherwise its line is a SKIP that says why, not a FAIL.
The step dispatches the workflow of step 7 with the executor PR App, which needs Actions: Read and write for that (the gate itself
does not, and without it the line is a SKIP naming the permission); granting it lets the PR App's tokens, also the ones the executor
issues to the agent, start workflows of the work repository. Then it waits for the pending deployment, runs `riftseal-agent deploy`
for it, approves as the browser, and checks that the run goes on and that the receipt bundle on the receipt ref verifies with the
deployment's own pin (`proves` `decision`, `enforcement` `observe`) and `deploy.json` names the run. An environment that lets
administrators bypass its rules is a FAIL.
The step reads `can_admins_bypass` from the list of environments, or from Get an environment when the
list does not carry it; `true` is a FAIL. GitHub's documented answers carry no such field, so when
neither names it the step passes with a line that says the bypass is not measured and that disabling it
is the deployment's obligation (MIP-GIT-36).

## The key status snapshots

The issuer signs a key status snapshot and names it in its receipts. It makes a new one when the last one
is older than half of the TTL, at most half of 3600 s: at a receipt and its countersignature the TTL is
that of the receipt's own Permit, also when the issuer does not hold that Permit any more, at
`GET /v1/snapshots/key-status` the shortest one of the Permits that are valid then, and never more than
the issuer's own. On the GitHub path the age is counted from the snapshot's signed time to the trusted
time (MIP-PROTO-21).

None of the four `serve` commands opens `POST /v1/countersign`: the gates countersign their receipts
inside their own process. `riftseal-hook serve`, `riftseal-tool serve` and `riftseal-gitea serve` open
`POST /v1/approval` only, the issuer's `serve` on the GitHub path `POST /v1/permit`, `POST /v1/approval`
and the `GET /v1/snapshots/` family. The route is there where a deployment of its own starts the issuer
endpoint with all of its routes (`createIssuerServer` in `src/issuer/server.js`, without `routes`). There
its answer carries `key_status_snapshots`: the chain from the snapshot the receipt names to the one the
countersignature names. A client that builds its own bundle puts them into it.

The chain is kept in the memory of the process and has no upper bound. A start makes one snapshot at the
first use and none while none is asked for; after that there are at most two in a TTL. With a request at
every second a day of one process has 573 at a TTL of 300 s, 478 at a TTL of 360 s, 93 at a TTL of 1860 s
and 48 at a TTL of 3600 s. A bundle carries only the part from the snapshot its receipt names on. A
restart begins a new chain, and the identifiers of a start have a random part of their own.

A pin that holds snapshots of another start of the issuer does not have to be renewed for that. With an
anchored `as_of` the verifier uses the chain that has the snapshot the countersignature names; with an
`nts` `as_of`, of two chains with no snapshot in common, the one whose end was signed later, and an end
dated more than 30 s after the `as_of` is `E_SNAPSHOT_STALE`. Two snapshots with one identifier and other
bytes, pinned or presented, and a chain that is a cycle are `E_SNAPSHOT_BEHIND` (MIP-VER-19). Before MIP
1.2bi every start named its first snapshot `kss-1`, so a pin with a snapshot of another start under that
name gives `E_SNAPSHOT_BEHIND`.

A key that any signed snapshot, pinned or presented, gives as revoked or compromised is `REVOKED_KEY`,
whatever the `as_of` and whatever a later snapshot says. A retirement counts from every one of them too,
by the earliest time, where the key status is evaluated, and with an anchored `as_of` also when the
bundle has not the snapshot that the countersignature names. With a `self_asserted` `as_of` a retirement
is not judged: there is no trusted time to measure it against, and the receipt proves at most `request`.
A snapshot whose own signer another one gives as revoked is not used; if a revocation or an earlier
retirement would be lost with it, no key status is known: `E_SNAPSHOT_BEHIND` and exit 1. A key register
or a revocation snapshot with such a signer is not used either: `E_EXECUTOR_UNKNOWN` or
`E_REVOCATION_MISSING`, and exit 1.

That is the verifier's side. This release has no command that closes an issuer key: the issuer's key
register is in the memory of its process, every key in it is active at each start, and no snapshot a
`serve` signs gives a key as revoked, compromised or retired. A verifier stops accepting a key of the
issuer when the key is taken out of its pin's `issuer_keys`.

## The issuer's alerts and audit records

Since 0.1.1 the GitHub path runtime writes the issuer's alerts and audit records next to the store, as well as keeping them in memory:
`<runtime>/store/alerts.jsonl` (a commit found without a receipt, a removed merge queue, a tainted inventory, a failure report, an
unavailable trusted time, …) and `<runtime>/store/audit.jsonl` (refused executor requests, issued PR App tokens, denied activations,
expired leases, released bindings). Each file is append-only JSON Lines, one record per line, `{ "at": <unix s>, "kind": "<kind>",
"detail": { … } }` (bytes as hex), appended and fsynced when the record is made. A line that cannot be written is named in the runtime
log and the record stays in memory. The runtime neither rotates nor reads the files; they are the operator's to read and keep.

## Upgrading a deployment to 0.1.2

0.1.2 has no new object and no new error code. A deployment whose policy names no time source (every policy signed before 0.1.2 by the
provisioning) needs one owner signature before it consumes again, and that signature changes the mandate, so the published pin gets
one more element. The steps in their order, from the deployment's base directory, with `<checkout>` the directory of the 0.1.2 code
(a clone, or the `riftseal` package directory of the npm installation) and Node 20 or newer:

1. Stop `serve` and the approver service (Ctrl-C or SIGTERM), the ones you started; the tunnel can stay. Before that, let the open
   merges end: a Permit issued under the old policy is refused after the change (its epochs are no longer the current ones), and a
   receipt that is still pending would be bundled with the new policy and not verify. `runtime/store/observations.json` holds the
   pending ones; it reads `[]` when there is none.
2. Copy the four files the signature replaces:

   ```
   mkdir -m 700 policy-backup
   cp -p runtime/policy.cose runtime/mandate.cose runtime/mandate-history.cose runtime/provision-journal.json policy-backup/
   ```

3. Check the host clock against an NTP server (macOS: `sntp time.apple.com`). Its offset is part of the `time_error_bound`: above the
   policy's 250 ms nothing is consumed. Correct it first (macOS: `sudo sntp -sS time.apple.com`).
4. Read what is signed now: `node <checkout>/bin/riftseal-provision.js status` (the `nts_sources` and `mandate` lines) and
   `node <checkout>/bin/riftseal-provision.js nts-sources show`.
5. Connect the medium with the owner signing key, so that the key is at the path the journal names (a refusal prints that path).
6. Sign. With the built-in source table:

   ```
   node <checkout>/bin/riftseal-provision.js nts-sources set time.cloudflare.com ptbtime1.ptb.de
   ```

   A deployment with a source table of its own names it on a line `RIFTSEAL_RUNTIME_NTS_SOURCES_FILE=<file>` of
   `runtime/riftseal.env` and gives that table's names here; the env step of 0.1.2 drops that line when it writes the file again,
   later code keeps it (see the source table above).

   Only these lines carry a star: in the policy `iat` and `nts_sources`; in the mandate `iat`, `valid_from`, `expires`,
   `mandate_version` and `policy_digest`; and the new history element as a whole. Answer anything but "yes" if another line does.
   An interrupted signature is rolled back by `riftseal-provision sign`.
7. Remove the medium and record it: `node <checkout>/bin/riftseal-provision.js owner-key removed`.
8. Extend the pin you publish (`mandate_history` gains the new element, every other field stays; an existing target is not
   overwritten). The step prints the new file's SHA-256:

   ```
   node <checkout>/bin/riftseal-provision.js pin-extend <the published pin.json> <the new pin.json>
   ```

9. Publish the new pin before the first new receipt, where the verifiers of your receipts take it from (the demo deployment: the
   `main` branch of the `coderifts/demo-permits` repository). Under the old pin a receipt of the new mandate is
   `E_MANDATE_NOT_CURRENT`; under the new pin the earlier receipts still verify.
10. Start `serve` and, in a second terminal, the approver service. Both read the policy at their start only, and the `--runtime`
    path is resolved against the working directory, so from the base directory it is the absolute path of the 0.1.2 code:

    ```
    node <checkout>/bin/riftseal-github.js serve --runtime <checkout>/src/issuer/github/runtime.js --env runtime/riftseal.env
    node <checkout>/bin/riftseal-approver.js serve --env runtime/riftseal.env
    ```

    With `<checkout>` absolute. `serve` prints `nts: 2 of 2 source(s) sampled` and `trusted time: <unix s>, time_error_bound <n> ms`.
11. Run the preflight: `node <checkout>/bin/riftseal-github.js preflight --env runtime/riftseal.env`, twelve PASS.
12. Read `runtime/store/alerts.jsonl`: no new `trusted_time_unavailable` line.
13. Make the first change (or run the self-test) and verify its receipt with the new pin:
    `node <checkout>/bin/riftseal-verify.js --bundle-file <receipt directory>/bundle.cbor --pin <the new pin.json>` exits 0. The
    receipt's `time_error_bound` is the measured bound, no longer the fixed 120.
14. Optional, with the code of this tree (the next release): name an RFC 3161 TSA with the owner key connected as in step 5,
    `node <checkout>/bin/riftseal-provision.js anchor-sources set-tsa <url> <TSA public key file>` (see
    [Anchoring on the GitHub path](#anchoring-on-the-github-path)). Only `iat` and `anchor_sources` carry a star in the policy, and the
    mandate lines of step 6. Then steps 7 to 10 again: the key removed, the pin extended and published, `serve` restarted.
15. Optional, after a receipt: pin the head of the receipt chain. `node <checkout>/bin/riftseal-github.js pin-head --env
    runtime/riftseal.env` prints it; `node <checkout>/bin/riftseal-provision.js pin-extend <the published pin.json> <the new pin.json>
    --receipt-chain-head` writes it into the pin, and the verifier then places each receipt against it (`at_head`, `below_head` or
    `beyond_head`). Publish that pin as in step 9.

Neither service has a packaged daemon: a closed terminal or a restart of the machine ends both, and steps 10 to 12 start them again.

## Upgrading a deployment to 0.2.0

0.2.0 adds the signed checkpoint of the receipt chain and the optional RFC 3161 anchor (see
[Anchoring on the GitHub path](#anchoring-on-the-github-path)). A deployment from 0.1.2 has no checkpoint record: the first start of
the 0.2.0 runtime begins it at the current head of the receipt chain, and before that start `pin-head` and
`pin-extend --receipt-chain-head` refuse (`E_RECEIPT_CHECKPOINT`, the record does not match the receipt chain). The steps in their
order, from the deployment's base directory, with `<checkout>` the directory of the 0.2.0 code (a clone at the tag `v0.2.0`, or the
`riftseal` package directory of an npm installation of 0.2.0, absolute) and Node 22 or newer:

1. Stop `serve` and the approver service (Ctrl-C or SIGTERM), the ones you started, after the open merges have ended:
   `runtime/store/observations.json` reads `[]` when none is pending.
2. Check out the 0.2.0 code. In a clone:

   ```
   git -C <checkout> fetch --tags
   git -C <checkout> checkout v0.2.0
   ```

3. Optional: name an RFC 3161 TSA. Connect the medium with the owner signing key, so that the key is at the path the journal names,
   then sign and record the removal of the medium:

   ```
   node <checkout>/bin/riftseal-provision.js anchor-sources set-tsa <url> <TSA public key file>
   node <checkout>/bin/riftseal-provision.js owner-key removed
   ```

   Only `iat` and `anchor_sources` carry a star in the policy, and the mandate lines of step 6 of the 0.1.2 upgrade with the new
   history element. Answer anything but "yes" if another line does.
4. Start `serve` once, so that the checkpoint record begins, and stop it again (Ctrl-C) before a change is merged:

   ```
   node <checkout>/bin/riftseal-github.js serve --runtime <checkout>/src/issuer/github/runtime.js --env runtime/riftseal.env
   ```

   It prints `runtime: <store>/receipt-checkpoints.jsonl: no checkpoint record; it begins at the current head (receipt <n>)` and
   writes one `checkpoint_missing` line to `runtime/store/alerts.jsonl`; at this upgrade that line is expected.
5. Print the head of the receipt chain: `node <checkout>/bin/riftseal-github.js pin-head --env runtime/riftseal.env` (one JSON line,
   `receipt_seq`, `receipt_digest`, `as_of`).
6. Extend the pin you publish. The step writes the head as `receipt_chain_head` and, after step 3, the new `mandate_history` element;
   every other field stays, an existing target is not overwritten, and it prints the new file's SHA-256:

   ```
   node <checkout>/bin/riftseal-provision.js pin-extend <the published pin.json> <the new pin.json> --receipt-chain-head
   ```

7. Publish the new pin before the first new receipt, where the verifiers of your receipts take it from (the demo deployment: the
   `main` branch of the `coderifts/demo-permits` repository). Under the new pin the last receipt is `at_head` and an earlier one
   `below_head`.
8. Start `serve` and, in a second terminal, the approver service:

   ```
   node <checkout>/bin/riftseal-github.js serve --runtime <checkout>/src/issuer/github/runtime.js --env runtime/riftseal.env
   node <checkout>/bin/riftseal-approver.js serve --env runtime/riftseal.env
   ```

9. Run the preflight: `node <checkout>/bin/riftseal-github.js preflight --env runtime/riftseal.env`, twelve PASS.
10. Make the first change (or run the self-test) and verify its receipt with the new pin:
    `node <checkout>/bin/riftseal-verify.js --bundle-file <receipt directory>/bundle.cbor --pin <the new pin.json>` exits 0, and
    its `receipt_chain_head` is `beyond_head`: the pin names the head before it.

## Upgrading a deployment to 0.3.0

0.3.0 implements MIP 1.2aw. Its 2.1 field tables keep the table version 1.2av, so the objects a 0.2.x deployment wrote and the pin it
published stay as they are, and from 0.2.x there is no required step: the code is replaced and the services are started again. From
the deployment's base directory, with `<checkout>` the directory of the 0.3.0 code and Node 22 or newer:

1. Stop `serve` and the approver service (Ctrl-C or SIGTERM), the ones you started, after the open merges have ended:
   `runtime/store/observations.json` reads `[]` when none is pending.
2. Check out the 0.3.0 code. In a clone:

   ```
   git -C <checkout> fetch --tags
   git -C <checkout> checkout v0.3.0
   ```

3. Start `serve` and, in a second terminal, the approver service, and run the preflight:

   ```
   node <checkout>/bin/riftseal-github.js serve --runtime <checkout>/src/issuer/github/runtime.js --env runtime/riftseal.env
   node <checkout>/bin/riftseal-approver.js serve --env runtime/riftseal.env
   node <checkout>/bin/riftseal-github.js preflight --env runtime/riftseal.env
   ```

Optional: name an RFC 3161 TSA that identifies its signer by issuer and serial number, or one with a P-384 key (see
[Anchoring on the GitHub path](#anchoring-on-the-github-path)). Stop `serve` again, connect the medium with the owner signing key,
and sign with the TSA's public key file (a PEM or DER SubjectPublicKeyInfo, for example the key of the TSA's certificate; the
certificate itself is not checked):

```
node <checkout>/bin/riftseal-provision.js anchor-sources set-tsa <url> <TSA public key file>
node <checkout>/bin/riftseal-provision.js owner-key removed
node <checkout>/bin/riftseal-provision.js pin-extend <the published pin.json> <the new pin.json>
```

Publish the new pin before the first new receipt, as in step 7 of the 0.2.0 upgrade, and start `serve` again (step 3). A verifier
of 0.2.x does not read such a token: it verifies a receipt anchored by it with exit 0, but with `proves` `decision` and the
countersignature `pending`; a verifier of 0.3.0 reads the token.

Optional permission: the check App may also carry Commit statuses: Read-only (`statuses: read`), which the evidence file beside each
receipt (`evidence.json`) needs to record the commit statuses of the other checks; without it the preflight prints one `WARN
permissions` line and the permissions line stays PASS, and it becomes required in backlog item T6c.

A TSA that asks for a user name and a password takes them from the optional `RIFTSEAL_RUNTIME_TSA_AUTH=user:password` line of
`runtime/riftseal.env`, sent only to an `https://` TSA URL (see [Anchoring on the GitHub path](#anchoring-on-the-github-path)).

## Upgrading a deployment to 0.4.0

0.4.0 implements MIP 1.2ax. Its 2.1 field tables keep the table version 1.2av, and a receipt, its bundle and the pin are the same
objects as in 0.3.x, so from 0.3.x there is no required step and no new permission: the code is replaced and the services are
started again. From the deployment's base directory, with `<checkout>` the directory of the 0.4.0 code and Node 22 or newer:

1. Stop `serve` and the approver service (Ctrl-C or SIGTERM), the ones you started, after the open merges have ended:
   `runtime/store/observations.json` reads `[]` when none is pending.
2. Check out the 0.4.0 code. In a clone:

   ```
   git -C <checkout> fetch --tags
   git -C <checkout> checkout v0.4.0
   ```

3. Start `serve` and, in a second terminal, the approver service, and run the preflight:

   ```
   node <checkout>/bin/riftseal-github.js serve --runtime <checkout>/src/issuer/github/runtime.js --env runtime/riftseal.env
   node <checkout>/bin/riftseal-approver.js serve --env runtime/riftseal.env
   node <checkout>/bin/riftseal-github.js preflight --env runtime/riftseal.env
   ```

After the upgrade each new receipt written with its evidence gets its signed evidence sidecar, `sidecar.cose`, in the receipt
directory and beside its bundle on the receipt ref (see [The evidence sidecar](#the-evidence-sidecar)). A receipt written before
the upgrade stays without a sidecar: the runtime signs one only when it writes the receipt. The verifier of 0.4.0 checks a sidecar
given beside the bundle:
`node <checkout>/bin/riftseal-verify.js --bundle-file <receipt directory>/bundle.cbor --pin <pin.json> --sidecar <receipt directory>/sidecar.cose`;
without `--sidecar` it verifies the bundle as 0.3.1 does. A verifier of 0.3.1 stops on the `--sidecar` option with exit 2 and
verifies the bundle without it as before.

## Upgrading a deployment to 0.4.1

0.4.1 implements MIP 1.2ay, a fix release over 0.4.0 with the same 2.1 table version 1.2av: there is no new step and no new permission,
and the upgrade is the one of 0.4.0 above with `v0.4.1` in step 2. One case touches an existing `runtime/riftseal.env`: a
`RIFTSEAL_RUNTIME_TSA_URL` with a user name or password (`https://user:password@host/`) now stops `serve` and the env step, so move
the credentials into `RIFTSEAL_RUNTIME_TSA_AUTH` (in single quotes for a password outside the plain characters, see
[Anchoring on the GitHub path](#anchoring-on-the-github-path)) and keep the URL without them.

## Upgrading a deployment to 0.5.0

0.5.0 implements MIP 1.2az and adds the deployment gate (see [The deployment gate](#the-deployment-gate)). Its 2.1 field tables keep
the table version 1.2av, and a merge receipt, its bundle and the pin are the same objects as in 0.4.x. Two changes reach an existing
deployment: the check App has two new required permissions and one new event, and the deploy translator is new, so the policy and
the mandate are signed again. The steps in their order, from the deployment's base directory, with `<checkout>` the directory of the
0.5.0 code and Node 22 or newer:

1. Stop `serve` and the approver service (Ctrl-C or SIGTERM), the ones you started, after the open merges have ended:
   `runtime/store/observations.json` reads `[]` when none is pending.
2. Check out the 0.5.0 code. In a clone:

   ```
   git -C <checkout> fetch --tags
   git -C <checkout> checkout v0.5.0
   ```

3. In the check App's settings set Repository permissions, Actions: Read-only and Deployments: Read and write, subscribe it to the
   Deployment protection rule event, save, and accept the new permissions on the installation. Until the installation carries them
   the preflight's permissions line FAILs (`check missing actions: read (has none), deployments: write (has none)` before both, with
   the settings page and the installation page to fix them).
4. Connect the medium with the owner signing key and sign the policy and the mandate again, then record the removal of the medium:

   ```
   node <checkout>/bin/riftseal-provision.js sign
   node <checkout>/bin/riftseal-provision.js owner-key removed
   ```

   `sign` says that the signed mandate pins other translator digests than this code's translators and signs both again with the next
   `mandate_version`. The preflight does not show this step: with the policy and mandate of 0.4.1 its lines are the same, and only a
   deploy Permit request is refused.
5. Extend the pin you publish with the new mandate history element, and publish it before the first new receipt:

   ```
   node <checkout>/bin/riftseal-provision.js pin-extend <the published pin.json> <the new pin.json>
   ```

6. Start `serve` and, in a second terminal, the approver service, and run the preflight:

   ```
   node <checkout>/bin/riftseal-github.js serve --runtime <checkout>/src/issuer/github/runtime.js --env runtime/riftseal.env
   node <checkout>/bin/riftseal-approver.js serve --env runtime/riftseal.env
   node <checkout>/bin/riftseal-github.js preflight --env runtime/riftseal.env
   ```

   The permissions line is PASS ("every App token carries exactly the required permissions, and every App is subscribed to its
   required events"), and the other lines as before the upgrade.

Steps 3 to 5 are steps 1 to 3 of [Setting it up](#setting-it-up). To gate deployments, follow its steps 4 to 7 as well (the
environment, the rule, the administrators' bypass disabled, the workflow).

## Upgrading a deployment to 0.5.1

0.5.1 implements MIP 1.2ba, a fix release over 0.5.0 with the same 2.1 table version 1.2av. There is no new App permission and no
new event. The policy and the mandate are not signed again: the deploy translator's source is the one of 0.5.0, so its digest, which
a mandate signed for 0.5.0 pins, is the same (U-224). The hosted runtime changed, so `serve` is started again on the 0.5.1 code: the
upgrade is the one of 0.4.0 above with `v0.5.1` in step 2.

- A pending deployment that a 0.5.0 `serve` left in the consuming state goes on at the first tick of the deployment gate (every
  15 s), by the store's record of its jti: without the ATTEMPTED record it is pending again, with it the approved callback is sent
  (see [The path](#the-path)).
- The self-test's step (f) says the administrators' bypass in one of three ways: `true` in GitHub's answer is a FAIL, `false` a
  PASS, and an answer that does not carry the field a PASS whose line says the bypass is not measured and that disabling it is the
  deployment's obligation (MIP-GIT-36).
- From 0.5.1 on the gate takes a deployment into pending only when its commit is the head of the
  protected branch at the event; the deployment of an older commit, a rollback to an earlier one
  included, is rejected by name with one `deploy_rejected` alert, and no Permit is offered for it
  (MIP-GIT-32).

## Upgrading a deployment to 0.6.0

The code of this release implements MIP 1.2bb; the 2.1 table version stays 1.2av. A policy and a mandate
signed for 0.5.1 are not signed again for the GitHub path: the ten translator modules (file-diff 1 and 2,
git 2 and 3, dependency 1, http-api 1 and 2, sql 1 and 2, deploy 1) are byte for byte those of 0.5.1, so
the digests the mandate pins are the same, and the git and the deploy bindings render as before
(MIP-CONF-994). The hook/1 translator is new: under a mandate without its digest a hook binding has no
translator, and the hook gate refuses every call (exit 2) until the owner signs the policy and the
mandate again with `riftseal-provision sign`, which names the change ("the signed mandate pins other
translator digests than this code's translators") ([The Claude Code hook
gate](hook-gate.md#2-the-owners-objects)). The hosted runtime changed, so `serve` is started again on the
new code, as for 0.5.1 above.

- The deployment gate rejects a deployment at its event when the event's ref is not
  `refs/heads/<scope.branch>`, also when its commit is the branch's head, with one `deploy_rejected`
  alert `not_branch_ref` (MIP-GIT-32).
- A deployment record whose callback was taken goes on by the store's record of its jti: ATTEMPTED is
  committed before the receipt is written (MIP-GIT-35).
- The deploy translator's base reads a deployment's statuses over at most three pages of 100, as its
  deployments (MIP-GIT-32).

## Upgrading a deployment to 0.6.1

0.6.1 implements MIP 1.2bc, a fix release over 0.6.0 with the same 2.1 table version 1.2av. There is no
new App permission and no new event (`src/issuer/github/config.js` is that of 0.6.0). The policy and the
mandate are not signed again: the ten translator modules and hook/1 are byte for byte those of 0.6.0
(`src/xlt` has no change), so the digests the mandate pins are the same. The hosted runtime
(`src/issuer/github`, `src/executor/github-hook`) has no change. The hook gate's runner changed, so
`riftseal-hook serve` is started again on the 0.6.1 code.

- The records a 0.6.0 `riftseal-hook serve` left in `store/hook-pending.json` go on at the first tick
  (every 15 s) by the store's record of their jti ([After a stop](hook-gate.md#after-a-stop)): a
  consuming record is attempted when the store holds the consumption, and refused with one
  `hook_rejected` alert when it does not (the Permit was not consumed). An attempted record whose store
  record is COMMITTED has no observed outcome in a 0.6.0 file, so it is left for the operator, and the
  log names its jti.
- A pending record whose window ended while the service was stopped is refused at the tick with one
  `hook_rejected` alert. A `hook-pending.json` that cannot be read stops `riftseal-hook serve` with
  `E_STORE_FILE` naming the file.
- A record is receipted only when the verifier reads its receipt with exit 0; otherwise it stays
  `receipt_pending`, naming the receipt and the verdict, with one `hook_receipt_failed` alert, an alert
  kind that is new in 0.6.1.

## Upgrading a deployment to 0.7.0

0.7.0 implements MIP 1.2bd: the Gitea gate and the four review-061 fixes of the hook gate, with the same
2.1 table version 1.2av. For the git, the deploy and the hook targets no signed object changes: the
policy and the mandate are not signed again, since the ten translator modules and hook/1 are byte for
byte those of 0.6.1 (`src/xlt` has no change) and the digests the mandate pins are the same. There is no
new App permission and no new event, and the hosted runtime (`src/issuer/github`,
`src/executor/github-hook`) has no change. The hook gate's runner changed, so `riftseal-hook serve` is
started again on the 0.7.0 code.

- One `riftseal-hook serve` runs per hook directory (`hook-serve.pid`): stop the 0.6.1 one, which holds
  no such file, before the start; from then on a second serve on the same directory does not start
  (MIP-HOOK-4).
- A consuming record whose store record is in a state other than ATTEMPTED is refused at the first tick
  with one `hook_rejected` alert; 0.6.1 left it for the operator (MIP-HOOK-4).
- `riftseal-hook check` (b) wants the first word of each hook command to be the absolute path of node, or
  a path to the same file. Run the check with the node that the settings entry names: an entry with a
  bare `node`, or with another node binary, is a FAIL (MIP-HOOK-5).
- The Gitea gate is new and optional ([The Gitea gate](gitea-gate.md)). It needs a mandate of its own:
  `scope.repo` the Gitea repository URL, `scope.branch` the protected branch, `scope.workloads` with
  `spiffe://riftseal.com/workload/gitea-gate`, and git/3 on the signed translator list. It also needs an
  approver instance of its own, beside those of the other gates. Its receipt is `enforcement: observe`
  and proves at most the decision; the merge is observed, not consumed. The gate was measured against a
  mock of the Gitea API; a run against a real Gitea is not measured in this release.

## Upgrading a deployment to 0.8.0

0.8.0 implements MIP 1.2be: the MCP tool gate and the review-070 fixes of the Gitea gate, with the same
2.1 table version 1.2av. For the git, the deploy and the hook targets no signed object changes: the
translator modules those targets use are byte for byte those of 0.7.0, so the digests the mandate pins
are the same and the policy and the mandate are not signed again. There is no new App permission and no
new event; `src/issuer/github` and `src/executor/github-hook` have no change. The issuer's Permit and
activation modules know the tool target now, so `serve` is started again on the new code.

- The approver page keeps the white space of what it shows and wraps long values, for every gate:
  `riftseal-approver serve` is started again on the 0.8.0 code, and an open page is loaded again.
- The Gitea gate: `riftseal-gitea serve` is started again. A `pending` status that Gitea did not take is
  sent again at every tick (MIP-FORGE-4), the combined status is read over its pages (MIP-FORGE-7), and a
  delivery signed with `X-Forgejo-Signature` alone is refused (MIP-FORGE-3).
- The MCP tool gate is new and optional ([The MCP tool gate](tool-gate.md)). It needs a mandate of its
  own: `scope.workloads` with `spiffe://riftseal.com/workload/tool-gate`, and mcp/1 on the signed
  translator list. It also needs an approver instance of its own, beside those of the other gates. Its
  receipt is `enforcement: observe` and proves at most the decision; the server's response is the
  server's statement and the effect is not observed. A run with a real Claude Code is not measured in
  this release.

## Upgrading a deployment to 0.8.1

0.8.1 implements MIP 1.2bf, the wording of the tool gate's rules after the review of 0.8.0; no signed
object changes, and the policy and the mandate are not signed again. `chmod 600` the environment file of
the tool gate first: `riftseal-tool serve` does not start with a wider mode (`E_ENV`). Then stop and start
`riftseal-tool serve`, `riftseal-approver serve` and `riftseal-gitea serve` (it shares the record store
that changed) on the 0.8.1 code, let the MCP client start its shim again, and load an open approver page
again.

## Upgrading a deployment to 0.8.2

0.8.2 implements MIP 1.2bg: the Permit of each gate but the merge queue lives as long as the gate's own
window, and a record write that fails is owed to the next tick. The policy and the mandate are not signed
again, there is no new App permission and no new event.

- Settings with a lower ceiling: `RIFTSEAL_HOOK_WAIT_S` (3600 before) and `RIFTSEAL_TOOL_RESPONSE_WAIT_S`
  (86400 before) are at most 3540. A serve with a larger value does not start and names the variable: lower
  it before the start. The defaults do not change.
- New and optional: `RIFTSEAL_GITEA_OBSERVE_WINDOW_S`, 1 to 3540, default 3540. A pull request merged after
  that window, counted from the Permit's issuance, has no valid receipt (`gitea_receipt_window`).
- The TTL of a new Permit: the window + 60 s at the hook gate and the tool gate (its response window), 360 s
  and 1860 s with the default windows; 3600 s at the Gitea gate and the deployment gate. 0.8.1 gave 300 s. A
  Permit that is not used can be consumed until its TTL ends, and a revocation snapshot may be as old as the
  TTL (U-240).
- The merge queue is the exception: its Permit stays 300 s, and `RIFTSEAL_GITHUB_OBSERVE_WINDOW_S` keeps its
  default (1800) and has no ceiling. The hosted path is reached over the network, where an unused Permit is to
  be short, and a late merge is handled there: one seen more than 330 s after the issuance is COMMITTED, and
  its receipt is `receipt_invalid` and not published, as in 0.8.1.
- Records of 0.8.1 keep their Permit of 300 s. A deployment whose approved callback GitHub had not taken
  reads as late at the first tick that comes more than 240 s after the Permit's issuance: its callback is
  `rejected` with one alert. A tick before that sends it again. A dispatched pull request
  whose Permit has ended goes to `receipt_window_passed`. A `receipt_pending` record whose receipt was
  written after its Permit's end stays `receipt_pending`.
- Stop and start `riftseal-hook serve`, `riftseal-tool serve`, `riftseal-gitea serve` and the issuer's
  `serve` on the 0.8.2 code, and let the MCP client start its shim again. `riftseal-approver serve` has no
  change of its own.

## Upgrading a deployment to 0.8.3

0.8.3 implements MIP 1.2bh: the issuer makes a new key status snapshot before the last one is too old for
the verifier (U-241), and the findings of the review of 0.8.2 are fixed. The policy and the mandate are not
signed again, there is no new App permission, no new event and no new setting. The verifier does not change.

- Every gate is affected, so upgrade all of them. Until 0.8.2 a serve made one key status snapshot, at its
  first receipt or its first `GET /v1/snapshots/key-status`, and used it until it was stopped. A receipt
  made later than that by more than its Permit's TTL (360 s and 1860 s at the hook and the tool gate with
  the default windows, 3600 s at the Gitea and the deployment gate, 300 s at the merge queue) was read with
  exit 1 and `E_SNAPSHOT_STALE`.
- Stop and start `riftseal-hook serve`, `riftseal-tool serve`, `riftseal-gitea serve` and the issuer's
  `serve` on the 0.8.3 code, and let the MCP client start its shim again. `riftseal-approver serve` has no
  change of its own.
- The receipts that were already written with a stale snapshot stay as they are: their bundle carries it,
  and a Permit has one receipt. At the hook, tool and Gitea gates their records stay `receipt_pending`; at
  the merge queue they are `receipt_invalid`; at the deployment gate they are `receipt_invalid` since 0.8.2,
  and until 0.8.1 that gate did not read the verdict and published them. `verifier-output.json` in the
  receipt's directory names the verdict. The store's record of the consumption is COMMITTED and is not
  affected.
- A client of the issuer's API that builds its own bundle reads `GET /v1/snapshots/key-status` after its
  `POST /v1/countersign`, not before: the countersignature may name a newer snapshot than one read earlier.
- New alerts: `deploy_receipt_failed` and `merge_receipt_failed`, one per record whose receipt could not be
  written.
- A `deploy-pending.json` that cannot be read stops the issuer's `serve` with `E_STORE_FILE`. Until 0.8.2
  the gate started without its records.
- At the hook and the tool gate a policy whose `lease_queue_max` + `margin` is longer than the window + 60 s
  no longer stops the start with `E_TIMING`: the Permit's TTL follows the policy.
- At the tool gate a call whose record cannot be written after the consumption and before the call is sent
  is refused, not reported as dispatched: the store's record is REJECTED.

## Upgrading a deployment to 0.8.4

0.8.4 implements MIP 1.2bi: both verifiers order the pinned and the presented key status snapshots in
another way and look at their signers (U-242, U-243, U-244), and the findings of the reviews of 0.8.3 and
of its fixes are closed. The policy and the mandate are not signed again, there is no new App permission,
no new event, no new setting and no new command.

What to do:

- At the gates: nothing but the new code. Stop and start `riftseal-hook serve`, `riftseal-tool serve`,
  `riftseal-gitea serve` and the issuer's `serve` on the 0.8.4 code, and let the MCP client start its
  shim again. `riftseal-approver serve` has no change of its own.
- At the verifiers: upgrade both, the JavaScript and the Python one. They change together and give the
  same output.
- A pin whose `key_status_snapshots` holds a snapshot with an identifier of the old form, `kss-<n>`:
  until 0.8.3 every start of the issuer began again at `kss-1`, so a bundle of another start can carry
  another snapshot under the same name, and the verifier now gives `E_SNAPSHOT_BEHIND` and exit 1. Write
  the pin again with the answer of a fresh `GET /v1/snapshots/key-status`, or take the snapshot out of
  the pin. Since 0.8.4 an identifier has a random part of its start.
- A client of the issuer's API that builds its own bundle takes the snapshots from `key_status_snapshots`
  in the answer of `POST /v1/countersign`; it needs no `GET /v1/snapshots/key-status` after it. None of
  the four `serve` commands opens that route ("The key status snapshots" above).

What changes in the reading of receipts that are already written:

- A receipt whose executor or issuer key a pinned or a presented snapshot gives as revoked or
  compromised is `REVOKED_KEY` and exit 1, also with a `self_asserted` `as_of` and when a later snapshot
  gives the key as active again. Until 0.8.3 some of these were read with exit 0.
- A snapshot, a key register or a revocation snapshot signed by a revoked issuer key is not used. An
  issuer that replaced such a key signs the register and the revocation snapshot again with the new one;
  a bundle that carries the old ones is exit 1.
- A retirement counts from every snapshot that is used, by the earliest time, and with an anchored
  `as_of` also when the named snapshot is missing: a receipt signed after it is
  `KEY_RETIRED_AFTER_SIGNING`.
- Two snapshots with one identifier and other bytes, and a chain that is a cycle, are
  `E_SNAPSHOT_BEHIND`. With an `nts` `as_of` a snapshot dated more than 30 s after it is
  `E_SNAPSHOT_STALE`.
- In the other direction, a good receipt beside a pin with snapshots of another start of the issuer is
  read with exit 0 where 0.8.3 gave `E_SNAPSHOT_STALE`.

What changes at the issuer and the gates:

- The countersignature of a receipt follows the TTL of the receipt's own Permit, read from its
  `permit_ref` when the issuer does not hold the Permit any more.
- At the Gitea gate two heads of one pull request that are read at the same time give one Permit, the new
  head's; the record of the old one is `superseded`.
- At the merge queue the `merge_receipt_failed` alert has its mark in a new file beside the store,
  `receipt-alerts.json`.

What does not change: the signed objects and their formats, the verdict of a receipt whose keys no
snapshot gives as revoked or retired and whose pin has no snapshot of the old form, the settings and
their defaults, and the receipts on the disk. There is still no command that closes an issuer key.

## Upgrading a deployment to 0.8.5

0.8.5 implements MIP 1.2bj: the hook gate and the tool gate are set up with the commands of
`riftseal-provision` without GitHub (U-245), and the output of both verifiers names the anchor it used.
The policy and the mandate are not signed again, and there is no new App permission, no new event and no
new setting.

What to do:

- At the gates and the issuer: stop and start `riftseal-hook serve`, `riftseal-tool serve`,
  `riftseal-gitea serve` and the issuer's `serve` on the 0.8.5 code, and let the MCP client start its
  shim again. `riftseal-approver serve` has no change of its own.
- At the verifiers: upgrade both, the JavaScript and the Python one. They change together and give the
  same output.
- A tool that reads the JSON of `riftseal-verify`: it has two new fields, `anchor` and
  `countersign_time`. No other field changes, and the verdicts and exit codes are those of 0.8.4, so a
  reader that takes fields by name can ignore them. A byte comparison with an output of 0.8.4 differs.
  `schemas/verifier-output.v1.schema.json` and `schemas/verifier-output.v1.cddl` have the two fields;
  the schema of 0.8.4 takes no field it does not name, so a check against it needs the new file.

A gate directory that 0.8.4 made:

- It has no `store-ids.json` and no `pin.json`. The next serve writes both: `store-ids.json` with the ids
  of the store that is there, `pin.json` with the gate's issuer key. Since 0.8.5 `init` writes them.
- `riftseal-provision sign --dir <dir>` completes the `pin.json` with the owner's key, the recovery key
  and the mandate history. Until then that pin accepts no receipt. A pin the operator wrote by hand and
  published stays as it is.
- The store and its re-attestation stay as they are. `store-attest` is for a store that has none yet.

What changes in the commands:

- `riftseal-provision sign` without an option, in a base where no GitHub value is given, neither `apps`
  nor `writers` was begun and an agent is approved, now signs a mandate for the gates after a typed
  "yes". Until 0.8.4 it stopped there with `E_STEP_ORDER`. In a base of a hosted deployment it signs as
  before. Who sets up a hosted deployment gives `sign --hosted`, which refuses such a base as 0.8.4 did.
- `riftseal-tool check` step (i) is a FAIL between `init` and `store-attest`, because the store is there
  from `init` on.

What changes in the logs:

- `riftseal-hook serve` prints each alert on its error output as `ALERT <kind>: <message>`.
- The issuer's `serve` writes the step `receipt.anchored` and one log line for a receipt that got a time
  stamp. A receipt without one gives neither.
