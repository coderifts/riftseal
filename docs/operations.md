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
  is read back as it was written (a shell that sources the file reads the same value); the user name has no colon and no space.
- The token pins the TSA's key directly (MIP-DEF-23). The SignerInfo names its signer either by the key's RFC 9679 thumbprint as
  its subjectKeyIdentifier, or by issuer and serial number; in the second form the token's own certificate with that issuer and
  serial number names the key, and that key is compared with the pinned one. The certificate is not checked: its signature, its
  validity, its extended key usage and its chain are not verified, so a token is accepted only under a pin of its key. The
  signers read are ecdsa-with-SHA256 with a P-256 key, Ed25519, ecdsa-with-SHA384 with a P-384 key, and ecdsa-with-SHA512 with a
  P-384 key, each with the digest of its own hash; RSA is not read. A qualified TSA with its certificate chain is the next round's.
- On the hosted path, where the receipts are observe receipts, the token does not raise `proves` above `decision`; it fixes the
  receipt's time by a third party, so that a verification after `not_after + anchor_grace` keeps that time.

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

The GitHub path runtime can also answer a GitHub environment's custom deployment protection rule (MIP-GIT-32): a workflow job that
references the environment waits, with the environment's secrets, until the check App answers, and the answer `approved` is the
consumption of a Permit for that deployment, with a receipt beside the merge receipts. The check App needs Actions: Read-only and
Deployments: Read and write and the `deployment_protection_rule` event (MIP-GIT-36). The approvers see the deployment through the
deploy translator, a new built-in translator: a policy and a mandate signed before it do not list its digest, so a deploy Permit is
refused until the owner signs both again (`riftseal-provision sign`). A pending deployment lives at most
`RIFTSEAL_RUNTIME_DEPLOY_WAIT_S` seconds (default 3600, at most 86400), then it is answered `rejected`. The full section, with the
environment's settings and the self-test, follows in the next round.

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
