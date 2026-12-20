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

## Trusted time on the GitHub path

Since 0.1.1 (hotfix-011) the GitHub path runtime takes its time from network time sources authenticated with NTS (RFC 8915), as
MIP-PROTO-41 requires: `src/time/nts-client.js` runs the NTS-KE (TLS 1.3, port 4460, ALPN `ntske/1`, AEAD AES-SIV-CMAC-256) and NTPv4
exchanges whose answers carry the NTS Authenticator (extension field `0x0404`), and `src/time/nts.js` turns the samples into the
time and the `time_error_bound` (milliseconds). The consumption's `attempted_at`, the receipt's `iat` and `time_error_bound`, the
bundle's `as_of`, the Permit's `issued_at`, `not_before` and `not_after`, and the countersignature's time are readings of that clock. Before 0.1.1 the runtime wrote the host clock and a fixed `time_error_bound` of 120 (ms)
while `clock_source` read `nts`; those receipts are unchanged and keep saying so.

- The policy names the sources: `nts_sources`, at least two names. A policy the provisioning signed carries an empty list
  (`src/provision/objects.js`), and this release has no command that edits the list: the owner signs a policy with the names, and
  until then the runtime consumes nothing (`E_NTS_SOURCES`).
- The source table maps each name to a host and to the operator and ASN that make two sources independent (different operator and
  different ASN, MIP-PROTO-41). It is a JSON file named by `RIFTSEAL_RUNTIME_NTS_SOURCES_FILE` (relative to the base directory):
  `[{ "name": "time.cloudflare.com", "host": "time.cloudflare.com", "operator": "Cloudflare", "asn": "AS…" }, …]`, with an optional
  `port` for the NTS-KE; an `asn` is an AS number or a string. Without the file the runtime uses the demo deployment's two sources,
  `time.cloudflare.com` (Cloudflare, AS13335) and `ptbtime1.ptb.de` (PTB, AS680).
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
- A Permit request while the trusted time cannot be read is refused: `E_PRECONDITION_FAILED` (the closed code list of MIP-PROTO-8)
  with the time code at the start of the hint (for example `E_NTS_UNREACHABLE: the issuer's trusted time cannot be read …`),
  `retryable` true and `next_action` `retry`; no Permit is issued. A countersignature without a reading leaves the receipt unwritten
  and retried, as a receipt without a reading does.
- The `time_error_bound` includes the measured offset of the host clock (`|θ|`): a host clock far from the sources' time raises it,
  and above `max_time_error_bound` (250 ms in a provisioned policy) nothing is consumed. Keep the host clock synchronized.

## The issuer's alerts and audit records

Since 0.1.1 the GitHub path runtime writes the issuer's alerts and audit records next to the store, as well as keeping them in memory:
`<runtime>/store/alerts.jsonl` (a commit found without a receipt, a removed merge queue, a tainted inventory, a failure report, an
unavailable trusted time, …) and `<runtime>/store/audit.jsonl` (refused executor requests, issued PR App tokens, denied activations,
expired leases, released bindings). Each file is append-only JSON Lines, one record per line, `{ "at": <unix s>, "kind": "<kind>",
"detail": { … } }` (bytes as hex), appended and fsynced when the record is made. A line that cannot be written is named in the runtime
log and the record stays in memory. The runtime neither rotates nor reads the files; they are the operator's to read and keep.
