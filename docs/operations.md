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
