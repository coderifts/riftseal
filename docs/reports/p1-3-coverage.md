# P1-3 coverage: the 147 verifier CONF ids

- total: 147
- covered: 144 (partial: 7; by the P2a issuer and store tests: 4)
- pending: 3 (other: 2, deployment: 1)

Source: `conformance/verifier-conf.v1.json` (derived from the MIP 1.2ao 12.9 component column: a test's component is the majority of the rules referencing it). Generated: `node src/fixtures/coverage.js`; `test/verifier.test.js` measures the file against the generator. Bundle tests are named `bundle <name>` (`conformance/bundles/<name>/`), vectors `vector <case> (<layer>)`.

| Id | Status | Tests / reason |
|---|---|---|
| MIP-CONF-100 | covered | bundle valid.v1 |
| MIP-CONF-102 | covered | bundle valid.v1 |
| MIP-CONF-114 | covered | bundle valid.v1<br>bundle valid-request.v1<br>bundle outcome-approved-request<br>bundle outcome-uncertain<br>bundle valid-resource-transition.v1<br>bundle transition-untrusted-server<br>bundle observe-and-request-ceiling<br>verifier: the closed list and order of proves_ceiling follow 5.1 |
| MIP-CONF-115 | covered | bundle valid.v1<br>bundle verifier-snapshot-newer-than-anchor |
| MIP-CONF-118 | covered | bundle permit-alg-hmac<br>partial: the HMAC-based alg (5) case; there is no "alg: none" COSE id, the missing alg is in the P1-2 vectors |
| MIP-CONF-119 | covered | bundle permit-ttl-above-3600 |
| MIP-CONF-120 | covered | bundle permit-not-before-in-future |
| MIP-CONF-121 | covered | bundle permit-expired-at-consumption |
| MIP-CONF-124 | covered | bundle permit-wrong-cnf |
| MIP-CONF-125 | covered | bundle package-hash-submitted-as-permit |
| MIP-CONF-132 | covered | bundle approval-without-uv<br>vector permit-invalid-17 (verifier) |
| MIP-CONF-133 | covered | bundle mandate-credential-key-class-invalid |
| MIP-CONF-134 | covered | bundle countersign-other-receipt-digest<br>vector countersignature-invalid-13 (verifier) |
| MIP-CONF-168 | covered | bundle complete-effect-unanchored |
| MIP-CONF-199 | covered | bundle unknown-key-status |
| MIP-CONF-200 | covered | bundle revoked-executor-before-signing<br>bundle revoked-executor-after-signing |
| MIP-CONF-201 | covered | bundle retired-executor-after-signing |
| MIP-CONF-202 | covered | bundle retired-executor-anchored |
| MIP-CONF-203 | covered | bundle retired-executor-unanchored |
| MIP-CONF-204 | covered | bundle valid.v1 |
| MIP-CONF-205 | covered | bundle countersign-missing-lapsed |
| MIP-CONF-206 | covered | bundle issuer-key-revoked |
| MIP-CONF-207 | covered | bundle observe-overclaim<br>bundle observe-with-invalid-issuer-signature |
| MIP-CONF-208 | covered | bundle complete-effect-anchored |
| MIP-CONF-209 | covered | bundle unknown-mip-version<br>bundle unknown-projection-version |
| MIP-CONF-210 | covered | bundle countersign-issuer-verified-new-projection-field |
| MIP-CONF-211 | covered | bundle anchor-invalid-inclusion-proof<br>bundle anchor-forged-log-signature<br>vector anchor-invalid-01 (anchor)<br>vector anchor-invalid-02 (anchor)<br>vector anchor-invalid-03 (anchor)<br>vector anchor-invalid-04 (anchor)<br>tsa: rejected: other imprint, other receipt, unlisted TSA, bad signature, the log key as TSA, garbage<br>partial: anchor rejected, the receipt is judged as unanchored (proves at most decision); for both RFC 9942 and RFC 3161 anchors |
| MIP-CONF-212 | pending (other) | the quote profile hash and the binary register (MIP-VER-24) object are not in 2.1, so the bundle cannot carry them |
| MIP-CONF-213 | covered | bundle nts-snapshot-older-than-ttl |
| MIP-CONF-249 | covered | bundle complete-effect-anchored |
| MIP-CONF-250 | covered | bundle countersign-issuer-verified-outside-projection |
| MIP-CONF-309 | covered | bundle outcome-outside-enum<br>partial: outcome outside the enum; "not the observed value" is not a verifier input |
| MIP-CONF-310 | covered | bundle issuer-key-revoked<br>bundle countersign-missing-lapsed |
| MIP-CONF-312 | covered | bundle issuer-key-retired-after-signing |
| MIP-CONF-313 | covered | bundle countersign-key-retired-unanchored |
| MIP-CONF-326 | covered | bundle mandate-digest-sha3-256 |
| MIP-CONF-327 | covered | bundle mandate-digest-no-prefix |
| MIP-CONF-328 | covered | vector activation-evidence-invalid-01 (cose)<br>vector activation-evidence-invalid-02 (cose)<br>vector canary-blocklist-invalid-01 (cose)<br>vector canary-blocklist-invalid-02 (cose)<br>vector countersignature-invalid-01 (cose)<br>vector countersignature-invalid-02 (cose)<br>vector failure-report-invalid-01 (cose)<br>vector failure-report-invalid-02 (cose)<br>vector key-change-invalid-01 (cose)<br>vector key-change-invalid-02 (cose)<br>vector key-register-invalid-01 (cose)<br>vector key-register-invalid-02 (cose)<br>vector key-status-snapshot-invalid-01 (cose)<br>vector key-status-snapshot-invalid-02 (cose)<br>vector mandate-history-invalid-01 (cose)<br>vector mandate-history-invalid-02 (cose)<br>vector mandate-invalid-01 (cose)<br>vector mandate-invalid-02 (cose)<br>vector owner-config-change-invalid-01 (cose)<br>vector owner-config-change-invalid-02 (cose)<br>vector owner-reattestation-invalid-01 (cose)<br>vector owner-reattestation-invalid-02 (cose)<br>vector permit-invalid-01 (cose)<br>vector permit-invalid-02 (cose)<br>vector policy-invalid-01 (cose)<br>vector policy-invalid-02 (cose)<br>vector receipt-invalid-01 (cose)<br>vector receipt-invalid-02 (cose)<br>vector revocation-snapshot-invalid-01 (cose)<br>vector revocation-snapshot-invalid-02 (cose)<br>vector sampling-record-invalid-01 (cose)<br>vector sampling-record-invalid-02 (cose)<br>vector server-statement-invalid-01 (cose)<br>vector server-statement-invalid-02 (cose) |
| MIP-CONF-330 | covered | verifier: MIP-CONF-330 one corrupted instance per receipt core field (38 fields) → MALFORMED |
| MIP-CONF-331 | covered | bundle composite-revoked-and-retired<br>bundle composite-unknown-and-retired<br>bundle composite-active-and-retired |
| MIP-CONF-332 | covered | bundle issuer-key-revoked |
| MIP-CONF-333 | covered | bundle valid.v1<br>bundle valid-log-consistent.v1 |
| MIP-CONF-334 | covered | verifier: MIP-CONF-334 versioned check of a receipt with a registered old MIP version (not UNKNOWN_PROFILE_VERSION) |
| MIP-CONF-379 | covered | bundle claim-forbidden-379<br>verifier: the claims enum is exactly the eleven MIP-OBJ-41 codes (the enum contains no forbidden code) |
| MIP-CONF-398 | covered | bundle outcome-empty<br>partial: empty outcome; the "send happened" observation is not a verifier input |
| MIP-CONF-401 | covered | bundle countersign-checked-after-deadline |
| MIP-CONF-407 | pending (other) | "approved but not sent" is an executor observation (MIP-OBJ-39); with the receipt outcome REQUEST_DISPATCHED no bundle field shows that the send did not happen |
| MIP-CONF-408 | covered | bundle read-only-race-overclaim |
| MIP-CONF-409 | covered | bundle untrusted-server-overclaim |
| MIP-CONF-415 | covered | bundle mandate-digest-policy-prefix |
| MIP-CONF-433 | covered | p2a test/issuer-p1-pending.test.js: registration without attestation (self / none) rejected (MIP-SOLO-1) |
| MIP-CONF-434 | covered | p2a test/issuer-p1-pending.test.js: in the solo profile the owner assertion of a BE = 1 credential is rejected |
| MIP-CONF-441 | covered | bundle permit-cnf-as-identifier<br>vector permit-invalid-19 (verifier) |
| MIP-CONF-459 | covered | bundle anchor-after-batch-window |
| MIP-CONF-463 | covered | bundle countersign-missing-pending |
| MIP-CONF-464 | covered | bundle countersign-issuer-time-late |
| MIP-CONF-465 | covered | bundle countersign-unsigned-envelope-claim<br>partial: the unsigned bundle flag; the variant in the COSE unprotected header is a schema error per MIP-WIRE-16 (MALFORMED) |
| MIP-CONF-466 | covered | bundle countersign-anchored-without-anchor-header |
| MIP-CONF-467 | covered | bundle unanchored-self-asserted-countersign |
| MIP-CONF-472 | covered | bundle revoked-executor-claims-transition |
| MIP-CONF-473 | covered | bundle observe-and-request-ceiling |
| MIP-CONF-480 | covered | bundle outcome-approved-request |
| MIP-CONF-481 | covered | bundle valid-request.v1 |
| MIP-CONF-482 | covered | bundle outcome-uncertain |
| MIP-CONF-483 | covered | bundle valid-resource-transition.v1 |
| MIP-CONF-484 | covered | bundle permit-esp256 |
| MIP-CONF-489 | covered | bundle transition-untrusted-server |
| MIP-CONF-504 | covered | bundle time-error-bound-above-policy |
| MIP-CONF-505 | covered | bundle anchor-within-batch-window |
| MIP-CONF-506 | covered | bundle unanchored-after-grace |
| MIP-CONF-507 | covered | bundle countersign-anchor-after-deadline<br>bundle anchor-from-unlisted-source |
| MIP-CONF-508 | covered | bundle claim-forbidden-508 |
| MIP-CONF-522 | covered | bundle claim-forbidden-522 |
| MIP-CONF-532 | covered | bundle policy-anchor-grace-above-ttl<br>vector policy-invalid-14 (verifier) |
| MIP-CONF-533 | covered | bundle policy-batch-max-above-ttl |
| MIP-CONF-534 | covered | bundle unanchored-self-asserted-as-of |
| MIP-CONF-539 | covered | bundle receipt-merge-group-size-2-required-check |
| MIP-CONF-548 | covered | bundle claim-forbidden-548 |
| MIP-CONF-554 | covered | bundle claim-forbidden-554 |
| MIP-CONF-555 | covered | bundle claims-neither-enforce-nor-observe<br>bundle claims-both-enforce-and-observe |
| MIP-CONF-556 | covered | bundle claim-anchored-without-anchor<br>bundle claim-enforce-active-under-observe |
| MIP-CONF-575 | covered | bundle claim-effect-permitted-on-deny |
| MIP-CONF-576 | covered | bundle claim-transition-without-outcome |
| MIP-CONF-577 | covered | bundle claim-dispatched-without-outcome |
| MIP-CONF-578 | covered | bundle claim-no-dispatch-proven |
| MIP-CONF-579 | covered | bundle claim-anchored-without-anchor |
| MIP-CONF-580 | covered | bundle claim-countersigned-without-object |
| MIP-CONF-581 | covered | bundle claim-store-root-anchored |
| MIP-CONF-582 | covered | bundle claim-delay-bounded-above-policy |
| MIP-CONF-583 | covered | bundle claim-inventory-clean-on-unknown |
| MIP-CONF-584 | covered | bundle claim-enforce-active-under-observe<br>bundle claim-enforce-active-without-attestation |
| MIP-CONF-585 | covered | bundle claim-observe-only-without-observe |
| MIP-CONF-586 | covered | bundle git-receipt-without-new-tip-oid |
| MIP-CONF-588 | covered | bundle valid-tsa.v1 |
| MIP-CONF-594 | covered | bundle claim-forbidden-594 |
| MIP-CONF-605 | covered | bundle claim-forbidden-605 |
| MIP-CONF-606 | covered | bundle inventory-clean-over-tainted-permit |
| MIP-CONF-614 | covered | bundle claim-forbidden-614 |
| MIP-CONF-616 | covered | bundle anchored-own-snapshot-behind-named |
| MIP-CONF-617 | covered | bundle nts-snapshot-older-than-ttl |
| MIP-CONF-621 | covered | bundle claim-forbidden-621 |
| MIP-CONF-624 | covered | bundle inventory-tainted-at-consumption |
| MIP-CONF-625 | covered | bundle inventory-improved-at-consumption |
| MIP-CONF-626 | covered | bundle verifier-snapshot-newer-than-anchor |
| MIP-CONF-638 | covered | bundle anchored-presented-snapshot-behind-named |
| MIP-CONF-639 | covered | bundle inventory-unknown-with-enforce-active |
| MIP-CONF-640 | covered | bundle inventory-unknown-without-observe |
| MIP-CONF-643 | covered | bundle verifier-newer-snapshot-revokes |
| MIP-CONF-644 | covered | bundle claim-forbidden-644 |
| MIP-CONF-646 | covered | bundle claim-forbidden-646 |
| MIP-CONF-648 | covered | p2a test/issuer-p1-pending.test.js: the positive case of head chain recomputation at anchoring (software store, MIP-PROTO-44) |
| MIP-CONF-700 | covered | bundle claim-forbidden-700 |
| MIP-CONF-726 | covered | bundle claim-forbidden-726 |
| MIP-CONF-743 | covered | bundle approval-short-nonce<br>bundle approval-without-nonce<br>partial: missing and short nonce; a used nonce is issuer state |
| MIP-CONF-744 | covered | bundle approval-veto-swapped-to-approve |
| MIP-CONF-745 | covered | bundle approval-other-package<br>vector permit-invalid-16 (verifier) |
| MIP-CONF-746 | covered | bundle approval-short-nonce<br>bundle approval-without-nonce<br>vector permit-invalid-15 (verifier) |
| MIP-CONF-749 | covered | bundle claim-forbidden-749 |
| MIP-CONF-753 | covered | bundle approval-credential-not-in-mandate |
| MIP-CONF-754 | covered | bundle approval-display-digest-mismatch |
| MIP-CONF-757 | covered | bundle approval-credential-only-in-register |
| MIP-CONF-758 | covered | p2a test/issuer-p1-pending.test.js: release_binding of a credential in the issuer register but outside the mandate or not owner has no effect |
| MIP-CONF-761 | covered | bundle transition-untrusted-server |
| MIP-CONF-762 | covered | bundle valid-request.v1 |
| MIP-CONF-764 | covered | bundle mandate-signed-by-issuer<br>vector mandate-invalid-14 (cose) |
| MIP-CONF-765 | covered | bundle mandate-digest-mismatch<br>vector permit-invalid-13 (verifier) |
| MIP-CONF-767 | covered | bundle claim-forbidden-767 |
| MIP-CONF-768 | pending (deployment) | the deployment location of the owner signing key (agent or executor machine, HSM, OS keystore) is not a signed object, so it cannot be measured from a bundle |
| MIP-CONF-769 | covered | bundle valid.v1 |
| MIP-CONF-770 | covered | bundle mandate-signed-by-rogue-owner<br>partial: the policy names no owner key (2.1); the fake key is in the issuer register |
| MIP-CONF-776 | covered | bundle claim-forbidden-776 |
| MIP-CONF-778 | covered | bundle mandate-not-current-at-as-of |
| MIP-CONF-784 | covered | bundle mandate-current-at-anchor-newer-since |
| MIP-CONF-785 | covered | bundle mandate-older-history-presented |
| MIP-CONF-786 | covered | bundle mandate-self-asserted-as-of |
| MIP-CONF-788 | covered | bundle approval-credential-not-in-mandate |
| MIP-CONF-789 | covered | bundle claim-forbidden-789 |
| MIP-CONF-793 | covered | vector countersignature-invalid-12 (verifier)<br>vector key-register-invalid-12 (verifier)<br>vector key-status-snapshot-invalid-12 (verifier)<br>vector mandate-invalid-12 (verifier)<br>vector permit-invalid-12 (verifier)<br>vector policy-invalid-12 (verifier)<br>vector receipt-invalid-12 (verifier)<br>vector revocation-snapshot-invalid-12 (verifier) |
| MIP-CONF-794 | covered | vector activation-evidence-invalid-03 (cose)<br>vector activation-evidence-invalid-04 (cose)<br>vector activation-evidence-invalid-05 (cose)<br>vector activation-evidence-invalid-06 (cose)<br>vector canary-blocklist-invalid-03 (cose)<br>vector canary-blocklist-invalid-04 (cose)<br>vector canary-blocklist-invalid-05 (cose)<br>vector canary-blocklist-invalid-06 (cose)<br>vector countersignature-invalid-03 (cose)<br>vector countersignature-invalid-04 (cose)<br>vector countersignature-invalid-05 (cose)<br>vector countersignature-invalid-06 (cose)<br>vector failure-report-invalid-03 (cose)<br>vector failure-report-invalid-04 (cose)<br>vector failure-report-invalid-05 (cose)<br>vector failure-report-invalid-06 (cose)<br>vector key-change-invalid-03 (cose)<br>vector key-change-invalid-04 (cose)<br>vector key-change-invalid-05 (cose)<br>vector key-change-invalid-06 (cose)<br>vector key-register-invalid-03 (cose)<br>vector key-register-invalid-04 (cose)<br>vector key-register-invalid-05 (cose)<br>vector key-register-invalid-06 (cose)<br>vector key-status-snapshot-invalid-03 (cose)<br>vector key-status-snapshot-invalid-04 (cose)<br>vector key-status-snapshot-invalid-05 (cose)<br>vector key-status-snapshot-invalid-06 (cose)<br>vector mandate-history-invalid-03 (cose)<br>vector mandate-history-invalid-04 (cose)<br>vector mandate-history-invalid-05 (cose)<br>vector mandate-history-invalid-06 (cose)<br>vector mandate-invalid-03 (cose)<br>vector mandate-invalid-04 (cose)<br>vector mandate-invalid-05 (cose)<br>vector mandate-invalid-06 (cose)<br>vector owner-config-change-invalid-03 (cose)<br>vector owner-config-change-invalid-04 (cose)<br>vector owner-config-change-invalid-05 (cose)<br>vector owner-config-change-invalid-06 (cose)<br>vector owner-reattestation-invalid-03 (cose)<br>vector owner-reattestation-invalid-04 (cose)<br>vector owner-reattestation-invalid-05 (cose)<br>vector owner-reattestation-invalid-06 (cose)<br>vector permit-invalid-03 (cose)<br>vector permit-invalid-04 (cose)<br>vector permit-invalid-05 (cose)<br>vector permit-invalid-06 (cose)<br>vector policy-invalid-03 (cose)<br>vector policy-invalid-04 (cose)<br>vector policy-invalid-05 (cose)<br>vector policy-invalid-06 (cose)<br>vector receipt-invalid-03 (cose)<br>vector receipt-invalid-04 (cose)<br>vector receipt-invalid-05 (cose)<br>vector receipt-invalid-06 (cose)<br>vector revocation-snapshot-invalid-03 (cose)<br>vector revocation-snapshot-invalid-04 (cose)<br>vector revocation-snapshot-invalid-05 (cose)<br>vector revocation-snapshot-invalid-06 (cose)<br>vector sampling-record-invalid-03 (cose)<br>vector sampling-record-invalid-04 (cose)<br>vector sampling-record-invalid-05 (cose)<br>vector sampling-record-invalid-06 (cose)<br>vector server-statement-invalid-03 (cose)<br>vector server-statement-invalid-04 (cose)<br>vector server-statement-invalid-05 (cose)<br>vector server-statement-invalid-06 (cose) |
| MIP-CONF-796 | covered | bundle as-of-missing<br>verifier: MIP-CONF-796 the 5.1 output fields, JCS form, verdict names and the exit code for the four conditions<br>cli: --bundle valid.v1 → exit 0, the output is verifier-output.v1.json |
| MIP-CONF-797 | covered | bundle policy-signed-by-issuer<br>vector policy-invalid-13 (cose) |
| MIP-CONF-798 | covered | bundle receipt-signature-invalid<br>bundle receipt-tagged-cose<br>vector activation-evidence-invalid-07 (cose)<br>vector activation-evidence-invalid-08 (cose)<br>vector activation-evidence-invalid-09 (cose)<br>vector activation-evidence-invalid-10 (cose)<br>vector anchor-invalid-05 (anchor)<br>vector canary-blocklist-invalid-07 (cose)<br>vector canary-blocklist-invalid-08 (cose)<br>vector canary-blocklist-invalid-09 (cose)<br>vector canary-blocklist-invalid-10 (cose)<br>vector countersignature-invalid-07 (cose)<br>vector countersignature-invalid-08 (cose)<br>vector countersignature-invalid-09 (cose)<br>vector countersignature-invalid-10 (cose)<br>vector failure-report-invalid-07 (cose)<br>vector failure-report-invalid-08 (cose)<br>vector failure-report-invalid-09 (cose)<br>vector failure-report-invalid-10 (cose)<br>vector key-change-invalid-07 (cose)<br>vector key-change-invalid-08 (cose)<br>vector key-change-invalid-09 (cose)<br>vector key-change-invalid-10 (cose)<br>vector key-register-invalid-07 (cose)<br>vector key-register-invalid-08 (cose)<br>vector key-register-invalid-09 (cose)<br>vector key-register-invalid-10 (cose)<br>vector key-status-snapshot-invalid-07 (cose)<br>vector key-status-snapshot-invalid-08 (cose)<br>vector key-status-snapshot-invalid-09 (cose)<br>vector key-status-snapshot-invalid-10 (cose)<br>vector mandate-history-invalid-07 (cose)<br>vector mandate-history-invalid-08 (cose)<br>vector mandate-history-invalid-09 (cose)<br>vector mandate-history-invalid-10 (cose)<br>vector mandate-invalid-07 (cose)<br>vector mandate-invalid-08 (cose)<br>vector mandate-invalid-09 (cose)<br>vector mandate-invalid-10 (cose)<br>vector owner-config-change-invalid-07 (cose)<br>vector owner-config-change-invalid-08 (cose)<br>vector owner-config-change-invalid-09 (cose)<br>vector owner-config-change-invalid-10 (cose)<br>vector owner-reattestation-invalid-07 (cose)<br>vector owner-reattestation-invalid-08 (cose)<br>vector owner-reattestation-invalid-09 (cose)<br>vector owner-reattestation-invalid-10 (cose)<br>vector permit-invalid-07 (cose)<br>vector permit-invalid-08 (cose)<br>vector permit-invalid-09 (cose)<br>vector permit-invalid-10 (cose)<br>vector policy-invalid-07 (cose)<br>vector policy-invalid-08 (cose)<br>vector policy-invalid-09 (cose)<br>vector policy-invalid-10 (cose)<br>vector receipt-invalid-07 (cose)<br>vector receipt-invalid-08 (cose)<br>vector receipt-invalid-09 (cose)<br>vector receipt-invalid-10 (cose)<br>vector revocation-snapshot-invalid-07 (cose)<br>vector revocation-snapshot-invalid-08 (cose)<br>vector revocation-snapshot-invalid-09 (cose)<br>vector revocation-snapshot-invalid-10 (cose)<br>vector sampling-record-invalid-07 (cose)<br>vector sampling-record-invalid-08 (cose)<br>vector sampling-record-invalid-09 (cose)<br>vector sampling-record-invalid-10 (cose)<br>vector server-statement-invalid-07 (cose)<br>vector server-statement-invalid-08 (cose)<br>vector server-statement-invalid-09 (cose)<br>vector server-statement-invalid-10 (cose) |
| MIP-CONF-808 | covered | bundle mandate-workloads-empty |
| MIP-CONF-809 | covered | bundle mandate-workloads-missing |
| MIP-CONF-827 | covered | bundle failure-report-present |
| MIP-CONF-828 | covered | bundle receipt-assurance-above-store |
| MIP-CONF-829 | covered | bundle mandate-signed-by-issuer-pinned-as-owner<br>bundle mandate-history-signed-by-issuer-pinned-as-owner |
