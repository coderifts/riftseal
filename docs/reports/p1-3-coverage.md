# P1-3 lefedettség: a 142 verifier-CONF azonosító

- összesen: 142
- fedett: 139 (ebből részleges: 10; ebből a P2a kibocsátói és tár-tesztjeivel: 4; ebből a P3 GitHub-tesztjeivel: 3)
- pending: 3 (egyéb: 2, telepítési: 1)

Forrás: `conformance/verifier-conf.v1.json` (a MIP 1.2an 12.9 „Komponens” oszlopából származtatva: a teszt komponense a rá hivatkozó szabályok többsége). Generálva: `node src/fixtures/coverage.js`; a `test/verifier.test.js` a fájlt a generátorhoz méri. A bundle-tesztek neve `bundle <név>` (`conformance/bundles/<név>/`), a vektoroké `vektor <eset> (<réteg>)`.

| Azonosító | Állapot | Tesztek / ok |
|---|---|---|
| MIP-CONF-100 | fedett | bundle valid.v1 |
| MIP-CONF-102 | fedett | bundle valid.v1 |
| MIP-CONF-114 | fedett | bundle valid.v1<br>bundle valid-request.v1<br>bundle outcome-approved-request<br>bundle outcome-uncertain<br>bundle valid-resource-transition.v1<br>bundle transition-untrusted-server<br>bundle observe-and-request-ceiling<br>verifier: a proves_ceiling zárt listája és sorrendje az 5.1 szerinti |
| MIP-CONF-115 | fedett | bundle valid.v1<br>bundle verifier-snapshot-newer-than-anchor |
| MIP-CONF-118 | fedett | bundle permit-alg-hmac<br>részleges: a HMAC-alapú alg (5) esete; „alg: none” COSE-azonosító nincs, a hiányzó alg a P1-2 vektorokban |
| MIP-CONF-119 | fedett | bundle permit-ttl-above-3600 |
| MIP-CONF-120 | fedett | bundle permit-not-before-in-future |
| MIP-CONF-121 | fedett | bundle permit-expired-at-consumption |
| MIP-CONF-124 | fedett | bundle permit-wrong-cnf |
| MIP-CONF-125 | fedett | bundle package-hash-submitted-as-permit |
| MIP-CONF-132 | fedett | bundle approval-without-uv<br>vektor permit-invalid-17 (verifier) |
| MIP-CONF-133 | fedett | bundle mandate-credential-key-class-invalid |
| MIP-CONF-134 | fedett | bundle countersign-other-receipt-digest<br>vektor countersignature-invalid-13 (verifier) |
| MIP-CONF-168 | fedett | bundle complete-effect-unanchored |
| MIP-CONF-199 | fedett | bundle unknown-key-status |
| MIP-CONF-200 | fedett | bundle revoked-executor-before-signing<br>bundle revoked-executor-after-signing |
| MIP-CONF-201 | fedett | bundle retired-executor-after-signing |
| MIP-CONF-202 | fedett | bundle retired-executor-anchored |
| MIP-CONF-203 | fedett | bundle retired-executor-unanchored |
| MIP-CONF-204 | fedett | bundle valid.v1 |
| MIP-CONF-205 | fedett | bundle countersign-missing-lapsed |
| MIP-CONF-206 | fedett | bundle issuer-key-revoked |
| MIP-CONF-207 | fedett | bundle observe-overclaim<br>bundle observe-with-invalid-issuer-signature |
| MIP-CONF-208 | fedett | bundle complete-effect-anchored |
| MIP-CONF-209 | fedett | bundle unknown-mip-version<br>bundle unknown-projection-version |
| MIP-CONF-210 | fedett | p3 test/github-hosted.test.js: MIP-CONF-210 (új projection_version a kibocsátó saját lekérésénél: E_PROJECTION_VERSION, MIP-VER-23)<br>részleges: a kibocsátó saját lekérésének oldalán; az issuer_verified jelölést egyetlen 2.1-objektum sem hordozza, ezért a verifier nem méri |
| MIP-CONF-211 | fedett | bundle anchor-invalid-inclusion-proof<br>bundle anchor-forged-log-signature<br>tsa: elutasítva: más imprint, más receipt, nem listázott TSA, rossz aláírás, a napló kulcsa TSA-ként, szemét<br>részleges: a horgony elutasítva, a receipt horgonyozatlanként bírálva (a proves legfeljebb decision); RFC 9942 és RFC 3161 horgonyra is |
| MIP-CONF-212 | pending (egyéb) | a quote profil-hashe és a bináris-regiszter (MIP-VER-24) objektuma nincs a 2.1-ben, ezért a bundle nem hordozhatja |
| MIP-CONF-213 | fedett | bundle nts-snapshot-older-than-ttl |
| MIP-CONF-249 | fedett | bundle complete-effect-anchored |
| MIP-CONF-250 | fedett | p3 test/github-hosted.test.js: MIP-CONF-250 (vetületen kívüli mező issuer_verified-jelölése: E_NOT_PROJECTION)<br>részleges: ugyanaz, mint a CONF-210: a jelölés a kibocsátó ellenjegyzési lépésében mérve, a verifier bemenetében nem mező |
| MIP-CONF-309 | fedett | bundle outcome-outside-enum<br>részleges: az enumon kívüli outcome; a „nem a megfigyelt érték” nem verifier-bemenet |
| MIP-CONF-310 | fedett | bundle issuer-key-revoked<br>bundle countersign-missing-lapsed |
| MIP-CONF-312 | fedett | bundle issuer-key-retired-after-signing |
| MIP-CONF-313 | fedett | bundle countersign-key-retired-unanchored |
| MIP-CONF-326 | fedett | bundle mandate-digest-sha3-256 |
| MIP-CONF-327 | fedett | bundle mandate-digest-no-prefix |
| MIP-CONF-328 | fedett | vektor countersignature-invalid-01 (cose)<br>vektor countersignature-invalid-02 (cose)<br>vektor key-register-invalid-01 (cose)<br>vektor key-register-invalid-02 (cose)<br>vektor key-status-snapshot-invalid-01 (cose)<br>vektor key-status-snapshot-invalid-02 (cose)<br>vektor mandate-invalid-01 (cose)<br>vektor mandate-invalid-02 (cose)<br>vektor permit-invalid-01 (cose)<br>vektor permit-invalid-02 (cose)<br>vektor policy-invalid-01 (cose)<br>vektor policy-invalid-02 (cose)<br>vektor receipt-invalid-01 (cose)<br>vektor receipt-invalid-02 (cose)<br>vektor revocation-snapshot-invalid-01 (cose)<br>vektor revocation-snapshot-invalid-02 (cose) |
| MIP-CONF-330 | fedett | verifier: MIP-CONF-330 receipt-mag mezőnként (37 mező) egy elrontott példány → MALFORMED |
| MIP-CONF-331 | fedett | bundle composite-revoked-and-retired<br>bundle composite-unknown-and-retired<br>bundle composite-active-and-retired |
| MIP-CONF-332 | fedett | bundle issuer-key-revoked |
| MIP-CONF-333 | fedett | bundle valid.v1<br>bundle valid-log-consistent.v1 |
| MIP-CONF-334 | fedett | verifier: MIP-CONF-334 regisztrált régi MIP-verziójú receipt verziózott ellenőrzése (nem UNKNOWN_PROFILE_VERSION) |
| MIP-CONF-379 | fedett | bundle claim-forbidden-379<br>verifier: a claims-enum pontosan a MIP-OBJ-41 tizenegy kódja (az enum tiltott kódot nem tartalmaz) |
| MIP-CONF-398 | fedett | bundle outcome-empty<br>részleges: az üres outcome; a „küldés történt” megfigyelés nem verifier-bemenet |
| MIP-CONF-401 | fedett | bundle countersign-checked-after-deadline |
| MIP-CONF-407 | pending (egyéb) | a „jóváhagyott, de ki nem küldött” a végrehajtó megfigyelése (MIP-OBJ-39); a receipt REQUEST_DISPATCHED outcome-ja mellett semmilyen bundle-mező nem mutatja, hogy a küldés elmaradt |
| MIP-CONF-408 | fedett | bundle read-only-race-overclaim |
| MIP-CONF-409 | fedett | bundle untrusted-server-overclaim |
| MIP-CONF-415 | fedett | bundle mandate-digest-policy-prefix |
| MIP-CONF-433 | fedett | p2a test/issuer-p1-pending.test.js: attesztáció nélküli (self / none) regisztráció elutasítva (MIP-SOLO-1) |
| MIP-CONF-434 | fedett | p2a test/issuer-p1-pending.test.js: szóló profilban a BE = 1 credential tulajdonosi assertionje elutasítva |
| MIP-CONF-441 | fedett | bundle permit-cnf-as-identifier<br>vektor permit-invalid-19 (verifier) |
| MIP-CONF-459 | fedett | bundle anchor-after-batch-window |
| MIP-CONF-463 | fedett | bundle countersign-missing-pending |
| MIP-CONF-464 | fedett | bundle countersign-issuer-time-late |
| MIP-CONF-465 | fedett | bundle countersign-unsigned-envelope-claim<br>részleges: a bundle aláíratlan jelzése; a COSE unprotected fejlécben álló változat a MIP-WIRE-16 szerint séma-hiba (MALFORMED) |
| MIP-CONF-466 | fedett | bundle countersign-anchored-without-anchor-header |
| MIP-CONF-467 | fedett | bundle unanchored-self-asserted-countersign |
| MIP-CONF-472 | fedett | bundle revoked-executor-claims-transition |
| MIP-CONF-473 | fedett | bundle observe-and-request-ceiling |
| MIP-CONF-480 | fedett | bundle outcome-approved-request |
| MIP-CONF-481 | fedett | bundle valid-request.v1 |
| MIP-CONF-482 | fedett | bundle outcome-uncertain |
| MIP-CONF-483 | fedett | bundle valid-resource-transition.v1 |
| MIP-CONF-484 | fedett | bundle permit-esp256 |
| MIP-CONF-489 | fedett | bundle transition-untrusted-server |
| MIP-CONF-504 | fedett | bundle time-error-bound-above-policy |
| MIP-CONF-505 | fedett | bundle anchor-within-batch-window |
| MIP-CONF-506 | fedett | bundle unanchored-after-grace |
| MIP-CONF-507 | fedett | bundle countersign-anchor-after-deadline<br>bundle anchor-from-unlisted-source |
| MIP-CONF-508 | fedett | bundle claim-forbidden-508 |
| MIP-CONF-522 | fedett | bundle claim-forbidden-522 |
| MIP-CONF-532 | fedett | bundle policy-anchor-grace-above-ttl<br>vektor policy-invalid-14 (verifier) |
| MIP-CONF-533 | fedett | bundle policy-batch-max-above-ttl |
| MIP-CONF-534 | fedett | bundle unanchored-self-asserted-as-of |
| MIP-CONF-539 | fedett | p3 test/github-hosted.test.js: MIP-CONF-539 (a receipt-író séma-hibája több PR-es group required_check_post-jára; a check a PR-számot a merge group first-parent láncából méri)<br>részleges: a hosztolt check és a receipt-író oldalán; a merge group PR-száma nem 2.1-mező, ezért a verifier a bundle-ből nem méri |
| MIP-CONF-548 | fedett | bundle claim-forbidden-548 |
| MIP-CONF-554 | fedett | bundle claim-forbidden-554 |
| MIP-CONF-555 | fedett | bundle claims-neither-enforce-nor-observe<br>bundle claims-both-enforce-and-observe |
| MIP-CONF-556 | fedett | bundle claim-anchored-without-anchor<br>bundle claim-enforce-active-under-observe |
| MIP-CONF-575 | fedett | bundle claim-effect-permitted-on-deny |
| MIP-CONF-576 | fedett | bundle claim-transition-without-outcome |
| MIP-CONF-577 | fedett | bundle claim-dispatched-without-outcome |
| MIP-CONF-578 | fedett | bundle claim-no-dispatch-proven |
| MIP-CONF-579 | fedett | bundle claim-anchored-without-anchor |
| MIP-CONF-580 | fedett | bundle claim-countersigned-without-object |
| MIP-CONF-581 | fedett | bundle claim-store-root-anchored |
| MIP-CONF-582 | fedett | bundle claim-delay-bounded-above-policy |
| MIP-CONF-583 | fedett | bundle claim-inventory-clean-on-unknown |
| MIP-CONF-584 | fedett | bundle claim-enforce-active-under-observe<br>bundle claim-enforce-active-without-attestation |
| MIP-CONF-585 | fedett | bundle claim-observe-only-without-observe |
| MIP-CONF-586 | fedett | bundle git-receipt-without-new-tip-oid |
| MIP-CONF-588 | fedett | bundle valid-tsa.v1 |
| MIP-CONF-594 | fedett | bundle claim-forbidden-594 |
| MIP-CONF-605 | fedett | bundle claim-forbidden-605 |
| MIP-CONF-606 | fedett | bundle inventory-clean-over-tainted-permit |
| MIP-CONF-614 | fedett | bundle claim-forbidden-614 |
| MIP-CONF-616 | fedett | bundle anchored-own-snapshot-behind-named |
| MIP-CONF-617 | fedett | bundle nts-snapshot-older-than-ttl |
| MIP-CONF-621 | fedett | bundle claim-forbidden-621 |
| MIP-CONF-624 | fedett | bundle inventory-tainted-at-consumption |
| MIP-CONF-625 | fedett | bundle inventory-improved-at-consumption |
| MIP-CONF-626 | fedett | bundle verifier-snapshot-newer-than-anchor |
| MIP-CONF-638 | fedett | bundle anchored-presented-snapshot-behind-named |
| MIP-CONF-639 | fedett | bundle inventory-unknown-with-enforce-active |
| MIP-CONF-640 | fedett | bundle inventory-unknown-without-observe |
| MIP-CONF-643 | fedett | bundle verifier-newer-snapshot-revokes |
| MIP-CONF-644 | fedett | bundle claim-forbidden-644 |
| MIP-CONF-646 | fedett | bundle claim-forbidden-646 |
| MIP-CONF-648 | fedett | p2a test/issuer-p1-pending.test.js: a horgonyzáskori fejlánc-újraszámolás pozitív esete (szoftveres tár, MIP-PROTO-44) |
| MIP-CONF-700 | fedett | bundle claim-forbidden-700 |
| MIP-CONF-726 | fedett | bundle claim-forbidden-726 |
| MIP-CONF-743 | fedett | bundle approval-short-nonce<br>bundle approval-without-nonce<br>részleges: a hiányzó és a rövid nonce; az elhasznált nonce a kibocsátó állapota |
| MIP-CONF-744 | fedett | bundle approval-veto-swapped-to-approve |
| MIP-CONF-745 | fedett | bundle approval-other-package<br>vektor permit-invalid-16 (verifier) |
| MIP-CONF-746 | fedett | bundle approval-short-nonce<br>bundle approval-without-nonce<br>vektor permit-invalid-15 (verifier) |
| MIP-CONF-749 | fedett | bundle claim-forbidden-749 |
| MIP-CONF-753 | fedett | bundle approval-credential-not-in-mandate |
| MIP-CONF-754 | fedett | bundle approval-display-digest-mismatch |
| MIP-CONF-757 | fedett | bundle approval-credential-only-in-register |
| MIP-CONF-758 | fedett | p2a test/issuer-p1-pending.test.js: a kibocsátói regiszterben álló, de a mandátumon kívüli vagy nem owner credential release_binding-je nem hat |
| MIP-CONF-761 | fedett | bundle transition-untrusted-server |
| MIP-CONF-762 | fedett | bundle valid-request.v1 |
| MIP-CONF-764 | fedett | bundle mandate-signed-by-issuer<br>vektor mandate-invalid-14 (cose) |
| MIP-CONF-765 | fedett | bundle mandate-digest-mismatch<br>vektor permit-invalid-13 (verifier) |
| MIP-CONF-767 | fedett | bundle claim-forbidden-767 |
| MIP-CONF-768 | pending (telepítési) | a tulajdonosi aláírókulcs telepítési helye (ügynök vagy végrehajtó gépe, HSM, OS-kulcstár) nem aláírt objektum, ezért bundle-ből nem mérhető |
| MIP-CONF-769 | fedett | bundle valid.v1 |
| MIP-CONF-770 | fedett | bundle mandate-signed-by-rogue-owner<br>részleges: a policy tulajdonosi kulcsot nem nevez (2.1); a hamis kulcs a kibocsátói regiszterben áll |
| MIP-CONF-776 | fedett | bundle claim-forbidden-776 |
| MIP-CONF-778 | fedett | bundle mandate-not-current-at-as-of |
| MIP-CONF-784 | fedett | bundle mandate-current-at-anchor-newer-since |
| MIP-CONF-785 | fedett | bundle mandate-older-history-presented |
| MIP-CONF-786 | fedett | bundle mandate-self-asserted-as-of |
| MIP-CONF-788 | fedett | bundle approval-credential-not-in-mandate |
| MIP-CONF-789 | fedett | bundle claim-forbidden-789 |
| MIP-CONF-793 | fedett | vektor countersignature-invalid-12 (verifier)<br>vektor key-register-invalid-12 (verifier)<br>vektor key-status-snapshot-invalid-12 (verifier)<br>vektor mandate-invalid-12 (verifier)<br>vektor permit-invalid-12 (verifier)<br>vektor policy-invalid-12 (verifier)<br>vektor receipt-invalid-12 (verifier)<br>vektor revocation-snapshot-invalid-12 (verifier) |
| MIP-CONF-794 | fedett | vektor countersignature-invalid-03 (cose)<br>vektor countersignature-invalid-04 (cose)<br>vektor countersignature-invalid-05 (cose)<br>vektor countersignature-invalid-06 (cose)<br>vektor key-register-invalid-03 (cose)<br>vektor key-register-invalid-04 (cose)<br>vektor key-register-invalid-05 (cose)<br>vektor key-register-invalid-06 (cose)<br>vektor key-status-snapshot-invalid-03 (cose)<br>vektor key-status-snapshot-invalid-04 (cose)<br>vektor key-status-snapshot-invalid-05 (cose)<br>vektor key-status-snapshot-invalid-06 (cose)<br>vektor mandate-invalid-03 (cose)<br>vektor mandate-invalid-04 (cose)<br>vektor mandate-invalid-05 (cose)<br>vektor mandate-invalid-06 (cose)<br>vektor permit-invalid-03 (cose)<br>vektor permit-invalid-04 (cose)<br>vektor permit-invalid-05 (cose)<br>vektor permit-invalid-06 (cose)<br>vektor policy-invalid-03 (cose)<br>vektor policy-invalid-04 (cose)<br>vektor policy-invalid-05 (cose)<br>vektor policy-invalid-06 (cose)<br>vektor receipt-invalid-03 (cose)<br>vektor receipt-invalid-04 (cose)<br>vektor receipt-invalid-05 (cose)<br>vektor receipt-invalid-06 (cose)<br>vektor revocation-snapshot-invalid-03 (cose)<br>vektor revocation-snapshot-invalid-04 (cose)<br>vektor revocation-snapshot-invalid-05 (cose)<br>vektor revocation-snapshot-invalid-06 (cose) |
| MIP-CONF-796 | fedett | bundle as-of-missing<br>verifier: MIP-CONF-796 az 5.1 kimenet mezői, JCS-alak, verdikt-nevek és az exit kód a négy feltételre<br>cli: --bundle valid.v1 → exit 0, a kimenet a verifier-output.v1.json |
| MIP-CONF-797 | fedett | bundle policy-signed-by-issuer<br>vektor policy-invalid-13 (cose) |
| MIP-CONF-798 | fedett | bundle receipt-signature-invalid<br>bundle receipt-tagged-cose<br>vektor countersignature-invalid-07 (cose)<br>vektor countersignature-invalid-08 (cose)<br>vektor countersignature-invalid-09 (cose)<br>vektor countersignature-invalid-10 (cose)<br>vektor key-register-invalid-07 (cose)<br>vektor key-register-invalid-08 (cose)<br>vektor key-register-invalid-09 (cose)<br>vektor key-register-invalid-10 (cose)<br>vektor key-status-snapshot-invalid-07 (cose)<br>vektor key-status-snapshot-invalid-08 (cose)<br>vektor key-status-snapshot-invalid-09 (cose)<br>vektor key-status-snapshot-invalid-10 (cose)<br>vektor mandate-invalid-07 (cose)<br>vektor mandate-invalid-08 (cose)<br>vektor mandate-invalid-09 (cose)<br>vektor mandate-invalid-10 (cose)<br>vektor permit-invalid-07 (cose)<br>vektor permit-invalid-08 (cose)<br>vektor permit-invalid-09 (cose)<br>vektor permit-invalid-10 (cose)<br>vektor policy-invalid-07 (cose)<br>vektor policy-invalid-08 (cose)<br>vektor policy-invalid-09 (cose)<br>vektor policy-invalid-10 (cose)<br>vektor receipt-invalid-07 (cose)<br>vektor receipt-invalid-08 (cose)<br>vektor receipt-invalid-09 (cose)<br>vektor receipt-invalid-10 (cose)<br>vektor revocation-snapshot-invalid-07 (cose)<br>vektor revocation-snapshot-invalid-08 (cose)<br>vektor revocation-snapshot-invalid-09 (cose)<br>vektor revocation-snapshot-invalid-10 (cose) |
