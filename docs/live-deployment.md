# Measured on a live deployment
Moved from README.md of 47dc614 unchanged; the README links here.

## Measured on a live deployment (2026-12-07)

One solo deployment of the GitHub path, provisioned again with new keys, the owner key on an external medium. The preflight's
twelve lines passed, re-run on 2026-12-11 against the running deployment
(`docs/reports/live-preflight-2026-12-11.txt`). The self-test passed with a real pull request and a published receipt (jti
`4d2d5fd992b8e44e520e5e0725420d68`). Its approver was the software authenticator, so the receipt's solo `substitutes` field says
`sampling`, not `second_hardware_key`. The Permit request time was not measured finely; a finer timing is the `permit.issued`
row of the 1.2au backlog. The fsync proxy was 43.13 ms (reprovision-1: `writeDurable` 200 times 4096 B, p50 43.13 ms, p90
44.19 ms), in line with the 42.8 ms median of audit-7 (the `npm test` paragraph in [project.md](project.md)). The TLS group was
X25519MLKEM768 on Node 24, inferred from four handshake probes between two Node peers (X25519MLKEM768 forced on
either side connects, X25519 against X25519MLKEM768 is refused), not read from a packet. The cloudflared tunnel ran as a daemon
with the `credentials-file` setting and the config path in its plist, which the installer writes since provision-fix-1.
