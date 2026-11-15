# External interop vectors

| File | Source | Commit | License | SHA-256 |
|---|---|---|---|---|
| `emilia-timestamp-proof.v1.json` | emilia-protocol, `conformance/vectors/timestamp-proof.v1.json` | `00fa00a7b63416d6b8a0f79f95b3af6e1f6d7301` (2026-10-28) | Apache-2.0 | `b07944ca95931e20ff92f15a7830972a013812ea739cc29ff9b36adfd4ffa791` |
| `emilia-tool-call-binding.v1.json` | emilia-protocol, `conformance/vectors/tool-call-binding.v1.json` | `00fa00a7b63416d6b8a0f79f95b3af6e1f6d7301` (2026-10-28) | Apache-2.0 | `b9a8d70431a348e1a2e147719c48268430bfc8f083d8a11cc2f3a722bdef50ce` |
| `emilia-canonicalization.v1.json` | emilia-protocol, `conformance/vectors/canonicalization.v1.json` | `00fa00a7b63416d6b8a0f79f95b3af6e1f6d7301` (2026-10-28) | Apache-2.0 | `d72a1de506def5b5dcc20f60301987654ef5b5bb6ea476af926054f300c2eee2` |
| `emilia-wysiwys-hostile-text.v1.json` | emilia-protocol, `conformance/vectors/wysiwys-hostile-text.v1.json` | `00fa00a7b63416d6b8a0f79f95b3af6e1f6d7301` (2026-10-28) | Apache-2.0 | `b72af9f619473fbe6c36459c5cf12417f5c8db6a4a42593d51e9b8338064a957` |

The files are unmodified copies (byte-identical to the source commit). MIP 12.5 (MIP-CONF-308) uses them with a "not CAID"
label: the `sha256(JCS(...))` digest of the `{tool, args}` material for the six inputs; RiftSeal's own `action_digest`
(MIP-WIRE-2: `JCS({method, name, arguments})` with the 2.2 `action-digest` prefix) is independent of it. Test:
`test/broker-conf.test.js`.

`emilia-timestamp-proof.v1.json` holds the negative cases MIP 12.2 MIP-CONF-299…307 adopts (by name, without codes): the
interop profile (`src/anchor/interop-tsa.js`, RSA/SHA-256, SPKI pin, issuerAndSerialNumber sid) measures the 13 vectors; the
TSA checker on the MIP path (`src/anchor-tsa.js`) is unchanged. Test: `test/anchor.test.js`.

`emilia-canonicalization.v1.json` holds the negative cases MIP 12.2 MIP-CONF-283…295 adopts (by name, without codes): the
sealer's strict JSON parser (`src/sealer/strict-json.js`, MIP-SEAL-1…9) rejects the 13 negative vectors under the MIP rule,
accepts the 22 positive ones, and the JCS digest is the recorded `expected_digest`. Test: `test/sealer-json.test.js`.

`emilia-wysiwys-hostile-text.v1.json` holds the negative cases MIP-CONF-296…298 adopts: the vector is descriptive (no
inputs); the test builds the three negative and the first two positive cases from the description (MIP-SEAL-12,
`src/sealer/text.js`); case z3 (an unrendered field not preserved) differs from MIP-SEAL-12, because the sealer preserves every
structured field. Test: `test/sealer-preseal.test.js`.
