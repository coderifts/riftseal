# Külső interop-vektorok

| Fájl | Forrás | Commit | Licenc | SHA-256 |
|---|---|---|---|---|
| `emilia-timestamp-proof.v1.json` | emilia-protocol, `conformance/vectors/timestamp-proof.v1.json` | `00fa00a7b63416d6b8a0f79f95b3af6e1f6d7301` (2026-10-28) | Apache-2.0 | `b07944ca95931e20ff92f15a7830972a013812ea739cc29ff9b36adfd4ffa791` |
| `emilia-tool-call-binding.v1.json` | emilia-protocol, `conformance/vectors/tool-call-binding.v1.json` | `00fa00a7b63416d6b8a0f79f95b3af6e1f6d7301` (2026-10-28) | Apache-2.0 | `b9a8d70431a348e1a2e147719c48268430bfc8f083d8a11cc2f3a722bdef50ce` |

A fájlok változatlan másolatok (bájtazonosak a forrás-committal). A MIP 12.5 (MIP-CONF-308) „nem CAID” címkével használja: a
`{tool, args}` anyag `sha256(JCS(...))` digestje a hat bemenetre; a RiftSeal saját `action_digest`-je (MIP-WIRE-2:
`JCS({method, name, arguments})` a 2.2 `action-digest` prefixével) ettől független. Teszt: `test/broker-conf.test.js`.

A `emilia-timestamp-proof.v1.json` a MIP 12.2 MIP-CONF-299…307 átvett negatív esetei (név szerint, kód nélkül): a 13 vektort az
interop-profil (`src/anchor/interop-tsa.js`, RSA/SHA-256, SPKI-pin, issuerAndSerialNumber sid) méri; a MIP-út TSA-ellenőrzője
(`src/anchor-tsa.js`) változatlan. Teszt: `test/anchor.test.js`.
