# RiftSeal — MIP referencia-implementáció (P1)

A RiftSeal a hatásengedélyező referencia-implementációja: a verifierrel kezd (P1), és a MIP-et követi. A normatív
forrás a **MIP** (Minimális Integrációs Profil), jelenleg a **MIP 1.2an**:
[`spec/mip/riftseal-mip-v1.2an.md`](spec/mip/riftseal-mip-v1.2an.md)
(sha256 `ee5574f96733b7fd7a529256f6ec8611aa3d62c984dfd2847e3384224bf48acc`). Ahol a kód és a MIP eltér, a MIP áll, és az
eltérés hiba. A MIP-fájlt a [`spec/mip/generator`](spec/mip/generator) állítja elő (a korábbi kiadások a `spec/mip/` alatt
maradnak); a terv a `spec/plan/`-ban van. A JS futásidejű függőség nélküli (Node 20-tól).

A P1 fázis a normatív bájtot és az offline referencia-verifiert adja: hálózati végpont, kibocsátó és adapter nincs benne.

## Mi van kész

- **Wire-réteg** (`src/`): determinisztikus CBOR (RFC 8949 §4.2.1), címkézetlen COSE_Sign1 Ed25519 / ESP256 aláírással
  (MIP-WIRE-15/16/17), RFC 9679 kid, a 2.2 domén-prefixes digestek, RFC 8785 JCS, DER-olvasó.
- **Fixture-generátor** (`src/fixtures/`): egyszer előállított tesztkulcsok (`conformance/keys/`, TEST ONLY),
  determinisztikus arany vektorok (`conformance/vectors/`), sémák a 2.1 táblából (`schemas/`), és **143 verifier-bundle**
  (`conformance/bundles/<név>/`, mindegyik kézzel rögzített elvárással).
- **JS verifier és CLI** (`src/verifier/`, `bin/riftseal-verify.js`): a MIP 5. szakasza és az 5.1 kimenet (JCS, exit
  kód 0/1/2/3), verdikt-tábla, mandátum-pin és -történet, approvals, proves-plafon, RFC 9942 és RFC 3161 horgony,
  RFC 6962 napló-konzisztencia.
- **Python verifier és CLI** (`python/`): ugyanaz a MIP-ből, függőség csak a `cryptography`.
- **VER-25 paritás**: a két verifier kimenete mind a 143 bundle-en bájtra azonos (`conformance/expected-outputs/`, a JS
  generálja; a Python paritás-teszt méri).
- **Lefedettség**: a 142 verifier-CONF tesztből 132 fedett ([`docs/reports/p1-3-coverage.md`](docs/reports/p1-3-coverage.md)).

## A két parancs

```
node bin/riftseal-verify.js --bundle conformance/bundles/valid.v1           # JS (Node 20+)
riftseal-verify --bundle conformance/bundles/valid.v1                       # Python (pip install -e python/)
```

Mindkettő az 5.1 JCS-kimenetét írja a szabványos kimenetre (vagy `--out` fájlba), és az 5.1 exit kódjával tér vissza:
0 VALID, 1 INVALID, 2 nem bírálható (MALFORMED, UNKNOWN_PROFILE_VERSION, használati hiba), 3 hiányzó `as_of`. A
kapcsolók listája: `--help`.

Tesztek: `npm ci && npm run lint && npm test` (Node 20 és 24), illetve `python -m pip install -e python/ pytest && python -m pytest python/tests` (Python 3.10+).
A fixture-ök újragenerálása: `npm run fixtures` (két futás bájt-azonos).

## Mit nem tartalmaz a P1

- **TSA-tanúsítványlánc**: az RFC 3161 tokent közvetlen kulcs-pin ellenőrzi; a lánc, az `id-kp-timeStamping`, az
  ESSCertIDv2 és a visszavonás elhalasztott (MIP-DEF-23).
- **Tár-oldali objektumok**: a TPM-fejlánc újraszámolása és a tulajdonosi `release_binding` nem a receipt-bundle része.
- **Telepítési ellenőrzés**: a tulajdonosi aláírókulcs telepítési helye nem aláírt objektum.
- **Kibocsátó és adapterek** (git, MCP/HTTP broker, adatbázis, interaktív): a P2 fázis.
