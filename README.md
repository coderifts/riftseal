# RiftSeal — MIP referencia-implementáció (P1)

A RiftSeal a hatásengedélyező referencia-implementációja: a verifierrel kezd (P1), és a MIP-et követi. A normatív
forrás a **MIP** (Minimális Integrációs Profil), jelenleg a **MIP 1.2ao**:
[`spec/mip/riftseal-mip-v1.2ao.md`](spec/mip/riftseal-mip-v1.2ao.md)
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

## What it does NOT prove

A verified receipt is evidence about one sealed effect, judged offline against the MIP. Its strength is capped by what was
measured, and every cap below is a normative rule, not a caveat added here. The `proves` value in the verifier output (section
5.1) is the receipt's claim after the ceiling has been applied; nothing in this list is ever raised by a receipt field.

- **No more than the row allows.** The `proves` ceiling comes from a fixed nine-row table (MIP-VER-16). An `observe` receipt
  proves at most `decision` (row 1). A request dispatched to a non-atomic target, or a successful atomic write without a signed
  statement from a trusted resource server, proves at most `request` (rows 3 and 7). A receipt whose own `proves` is above its row's ceiling is judged `MALFORMED` (MIP-OBJ-38),
  and so is one that claims a stronger `assurance_level` or `enforcement` than the registered store measured (MIP-OBJ-43).
- **No resource transition without a trusted server.** `proves: resource_transition` needs a signed statement from a resource
  server the owner's policy names as trusted (MIP-DEF-18) and a valid anchor (MIP-VER-16 row 6). The verifier checks that
  signature offline and fetches nothing. On a PostgreSQL target no such statement source exists today, so a DB write proves at
  most `request`, even over the pinned TLS connection (MIP-DB-12, MIP-DB-15).
- **No complete effect without every condition.** `proves: complete_effect` needs the resource-transition conditions plus an
  `atomic_on_write` target, modelled propagation, closed egress and an anchor, all at once (MIP-VER-17).
- **The outcome is the executor's observation.** `outcome` records what the executor observed (MIP-OBJ-39). It is not a
  provider's account of what happened.
- **No claim outside the closed list.** A receipt asserts assurance only through the eleven codes of the closed `claims` enum,
  each tied to a field or piece of evidence (MIP-OBJ-41). The enum has no code for the residual risks the MIP names, so no
  receipt can claim protection against them. For example:
  - a compromised or lying issuer (MIP-DIV-20, MIP-DIV-22);
  - compromise of the owner's root keys (MIP-DIV-21);
  - both NTS time sources lying in the same direction (MIP-DIV-13);
  - an executor that controls both its store and the send, backdating `attempted_at` (MIP-DIV-12);
  - the canary timing side channel (MIP-DIV-16);
  - a double effect on a provider that signs nothing, after a REJECTED binding's Permit has expired (MIP-DIV-18).
- **Deployment properties are asserted, not measured.** Five obligations sit outside the code and have no conformance test:
  - no personal data in the receipt core (MIP-SEAL-27);
  - personal-data detection for the harness log (MIP-PROTO-47);
  - no session-mode pooler in front of a DB target (MIP-DB-16);
  - the solo substitute key off the agent's machine (MIP-SOLO-2);
  - the approver app outside the agent's session (MIP-SOLO-11).

  A receipt does not show that a deployment kept them.
- **The `solo` descriptor is information, not a verdict.** In the solo profile the receipt may name the substitutes used. That
  field comes from the issuer's deployment configuration, and the verifier only checks its enum and passes it through
  (MIP-SOLO-8, MIP-VER-29).
