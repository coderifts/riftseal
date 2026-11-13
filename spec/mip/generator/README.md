# MIP-generátor

Ebből a könyvtárból áll elő a MIP belső fájlja (`spec/mip/riftseal-mip-v1.2ao.md`) és a bírálati másolata (`spec/mip/review/hatasengedelyezo-mip-v1.2ao-biralati.md`). Az előző kiadások (1.2ai, 1.2aj, 1.2ak, 1.2al, 1.2am, 1.2an) fájljai a `spec/mip/` alatt maradnak; a generátor korábbi állapota a git-történetben él (1.2ai: `a085d1e`, 1.2aj: `7f7a8d8`, 1.2ak: `5f45065`, 1.2al: `2e1d5d4`, 1.2am: `1d0002d`, 1.2an: `8bc8813`).

## Fájlok

- `gen.py`: a MIP-fájl generátora; a `rules.py`, a `tests.py` és az `annex12ah.py` alapján írja ki a teljes fájlt.
- `rules.py`: a szabályok területenként, és a DEF-tételek.
- `tests.py`: a conformance-tesztek. Az átvett EMILIA-eseteket az `imported.json`-ból olvassa.
- `annex12ah.py`: a szabálytáblák után beszúrt normatív táblák (2.1, 2.2, 2.3, 4.1, 5.1). A `golden12ad.json`-t olvassa.
- `rulesio.py`: a `rules.py` determinisztikus be- és visszaírása (a módosító szkriptek használják).
- `copy.py`: a bírálati másolat a belső fájlból, a név-súroló cserékkel és a tiltott szavak mérésével.
- `components.json`: a 12.9 „Komponens” oszlopa, MUST és MUST NOT szabályonként (a P1-leltár szabály→komponens besorolása, 1.2aj óta). A `gen.py` ellenőrzi, hogy minden MUST/MUST NOT szabálynak pontosan egy bejegyzése van.

## Futtatás

```
cd spec/mip/generator
python3 gen.py     # → out/riftseal-mip-v1.2ao.md és out/stats.json
python3 copy.py    # → out/hatasengedelyezo-mip-v1.2ao-biralati.md (stdout: cserék és tiltott-szó mérés)
```

A kimeneti könyvtár alapból `out/` (gitignore-olt). A környezeti változók felülírják:

| változó | jelentés |
| --- | --- |
| `MIP_OUTDIR` | a kimeneti könyvtár |
| `MIP_OUT` | a belső fájl útja (a `copy.py` is ezt olvassa) |
| `MIP_STATS` | a `stats.json` útja |
| `MIP_REVIEW_OUT` | a bírálati másolat útja |

Külső függőség nincs: Python 3 és a standard könyvtár.

## A reprodukálás szabálya

- Minden MIP-kiadás előtt a generátor a változatlan adatból bájtra reprodukálja az előző kiadást. A kimenet sha256-ja egyezzen a közzétett fájléval, a `cmp` is egyezzen. Csak ezután módosítható az adat. (Terv, 13.4 (14).)
- A jelenlegi elvárt értékek:
  - `out/riftseal-mip-v1.2ao.md`: `0454f512cb89de9fdd7f2a7717ce9480d8e31019b082639ffaabae5743301dd5`;
  - `out/hatasengedelyezo-mip-v1.2ao-biralati.md`: `98c3dc8f6e8ab16913653b0e124066fa9ca0d013d42ae9d28d6d6b2fe0d9453a`.
- A közzétett fájlt nem a generátor írja felül. A kimenet az `out/`-ba megy, és a `spec/mip/` példánya csak az egyezés után cserélhető.
- A fagyasztás után minden változás build-javító kiadás (1. út): verziózott javítás, konzisztencia-menet, panel nélkül (terv, Fagyasztás).
