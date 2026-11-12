# MIP-generátor

Ebből a könyvtárból áll elő a MIP belső fájlja (`spec/mip/riftseal-mip-v1.2al.md`) és a bírálati másolata (`spec/mip/review/hatasengedelyezo-mip-v1.2al-biralati.md`). Az előző kiadások (1.2ai, 1.2aj, 1.2ak) fájljai a `spec/mip/` alatt maradnak; a generátor korábbi állapota a git-történetben él (1.2ai: `a085d1e`, 1.2aj: `7f7a8d8`, 1.2ak: `5f45065`).

## Fájlok

- `gen.py`: a MIP-fájl generátora; a `rules.py`, a `tests.py` és az `annex12ah.py` alapján írja ki a teljes fájlt.
- `rules.py`: a szabályok területenként, és a DEF-tételek.
- `tests.py`: a conformance-tesztek. Az átvett EMILIA-eseteket az `imported.json`-ból olvassa.
- `annex12ah.py`: a szabálytáblák után beszúrt normatív táblák (2.1, 2.2, 4.1, 5.1). A `golden12ad.json`-t olvassa.
- `rulesio.py`: a `rules.py` determinisztikus be- és visszaírása (a módosító szkriptek használják).
- `copy.py`: a bírálati másolat a belső fájlból, a név-súroló cserékkel és a tiltott szavak mérésével.
- `components.json`: a 12.9 „Komponens” oszlopa, MUST és MUST NOT szabályonként (a P1-leltár szabály→komponens besorolása, 1.2aj óta). A `gen.py` ellenőrzi, hogy minden MUST/MUST NOT szabálynak pontosan egy bejegyzése van.

## Futtatás

```
cd spec/mip/generator
python3 gen.py     # → out/riftseal-mip-v1.2al.md és out/stats.json
python3 copy.py    # → out/hatasengedelyezo-mip-v1.2al-biralati.md (stdout: cserék és tiltott-szó mérés)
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
  - `out/riftseal-mip-v1.2al.md`: `bc315bda72bfc6b67e14d35be118ae7ef52a71fdcd2b43c20528a1c986ccd5aa`;
  - `out/hatasengedelyezo-mip-v1.2al-biralati.md`: `b377e71f22cf02ba613c93939a0ecad4b99ff67d8d6f1c649ad6773433a1f306`.
- A közzétett fájlt nem a generátor írja felül. A kimenet az `out/`-ba megy, és a `spec/mip/` példánya csak az egyezés után cserélhető.
- A fagyasztás után minden változás build-javító kiadás (1. út): verziózott javítás, konzisztencia-menet, panel nélkül (terv, Fagyasztás).
