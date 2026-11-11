# MIP-generátor

Ebből a könyvtárból áll elő a MIP belső fájlja (`spec/mip/riftseal-mip-v1.2ai.md`) és a bírálati másolata (`spec/mip/review/hatasengedelyezo-mip-v1.2ai-biralati.md`).

## Fájlok

- `gen.py`: a MIP-fájl generátora; a `rules.py`, a `tests.py` és az `annex12ah.py` alapján írja ki a teljes fájlt.
- `rules.py`: a szabályok területenként, és a DEF-tételek.
- `tests.py`: a conformance-tesztek. Az átvett EMILIA-eseteket az `imported.json`-ból olvassa.
- `annex12ah.py`: a szabálytáblák után beszúrt normatív táblák (2.1, 2.2, 4.1, 5.1). A `golden12ad.json`-t olvassa.
- `rulesio.py`: a `rules.py` determinisztikus be- és visszaírása (a módosító szkriptek használják).
- `copy.py`: a bírálati másolat a belső fájlból, a név-súroló cserékkel és a tiltott szavak mérésével.

## Futtatás

```
cd spec/mip/generator
python3 gen.py     # → out/riftseal-mip-v1.2ai.md és out/stats.json
python3 copy.py    # → out/hatasengedelyezo-mip-v1.2ai-biralati.md (stdout: cserék és tiltott-szó mérés)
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
  - `out/riftseal-mip-v1.2ai.md`: `934979e27b1782271c1cce01d0400a4c0006cdd69dcf251026c9045d66b47808`;
  - `out/hatasengedelyezo-mip-v1.2ai-biralati.md`: `27123a72c2b8621f9777e3d81d134d2bb0143ec39a63e12dd033c750012bbddf`.
- A közzétett fájlt nem a generátor írja felül. A kimenet az `out/`-ba megy, és a `spec/mip/` példánya csak az egyezés után cserélhető.
- A fagyasztás után minden változás build-javító kiadás (1. út): verziózott javítás, konzisztencia-menet, panel nélkül (terv, Fagyasztás).
