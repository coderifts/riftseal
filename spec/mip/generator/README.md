# MIP generator

This directory produces the MIP file (`spec/mip/riftseal-mip-v1.2aq.md`) and its review copy
(`spec/mip/review/hatasengedelyezo-mip-v1.2aq-biralati.md`). The rule, test and table text it holds is Hungarian; the English
edition (1.2ar) is in progress. Earlier releases (1.2ai to 1.2ap) stay under `spec/mip/`. The 1.2ap layer is kept, so the
generator still reproduces 1.2ap byte for byte.

## Files

- `gen.py`: the MIP file generator; writes the whole file from `rules.py`, `tests.py` and `annex12ah.py`, plus the change
  layers.
- `rules.py`: the rules by area, and the DEF items.
- `tests.py`: the conformance tests. The adopted EMILIA cases are read from `imported.json`.
- `annex12ah.py`: the normative tables inserted after the rule tables (2.1, 2.2, 2.3, 4.1, 5.1). Reads `golden12ad.json`.
- `rulesio.py`: deterministic read and write-back of `rules.py` (used by the editing scripts).
- `statetable.py`: the MIP-OBJ-45 transition table, generated from `TRANSITIONS` in `src/issuer/state-table.js`.
- `changes12ap.py`: the 1.2ao → 1.2ap layer (change log, section-end notes, test-component exceptions, `pending` tests).
- `changes12aq.py`: the 1.2ap → 1.2aq layer (rule and test changes, the 2.1 additions, and the generated annex 18, error codes
  by area, read from `src/`).
- `copy.py`: the review copy from the internal file, with the name-scrubbing replacements and the forbidden-word count.
- `components.json`: the 12.9 component column, per MUST and MUST NOT rule. `gen.py` checks that every MUST / MUST NOT rule
  has exactly one entry.

## Running

```
cd spec/mip/generator
python3 gen.py     # → out/riftseal-mip-v1.2aq.md and out/stats.json
python3 copy.py    # → out/hatasengedelyezo-mip-v1.2aq-biralati.md (stdout: replacements and forbidden-word count)
```

The output directory defaults to `out/` (git-ignored). Environment variables override it:

| variable | meaning |
| --- | --- |
| `MIP_LAYER` | `12aq` (default) or `12ap` (reproduces 1.2ap) |
| `MIP_OUTDIR` | the output directory |
| `MIP_OUT` | the path of the internal file (`copy.py` reads it too) |
| `MIP_STATS` | the path of `stats.json` |
| `MIP_REVIEW_OUT` | the path of the review copy |

No external dependency: Python 3 and its standard library.

## The reproduction rule

- Before every MIP release the generator reproduces the previous release byte for byte from unchanged data: the sha256 of
  the output equals that of the published file, and `cmp` agrees. Only then may the data change.
- The current expected values:
  - `MIP_LAYER=12aq`: `riftseal-mip-v1.2aq.md` `aba06e45bcece805383ee3f7f40240d3f02dd7ea34cc5e32a4ff5beddc4371ae`,
    `hatasengedelyezo-mip-v1.2aq-biralati.md` `d43e5d6e2f99a71eb5259af22b926ce2b798ae4e67462ec30db1df166fba9727`
    (pinned as `MIP_AQ_SHA256` and `MIP_AQ_REVIEW_SHA256` in `src/fixtures/mip-pin.js`);
  - `MIP_LAYER=12ap`: `riftseal-mip-v1.2ap.md` `3b8e8c2a8da8b75e736ff9d364802c7db746822141f88ce72f032e19e4ec2bfc`,
    `hatasengedelyezo-mip-v1.2ap-biralati.md` `0f9135518a719d054432420ece9511e0369c69a565eb5530a9b78911d16935e6`.
- The generator never overwrites a published file: the output goes to `out/`, and the copy under `spec/mip/` is replaced only
  after the match.
- `test/p11-mip-meta.test.js` runs the generator twice and checks determinism, the published 1.2aq bytes, and the annex 18
  against the current `src/`.
