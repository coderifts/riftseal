# MIP generator

This directory produces the MIP file (`spec/mip/riftseal-mip-v1.2az.md`, the default layer). The rule, test and table data in
`rules.py`, `tests.py` and the 1.2ap / 1.2aq layers is Hungarian; the English edition 1.2ar is composed onto it from
`base12ar.md`, 1.2as, the first release on the English base, applies its items onto the 1.2ar text, and 1.2at (schema-4, the owner
key rotation) applies its item onto the 1.2as text. Earlier releases (1.2ai to 1.2as) stay under `spec/mip/`. Every layer is kept,
so the generator still reproduces 1.2ap, 1.2aq (with its review copy, `spec/mip/review/hatasengedelyezo-mip-v1.2aq-biralati.md`),
1.2ar and 1.2as byte for byte.

## Files

- `gen.py`: the MIP file generator; writes the whole file from `rules.py`, `tests.py` and `annex12ah.py`, plus the change
  layers.
- `rules.py`: the rules by area, and the DEF items.
- `tests.py`: the conformance tests. The adopted EMILIA cases are read from `imported.json`.
- `annex12ah.py`: the normative tables inserted after the rule tables (2.1, 2.2, 2.3, 4.1, 5.1). Reads `golden12ad.json`.
- `rulesio.py`: deterministic read and write-back of `rules.py` (used by the editing scripts).
- `statetable.py`: the Hungarian MIP-OBJ-45 transition table of 1.2ap and 1.2aq, generated from the frozen copy
  `frozen/state-table-1.2aq.js` (`src/issuer/state-table.js` as of commit 998c003; since 1.2as the code carries the English
  condition texts, and `changes12as.py` generates the English table from `src/`).
- `changes12ap.py`: the 1.2ao → 1.2ap layer (change log, section-end notes, test-component exceptions, `pending` tests).
- `changes12aq.py`: the 1.2ap → 1.2aq layer (rule and test changes, the 2.1 additions, and the generated annex 18, error codes
  by area, read from `src/`).
- `changes12ar.py`, `base12ar.md`: the English edition 1.2ar (the base sections replace the 1.2aq ones; annex 18 generated in
  English from `src/`).
- `changes12as.py`: the 1.2ar → 1.2as layer (exact single-occurrence edits, the English MIP-OBJ-45 table from `src/`, section 17
  with one change-log table per release); its annex 18 comes from the frozen snapshot `frozen/error-codes-1.2as.json` (the `src/`
  error codes as of commit b784c6d), so that a new code in `src/` changes only the 1.2at annex.
- `changes12at.py`: the 1.2as → 1.2at layer (exact single-occurrence edits: the key change row of MIP-DEF-22, MIP-OBJ-46, the
  tests MIP-CONF-871…881, section 17.4; annex 18 from the live grep of `src/`).
- `changes12av.py`: the 1.2au → 1.2av layer (the sémakör A series, section 17.6); its annex 18 comes from the frozen snapshot
  `frozen/error-codes-1.2av.json` (the `src/` error codes as of commit 4b065de, release 0.2.1), so that a new code in `src/` changes
  only the 1.2aw annex.
- `changes12aw.py`: the 1.2av → 1.2aw layer (the sémakör B series, section 17.7); its annex 18 comes from the frozen snapshot
  `frozen/error-codes-1.2aw.json` (the `src/` error codes of the v0.3.1 tag, 487 codes), so that a new code in `src/` changes only
  the 1.2ax annex.
- `changes12ax.py`: the 1.2aw → 1.2ax layer (the evidence sidecar, section 17.8); its annex 18 comes from the frozen snapshot
  `frozen/error-codes-1.2ax.json` (the `src/` error codes of the v0.4.0 tag, 488 codes), so that a new code in `src/` changes only
  the 1.2ay annex.
- `changes12ay.py`: the 1.2ax → 1.2ay layer (the fixes of fix-041, section 17.9); its annex 18 comes from the frozen snapshot
  `frozen/error-codes-1.2ay.json` (the `src/` error codes of the v0.4.1 tag, 488 codes), so that a new code in `src/` changes only
  the 1.2az annex.
- `changes12az.py`: the 1.2ay → 1.2az layer (the deployment gate, section 17.10); its annex 18 comes from the frozen snapshot
  `frozen/error-codes-1.2az.json` (the `src/` error codes of the v0.5.0 tag, 488 codes), so that a new code in `src/` changes only
  the 1.2ba annex.
- `changes12ba.py`: the 1.2az → 1.2ba layer (the fixes of fix-050, section 17.11); its annex 18 comes from the frozen snapshot
  `frozen/error-codes-1.2ba.json` (the `src/` error codes of the v0.5.1 tag, 488 codes), so that a new code in `src/` changes only
  the 1.2bb annex.
- `changes12bb.py`: the 1.2ba → 1.2bb layer (the Claude Code hook gate, the area HOOK in section 6.1, section 17.12); its annex 18
  comes from the frozen snapshot `frozen/error-codes-1.2bb.json` (the `src/` error codes of the v0.6.0 tag, 488 codes), so that a new
  code in `src/` changes only the 1.2bc annex.
- `changes12bc.py`: the 1.2bb → 1.2bc layer (the fixes of fix-060, section 17.13); its annex 18 comes from the frozen snapshot
  `frozen/error-codes-1.2bc.json` (the `src/` error codes of the v0.6.1 tag, 488 codes), so that a new code in `src/` changes only
  the 1.2bd annex.
- `changes12bd.py`: the 1.2bc → 1.2bd layer (the Gitea required status check gate, the area FORGE in section 6.2, section 17.14);
  its annex 18 comes from the frozen snapshot `frozen/error-codes-1.2bd.json` (the `src/` error codes of the v0.7.0 tag, 488 codes),
  so that a new code in `src/` changes only the 1.2be annex.
- `changes12be.py`: the 1.2bd → 1.2be layer (the MCP tool gate, the area TOOL in section 6.3, section 17.15);
  its annex 18 comes from the frozen snapshot `frozen/error-codes-1.2be.json` (the `src/` error codes of the v0.8.0 tag, 488 codes),
  so that a new code in `src/` changes only the 1.2bf annex.
- `changes12bf.py`: the 1.2be → 1.2bf layer (the wording of the tool gate's rules after the review of 0.8.0, section 17.16);
  its annex 18 comes from the frozen snapshot `frozen/error-codes-1.2bf.json` (the `src/` error codes of the v0.8.1 tag, 488 codes),
  so that a new code in `src/` changes only the 1.2bg annex.
- `changes12bg.py`: the 1.2bf → 1.2bg layer (the window of a gate's Permit, a failed record write, section 17.17);
  its annex 18 comes from the frozen snapshot `frozen/error-codes-1.2bg.json` (the `src/` error codes of the v0.8.2 tag, 488 codes),
  so that a new code in `src/` changes only the 1.2bh annex.
- `changes12bh.py`: the 1.2bg → 1.2bh layer (the renewal of the key status snapshot, the items of review-082, section 17.18);
  its annex 18 comes from the frozen snapshot `frozen/error-codes-1.2bh.json` (the `src/` error codes of the v0.8.3 tag, 488 codes),
  so that a new code in `src/` changes only the 1.2bi annex.
- `changes12bi.py`: the 1.2bh → 1.2bi layer (the two chains of key status snapshots, the items of review-083 and review-084 and what fix-084 left open, section 17.19); its annex 18
  comes from the frozen snapshot `frozen/error-codes-1.2bi.json` (the `src/` error codes of the v0.8.4 tag, 488 codes),
  so that a new code in `src/` changes only the 1.2bj annex.
- `changes12bj.py`: the 1.2bi → 1.2bj layer (the owner objects, the re-attestation and the pin of a gate's directory, the anchor in
  the verifier's output, section 17.20; annex 18
  from the live grep of `src/`).
- `copy.py`: the review copy from the internal file, with the name-scrubbing replacements and the forbidden-word count.
- `components.json`: the 12.9 component column, per MUST and MUST NOT rule. `gen.py` checks that every MUST / MUST NOT rule
  has exactly one entry.

## Running

```
cd spec/mip/generator
python3 gen.py                   # → out/riftseal-mip-v1.2bj.md and out/stats.json
MIP_LAYER=12aq python3 gen.py && MIP_LAYER=12aq python3 copy.py   # → the 1.2aq file and its review copy
# copy.py refuses 12ar, 12as, 12at, 12au, 12av, 12aw, 12ax, 12ay, 12az, 12ba, 12bb, 12bc, 12bd, 12be, 12bf, 12bg, 12bh, 12bi and 12bj (exit 2): the English editions have no review copy
```

The output directory defaults to `out/` (git-ignored). Environment variables override it:

| variable | meaning |
| --- | --- |
| `MIP_LAYER` | `12bj` (default), `12bi`, `12bh`, `12bg`, `12bf`, `12be`, `12bd`, `12bc`, `12bb`, `12ba`, `12az`, `12ay`, `12ax`, `12aw`, `12av`, `12au`, `12at`, `12as`, `12ar`, `12aq` or `12ap` (each reproduces the published file of that release) |
| `MIP_OUTDIR` | the output directory |
| `MIP_OUT` | the path of the internal file (`copy.py` reads it too) |
| `MIP_STATS` | the path of `stats.json` |
| `MIP_REVIEW_OUT` | the path of the review copy |

No external dependency: Python 3 and its standard library.

## The reproduction rule

- Before every MIP release the generator reproduces the previous release byte for byte from unchanged data: the sha256 of
  the output equals that of the published file, and `cmp` agrees. Only then may the data change.
- The current expected values:
  - `MIP_LAYER=12at`: `riftseal-mip-v1.2at.md` `de9677ad8e30905689c7ff54a7244bb00771725b6a3bf7168cd10cae5ab2728a`
    (pinned as `MIP_AT_SHA256`);
  - `MIP_LAYER=12as`: `riftseal-mip-v1.2as.md` `f8cc5057be83e91b4b31376aa2acf849c07a9961a9cd8a0e05df738d830ed73b`
    (pinned as `MIP_AS_SHA256`);
  - `MIP_LAYER=12ar`: `riftseal-mip-v1.2ar.md` `ca40ca18314b2b5964d5e4a1835c5df1fe2ae0f36e59444e1d4a733a430450f7`
    (pinned as `MIP_AR_SHA256`);
  - `MIP_LAYER=12aq`: `riftseal-mip-v1.2aq.md` `aba06e45bcece805383ee3f7f40240d3f02dd7ea34cc5e32a4ff5beddc4371ae`,
    `hatasengedelyezo-mip-v1.2aq-biralati.md` `d43e5d6e2f99a71eb5259af22b926ce2b798ae4e67462ec30db1df166fba9727`
    (pinned as `MIP_AQ_SHA256` and `MIP_AQ_REVIEW_SHA256` in `src/fixtures/mip-pin.js`);
  - `MIP_LAYER=12ap`: `riftseal-mip-v1.2ap.md` `3b8e8c2a8da8b75e736ff9d364802c7db746822141f88ce72f032e19e4ec2bfc`,
    `hatasengedelyezo-mip-v1.2ap-biralati.md` `0f9135518a719d054432420ece9511e0369c69a565eb5530a9b78911d16935e6`.
- The generator never overwrites a published file: the output goes to `out/`, and the copy under `spec/mip/` is replaced only
  after the match.
- `test/p11-mip-meta.test.js` runs the generator twice and checks determinism, the published 1.2at, 1.2as, 1.2ar and 1.2aq bytes,
  and the annex 18 against the current `src/`.
