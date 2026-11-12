# riftseal-verifier (Python referencia)

A MIP 1.2al offline verifier Python-referenciája. A JS referenciával (`src/verifier/`) együtt a MIP-VER-25 két
referencia-verifiere: minden arany fájlon és minden `conformance/bundles/<név>/` bundle-en bájtra azonos JCS-kimenetet és
exit kódot ad (`python/tests/test_parity.py`, az elvárt kimenetek a `conformance/expected-outputs/` alatt, a JS generálja:
`node src/fixtures/expected-outputs.js`).

- Python 3.10+; futásidejű függőség kizárólag a `cryptography` (pinelt verzió a `pyproject.toml`-ban). CBOR, COSE, JCS, DER,
  Merkle, RFC 3161 és RFC 9942 saját.
- Belső csomag, nem publikáljuk (`Private :: Do Not Upload`).

```
python -m pip install -e python/ pytest
python -m pytest python/tests -q
riftseal-verify --bundle conformance/bundles/valid.v1     # vagy: python -m riftseal_verifier.cli …
```

A 2.1 payload-séma a MIP-ből generált: `python3 python/tools/gen_schema21.py` (a `tests/test_schema21.py` méri).
