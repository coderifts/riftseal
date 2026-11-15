"""A Python 2.1 payload-séma (riftseal_verifier/verifier/schema21.py) a MIP 1.2aq 2.1 táblájának mostani tartalma."""
import importlib.util

from conftest import path


def _tool():
    spec = importlib.util.spec_from_file_location("gen_schema21", path("python", "tools", "gen_schema21.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_schema21_is_generated_from_mip():
    tool = _tool()
    with open(path("python", "riftseal_verifier", "verifier", "schema21.py"), encoding="utf-8") as f:
        assert f.read() == tool.render(tool.read_table21())


def test_schema21_field_counts():
    from riftseal_verifier.verifier.schema21 import SCHEMA21
    counts = {k: len(v["fields"]) for k, v in SCHEMA21.items()}
    assert counts == {"permit": 26, "receipt": 42, "countersignature": 6, "mandate": 30, "policy": 35, "revocation-snapshot": 6,
                      "key-register": 8, "key-status-snapshot": 5, "server-statement": 5, "mandate-history": 5}
