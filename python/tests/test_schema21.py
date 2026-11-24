"""The Python 2.1 payload schema (riftseal_verifier/verifier/schema21.py): one table per spec version (schema-1, U-196), each the
current content of its MIP file's 2.1 table; the 1.2ar table is the table of an object without a spec version."""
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
        assert f.read() == tool.render(tool.read_tables())


def test_schema21_field_counts():
    from riftseal_verifier.verifier.schema21 import SCHEMA21, SCHEMA21_BY_VERSION
    assert list(SCHEMA21_BY_VERSION) == ["1.2ar", "1.2as", "1.2at"] and SCHEMA21 is SCHEMA21_BY_VERSION["1.2ar"]
    counts = {k: len(v["fields"]) for k, v in SCHEMA21.items()}
    assert counts == {"permit": 26, "receipt": 42, "countersignature": 6, "mandate": 30, "policy": 35, "revocation-snapshot": 6,
                      "key-register": 8, "key-status-snapshot": 5, "server-statement": 5, "mandate-history": 5}
    # schema-3 (1.2as U-198): the 1.2as table is the 1.2ar table with the four receipt fields of D8
    new = {k: len(v["fields"]) for k, v in SCHEMA21_BY_VERSION["1.2as"].items()}
    assert new == {**counts, "receipt": 46}
    added = [f["path"] for f in SCHEMA21_BY_VERSION["1.2as"]["receipt"]["fields"] if f not in SCHEMA21["receipt"]["fields"]]
    assert added == ["writers_outside_executor_at_consumption", "observed_tip_oid", "observed_via", "writer_baseline_digest"]
    # schema-4 (1.2at U-200): the 1.2at table is the 1.2as table with the key change row of MIP-DEF-22 (six fields)
    at = {k: len(v["fields"]) for k, v in SCHEMA21_BY_VERSION["1.2at"].items()}
    assert at == {**new, "key-change": 6}


def test_consume_record21_is_generated_from_mip():
    # schema-2 (1.2as U-197): the consume record table of the consume leaf check, from the same MIP file
    tool = _tool()
    with open(path("python", "riftseal_verifier", "verifier", "consume_record21.py"), encoding="utf-8") as f:
        assert f.read() == tool.render_consume(tool.read_consume_record())
