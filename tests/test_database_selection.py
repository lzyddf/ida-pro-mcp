"""Choice of input for reopening a previously analysed binary."""
from __future__ import annotations

from pathlib import Path

from ida_pro_mcp.spawner.idb_artifacts import existing_database


def test_only_exact_unambiguous_packed_database_is_selected(tmp_path):
    binary = tmp_path / "part.one.so"
    binary.write_bytes(b"original")
    binary.with_suffix(".i64").write_bytes(b"unrelated")
    assert existing_database(binary) == binary
    packed = Path(str(binary) + ".i64")
    packed.write_bytes(b"database")
    assert existing_database(binary) == packed
    assert existing_database(packed) == packed
    other = Path(str(binary) + ".idb")
    other.write_bytes(b"other")
    assert existing_database(binary) == binary
    assert existing_database(other) == other
    assert packed.read_bytes() == b"database"
