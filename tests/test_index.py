"""SQLite snapshots and cross-session comparisons without a live IDA process."""
from __future__ import annotations

import pytest

from ida_pro_mcp.comparison import binary_changes, comparison_tools
from ida_pro_mcp.plugin.analysis import profiles
from ida_pro_mcp.plugin.analysis.index import FunctionIndex
from ida_pro_mcp.plugin.analysis.similarity import compare


def _sample(ea, name, digest, size=16):
    return {
        "address": hex(ea), "name": name, "size": hex(size), "digest": digest,
        "instructions": {"mov": 3, "ret": 1}, "flow": {"0:0": 1}, "constants": ["0x42"],
        "callees": [], "strings": [], "globals": [],
    }


@pytest.fixture
def indexed():
    first = _sample(0x100, "first", "aaa")
    first.update(callees=["a", "b"], strings=["Hello world"], globals=[("state", "write")])
    other = _sample(0xFFFFFFFFFFFFFF00, "other", "bbb", 20)
    other.update(instructions={"ret": 1}, callees=["a"], globals=[("state", "read")])
    index = FunctionIndex([first, other])
    try:
        yield index, first, other
    finally:
        index.db.close()


def test_index_filter_sort_and_unsigned_addresses(indexed):
    index, first, other = indexed
    result = index.query(calls_all=["b", "a"], string_contains="HELLO", has_strings=True, max_size=16)
    assert [row["address"] for row in result["data"]] == [first["address"]]
    assert index.query(global_name="state", access="read")["data"][0]["address"] == other["address"]
    assert index.query(name_contains="%' OR 1=1 --")["total"] == 0
    page = index.query(sort_by="size", descending=True, count=1)
    assert page["data"][0]["name"] == "other" and page["next_offset"] == 1
    assert index.query(offset=1, count=0)["data"][0]["address"] == other["address"]


def test_similarity_rank_and_evidence(indexed):
    index, first, other = indexed
    assert compare(first, first)["score"] == 1
    assert compare(first, other)["score"] < 1
    assert compare(first, other)["evidence"]["instructions"] < 1
    matches = index.similar(first, 5, 1)
    assert len(matches) == 1 and matches[0]["identical_bytes"]


def test_unicode_names_and_strings_match_listing_filters():
    row = _sample(0x100, "Öffnen", "d")
    row["strings"] = ["Straße"]
    index = FunctionIndex([row])
    try:
        assert index.query(name_contains="öffnen", string_contains="STRASSE")["total"] == 1
    finally:
        index.db.close()


def test_diff_unique_matches_and_ambiguous_digests():
    left = [_sample(1, "main", "a"), _sample(2, "old", "b"), _sample(3, "x", "c"), _sample(4, "y", "c")]
    right = [_sample(5, "main", "d"), _sample(6, "new", "b"), _sample(7, "z", "c")]
    assert binary_changes(left, right, False)["counts"] == {
        "modified": 1, "renamed": 1, "unknown": 3,
    }


def test_diff_duplicate_code_and_auto_names():
    rows = [_sample(i, f"sub_{i:x}", "same") for i in range(12)]
    assert binary_changes(rows, list(reversed(rows)), False) == {
        "counts": {"unchanged": 12}, "changes": [],
    }
    edited = [*rows[:-1], _sample(11, "sub_b", "other")]
    assert binary_changes(rows, edited, False)["counts"]["unchanged"] == 11
    assert binary_changes([_sample(1, "main", "a")], [_sample(1, "main", "b")], False)["counts"] == {"modified": 1}


def test_proxy_routes_two_databases_and_types():
    def dispatch(name, options, session):
        assert name == "_type_declarations"
        return {"a": "int", "shared": "bool"} if session == "left" else {"a": "float", "extra": "double"}

    tools = {tool.__name__: tool for tool in comparison_tools(dispatch)}
    rows = tools["compare_types"]("left", "right")["data"]
    assert [item["change"] for item in rows] == ["modified", "added", "removed"]


def test_binary_comparison_rejects_stale_snapshot():
    def dispatch(name, options, session):
        return {"generation": str(options["offset"]), "data": [], "next_offset": 1}

    tools = {tool.__name__: tool for tool in comparison_tools(dispatch)}
    with pytest.raises(RuntimeError, match="changed during comparison"):
        tools["compare_binaries"]("left", "right")


def test_late_profiles_are_resumable_and_reference_filters_complete_them(monkeypatch):
    rows = [_sample(i, str(i), f"d{i}") for i in range(5)]
    rows[2].update(strings=["x" * 3000], callees=["test"])
    rows[4]["digest"] = ""
    visited = []

    def load(ea):
        visited.append(ea)
        return rows[ea]

    monkeypatch.setattr(profiles, "profile", load)
    index = FunctionIndex({k: r[k] for k in ("address", "size", "name")} for r in rows)
    try:
        assert index.processed == 0
        for _ in range(2):
            page = index.query(offset=4, count=1)
            assert page["data"][0]["digest"] == ""
        assert visited == [4]
        index.populate(batch_size=2)
        assert index.processed == 3
        assert index.query(calls_all=["test"])["data"][0]["address"] == "0x2"
        assert index.query(has_strings=False)["total"] == 4
        assert index.processed == index.count
        assert sorted(visited) == list(range(5))
        assert index.similar(rows[2], 1, 1)[0]["address"] == "0x2"
    finally:
        index.db.close()


def test_failed_profile_batch_rolls_back_and_retries(monkeypatch):
    rows = [_sample(i, str(i), "d") for i in range(2)]
    rows[0]["callees"] = ["once"]
    index = FunctionIndex({k: r[k] for k in ("address", "size", "name")} for r in rows)
    try:
        monkeypatch.setattr(profiles, "profile", lambda ea: rows[0] if ea == 0 else {})
        with pytest.raises(KeyError):
            index.populate()
        assert index.processed == 0
        monkeypatch.setattr(profiles, "profile", rows.__getitem__)
        index.populate()
        assert index.processed == 2
        assert index.db.execute("SELECT count(*) FROM refs").fetchone()[0] == 1
    finally:
        index.db.close()


def test_idb_invalidation_during_profile_never_writes_to_closed_sqlite(monkeypatch):
    from ida_pro_mcp.plugin.analysis import index
    from ida_pro_mcp.plugin.errors import IDAError

    candidate = FunctionIndex([{"address": "0x2", "size": "0x8", "name": "a"}])
    monkeypatch.setattr(index, "_current", candidate)

    def changed(ea):
        index.invalidate_index()
        return _sample(ea, "edited", "digest")

    monkeypatch.setattr(profiles, "profile", changed)
    with pytest.raises(IDAError, match="Database changed"):
        candidate.populate()
    assert not index.index_status()["ready"]


def test_compare_cache_is_scoped_to_ordered_sessions_and_generations():
    versions = {"a": "first", "b": "second"}
    reads = []

    def dispatch(name, options, session):
        if name == "get_index_status":
            return {"generation": versions[session]}
        reads.append(session)
        row = _sample(1, "entry", versions[session])
        return {"generation": versions[session], "data": [row], "next_offset": None}

    diff = {f.__name__: f for f in comparison_tools(dispatch)}["compare_binaries"]
    assert diff("a", "b")["counts"] == {"modified": 1}
    assert not diff("a", "b", offset=1)["data"]
    assert reads == ["a", "b"]
    versions["b"] = versions["a"]
    assert diff("a", "b")["counts"] == {"unchanged": 1}
    assert reads == ["a", "b", "a", "b"]
    assert diff("b", "a", True)["data"]
    assert reads[-2:] == ["b", "a"]


def test_missing_names_only_build_one_mapping_per_generation(monkeypatch):
    from ida_pro_mcp.plugin import names

    builds = []
    monkeypatch.setattr(names, "resolve_name_ea", lambda _: None)
    monkeypatch.setattr(names, "_demangled_cache", names._DemangledNameCache())
    monkeypatch.setattr(names._DemangledNameCache, "_current_key", lambda _: "input")
    monkeypatch.setattr(names._DemangledNameCache, "_build", lambda _: builds.append(1) or {})
    for i in range(10):
        with pytest.raises(names.IDAError):
            names.lookup_function_ea_by_name(f"symbol{i}")
    assert builds == [1]
    names._demangled_cache.invalidate()
    with pytest.raises(names.IDAError):
        names.lookup_function_ea_by_name("absent")
    assert builds == [1, 1]
