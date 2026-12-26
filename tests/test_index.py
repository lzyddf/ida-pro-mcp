"""SQLite snapshots and cross-session comparisons without a live IDA process."""
from __future__ import annotations

import pytest

from ida_pro_mcp.comparison import binary_changes, comparison_tools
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


def test_diff_unique_matches_and_ambiguous_digests():
    left = [_sample(1, "main", "a"), _sample(2, "old", "b"), _sample(3, "x", "c"), _sample(4, "y", "c")]
    right = [_sample(5, "main", "d"), _sample(6, "new", "b"), _sample(7, "z", "c")]
    assert binary_changes(left, right, False)["counts"] == {
        "modified": 1, "renamed": 1, "removed": 2, "added": 1,
    }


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
