"""Composite handlers reuse main-thread routines and keep per-item errors."""
from __future__ import annotations

from types import SimpleNamespace

from ida_pro_mcp.plugin import ida_sync, rpc_registry
from ida_pro_mcp.plugin.analysis import evidence, graphs
from ida_pro_mcp.plugin.errors import IDAError
from ida_pro_mcp.plugin.tools import composite


def _function(ea):
    return {"address": hex(ea), "name": f"fn{ea}", "size": "0x8"}


def test_batch_preserves_order_and_missing_items(monkeypatch):
    def resolve(name):
        if name == "missing":
            raise IDAError("unknown function")
        return SimpleNamespace(start_ea=int(name))

    monkeypatch.setattr(evidence, "get_analysis_func", resolve)
    monkeypatch.setattr(evidence, "get_function", _function)
    monkeypatch.setattr(ida_sync.idaapi, "execute_sync", lambda run, flags: run())
    rows = rpc_registry.dispatch("lookup_functions", {"queries": ["1", "missing", "1"]})
    assert [row["function"] for row in rows] == [_function(1), None, _function(1)]
    assert rows[1]["error"] == "unknown function"


def test_analysis_retains_available_sections_on_decompiler_error(monkeypatch):
    def unavailable(_ea):
        raise IDAError("no decompiler")

    monkeypatch.setattr(ida_sync.idaapi, "execute_sync", lambda run, flags: run())
    monkeypatch.setattr(composite, "get_analysis_func", lambda _: SimpleNamespace(start_ea=1))
    monkeypatch.setattr(composite, "get_function", _function)
    monkeypatch.setattr(composite, "pseudocode", unavailable)
    monkeypatch.setattr(composite, "callers_at", lambda ea: [_function(2)])
    assert rpc_registry.dispatch("analyze_function", {"function": "1", "include": ["callers", "pseudocode"]}) == {
        "function": _function(1), "callers": [_function(2)], "errors": {"pseudocode": "no decompiler"},
    }


def test_call_graph_handles_cycles_and_node_limits(monkeypatch):
    monkeypatch.setattr(graphs, "callees_at", lambda ea: [_function(3 - ea)])
    monkeypatch.setattr(graphs, "callers_at", lambda ea: [_function(3 - ea)])
    monkeypatch.setattr(graphs, "get_function", lambda ea, **kw: _function(ea))
    result = graphs.call_graph(_function(1), "both", 5, 2)
    assert result["nodes"] == [_function(1), _function(2)]
    assert len(result["edges"]) == 2 and not result["truncated"]
    assert graphs.call_graph(_function(1), "callees", 1, 1)["truncated"]
    assert not graphs.call_graph(_function(1), "callers", 0, 2)["edges"]


def test_component_excludes_external_edges_and_unshared_globals(monkeypatch):
    monkeypatch.setattr(graphs, "callees_at", lambda ea: [_function(ea + 1)])
    monkeypatch.setattr(graphs, "global_names", lambda ea: {"0x1000": "shared", hex(ea): "private"})
    result = graphs.component_edges({"0x1": _function(1), "0x2": _function(2)})
    assert result["edges"] == [{"source": "0x1", "target": "0x2"}]
    assert result["shared_globals"] == [
        {"address": "0x1000", "name": "shared", "functions": ["0x1", "0x2"]},
    ]
