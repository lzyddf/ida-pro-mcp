"""Regression tests for analysis tools using the IDA SDK stubs."""
from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

from ida_pro_mcp.plugin import ranges
from ida_pro_mcp.plugin.errors import IDAError
from ida_pro_mcp.plugin.tools import analysis, control_flow, search, stack, xrefs

_BADADDR = (1 << 64) - 1


@pytest.fixture(autouse=True)
def badaddr(monkeypatch):
    monkeypatch.setattr(ranges.ida_idaapi, "BADADDR", _BADADDR, raising=False)


@pytest.mark.parametrize("special", [True, False])
def test_stack_retyping_checks_special_members_and_arguments(monkeypatch, special):
    member = SimpleNamespace(tid=1, name="item", offset_bytes=16, frame_tif=object())
    monkeypatch.setattr(stack, "get_func_or_raise", lambda _: object())
    monkeypatch.setattr(stack, "_resolve_frame_member", lambda *_: member)
    monkeypatch.setattr(stack.ida_frame, "is_special_frame_member", lambda _: special)
    monkeypatch.setattr(stack, "_args_region_start", lambda _: 16)
    with pytest.raises(IDAError, match="refusing to retype"):
        inspect.unwrap(stack.set_stack_frame_variable_type)("main", "item", "int")


def test_outgoing_references_use_destination_and_allow_ordinary_flow(monkeypatch):
    monkeypatch.setattr(xrefs.entries, "containing_functions", lambda ea: (ea,))
    code = SimpleNamespace(to=0x2000, iscode=True)
    data = SimpleNamespace(to=0x3000, iscode=False)
    flow = SimpleNamespace(to=0x1004, iscode=True)
    function = {"address": "0x2000", "name": "callee", "size": "0x8"}
    monkeypatch.setattr(xrefs.ida_xref, "XREF_ALL", 0, raising=False)
    monkeypatch.setattr(xrefs.ida_xref, "XREF_FAR", 1, raising=False)
    monkeypatch.setattr(xrefs, "get_function", lambda ea, **_: function if ea == code.to else None)

    def references(source, flags):
        assert source == 0x1000
        return [code, data] if flags == 1 else [flow, code, data]

    monkeypatch.setattr(xrefs.idautils, "XrefsFrom", references, raising=False)
    get_xrefs_from = inspect.unwrap(xrefs.get_xrefs_from)
    targets = [
        {"address": "0x2000", "type": "code", "function": function},
        {"address": "0x3000", "type": "data", "function": None},
    ]
    assert get_xrefs_from("0x1000") == targets
    assert get_xrefs_from("0x1000", include_flow=True) == [
        {"address": "0x1004", "type": "code", "function": None}, *targets,
    ]


@pytest.mark.parametrize("pattern", ["", "a", "0x11", "zz", "???"])
def test_search_rejects_invalid_patterns(pattern):
    with pytest.raises(IDAError):
        search._parse_pattern(pattern)


def test_search_clips_to_segment_and_resumes_at_next_overlapping_match(monkeypatch):
    segment = SimpleNamespace(start_ea=0x1000, end_ea=0x1005)
    monkeypatch.setattr(search.ida_segment, "get_segm_by_name", lambda name: segment if name == "data" else None, raising=False)
    for index, flag in enumerate(("BIN_SEARCH_FORWARD", "BIN_SEARCH_NOSHOW", "BIN_SEARCH_BITMASK")):
        monkeypatch.setattr(search.ida_bytes, flag, 1 << index, raising=False)

    def find_bytes(image, start, *, range_end, mask, flags):
        assert image == b"\xa0\x01" and mask == b"\xf0\x0f"
        assert flags == 7 and range_end == 0x1004
        return next((ea for ea in (0x1000, 0x1001) if ea >= start), _BADADDR)

    monkeypatch.setattr(search.ida_bytes, "find_bytes", find_bytes, raising=False)
    monkeypatch.setattr(search, "read_exact", lambda _ea, size: b"\xa1" * size, raising=False)
    search_bytes = inspect.unwrap(search.find_bytes)
    assert search_bytes("A? ?1", "0xff0", "0x1004", segment="data", limit=1) == {
        "addresses": ["0x1000"], "next_address": "0x1001",
    }
    assert search_bytes("A??1", "0x1001", "0x1004", segment="data", limit=1) == {
        "addresses": ["0x1001"], "next_address": None,
    }


def test_cfg_emits_internal_block_ids_and_addresses(monkeypatch):
    entry = SimpleNamespace(id=0, start_ea=0x1000, end_ea=0x1004, preds=list)
    exit_block = SimpleNamespace(id=1, start_ea=0x1010, end_ea=0x1014, preds=lambda: [entry], succs=list)
    entry.succs = lambda: [exit_block]
    func = SimpleNamespace(start_ea=0x1000)
    description = {"address": "0x1000", "name": "main", "size": "0x14"}
    monkeypatch.setattr(control_flow, "get_analysis_func", lambda _target: func)
    monkeypatch.setattr(control_flow, "get_function", lambda _ea: description)
    monkeypatch.setattr(control_flow.ida_gdl, "FC_NOEXT", 2, raising=False)

    def flowchart(target, *, flags):
        assert target is func and flags == 2
        return [entry, exit_block]

    monkeypatch.setattr(control_flow.ida_gdl, "FlowChart", flowchart, raising=False)
    assert inspect.unwrap(control_flow.get_function_cfg)("main") == {
        "function": description,
        "blocks": [
            {"id": 0, "start": "0x1000", "end": "0x1004", "predecessors": [], "successors": [1]},
            {"id": 1, "start": "0x1010", "end": "0x1014", "predecessors": [0], "successors": []},
        ],
    }


def test_rebuild_validates_existing_and_new_instruction_boundaries(monkeypatch):
    start, end = 0x1000, 0x1004
    sequence = []
    monkeypatch.setattr(analysis, "read_instruction", lambda _start, _size: b"data")
    monkeypatch.setattr(analysis.ida_undo, "create_undo_point", lambda _name: True)
    monkeypatch.setattr(analysis.ida_undo, "perform_undo", lambda: True)
    monkeypatch.setattr(analysis.ida_bytes, "get_item_size", lambda _ea: 2)
    monkeypatch.setattr(analysis.ida_bytes, "is_mapped", lambda _ea: True, raising=False)
    monkeypatch.setattr(analysis.ida_bytes, "get_item_head", lambda _ea: start, raising=False)
    monkeypatch.setattr(analysis.ida_bytes, "get_item_end", lambda _ea: end, raising=False)
    monkeypatch.setattr(analysis.ida_bytes, "get_flags", lambda _ea: 1, raising=False)
    monkeypatch.setattr(analysis.ida_bytes, "is_code", bool, raising=False)
    monkeypatch.setattr(analysis.ida_bytes, "DELIT_SIMPLE", 0, raising=False)
    monkeypatch.setattr(analysis.ida_bytes, "DELIT_NOTRUNC", 1, raising=False)
    monkeypatch.setattr(analysis.ida_funcs, "get_func", lambda _ea: SimpleNamespace(start_ea=start - 4), raising=False)
    monkeypatch.setattr(analysis.idautils, "Heads", lambda *_: [start], raising=False)
    monkeypatch.setattr(analysis, "invalidate_decompiler_cache", lambda: sequence.append("invalidate"))

    def undefine(ea, flags, size):
        assert (ea, flags, size) == (start, 1, 4)
        sequence.append("undefine")
        return True

    def plan(a, b):
        assert (a, b) == (start, end)
        sequence.append("analyse")
        return 1

    monkeypatch.setattr(analysis.ida_bytes, "del_items", undefine, raising=False)
    monkeypatch.setattr(analysis.ida_auto, "plan_and_wait", plan, raising=False)
    monkeypatch.setattr(analysis.idautils, "DecodeInstruction", lambda _ea: SimpleNamespace(size=3), raising=False)
    reanalyse = inspect.unwrap(analysis.reanalyse_range)

    with pytest.raises(IDAError, match="existing item boundaries"):
        reanalyse("0x1001", "0x1004", rebuild_code=True)
    with pytest.raises(IDAError, match="complete instruction"):
        reanalyse("0x1000", "0x1004", rebuild_code=True)
    assert not sequence

    assert not reanalyse("0x1000", "0x1004")["rebuilt_code"]
    assert sequence == ["analyse", "invalidate"]
    sequence.clear()
    monkeypatch.setattr(analysis.idautils, "DecodeInstruction", lambda _ea: SimpleNamespace(size=2), raising=False)
    assert reanalyse("0x1000", "0x1004", rebuild_code=True)["rebuilt_code"]
    assert sequence == ["undefine", "analyse", "invalidate"]
    monkeypatch.setattr(analysis.ida_bytes, "get_item_size", lambda _ea: 4)
    with pytest.raises(IDAError, match="original items restored"):
        reanalyse("0x1000", "0x1004", rebuild_code=True)
