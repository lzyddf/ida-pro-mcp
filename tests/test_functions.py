"""Function lookup regressions that do not require a live IDA database."""
from __future__ import annotations

import inspect
from types import SimpleNamespace

from ida_pro_mcp.plugin import funcs
from ida_pro_mcp.plugin.tools import functions


def test_function_payload_uses_canonical_start_address(monkeypatch):
    fake = SimpleNamespace(start_ea=0x401000, end_ea=0x401080)
    monkeypatch.setattr(funcs.idaapi, "get_func", lambda _ea: fake, raising=False)
    monkeypatch.setattr(
        funcs.ida_funcs,
        "get_func_name",
        lambda ea: "main" if ea == 0x401000 else "",
        raising=False,
    )

    monkeypatch.setattr(funcs.ida_funcs, "calc_func_size", lambda _fn: 0x90)
    result = funcs.get_function(0x401042)

    assert result == {"address": "0x401000", "name": "main", "size": "0x90"}


def test_get_callers_deduplicates_by_canonical_function(monkeypatch):
    monkeypatch.setattr(funcs.ida_funcs, "get_fchunk", lambda _: None)
    monkeypatch.setattr(
        functions,
        "get_analysis_func",
        lambda _target: SimpleNamespace(start_ea=0x401000),
    )
    monkeypatch.setattr(
        functions.idautils,
        "CodeRefsTo",
        lambda target, _flow: [0x402005, 0x403000, 0x402020] if target == 0x401000 else [],
        raising=False,
    )
    monkeypatch.setattr(functions.idautils, "FuncItems", lambda _: [])
    caller = {"address": "0x402000", "name": "caller", "size": "0x40"}
    jump = {"address": "0x403000", "name": "jump", "size": "0x4"}
    functions_by_ea = {0x402005: caller, 0x402020: caller, 0x403000: jump}
    monkeypatch.setattr(functions, "make_function", lambda ea, raise_error=False: functions_by_ea[ea])
    monkeypatch.setattr(functions.idautils, "DecodeInstruction", lambda ea: ea, raising=False)
    monkeypatch.setattr(functions.ida_idp, "is_call_insn", lambda ea: ea != 0x403000, raising=False)

    raw_get_callers = inspect.unwrap(functions.get_callers)
    assert raw_get_callers("main") == [caller]


def test_callers_from_shared_tail_include_all_parents(monkeypatch):
    from ida_pro_mcp.plugin.tools import xrefs

    tail = SimpleNamespace(flags=16)
    monkeypatch.setattr(funcs.ida_funcs, "get_fchunk", lambda _: tail)
    monkeypatch.setattr(funcs.ida_funcs, "FUNC_TAIL", 16)
    monkeypatch.setattr(funcs.ida_funcs, "func_parent_iterator_t", lambda _: iter([5, 8, 5]))
    monkeypatch.setattr(functions.entries, "call_destinations", lambda _: [100])
    monkeypatch.setattr(functions.idautils, "CodeRefsTo", lambda *_: [20, 21])
    monkeypatch.setattr(functions.idautils, "DecodeInstruction", lambda ea: ea)
    monkeypatch.setattr(functions.ida_idp, "is_call_insn", lambda _: True)

    def lookup(ea, **_):
        return {"address": hex(ea if ea in (5, 8) else 5), "name": "fn", "size": "0x8"}

    monkeypatch.setattr(functions, "make_function", lookup)
    monkeypatch.setattr(xrefs, "get_function", lookup)
    assert functions.callers_at(100) == [lookup(5), lookup(8)]
    assert xrefs._xref_for(20, True)["parents"] == [lookup(5), lookup(8)]


def test_get_callees_uses_processor_call_detection(monkeypatch):
    start = 0x401000
    target = 0x402000
    register = SimpleNamespace(type=1)
    direct = SimpleNamespace(type=2, addr=target)
    call = [register, direct]
    jump = [SimpleNamespace(type=2, addr=0x403000)]
    instructions = {start: call, start + 4: jump, start + 8: [register], start + 12: call}
    monkeypatch.setattr(functions, "get_analysis_func", lambda _target: SimpleNamespace(start_ea=start))
    monkeypatch.setattr(functions.idautils, "FuncItems", lambda _start: instructions, raising=False)
    monkeypatch.setattr(functions.ida_bytes, "get_flags", lambda _ea: 1, raising=False)
    monkeypatch.setattr(functions.ida_bytes, "is_code", bool, raising=False)
    monkeypatch.setattr(functions.idautils, "DecodeInstruction", instructions.get, raising=False)
    monkeypatch.setattr(functions.ida_idp, "is_call_insn", lambda insn: insn is not jump, raising=False)
    monkeypatch.setattr(functions, "_DIRECT_CALL_OP_TYPES", (direct.type,))
    monkeypatch.setattr(functions.idautils, "CodeRefsFrom", lambda *_: [])
    monkeypatch.setattr(functions.idc, "get_name", lambda _ea: "callee", raising=False)
    monkeypatch.setattr(functions.idaapi, "get_func", lambda _ea: None, raising=False)

    raw_get_callees = inspect.unwrap(functions.get_callees)
    assert raw_get_callees("main") == [{"address": "0x402000", "name": "callee", "type": "external"}]
