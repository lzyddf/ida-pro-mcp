"""Function-level RPC tools (lookup, listing, callees, callers, entry points)."""
from __future__ import annotations

import ida_bytes
import ida_entry
import ida_idp
import idaapi
import idautils
import idc

from ..format import format_ea
from ..funcs import get_func_or_raise
from ..funcs import get_function as make_function
from ..ida_sync import idaread
from ..models import Callee, Function, Page
from ..names import resolve_function_target
from ..params import (
    FunctionTargetParam,
    PageCountParam,
    PageOffsetParam,
)
from ..registry import jsonrpc
from ._helpers import paginate

_DIRECT_CALL_OP_TYPES = (idaapi.o_mem, idaapi.o_near, idaapi.o_far)


@jsonrpc
@idaread
def get_function(function: FunctionTargetParam) -> Function:
    """Get a function by name or by any address inside it."""
    return make_function(resolve_function_target(function))


@jsonrpc
@idaread
def list_functions(
    offset: PageOffsetParam = 0,
    count: PageCountParam = 100,
) -> Page[Function]:
    """List all functions in the database (paginated)"""
    functions = [make_function(address) for address in idautils.Functions()]
    return paginate(functions, offset, count)


@jsonrpc
@idaread
def get_callees(function: FunctionTargetParam) -> list[Callee]:
    """Get all direct callees of a function selected by name or address."""
    func = get_func_or_raise(function)
    seen: set[int] = set()
    callees: list[Callee] = []
    for ea in idautils.FuncItems(func.start_ea):
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            continue
        insn = idautils.DecodeInstruction(ea)
        if insn is None or not ida_idp.is_call_insn(insn):
            continue
        target = next((op.addr for op in insn if op.type in _DIRECT_CALL_OP_TYPES), None)
        if target is None or target in seen:
            continue
        name = idc.get_name(target)
        if name:
            seen.add(target)
            kind = "internal" if idaapi.get_func(target) is not None else "external"
            callees.append(Callee(address=format_ea(target), name=name, type=kind))
    return callees


@jsonrpc
@idaread
def get_callers(function: FunctionTargetParam) -> list[Function]:
    """Get each function that directly calls the selected function."""
    target = get_func_or_raise(function).start_ea
    callers: dict[str, Function] = {}
    for caller_address in idautils.CodeRefsTo(target, 0):
        insn = idautils.DecodeInstruction(caller_address)
        if insn is None or not ida_idp.is_call_insn(insn):
            continue
        func = make_function(caller_address, raise_error=False)
        if func:
            callers[func["address"]] = func
    return list(callers.values())


@jsonrpc
@idaread
def get_entry_points() -> list[Function]:
    """Get all entry points in the database"""
    result: list[Function] = []
    for i in range(ida_entry.get_entry_qty()):
        ordinal = ida_entry.get_entry_ordinal(i)
        address = ida_entry.get_entry(ordinal)
        func = make_function(address, raise_error=False)
        if func is not None:
            result.append(func)
    return result
