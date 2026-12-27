"""Function-level RPC tools (lookup, listing, callees, callers, entry points)."""
from __future__ import annotations

import ida_bytes
import ida_entry
import ida_idp
import idaapi
import idautils
import idc

from .. import entries
from ..caches import cached_rows
from ..format import format_ea
from ..funcs import get_analysis_func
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
from ._helpers import indexed_page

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
    return indexed_page(
        entries.function_count(), offset, count,
        lambda index: make_function(entries.function_start(index)),
    )


@jsonrpc
@idaread
def get_callees(function: FunctionTargetParam) -> list[Callee]:
    """Get all direct callees of a function selected by name or address."""
    return callees_at(get_analysis_func(function).start_ea)


def call_targets(ea: int) -> list[int]:
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return []
    return decoded_targets(ea, idautils.DecodeInstruction(ea))


def decoded_targets(ea: int, insn) -> list[int]:
    if insn is None or not ida_idp.is_call_insn(insn):
        return []
    targets = list(idautils.CodeRefsFrom(ea, 0))
    if targets:
        return targets
    for operand in insn:
        if operand.type in _DIRECT_CALL_OP_TYPES:
            if entries.has_avr_mapping() and operand.type in (idaapi.o_near, idaapi.o_far):
                resolved = entries.avr_target(operand.addr)
                if resolved is not None:
                    return [resolved]
                if not ida_bytes.is_mapped(operand.addr):
                    return []
            return [operand.addr]
    return []


@cached_rows
def avr_calls() -> dict[int, list[int]]:
    """Reverse lookup for AVR loaders that omitted the call cref."""
    sites: dict[int, list[int]] = {}
    for i in range(entries.function_count()):
        for ea in entries.function_items(entries.function_start(i)):
            for target in call_targets(ea):
                sites.setdefault(target, []).append(ea)
    return sites


def callees_at(start: int) -> list[Callee]:
    callees: dict[int, Callee] = {}
    for ea in entries.function_items(start):
        for target in call_targets(ea):
            add_callee(callees, target)
    return list(callees.values())


def add_callee(callees: dict[int, Callee], target: int) -> None:
    called = entries.symbol_range(target) or idaapi.get_func(target)
    address = entries.canonical(called.start_ea) if called is not None else target
    if address not in callees:
        name = idc.get_name(address) or format_ea(address)
        kind = "internal" if called is not None else "external"
        callees[address] = Callee(address=format_ea(address), name=name, type=kind)
    if address != target:
        targets = callees[address].setdefault("alternate_targets", [])
        if format_ea(target) not in targets:
            targets.append(format_ea(target))


@jsonrpc
@idaread
def get_callers(function: FunctionTargetParam) -> list[Function]:
    """Get each function that directly calls the selected function."""
    return callers_at(get_analysis_func(function).start_ea)


def callers_at(target: int) -> list[Function]:
    callers: dict[str, Function] = {}
    for dest in entries.call_destinations(target):
        sources = set(idautils.CodeRefsTo(dest, 0))
        if entries.has_avr_mapping():
            sources.update(avr_calls().get(dest, ()))
        for caller_address in sorted(sources):
            insn = idautils.DecodeInstruction(caller_address)
            if insn is None or not ida_idp.is_call_insn(insn):
                continue
            for parent in entries.containing_functions(caller_address):
                func = make_function(parent, raise_error=False)
                if func:
                    callers[func["address"]] = func
    return list(callers.values())


@jsonrpc
@idaread
def get_entry_points() -> list[Function]:
    """Get all entry points in the database"""
    result: list[Function] = []
    seen: set[str] = set()
    for i in range(ida_entry.get_entry_qty()):
        ordinal = ida_entry.get_entry_ordinal(i)
        address = ida_entry.get_entry(ordinal)
        func = make_function(address, raise_error=False)
        if func is not None and func["address"] not in seen:
            result.append(func)
            seen.add(func["address"])
    return result
