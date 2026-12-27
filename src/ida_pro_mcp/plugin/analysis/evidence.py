"""Collect instruction evidence without entering a nested IDA sync call."""
from __future__ import annotations

from collections.abc import Iterator

import ida_bytes
import ida_entry
import ida_funcs
import idaapi
import idautils
import idc

from .. import entries
from ..caches import cached_rows
from ..errors import IDAError
from ..format import format_ea
from ..funcs import get_analysis_func, get_function
from ..models import Export, FunctionLookup, String
from ..tools.listings import string_rows


def lookups(queries: list[str]) -> Iterator[FunctionLookup]:
    for query in queries:
        try:
            function = get_function(get_analysis_func(query).start_ea)
            yield FunctionLookup(query=query, function=function, error=None)
        except IDAError as exc:
            yield FunctionLookup(query=query, function=None, error=str(exc))


@cached_rows
def exports() -> list[Export]:
    rows = []
    for _, ordinal, ea, name in idautils.Entries():
        rows.append(Export(
            address=format_ea(ea), name=name or "",
            ordinal=None if ordinal == ea else ordinal,
            forwarder=ida_entry.get_entry_forwarder(ordinal) or None,
        ))
    return rows


@cached_rows
def string_index() -> dict[int, String]:
    return {int(row["address"], 16): row for row in string_rows()}


def code_items(start: int) -> Iterator[int]:
    for ea in entries.function_items(start):
        if ida_bytes.is_code(ida_bytes.get_flags(ea)):
            yield ea


def data_targets(start: int) -> set[int]:
    return {target for ea in code_items(start) for target in idautils.DataRefsFrom(ea)}


def referenced_strings(start: int) -> list[String]:
    strings = string_index()
    return [strings[ea] for ea in sorted(data_targets(start)) if ea in strings]


def constants(start: int) -> list[dict[str, str]]:
    result = []
    for ea in code_items(start):
        instruction = idautils.DecodeInstruction(ea)
        if instruction is None:
            continue
        for op in instruction:
            if op.type == idaapi.o_imm:
                result.append({"address": format_ea(ea), "value": hex(op.value)})
    return result


def global_names(start: int) -> dict[str, str]:
    result = {}
    for ea in sorted(data_targets(start)):
        if ida_bytes.is_code(ida_bytes.get_flags(ea)) or ida_funcs.get_func(ea) is not None or ea in string_index():
            continue
        name = idc.get_name(ea)
        if name:
            result[format_ea(ea)] = name
    return result
