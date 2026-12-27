"""Function control-flow graph inspection."""
from __future__ import annotations

import ida_funcs
import ida_gdl

from .. import entries
from ..format import format_ea
from ..funcs import get_analysis_func, get_function
from ..ida_sync import idaread
from ..models import BasicBlock, FunctionCFG
from ..params import FunctionTargetParam
from ..registry import jsonrpc


@jsonrpc
@idaread
def get_function_cfg(function: FunctionTargetParam) -> FunctionCFG:
    """Get a function's basic blocks and their predecessor and successor block IDs."""
    func = get_analysis_func(function)
    return FunctionCFG(function=get_function(func.start_ea), blocks=basic_blocks(func))


def basic_blocks(func) -> list[BasicBlock]:
    parts = entries.parts(func.start_ea)
    if len(parts) == 1:
        return _physical_blocks(func)
    prologue, body = (ida_funcs.get_func(ea) for ea in parts)
    first = _physical_blocks(prologue)
    rest = _physical_blocks(body, offset=len(first))
    if first and rest and first[-1]["end"] == rest[0]["start"]:
        first[-1]["successors"].append(rest[0]["id"])
        rest[0]["predecessors"].append(first[-1]["id"])
    return first + rest


def _physical_blocks(func, offset: int = 0) -> list[BasicBlock]:
    if isinstance(func, entries.SymbolRange):
        graph = ida_gdl.FlowChart(bounds=(func.start_ea, func.end_ea), flags=ida_gdl.FC_NOEXT)
    else:
        graph = ida_gdl.FlowChart(func, flags=ida_gdl.FC_NOEXT)
    return [
        BasicBlock(
            id=block.id + offset,
            start=format_ea(block.start_ea),
            end=format_ea(block.end_ea),
            predecessors=[pred.id + offset for pred in block.preds()],
            successors=[succ.id + offset for succ in block.succs()],
        )
        for block in graph
    ]
