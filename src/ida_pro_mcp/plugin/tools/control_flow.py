"""Function control-flow graph inspection."""
from __future__ import annotations

import ida_gdl

from ..format import format_ea
from ..funcs import get_func_or_raise, get_function
from ..ida_sync import idaread
from ..models import BasicBlock, FunctionCFG
from ..params import FunctionTargetParam
from ..registry import jsonrpc


@jsonrpc
@idaread
def get_function_cfg(function: FunctionTargetParam) -> FunctionCFG:
    """Get a function's basic blocks and their predecessor and successor block IDs."""
    func = get_func_or_raise(function)
    graph = ida_gdl.FlowChart(func, flags=ida_gdl.FC_NOEXT)
    blocks = [
        BasicBlock(
            id=block.id,
            start=format_ea(block.start_ea),
            end=format_ea(block.end_ea),
            predecessors=[pred.id for pred in block.preds()],
            successors=[succ.id for succ in block.succs()],
        )
        for block in graph
    ]
    return FunctionCFG(function=get_function(func.start_ea), blocks=blocks)
