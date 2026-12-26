"""Local IDB reanalysis and explicit rebuilding of code items."""
from __future__ import annotations

from typing import Annotated

import ida_auto
import ida_bytes
import ida_funcs
import idautils

from ..decomp import invalidate_decompiler_cache
from ..doc import Doc
from ..errors import IDAError, IDAErrorKind, ensure_ok
from ..format import format_ea, parse_ea
from ..ida_sync import idawrite
from ..models import RangeAnalysisResult
from ..ranges import validate_range
from ..registry import jsonrpc, unsafe


def _validate_code_rebuild(start: int, end: int) -> None:
    if ida_bytes.get_item_head(start) != start or ida_bytes.get_item_end(end - 1) != end:
        raise IDAError("Rebuild range must align with existing item boundaries", IDAErrorKind.INVALID_INPUT)

    for ea in idautils.Heads(start, end):
        # Undefining a function entry can remove the function from the database.
        func = ida_funcs.get_func(ea)
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)) or (func is not None and func.start_ea == ea):
            raise IDAError(
                f"Rebuild range includes a data item or function entry at {format_ea(ea)}",
                IDAErrorKind.INVALID_INPUT,
            )

    ea = start
    while ea < end:
        insn = idautils.DecodeInstruction(ea)
        if insn is None or not 0 < insn.size <= end - ea:
            raise IDAError(
                f"Cannot decode a complete instruction within the range at {format_ea(ea)}",
                IDAErrorKind.INVALID_INPUT,
            )
        ea += insn.size


@jsonrpc
@idawrite
@unsafe
def reanalyse_range(
    start_address: Annotated[str, Doc("Inclusive start address in hex")],
    end_address: Annotated[str, Doc("Exclusive end address in hex")],
    rebuild_code: Annotated[bool, Doc("Undefine and rebuild complete instructions inside the range")] = False,
) -> RangeAnalysisResult:
    """Run IDA autoanalysis for an address range, optionally rebuilding instruction boundaries."""
    start, end = parse_ea(start_address), parse_ea(end_address)
    validate_range(start, end)
    if not ida_bytes.is_mapped(start) or not ida_bytes.is_mapped(end - 1):
        raise IDAError("Reanalysis range endpoints must be mapped in the IDB", IDAErrorKind.NOT_FOUND)
    if rebuild_code:
        _validate_code_rebuild(start, end)

    try:
        if rebuild_code:
            flags = ida_bytes.DELIT_SIMPLE | ida_bytes.DELIT_NOTRUNC
            ensure_ok(ida_bytes.del_items(start, flags, end - start), "IDA could not undefine the code items")
        ensure_ok(ida_auto.plan_and_wait(start, end) == 1, "IDA interrupted range reanalysis")
    finally:
        invalidate_decompiler_cache()

    return RangeAnalysisResult(start=format_ea(start), end=format_ea(end), rebuilt_code=rebuild_code)
