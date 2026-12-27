"""Local IDB reanalysis and explicit rebuilding of code items."""
from __future__ import annotations

from typing import Annotated

import ida_auto
import ida_bytes
import ida_funcs
import ida_undo
import idautils

from ..decomp import invalidate_decompiler_cache
from ..doc import Doc
from ..errors import IDAError, IDAErrorKind, ensure_ok
from ..format import format_ea, parse_ea
from ..ida_sync import idawrite
from ..memory import read_instruction
from ..models import RangeAnalysisResult
from ..ranges import validate_range
from ..registry import jsonrpc, unsafe


def _validate_code_rebuild(start: int, end: int) -> list[tuple[int, int]]:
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

    read_instruction(start, end - start)
    expected = []
    ea = start
    while ea < end:
        insn = idautils.DecodeInstruction(ea)
        if insn is None or not 0 < insn.size <= end - ea:
            raise IDAError(
                f"Cannot decode a complete instruction within the range at {format_ea(ea)}",
                IDAErrorKind.INVALID_INPUT,
            )
        expected.append((ea, insn.size))
        ea += insn.size
    return expected


def _rebuild_code(start: int, end: int, expected: list[tuple[int, int]]) -> None:
    ensure_ok(ida_undo.create_undo_point(b"Rebuild instructions"), "IDA undo is required to rebuild code safely")
    try:
        flags = ida_bytes.DELIT_SIMPLE | ida_bytes.DELIT_NOTRUNC
        ensure_ok(ida_bytes.del_items(start, flags, end - start), "IDA could not undefine the code items")
        ensure_ok(ida_auto.plan_and_wait(start, end) == 1, "IDA interrupted range reanalysis")
        for ea, size in expected:
            ensure_ok(
                ida_bytes.is_code(ida_bytes.get_flags(ea)) and ida_bytes.get_item_size(ea) == size,
                f"IDA did not rebuild the expected instruction at {format_ea(ea)}",
            )
    except Exception as exc:
        restored = ida_undo.perform_undo()
        detail = "original items restored" if restored else "IDA rollback failed"
        raise IDAError(f"{exc} ({detail})", IDAErrorKind.OPERATION_FAILED) from exc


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
    expected = _validate_code_rebuild(start, end) if rebuild_code else None
    try:
        if expected is not None:
            _rebuild_code(start, end, expected)
        else:
            ensure_ok(ida_auto.plan_and_wait(start, end) == 1, "IDA interrupted range reanalysis")
    finally:
        invalidate_decompiler_cache()

    return RangeAnalysisResult(start=format_ea(start), end=format_ea(end), rebuilt_code=rebuild_code)
