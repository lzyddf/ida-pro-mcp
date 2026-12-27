"""Validated read-only ELF function extents. Never create or replace an IDB function."""
from __future__ import annotations

import hashlib
from bisect import bisect_right
from dataclasses import dataclass

import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
import ida_loader
import idautils
import idc

from .elf_layout import ElfLayout


@dataclass(frozen=True)
class SymbolRange:
    start_ea: int
    end_ea: int


class SymbolRanges:
    def __init__(self, spans: list[SymbolRange]):
        self.by_start = {span.start_ea: span for span in spans}
        self.starts = sorted(self.by_start)

    def find(self, ea: int) -> SymbolRange | None:
        index = bisect_right(self.starts, ea) - 1
        if index >= 0:
            span = self.by_start[self.starts[index]]
            if ea < span.end_ea:
                return span
        return None


def avr_entry(layout: ElfLayout) -> SymbolRange | None:
    if not layout.avr_entry:
        return None
    offset, length = layout.avr_entry
    start = ida_loader.get_fileregion_ea(offset)
    if start == ida_idaapi.BADADDR:
        # Some loaders map a zero-based text section from the start of the
        # file. Accept a section-relative mapping only with identical bytes.
        for va, size, base in layout.avr_sections:
            delta = offset - base
            if 0 <= delta <= size - length and delta % 2 == 0:
                candidate = va + delta // 2
                raw = ida_bytes.get_bytes(candidate, length)
                if raw and hashlib.sha256(raw).digest() == layout.avr_entry_digest:
                    start = candidate
                    break
    if start == ida_idaapi.BADADDR or not ida_bytes.is_code(ida_bytes.get_flags(start)):
        return None
    width = ida_bytes.bytesize(start)
    if width != 2 or length % width or not idc.get_name(start):
        return None
    end = start + length // width
    mapped = ida_loader.get_fileregion_offset(start)
    if mapped < 0 or ida_loader.get_fileregion_offset(end - 1) != mapped + length - width:
        return None
    first = ida_funcs.get_func(start)
    inside = ida_funcs.get_next_fchunk(start)
    if inside and inside.start_ea < end:
        split = inside.start_ea
        if (
            split != ida_ida.inf_get_start_ea() or inside.end_ea != end
            or inside.flags & ida_funcs.FUNC_TAIL
            or ida_funcs.calc_func_size(inside) != end - split
            or offset + (split - start) * width in layout.function_sizes
            or next(iter(idautils.CodeRefsTo(split, 0)), None) is not None
        ):
            return None
        if first and (
            first.start_ea != start or first.end_ea != split
            or not ida_bytes.is_flow(ida_bytes.get_flags(split))
            or ida_funcs.calc_func_size(first) != split - start
        ):
            return None
    elif first:
        return None
    return SymbolRange(start, end)


def ppc_ranges(layout: ElfLayout) -> list[SymbolRange]:
    """Fill missing ELFv2 bodies only when no other function claims their range."""
    spans = []
    offsets = sorted(layout.function_sizes)
    for offset, local_offset in layout.local_entries.items():
        length = layout.function_sizes.get(offset)
        if not length:
            continue
        next_index = bisect_right(offsets, offset)
        if next_index < len(offsets) and offsets[next_index] < offset + length:
            continue
        start = ida_loader.get_fileregion_ea(offset)
        if start == ida_idaapi.BADADDR:
            continue
        local = start + local_offset - offset
        end = start + length
        if (
            local >= end or ida_funcs.get_func(local)
            or not ida_bytes.is_code(ida_bytes.get_flags(start))
            or not ida_bytes.is_code(ida_bytes.get_flags(local))
            or not idc.get_name(start)
            or ida_loader.get_fileregion_offset(local) != local_offset
            or ida_loader.get_fileregion_offset(end - 1) != offset + length - 1
        ):
            continue
        head = ida_funcs.get_func(start)
        if head and (head.start_ea != start or head.end_ea != local):
            continue
        following = ida_funcs.get_next_fchunk(start)
        if following and following.start_ea < end:
            continue
        spans.append(SymbolRange(start, end))
    return spans
