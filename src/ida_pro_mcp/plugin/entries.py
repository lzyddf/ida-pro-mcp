"""Map IDA's physical functions and processor entry points to logical analysis units."""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
import ida_loader
import ida_nalt
import idautils

from .caches import cached_rows, invalidate_all
from .elf_layout import ElfLayout, read_layout
from .symbol_bounds import SymbolRange, SymbolRanges, avr_entry, ppc_ranges

_layout = ElfLayout()


def initialize() -> None:
    """Read immutable file metadata once, after IDA has selected its processor."""
    global _layout
    _layout = ElfLayout()
    if ida_ida.inf_get_procname().lower() in {"ppc", "ppcl", "avr", "msp430", "sparc", "sparcb"}:
        try:
            digest = ida_nalt.retrieve_input_file_sha256()
        except (RuntimeError, ValueError):
            digest = None
        _layout = read_layout(ida_nalt.get_input_file_path(), digest)
    invalidate_all()


def data_pointer_bits() -> int | None:
    return _layout.data_pointer_bits


def object_size(ea: int) -> int | None:
    if _layout.object_sizes:
        return _layout.object_sizes.get(ida_loader.get_fileregion_offset(ea))
    return None


@cached_rows
def _symbols() -> SymbolRanges:
    spans = ppc_ranges(_layout) if _layout.local_entries else []
    if extra := avr_entry(_layout):
        spans.append(extra)
    return SymbolRanges(spans)


def symbol_range(ea: int) -> SymbolRange | None:
    return _symbols().find(ea)


@dataclass
class Entries:
    local: dict[int, int] = field(default_factory=dict)
    # Only entries IDA actually split off are omitted from the logical listing.
    split: dict[int, int] = field(default_factory=dict)


@cached_rows
def entry_map() -> Entries:
    result = Entries()
    for global_offset, local_offset in _layout.local_entries.items():
        start = ida_loader.get_fileregion_ea(global_offset)
        local = ida_loader.get_fileregion_ea(local_offset)
        if ida_idaapi.BADADDR in (start, local) or local - start != local_offset - global_offset:
            continue
        if start in _symbols().by_start:
            result.local[start] = local
            continue
        head = ida_funcs.get_func(start)
        body = ida_funcs.get_func(local)
        if head is None or body is None or head.start_ea != start:
            continue
        if body.start_ea == local and head.end_ea == local:
            result.split[local] = start
        elif body.start_ea != start:
            continue
        result.local[start] = local
    return result


def canonical(start: int) -> int:
    return entry_map().split.get(start, start)


def parts(start: int) -> tuple[int, ...]:
    start = canonical(start)
    local = entry_map().local.get(start)
    if local is not None and local in entry_map().split:
        return start, local
    return (start,)


def body_address(start: int) -> int:
    return parts(start)[-1]


def containing_functions(ea: int) -> tuple[int, ...]:
    """Expand a shared tail to all its parents, preserving ordinary lookup for non-tails."""
    chunk = ida_funcs.get_fchunk(ea)
    if chunk and chunk.flags & ida_funcs.FUNC_TAIL:
        parents = dict.fromkeys(canonical(start) for start in ida_funcs.func_parent_iterator_t(chunk))
        if parents:
            return tuple(parents)
    return (ea,)


def function_items(start: int) -> Iterator[int]:
    span = symbol_range(start)
    if span and span.start_ea == start:
        yield from idautils.Heads(start, span.end_ea)
        return
    for part in parts(start):
        yield from idautils.FuncItems(part)


@cached_rows
def _logical_starts() -> list[int]:
    split = entry_map().split
    extra = _symbols()
    starts = {
        ea for ea in idautils.Functions()
        if ea not in split and not extra.find(ea)
    }
    starts.update(extra.starts)
    return sorted(starts)


def function_count() -> int:
    if entry_map().split or _symbols().starts:
        return len(_logical_starts())
    return ida_funcs.get_func_qty()


def function_start(index: int) -> int:
    if entry_map().split or _symbols().starts:
        return _logical_starts()[index]
    return ida_funcs.getn_func(index).start_ea


def call_destinations(start: int) -> Iterator[int]:
    """Include referenced internal labels as well as ABI-defined entry points."""
    start = canonical(start)
    yield start
    local = entry_map().local.get(start)
    if local is not None:
        yield local
    for ea in function_items(start):
        if ea != start and ea != local and ida_bytes.has_xref(ida_bytes.get_flags(ea)):
            yield ea


def avr_target(word_address: int) -> int | None:
    """Translate an unresolved AVR program address through the ELF code section."""
    for va, size, offset in _layout.avr_sections:
        delta = word_address * 2 - va
        if 0 <= delta < size:
            mapped = ida_loader.get_fileregion_ea(offset + delta)
            if mapped != ida_idaapi.BADADDR and ida_bytes.is_code(ida_bytes.get_flags(mapped)):
                return mapped
    return None


def has_avr_mapping() -> bool:
    return bool(_layout.avr_sections)
