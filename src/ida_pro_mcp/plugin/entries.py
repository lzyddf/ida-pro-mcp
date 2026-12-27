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
import idc

from .caches import cached_rows, invalidate_all
from .elf_layout import ElfLayout, read_layout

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


@dataclass(frozen=True)
class SymbolRange:
    """Read-only bounds when the AVR loader treated the ELF entry as a word address."""
    start_ea: int
    end_ea: int


@cached_rows
def _avr_entry() -> SymbolRange | None:
    if not _layout.avr_entry:
        return None
    offset, length = _layout.avr_entry
    start = ida_loader.get_fileregion_ea(offset)
    if start == ida_idaapi.BADADDR or not ida_bytes.is_code(ida_bytes.get_flags(start)):
        return None
    width = ida_bytes.bytesize(start)
    if width != 2 or length % width or ida_funcs.get_func(start) or not idc.get_name(start):
        return None
    end = start + length // width
    # Confirm the extent using the loader's reverse mapping, also after rebasing.
    if ida_loader.get_fileregion_offset(end - 1) != offset + length - width:
        return None
    # Some loaders create a spurious start in the middle of the true ELF
    # entry. Never absorb an independent function defined in the database.
    current = ida_funcs.get_next_func(start)
    if current and current.start_ea < end and (
        current.start_ea != ida_ida.inf_get_start_ea() or current.end_ea != end
    ):
        return None
    return SymbolRange(start, end)


def symbol_range(ea: int) -> SymbolRange | None:
    span = _avr_entry()
    return span if span and span.start_ea <= ea < span.end_ea else None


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
    extra = _avr_entry()
    starts = {
        ea for ea in idautils.Functions()
        if ea not in split and not (extra and extra.start_ea <= ea < extra.end_ea)
    }
    if extra:
        starts.add(extra.start_ea)
    return sorted(starts)


def function_count() -> int:
    if entry_map().split or _avr_entry():
        return len(_logical_starts())
    return ida_funcs.get_func_qty()


def function_start(index: int) -> int:
    if entry_map().split or _avr_entry():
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
