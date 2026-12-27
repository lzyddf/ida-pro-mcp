"""Structure / UDT inspection tools."""
from __future__ import annotations

import logging

import ida_typeinf

from ..errors import IDAError, IDAErrorKind, ensure_ok
from ..format import format_ea, format_hex, format_padded_hex, parse_ea
from ..ida_sync import idaread
from ..memory import read_bitfield, read_exact, read_fixed_int, read_pointer
from ..models import (
    Page,
    StructureAtAddress,
    StructureDefinition,
    StructureMember,
    StructureMemberValue,
)
from ..params import (
    AddressParam,
    FilterParam,
    PageCountParam,
    PageOffsetParam,
    StructureNameParam,
)
from ..registry import jsonrpc
from ._helpers import indexed_page
from .listings import type_by_ordinal, type_index

logger = logging.getLogger(__name__)


def _member_span(member) -> tuple[int, int, dict[str, int]]:
    offset, bit = divmod(member.offset, 8)
    bits = member.size
    extras = {"bit_offset": bit, "bit_size": bits} if member.is_bitfield() else {}
    size = (bit + bits + 7) // 8 if bits > 0 else 0
    return offset, size, extras


def _udt_members(tif: ida_typeinf.tinfo_t) -> list[StructureMember]:
    udt = ida_typeinf.udt_type_data_t()
    if not tif.get_udt_details(udt):
        return []
    result = []
    for member in udt:
        offset, size, bits = _member_span(member)
        result.append(StructureMember(
            name=member.name, offset=format_hex(offset), size=format_hex(size), type=str(member.type), **bits,
        ))
    return result


def _resolve_named_udt(name: str) -> ida_typeinf.tinfo_t:
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, name):
        raise IDAError(f"Structure '{name}' not found", IDAErrorKind.NOT_FOUND)
    if not tif.is_udt():
        raise IDAError(f"'{name}' is not a user-defined type", IDAErrorKind.INVALID_INPUT)
    return tif


@jsonrpc
@idaread
def list_structures(
    offset: PageOffsetParam = 0,
    count: PageCountParam = 100,
    filter: FilterParam = "",
) -> Page[StructureDefinition]:
    """List defined structures (paginated, optionally filtered by name)"""
    needle = filter.casefold()
    rows = [(ordinal, name) for ordinal, name, udt in type_index() if udt and needle in name.casefold()]

    def render(index: int) -> StructureDefinition:
        ordinal, name = rows[index]
        tif = type_by_ordinal(ordinal)
        return StructureDefinition(name=name, size=format_hex(tif.get_size()), members=_udt_members(tif))

    return indexed_page(len(rows), offset, count, render)


@jsonrpc
@idaread
def get_structure(name: StructureNameParam) -> StructureDefinition:
    """Get a single structure definition by name"""
    tif = _resolve_named_udt(name)
    return StructureDefinition(
        name=name,
        size=format_hex(tif.get_size()),
        members=_udt_members(tif),
    )


_DUMP_BYTES_LIMIT = 16


def _read_member_value(
    member_addr: int, member_type: ida_typeinf.tinfo_t, member_size: int,
    *, bit_offset: int = 0, bit_size: int | None = None,
) -> str:
    if member_size <= 0 or member_size == ida_typeinf.BADSIZE:
        return "<unknown size>"
    try:
        if bit_size is not None:
            raw = read_bitfield(member_addr, bit_offset, bit_size)
            details = ida_typeinf.bitfield_type_data_t()
            signed = member_type.get_bitfield_details(details) and not details.is_unsigned
            value = raw - (1 << bit_size) if signed and raw & (1 << (bit_size - 1)) else raw
            return f"{format_padded_hex(raw, (bit_size + 7) // 8)} ({value})"
        if member_type.is_ptr():
            return format_padded_hex(read_pointer(member_addr, member_size), member_size)

        value = read_fixed_int(member_addr, member_size)
        if value is not None:
            return f"{format_padded_hex(value, member_size)} ({value})"

        chunk_size = min(member_size, _DUMP_BYTES_LIMIT)
        chunk = read_exact(member_addr, chunk_size)
        formatted = " ".join(f"{b:02X}" for b in chunk)
        return f"[{formatted}{'...' if member_size > _DUMP_BYTES_LIMIT else ''}]"
    except Exception as e:
        logger.debug("failed to read member at %#x: %s", member_addr, e)
        return "<failed to read>"


@jsonrpc
@idaread
def get_structure_at_address(
    address: AddressParam,
    struct_name: StructureNameParam,
) -> StructureAtAddress:
    """Read structure field values at a specific address"""
    addr = parse_ea(address)
    tif = _resolve_named_udt(struct_name)

    udt_data = ida_typeinf.udt_type_data_t()
    ensure_ok(tif.get_udt_details(udt_data), "Failed to get structure details")

    members: list[StructureMemberValue] = []
    for member in udt_data:
        offset_bytes, member_size, bits = _member_span(member)
        member_addr = addr + offset_bytes

        info: StructureMemberValue = {
            "name": member.name,
            "offset": format_ea(offset_bytes),
            "type": str(member.type),
            "size": int(member_size),
            "value": _read_member_value(member_addr, member.type, member_size, **bits),
            **bits,
        }
        if member.type.is_udt():
            info["is_nested_udt"] = True
        members.append(info)

    return StructureAtAddress(
        struct_name=struct_name,
        address=format_ea(addr),
        members=members,
    )
