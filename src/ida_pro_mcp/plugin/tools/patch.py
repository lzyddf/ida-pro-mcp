"""MCP tools for applying, inspecting, and reverting IDB patches."""
from __future__ import annotations

from typing import Annotated

import ida_idaapi
import idautils

from .. import patches
from ..doc import Doc
from ..errors import IDAError, IDAErrorKind
from ..format import format_ea, format_hex, parse_ea
from ..ida_sync import idaread, idawrite
from ..models import Page, PatchedByte, PatchResult
from ..params import AddressParam, PageCountParam, PageOffsetParam
from ..ranges import validate_range
from ..registry import jsonrpc, unsafe
from ._helpers import paginate


def _parse_hex_bytes(text: str, parameter: str) -> bytes:
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise IDAError(f"{parameter} must contain complete hex byte pairs", IDAErrorKind.INVALID_INPUT) from exc
    if not raw:
        raise IDAError(f"{parameter} must contain at least one byte", IDAErrorKind.INVALID_INPUT)
    return raw


def _assemble_instructions(start: int, instructions: list[str]) -> bytes:
    result = bytearray()
    for instruction in instructions:
        ea = start + len(result)
        validate_range(ea, ea + 1, label="patch")
        ok, raw = idautils.Assemble(ea, instruction)
        if not ok or not raw:
            raise IDAError(
                f"Failed to assemble at {format_ea(ea)}: {raw or instruction}. "
                "Use patch_bytes if the processor's IDA assembler is unavailable.",
                IDAErrorKind.PARSE_FAILED,
            )
        result.extend(raw)
    return bytes(result)


@jsonrpc
@idawrite
@unsafe
def patch_bytes(
    address: AddressParam,
    hex_bytes: Annotated[
        str, Doc("Replacement bytes in compact or space-separated hex, e.g. '0102' or '01 02'")
    ],
    expected_hex: Annotated[str | None, Doc("Optional current bytes that must match before applying the patch")] = None,
) -> PatchResult:
    """Patch initialized bytes in the IDB and return the before and after bytes in hex."""
    ea = parse_ea(address)
    replacement = _parse_hex_bytes(hex_bytes, "hex_bytes")
    expected = _parse_hex_bytes(expected_hex, "expected_hex") if expected_hex is not None else None
    before = patches.apply_bytes(ea, replacement, expected)
    return PatchResult(address=format_ea(ea), before=before.hex(), after=replacement.hex())


@jsonrpc
@idawrite
@unsafe
def patch_address_assembles(
    address: AddressParam,
    instructions: Annotated[str, Doc("Assembly instructions separated by ';' or newlines")],
) -> str:
    """Assemble every instruction with IDA's processor module, then apply one IDB patch."""
    ea = parse_ea(address)
    pieces = [piece.strip() for piece in instructions.replace(";", "\n").splitlines() if piece.strip()]
    if not pieces:
        raise IDAError("No instructions provided", IDAErrorKind.INVALID_INPUT)
    patches.apply_bytes(ea, _assemble_instructions(ea, pieces))
    return f"Patched {len(pieces)} instructions"


@jsonrpc
@idaread
def list_patches(
    start_address: Annotated[str | None, Doc("Inclusive start address in hex")] = None,
    end_address: Annotated[str | None, Doc("Exclusive end address in hex")] = None,
    offset: PageOffsetParam = 0,
    count: PageCountParam = 100,
) -> Page[PatchedByte]:
    """List patched bytes with original and current values and their input file offsets, when available."""
    start = parse_ea(start_address) if start_address is not None else 0
    end = parse_ea(end_address) if end_address is not None else ida_idaapi.BADADDR
    page = paginate(patches.collect_patches(start, end), offset, count)
    records = [
        PatchedByte(
            address=format_ea(patch.address),
            file_offset=format_hex(patch.file_offset) if patch.file_offset >= 0 else None,
            original=f"{patch.original:02x}",
            patched=f"{patch.patched:02x}",
        )
        for patch in page["data"]
    ]
    return Page(data=records, total=page["total"], next_offset=page["next_offset"])


@jsonrpc
@idawrite
@unsafe
def revert_patches(
    address: AddressParam,
    size: Annotated[int, Doc("Number of bytes in the range to restore", gt=0)],
) -> int:
    """Restore IDB patches in the range to their original bytes and return the number reverted."""
    start = parse_ea(address)
    return patches.revert_range(start, start + size)
