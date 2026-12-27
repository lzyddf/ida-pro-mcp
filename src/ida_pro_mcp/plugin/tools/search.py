"""Byte pattern search in IDB segments."""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Annotated

import ida_bytes
import ida_idaapi
import ida_segment
import idautils

from ..doc import Doc
from ..errors import IDAError, IDAErrorKind
from ..format import format_ea, parse_ea
from ..ida_sync import idaread
from ..memory import read_exact
from ..models import ByteSearchResult
from ..ranges import validate_range
from ..registry import jsonrpc


def _parse_pattern(pattern: str) -> tuple[bytes, bytes]:
    image = bytearray()
    mask = bytearray()
    for part in pattern.split():
        token = "??" if part == "?" else part
        if len(token) % 2 or re.fullmatch(r"[0-9a-fA-F?]+", token) is None:
            raise IDAError("Expected hex byte pairs or wildcard pairs in pattern", IDAErrorKind.INVALID_INPUT)
        for index in range(0, len(token), 2):
            pair = token[index:index + 2]
            image.append(int(pair.replace("?", "0"), 16))
            mask.append((0xf0 if pair[0] != "?" else 0) | (0x0f if pair[1] != "?" else 0))
    if not image:
        raise IDAError("Byte pattern must contain at least one byte", IDAErrorKind.INVALID_INPUT)
    return bytes(image), bytes(mask)


def _segment_ranges(start: int, end: int, name: str | None) -> Iterator[tuple[int, int]]:
    if name is None:
        segments = (ida_segment.getseg(ea) for ea in idautils.Segments())
    else:
        segment = ida_segment.get_segm_by_name(name)
        if segment is None:
            raise IDAError(f"Segment {name!r} not found", IDAErrorKind.NOT_FOUND)
        segments = iter((segment,))

    for segment in segments:
        if segment is None:
            continue
        lo, hi = max(start, segment.start_ea), min(end, segment.end_ea)
        if lo < hi:
            yield lo, hi


def _matches(image: bytes, mask: bytes, start: int, end: int, segment: str | None) -> Iterator[int]:
    size = len(image)
    flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW | ida_bytes.BIN_SEARCH_BITMASK
    for begin, stop in _segment_ranges(start, end, segment):
        cursor = begin
        while cursor + size <= stop:
            match = ida_bytes.find_bytes(image, cursor, range_end=stop, mask=mask, flags=flags)
            if match == ida_idaapi.BADADDR or match < cursor or match + size > stop:
                break
            # A wildcard can match bytes that have no value in the database.
            try:
                read_exact(match, size)
            except IDAError:
                cursor = ida_bytes.next_inited(match, stop)
                if cursor == ida_idaapi.BADADDR or cursor <= match:
                    break
                continue
            yield match
            cursor = match + 1


@jsonrpc
@idaread
def find_bytes(
    pattern: Annotated[str, Doc("Hex bytes with optional wildcards, e.g. '10 ?? 3? ?0'")],
    start_address: Annotated[str | None, Doc("Inclusive start address or next_address from a previous result")] = None,
    end_address: Annotated[str | None, Doc("Exclusive end address in hex")] = None,
    segment: Annotated[str | None, Doc("Optional IDA segment name as shown by list_segments")] = None,
    limit: Annotated[int, Doc("Maximum number of matches to return", gt=0)] = 100,
) -> ByteSearchResult:
    """Find overlapping byte pattern matches in loaded segments and return a continuation address."""
    image, mask = _parse_pattern(pattern)
    start = parse_ea(start_address) if start_address is not None else 0
    end = parse_ea(end_address) if end_address is not None else ida_idaapi.BADADDR
    validate_range(start, end)

    addresses: list[str] = []
    for match in _matches(image, mask, start, end, segment):
        if len(addresses) == limit:
            return ByteSearchResult(addresses=addresses, next_address=format_ea(match))
        addresses.append(format_ea(match))
    return ByteSearchResult(addresses=addresses, next_address=None)
