"""Mach-O compact unwind LSDA index and Itanium ABI call-site tables."""
from __future__ import annotations

import struct
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field

from .frames import OMIT, encoded, frame_descriptors, pointer
from .reader import Buffer, Image, MachOError, Section, uleb


@dataclass(slots=True)
class LandingPad:
    owner: int
    address: int
    # Half-open protected range and raw LSDA action index (zero means cleanup).
    sites: list[tuple[int, int, int]] = field(default_factory=list)


@dataclass
class Unwind:
    source: str | None = None
    owners: dict[int, int] = field(default_factory=dict)
    pads: list[LandingPad] = field(default_factory=list)
    problems: Counter[str] = field(default_factory=Counter)
    decoded: int = 0

    @property
    def status(self) -> str:
        if self.problems:
            return "partial" if self.decoded else "unavailable"
        return "ok" if self.owners else "no_descriptors"


def descriptors(data: Buffer, image: Image, section: Section) -> dict[int, int]:
    """The sentinel index supplies the exclusive end of the last LSDA array."""
    base = section.offset
    if section.size < 28:
        raise MachOError("Truncated unwind header")
    version, _, _, _, _, index, count = struct.unpack_from(image.order + "7I", data, base)
    if version != 1 or count < 1 or index < 28 or index + count * 12 > section.size:
        raise MachOError("Invalid compact unwind index")
    first = struct.Struct(image.order + "III")
    row = struct.Struct(image.order + "II")
    owners = {}
    previous = None
    for i in range(count):
        start, _, lsda = first.unpack_from(data, base + index + i * first.size)
        if lsda > section.size:
            raise MachOError("LSDA index outside unwind section")
        if previous is not None:
            low, pos = previous
            if start < low or lsda < pos or (lsda - pos) % row.size:
                raise MachOError("Unordered or truncated LSDA index")
            for at in range(pos, lsda, row.size):
                function, offset = row.unpack_from(data, base + at)
                if not low <= function < start or function in owners:
                    raise MachOError("Ambiguous LSDA owner")
                owners[function] = offset
        previous = start, lsda
    return owners


def _pads(data: Buffer, image: Image, table: Section, fn: int, pos: int, limit: int) -> list[LandingPad]:
    code = image.code(fn)
    if not code or pos + 3 > limit:
        raise MachOError("Truncated LSDA header or invalid owner")
    lp_encoding = data[pos]
    pos += 1
    lp_base = fn
    if lp_encoding != OMIT:
        lp_base, pos = pointer(data, pos, limit, lp_encoding, image, table)
        if lp_base is None or pos >= limit:
            raise MachOError("Invalid LPStart")
    type_encoding = data[pos]
    pos += 1
    if type_encoding != OMIT:
        delta, pos = uleb(data, pos, limit)
        if pos + delta > limit:
            raise MachOError("Invalid LSDA type table offset")
    if pos >= limit:
        raise MachOError("Missing call-site encoding")
    encoding = data[pos]
    size, pos = uleb(data, pos + 1, limit)
    end = pos + size
    if end > limit:
        raise MachOError("Truncated call-site table")
    index = bisect_right(image.starts, fn)
    bound = min(code.end, image.starts[index]) if index < len(image.starts) else code.end
    pads: dict[int, LandingPad] = {}
    last = fn
    while pos < end:
        start, pos = encoded(data, pos, end, encoding, image)
        length, pos = encoded(data, pos, end, encoding, image)
        target, pos = encoded(data, pos, end, encoding, image)
        action, pos = uleb(data, pos, end)
        start += fn
        if start < last or length < 0 or start + length > bound:
            raise MachOError("Overlapping or out-of-range protected region")
        last = start + length
        if not target:
            continue
        address = lp_base + target
        if not fn <= address < bound or not length:
            raise MachOError("Landing pad outside owner or empty protected region")
        if address not in pads:
            pads[address] = LandingPad(fn, address)
        pads[address].sites.append((start, last, action))
    return list(pads.values())


def read_unwind(data: Buffer, image: Image) -> Unwind:
    result = Unwind()
    section = image.section("__unwind_info")
    if section:
        result.source = section.name
        try:
            result.owners = descriptors(data, image, section)
        except MachOError as exc:
            result.problems[str(exc)] += 1
    if not result.owners and (frames := image.section("__eh_frame")):
        result.source = frames.name
        try:
            result.owners = frame_descriptors(data, image, frames, result.problems)
        except MachOError as exc:
            result.problems[str(exc)] += 1
    if result.source is None:
        result.problems["No compact unwind or EH frame section"] += 1
    if not result.owners:
        return result
    table = image.section("__gcc_except_tab")
    if not table:
        result.problems["No LSDA section"] += 1
        return result
    offsets = Counter(result.owners.values())
    ordered = sorted(offsets)
    for fn, offset in result.owners.items():
        if offsets[offset] != 1 or not table.start <= offset < table.end:
            result.problems["Invalid or shared LSDA offset"] += 1
            continue
        i = bisect_right(ordered, offset)
        stop = min(table.end, ordered[i]) if i < len(ordered) else table.end
        pos = table.offset + offset - table.start
        try:
            result.pads.extend(_pads(data, image, table, fn, pos, pos + stop - offset))
            result.decoded += 1
        except MachOError as exc:
            result.problems[str(exc)] += 1
    return result
