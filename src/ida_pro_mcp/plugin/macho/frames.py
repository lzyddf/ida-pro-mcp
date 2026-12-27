"""Read LSDA pointers from common z-augmented .eh_frame CIEs and FDEs."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from .reader import Buffer, Image, MachOError, Section, uleb

OMIT = 0xFF
PC_RELATIVE = 0x10
_WIDTHS = {2: 2, 3: 4, 4: 8, 10: 2, 11: 4, 12: 8}


def encoded(data: Buffer, pos: int, end: int, encoding: int, image: Image) -> tuple[int, int]:
    """Read the representation only. Relative bases are applied by the caller."""
    if encoding == 1:
        return uleb(data, pos, end)
    width = image.bits // 8 if encoding == 0 else _WIDTHS.get(encoding)
    if not width or pos + width > end:
        raise MachOError("Unsupported or truncated encoded field")
    value = int.from_bytes(data[pos:pos + width], "little" if image.order == "<" else "big",
                           signed=encoding >= 10)
    return value, pos + width


def pointer(data, pos, end, encoding, image, section):
    if encoding & 0xF0 not in (0, PC_RELATIVE):
        raise MachOError("Unsupported relative or indirect pointer")
    value, after = encoded(data, pos, end, encoding & 15, image)
    if value == 0:
        return None, after
    if encoding & PC_RELATIVE:
        # Mach-O can encode a negative displacement with the native pointer format.
        if encoding == PC_RELATIVE and value >= 1 << (image.bits - 1):
            value -= 1 << image.bits
        return section.start + pos - section.offset + value, after
    return value - image.preferred_base, after


@dataclass(frozen=True)
class _CIE:
    pc: int = 0
    lsda: int = OMIT


def _cie(data, pos, end, image):
    if pos >= end or data[pos] not in (1, 3):
        raise MachOError("Unsupported CIE version")
    version = data[pos]
    pos += 1
    stop = data.find(b"\0", pos, end)
    if stop < 0:
        raise MachOError("Truncated CIE augmentation")
    tags = data[pos:stop]
    if not tags:
        return _CIE()
    if not tags.startswith(b"z"):
        raise MachOError("Unsupported CIE augmentation")
    _, pos = uleb(data, stop + 1, end)  # code alignment
    _, pos = uleb(data, pos, end)  # skip signed data alignment
    pos = pos + 1 if version == 1 else uleb(data, pos, end)[1]
    size, pos = uleb(data, pos, end)
    limit = pos + size
    if limit > end:
        raise MachOError("Truncated CIE payload")
    pc, lsda = 0, OMIT
    for tag in tags[1:]:
        if tag in b"SB":
            continue
        if pos >= limit or tag not in b"RLP":
            raise MachOError("Unknown or incomplete CIE field")
        mode = data[pos]
        pos += 1
        if tag == ord("P"):
            _, pos = encoded(data, pos, limit, mode & 15, image)  # never follow personality pointers
        elif tag == ord("L"):
            lsda = mode
        else:
            pc = mode
    return _CIE(pc, lsda)


def frame_descriptors(data: Buffer, image: Image, section: Section, problems: Counter) -> dict[int, int]:
    pos, end = section.offset, section.offset + section.size
    entries, cies = {}, {}
    while pos < end:
        record = pos
        size, pos = encoded(data, pos, end, 3, image)
        if not size:
            break
        stop = pos + size
        if size < 4 or stop > end:
            raise MachOError("Invalid or unsupported frame record length")
        relative_to = pos
        cie, pos = encoded(data, pos, stop, 3, image)
        try:
            if not cie:
                cies[record] = _cie(data, pos, stop, image)
            elif (desc := cies.get(relative_to - cie)) is None:
                problems["FDE references an unavailable CIE"] += 1
            elif desc.lsda != OMIT:
                fn, pos = pointer(data, pos, stop, desc.pc, image, section)
                length, pos = encoded(data, pos, stop, desc.pc & 15, image)
                payload, pos = uleb(data, pos, stop)
                if pos + payload > stop:
                    raise MachOError("Truncated FDE payload")
                lsda, _ = pointer(data, pos, pos + payload, desc.lsda, image, section)
                if lsda is not None:
                    code = image.code(fn) if fn is not None else None
                    if not code or length <= 0 or fn + length > code.end or fn in entries:
                        raise MachOError("Invalid or duplicate FDE range")
                    entries[fn] = lsda
        except MachOError as exc:
            problems[str(exc)] += 1
        pos = stop
    return entries
