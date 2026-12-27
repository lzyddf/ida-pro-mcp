"""Read optional processor-specific ELF metadata missing from IDA's function API."""
from __future__ import annotations

import hashlib
import mmap
import struct
from dataclasses import dataclass, field
from pathlib import Path

# ELF machine IDs and section types.
EM_PPC64 = 21
EM_SPARCV9 = 43
EM_AVR = 83
EM_MSP430 = 105
SHT_SYMTAB = 2
SHT_DYNSYM = 11
SHF_EXECINSTR = 4
SHT_MSP430_ATTRIBUTES = 0x70000003


@dataclass
class ElfLayout:
    # File offsets, independent of the current IDB image base.
    local_entries: dict[int, int] = field(default_factory=dict)
    # Executable sections as (link address, size in octets, file offset).
    avr_sections: list[tuple[int, int, int]] = field(default_factory=list)
    data_pointer_bits: int | None = None
    object_sizes: dict[int, int] = field(default_factory=dict)
    function_sizes: dict[int, int] = field(default_factory=dict)
    avr_entry: tuple[int, int] | None = None
    avr_entry_digest: bytes | None = None


def _msp430_pointer_bits(data: bytes | mmap.mmap, start: int = 0, end: int | None = None) -> int | None:
    """Walk bounded vendor and file subsections without copying the attribute section."""
    end = len(data) if end is None else end
    if start >= end or data[start] != ord("A"):
        return None
    pos = start + 1
    while pos + 4 <= end:
        stop = pos + int.from_bytes(data[pos:pos + 4], "little")
        if stop <= pos + 4 or stop > end:
            return None
        vendor = pos + 4
        pos = stop
        if vendor + 7 > stop or data[vendor:vendor + 7] != b"mspabi\0":
            continue
        sub = vendor + 7
        while sub + 5 <= stop:
            kind = data[sub]
            limit = sub + int.from_bytes(data[sub + 1:sub + 5], "little")
            if limit < sub + 5 or limit > stop:
                break
            if kind == 1:
                for attr in range(sub + 5, limit - 1, 2):
                    tag, value = data[attr:attr + 2]
                    if tag == 8:
                        return {1: 16, 2: 32, 3: 32}.get(value)
                    if tag not in {4, 6, 10} or value >= 128:
                        break
            sub = limit
    return None


def parse_layout(data: bytes | mmap.mmap) -> ElfLayout:
    layout = ElfLayout()
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return layout
    wide = data[4] == 2
    order = "<" if data[5] == 1 else ">"
    header = struct.Struct(order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"))
    section = struct.Struct(order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII"))
    if len(data) < 16 + header.size:
        return layout
    fields = header.unpack_from(data, 16)
    machine, table, flags, stride, count = fields[1], fields[5], fields[6], fields[10], fields[11]
    if stride < section.size or table + count * stride > len(data):
        return layout
    sections = [section.unpack_from(data, table + i * stride) for i in range(count)]
    for sec in sections:
        kind, attrs, va, offset, size = sec[1:6]
        if offset + size > len(data):
            continue
        if machine == EM_AVR and kind == 1 and attrs & SHF_EXECINSTR:
            layout.avr_sections.append((va, size, offset))
            layout.data_pointer_bits = 16
        elif machine == EM_MSP430 and kind == SHT_MSP430_ATTRIBUTES:
            layout.data_pointer_bits = _msp430_pointer_bits(data, offset, offset + size) or layout.data_pointer_bits
        if kind not in (SHT_SYMTAB, SHT_DYNSYM):
            continue
        symbol = struct.Struct(order + ("IBBHQQ" if wide else "IIIBBH"))
        if sec[9] != symbol.size or size % symbol.size:
            continue
        for pos in range(offset, offset + size, symbol.size):
            values = symbol.unpack_from(data, pos)
            if wide:
                _, info, other, index, address, length = values
            else:
                _, address, length, info, other, index = values
            if not 0 < index < count:
                continue
            owner = sections[index]
            within = address - owner[3]
            if owner[1] != 1 or owner[4] + owner[5] > len(data) or not 0 <= within < owner[5]:
                continue
            entry = owner[4] + within
            if (
                machine in (EM_AVR, EM_MSP430, EM_SPARCV9) and info & 15 == 1
                and length in (1, 2, 4, 8) and within + length <= owner[5]
            ):
                layout.object_sizes[entry] = length
            if info & 15 != 2 or not owner[2] & SHF_EXECINSTR:
                continue
            if machine in (EM_AVR, EM_PPC64) and length and within + length <= owner[5]:
                layout.function_sizes[entry] = min(length, layout.function_sizes.get(entry, length))
            if machine == EM_AVR and address == fields[3] and length and within + length <= owner[5]:
                layout.avr_entry = (entry, length)
                layout.avr_entry_digest = hashlib.sha256(memoryview(data)[entry:entry + length]).digest()
            elif machine == EM_PPC64 and wide and flags & 3 == 2:
                # ELFv2 STO_PPC64_LOCAL is encoded in the top three st_other bits.
                delta = (1 << (other >> 5)) & ~3
                if delta and (not length or delta < length) and within + delta < owner[5]:
                    layout.local_entries[entry] = entry + delta
    return layout


def read_layout(path: str, expected_sha256: bytes | None) -> ElfLayout:
    """Use only the exact original image. An IDB can outlive its input file."""
    if path and expected_sha256:
        try:
            with Path(path).open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                if data[:4] == b"\x7fELF" and hashlib.sha256(data).digest() == expected_sha256:
                    return parse_layout(data)
        except (OSError, ValueError, OverflowError):
            pass
    return ElfLayout()
