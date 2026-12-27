"""Bounded readers for Mach-O load commands, executable sections and function starts."""
from __future__ import annotations

import struct
from bisect import bisect_right
from dataclasses import dataclass
from mmap import mmap

Buffer = bytes | mmap
THIN = {
    b"\xce\xfa\xed\xfe": ("<", 32), b"\xcf\xfa\xed\xfe": ("<", 64),
    b"\xfe\xed\xfa\xce": (">", 32), b"\xfe\xed\xfa\xcf": (">", 64),
}
FAT = {
    b"\xca\xfe\xba\xbe": (">", False), b"\xbe\xba\xfe\xca": ("<", False),
    b"\xca\xfe\xba\xbf": (">", True), b"\xbf\xba\xfe\xca": ("<", True),
}
LC_SEGMENT, LC_SEGMENT_64, LC_FUNCTION_STARTS = 1, 0x19, 0x26
VM_PROT_EXECUTE = 4
INSTRUCTIONS = 0x80000000 | 0x400
S_SYMBOL_STUBS = 8


class MachOError(ValueError):
    """Unsupported, ambiguous or inconsistent input metadata."""


def uleb(data: Buffer, pos: int, end: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 64, 7):
        if pos >= end:
            break
        byte = data[pos]
        pos += 1
        if shift == 63 and byte > 1:
            break
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise MachOError("Invalid or truncated ULEB128")


@dataclass(frozen=True, slots=True)
class Section:
    name: str
    start: int  # relative to the preferred __TEXT address
    size: int
    offset: int  # absolute file offset, including the fat slice offset
    code: bool
    stubs: bool

    @property
    def end(self) -> int:
        return self.start + self.size


@dataclass(frozen=True)
class Image:
    cpu: int
    bits: int
    order: str
    preferred_base: int
    slice_offset: int
    slice_size: int
    sections: tuple[Section, ...]
    starts: tuple[int, ...]

    def section(self, name: str) -> Section | None:
        return next((s for s in self.sections if s.name == name), None)

    def code(self, rva: int) -> Section | None:
        return next((s for s in self.sections if s.code and s.start <= rva < s.end), None)

    def interval(self, rva: int) -> tuple[int, int] | None:
        """Return an upper bound, never claim that alignment bytes are instructions."""
        i = bisect_right(self.starts, rva)
        if not i:
            return None
        start = self.starts[i - 1]
        section = self.code(start)
        if section is None or rva >= section.end:
            return None
        end = min(section.end, self.starts[i]) if i < len(self.starts) else section.end
        return start, end


def _slice(data: Buffer, cpu: int | None) -> tuple[int, int]:
    magic = data[:4]
    if magic in THIN:
        return 0, len(data)
    if magic not in FAT or len(data) < 8:
        raise MachOError("Expected a Mach-O input")
    order, wide = FAT[magic]
    n = struct.unpack_from(order + "I", data, 4)[0]
    arch = struct.Struct(order + ("IIQQII" if wide else "IIIII"))
    table_end = 8 + n * arch.size
    if table_end > len(data):
        raise MachOError("Truncated universal header")
    matches = []
    for i in range(n):
        kind, _, offset, size, *_ = arch.unpack_from(data, 8 + i * arch.size)
        if cpu is not None and kind != cpu:
            continue
        if offset < table_end or size < 28 or offset + size > len(data):
            raise MachOError("Invalid universal slice bounds")
        matches.append((offset, size))
    if len(matches) != 1:
        raise MachOError("No unambiguous Mach-O slice for this processor")
    return matches[0]


def read_image(data: Buffer, cpu: int | None = None) -> Image:
    offset, size = _slice(data, cpu)
    magic = data[offset:offset + 4]
    if magic not in THIN:
        raise MachOError("Invalid Mach-O slice")
    order, bits = THIN[magic]
    wide = bits == 64
    header = 32 if wide else 28
    if size < header:
        raise MachOError("Truncated Mach-O header")
    kind, _, _, ncmds, cmdsize = struct.unpack_from(order + "5I", data, offset + 4)
    if cpu is not None and kind != cpu:
        raise MachOError("Mach-O CPU does not match the database")
    if cmdsize > size - header or ncmds > cmdsize // 8:
        raise MachOError("Invalid Mach-O load command bounds")
    segment = struct.Struct(order + ("II16s4Q4I" if wide else "II16s8I"))
    section = struct.Struct(order + ("16s16sQQ8I" if wide else "16s16s9I"))
    pos = offset + header
    end = pos + cmdsize
    preferred = stream = None
    sections = []
    for _ in range(ncmds):
        if pos + 8 > end:
            raise MachOError("Truncated load command")
        cmd, length = struct.unpack_from(order + "II", data, pos)
        if length < 8 or pos + length > end:
            raise MachOError("Invalid load command length")
        if cmd == (LC_SEGMENT_64 if wide else LC_SEGMENT):
            if length < segment.size:
                raise MachOError("Truncated segment")
            _, _, seg, va, vsize, fileoff, filesz, _, prot, nsec, _ = segment.unpack_from(data, pos)
            if fileoff + filesz > size or segment.size + nsec * section.size > length:
                raise MachOError("Invalid segment or section bounds")
            if seg.rstrip(b"\0") == b"__TEXT":
                if preferred is not None:
                    raise MachOError("Ambiguous __TEXT segment")
                preferred = va
            for index in range(nsec):
                fields = section.unpack_from(data, pos + segment.size + index * section.size)
                name = fields[0].split(b"\0", 1)[0].decode("ascii", "replace")
                addr, span, raw, flags = fields[2], fields[3], fields[4], fields[8]
                stubs = (flags & 255) == S_SYMBOL_STUBS or name == "__stubs"
                code = bool(prot & VM_PROT_EXECUTE and (flags & INSTRUCTIONS or name == "__text"))
                if not span or not (code or stubs or name in {"__gcc_except_tab", "__unwind_info", "__eh_frame"}):
                    continue
                if not (va <= addr and addr + span <= va + vsize
                        and fileoff <= raw and raw + span <= fileoff + filesz):
                    raise MachOError(f"Invalid file mapping for section {name}")
                sections.append((name, addr, span, raw, code and not stubs, stubs))
        elif cmd == LC_FUNCTION_STARTS:
            if length < 16 or stream is not None:
                raise MachOError("Invalid or duplicate LC_FUNCTION_STARTS")
            raw, span = struct.unpack_from(order + "II", data, pos + 8)
            if raw + span > size:
                raise MachOError("Function starts extend past the slice")
            stream = offset + raw, offset + raw + span
        pos += length
    if preferred is None or pos != end:
        raise MachOError("Missing __TEXT or inconsistent load command size")
    mapped = tuple(Section(name, addr - preferred, span, offset + raw, code, stubs)
                   for name, addr, span, raw, code, stubs in sections)
    starts = []
    if stream:
        pos, stop = stream
        rva = 0
        while pos < stop:
            delta, pos = uleb(data, pos, stop)
            if not delta:
                break
            rva += delta
            if not any(s.code and s.start <= rva < s.end for s in mapped):
                raise MachOError("LC_FUNCTION_STARTS entry outside executable code")
            starts.append(rva)
    return Image(kind, bits, order, preferred, offset, size, mapped, tuple(starts))
