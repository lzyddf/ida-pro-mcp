"""Raw IDB memory readers.

Centralises the ``ida_bytes.get_byte / get_word / get_dword / get_qword``
dispatch table so callers don't need to know which width maps to which
function. Instruction lengths use processor address units.
Structure members are read with their declared pointer storage size.
"""
from __future__ import annotations

import struct
from collections.abc import Callable

import ida_bytes
import ida_ida
import ida_typeinf
import idautils

from . import entries
from .errors import IDAError, IDAErrorKind
from .format import format_ea
from .ranges import validate_range

_FIXED_SIZE_READERS: dict[int, Callable[[int], int]] = {
    1: ida_bytes.get_byte,
    2: ida_bytes.get_word,
    4: ida_bytes.get_dword,
    8: ida_bytes.get_qword,
}


def read_exact(ea: int, size: int) -> bytes:
    """Reject holes and uninitialized data, including partially readable ranges."""
    validate_range(ea, ea + size)
    # IDA 9.0 may return a full-length buffer even with GMB_READALL off.
    result = ida_bytes.get_bytes_and_mask(ea, size)
    raw, mask = result if result else (b"", b"")
    full, extra = divmod(size, 8)
    tail = (1 << extra) - 1
    if len(raw) != size or mask[:full] != b"\xff" * full or (
        extra and (len(mask) <= full or mask[full] & tail != tail)
    ):
        raise IDAError(
            f"Failed to read {size} bytes at {format_ea(ea)}. The range must contain initialized bytes.",
            IDAErrorKind.NOT_FOUND,
        )
    return raw


def read_instruction(ea: int, units: int) -> bytes:
    """Read an instruction whose IDA length is in processor address units.

    An AVR program word occupies one EA and two octets. The IDA byte-buffer
    API takes an octet count and preserves the processor's storage order.
    """
    width = ida_bytes.bytesize(ea)
    if units <= 0 or width <= 0 or (width > 1 and ida_bytes.bytesize(ea + units - 1) != width):
        raise IDAError(f"Invalid instruction extent at {format_ea(ea)}", IDAErrorKind.INVALID_INPUT)
    return read_exact(ea, units * width)


def read_fixed_int(ea: int, size: int) -> int | None:
    """Read a 1/2/4/8-byte unsigned integer at *ea*, or ``None`` for other sizes."""
    reader = _FIXED_SIZE_READERS.get(size)
    if reader is None:
        return None
    read_exact(ea, size)
    return reader(ea)


def read_bitfield(ea: int, bit_offset: int, bit_size: int) -> int:
    """Read the unsigned bits within the smallest byte span covering a field."""
    if not 0 <= bit_offset < 8 or not 1 <= bit_size <= 64:
        raise IDAError("Invalid bitfield extent", IDAErrorKind.INVALID_INPUT)
    size = (bit_offset + bit_size + 7) // 8
    raw = read_exact(ea, size)
    big_endian = ida_ida.inf_is_be()
    shift = size * 8 - bit_offset - bit_size if big_endian else bit_offset
    value = int.from_bytes(raw, "big" if big_endian else "little")
    return (value >> shift) & ((1 << bit_size) - 1)


def configured_pointer_size() -> int:
    """Return the IDA compiler model's default data pointer size."""
    pointer = ida_typeinf.tinfo_t()
    if pointer.create_ptr(ida_typeinf.tinfo_t(ida_typeinf.BT_VOID)):
        size = pointer.get_size()
        if 0 < size <= 16:
            return size
    if ida_ida.inf_is_16bit():
        return 2
    return 8 if ida_ida.inf_is_64bit() else 4


def native_pointer_size() -> int:
    """Honor an explicit ELF data model when IDA uses a generic compiler."""
    bits = entries.data_pointer_bits()
    return bits // 8 if bits else configured_pointer_size()


def read_pointer(ea: int, size: int | None = None) -> int:
    """Read exactly the declared pointer width, including non-power-of-two far pointers."""
    if size is None:
        size = native_pointer_size()
    if not 0 < size <= 16:
        raise IDAError(f"Invalid pointer width: {size}", IDAErrorKind.INVALID_INPUT)
    return int.from_bytes(read_exact(ea, size), "big" if ida_ida.inf_is_be() else "little")


def get_image_size() -> int:
    """Return the loaded image size, falling back to a heuristic for non-PE files."""
    image_size = ida_ida.inf_get_omax_ea() - ida_ida.inf_get_omin_ea()
    header = idautils.peutils_t().header()
    if header and header[:4] == b"PE\0\0":
        image_size = struct.unpack("<I", header[0x50:0x54])[0]
    return image_size
