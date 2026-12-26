"""Raw IDB memory readers.

Centralises the ``ida_bytes.get_byte / get_word / get_dword / get_qword``
dispatch table so callers don't need to know which width maps to which
function. Native pointer width detection lives here too -- it depends on
``ida_ida.inf_is_64bit`` which only exists inside IDA, so isolating it keeps
the surface importable by stubs.
"""
from __future__ import annotations

import struct
from collections.abc import Callable

import ida_bytes
import ida_ida
import idautils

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


def read_fixed_int(ea: int, size: int) -> int | None:
    """Read a 1/2/4/8-byte unsigned integer at *ea*, or ``None`` for other sizes."""
    reader = _FIXED_SIZE_READERS.get(size)
    if reader is None:
        return None
    read_exact(ea, size)
    return reader(ea)


def native_pointer_size() -> int:
    """Return 8 for 64-bit IDBs, 4 otherwise."""
    return 8 if ida_ida.inf_is_64bit() else 4


def read_pointer(ea: int) -> int:
    """Read a native-width pointer at *ea*."""
    size = native_pointer_size()
    read_exact(ea, size)
    return _FIXED_SIZE_READERS[size](ea)


def get_image_size() -> int:
    """Return the loaded image size, falling back to a heuristic for non-PE files."""
    image_size = ida_ida.inf_get_omax_ea() - ida_ida.inf_get_omin_ea()
    header = idautils.peutils_t().header()
    if header and header[:4] == b"PE\0\0":
        image_size = struct.unpack("<I", header[0x50:0x54])[0]
    return image_size
