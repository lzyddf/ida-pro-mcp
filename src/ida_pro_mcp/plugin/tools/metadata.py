"""Metadata about the current IDB."""
from __future__ import annotations

import logging
from collections.abc import Callable

import ida_ida
import ida_idp
import ida_loader
import ida_nalt
import ida_typeinf
import idaapi

from ..decomp import decompiler_status
from ..format import format_ea, format_hex
from ..ida_sync import idaread
from ..memory import configured_pointer_size, get_image_size, native_pointer_size
from ..models import Metadata
from ..registry import jsonrpc

logger = logging.getLogger(__name__)


def _hex_hash(getter: Callable[[], bytes | None]) -> str:
    """Return *getter()* hex-encoded, or empty string when unavailable.

    Fat Mach-O binaries can return a ``None`` hash, so a missing digest is
    reported as an empty string rather than raising.
    """
    try:
        raw = getter()
    except Exception as exc:
        logger.debug("hash getter %s failed: %s", getter, exc)
        return ""
    return raw.hex() if raw else ""


@jsonrpc
@idaread
def get_metadata() -> Metadata:
    """Get metadata about the current IDB"""
    return current_metadata()


def current_metadata() -> Metadata:
    address_bits = 64 if ida_ida.inf_is_64bit() else (32 if ida_ida.inf_is_32bit_exactly() else 16)
    return Metadata(
        processor=ida_ida.inf_get_procname(),
        bitness=address_bits,
        address_bits=address_bits,
        pointer_bits=native_pointer_size() * 8,
        ida_pointer_bits=configured_pointer_size() * 8,
        code_byte_bits=ida_idp.ph_get_cnbits(),
        data_byte_bits=ida_idp.ph_get_dnbits(),
        abi=ida_typeinf.get_abi_name() or None,
        decompiler_status=decompiler_status(),
        byte_order="big" if ida_ida.inf_is_be() else "little",
        file_type=ida_loader.get_file_type_name(),
        path=idaapi.get_input_file_path(),
        module=idaapi.get_root_filename(),
        base=format_ea(idaapi.get_imagebase()),
        size=format_hex(get_image_size()),
        md5=_hex_hash(ida_nalt.retrieve_input_file_md5),
        sha256=_hex_hash(ida_nalt.retrieve_input_file_sha256),
        crc32=format_hex(ida_nalt.retrieve_input_file_crc32()),
        filesize=format_hex(ida_nalt.retrieve_input_file_size()),
    )
