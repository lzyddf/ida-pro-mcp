"""Worker health and explicit database persistence."""
from __future__ import annotations

import contextlib
import os
from typing import Annotated

import ida_auto
import ida_ida
import ida_loader
import idaapi
import idc

from .. import decomp, entries
from ..doc import Doc
from ..errors import IDAError, ensure_ok
from ..funcs import get_analysis_func
from ..ida_sync import idaread, idawrite
from ..models import DatabaseHealth
from ..registry import jsonrpc, unsafe


@jsonrpc
@idaread
def server_health(
    probe_function: Annotated[str | None, Doc("Optional function to decompile to verify the current license")] = None,
) -> DatabaseHealth:
    """Report IDA readiness. A successful decompilation is required to confirm Hex-Rays readiness."""
    if probe_function is not None:
        ea = get_analysis_func(probe_function).start_ea
        with contextlib.suppress(IDAError):
            decomp.decompile_checked(entries.body_address(ea))
        initialized = decomp.decompiler_status() != "unavailable"
    else:
        initialized = decomp.initialize_decompiler()
    return DatabaseHealth(
        pid=os.getpid(),
        idb_path=idc.get_idb_path(),
        ida_version=idaapi.get_kernel_version(),
        processor=ida_ida.inf_get_procname(),
        analysis_ready=ida_auto.auto_is_ok(),
        hexrays_initialized=initialized,
        hexrays_ready=decomp.decompiler_status() == "ready",
        decompiler_status=decomp.decompiler_status(),
        last_decompilation=decomp.last_decompilation(),
    )


@jsonrpc
@idawrite
@unsafe
def save_database() -> str:
    """Save the active IDB in place and return its path."""
    ensure_ok(ida_loader.save_database(None, 0), "IDA failed to save the current database")
    return idc.get_idb_path()
