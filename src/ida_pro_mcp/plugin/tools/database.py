"""Worker health and explicit database persistence."""
from __future__ import annotations

import os

import ida_auto
import ida_hexrays
import ida_ida
import ida_loader
import idaapi
import idc

from ..errors import ensure_ok
from ..ida_sync import idaread, idawrite
from ..models import DatabaseHealth
from ..registry import jsonrpc, unsafe


@jsonrpc
@idaread
def server_health() -> DatabaseHealth:
    """Report the active database, processor, automatic analysis and decompiler readiness."""
    return DatabaseHealth(
        pid=os.getpid(),
        idb_path=idc.get_idb_path(),
        ida_version=idaapi.get_kernel_version(),
        processor=ida_ida.inf_get_procname(),
        analysis_ready=ida_auto.auto_is_ok(),
        hexrays_ready=bool(ida_hexrays.init_hexrays_plugin()),
    )


@jsonrpc
@idawrite
@unsafe
def save_database() -> str:
    """Save the active IDB in place and return its path."""
    ensure_ok(ida_loader.save_database(None, 0), "IDA failed to save the current database")
    return idc.get_idb_path()
