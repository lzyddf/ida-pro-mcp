"""Hex-Rays decompiler glue.

The Hex-Rays plugin is initialised lazily on first use. Errors are turned
into :class:`IDAError` with operator-friendly messages so the LLM can pick
the right fallback (for example, "use disassemble_function instead" when no
decompiler license is present).
"""
from __future__ import annotations

import contextlib

import ida_hexrays
import ida_kernwin
import idaapi

from .errors import IDAError, IDAErrorKind
from .format import format_ea
from .models import DecompilationAttempt

_cache_invalidated = False
_last_attempt: DecompilationAttempt | None = None
_status = "not_checked"


def decompiler_status() -> str:
    """Last observed capability in this worker, without triggering analysis."""
    return _status


def last_decompilation() -> DecompilationAttempt | None:
    return _last_attempt


def initialize_decompiler() -> bool:
    global _status
    initialized = bool(ida_hexrays.init_hexrays_plugin())
    if not initialized:
        _status = "unavailable"
    elif _status in ("not_checked", "unavailable"):
        _status = "unverified"
    return initialized


def _record(address: int, status: str, message: str | None = None) -> None:
    global _last_attempt, _status
    _status = status
    _last_attempt = DecompilationAttempt(address=format_ea(address), status=status, error=message)


def invalidate_decompiler_cache() -> None:
    """Flush stale pseudocode on the next decompilation."""
    global _cache_invalidated
    _cache_invalidated = True


def decompile_checked(address: int) -> ida_hexrays.cfunc_t:
    """Decompile *address* or raise :class:`IDAError` with a useful message."""
    global _cache_invalidated
    if not initialize_decompiler():
        _record(address, "unavailable", "Hex-Rays decompiler is not available")
        raise IDAError(
            "Hex-Rays decompiler is not available",
            IDAErrorKind.DECOMPILER_UNAVAILABLE,
        )
    if _cache_invalidated:
        ida_hexrays.clear_cached_cfuncs()
        _cache_invalidated = False
    error = ida_hexrays.hexrays_failure_t()
    cfunc = ida_hexrays.decompile_func(address, error, ida_hexrays.DECOMP_WARNINGS)
    if not cfunc:
        if error.code == ida_hexrays.MERR_LICENSE:
            _record(address, "license_unavailable", "Decompiler license is not available")
            raise IDAError(
                "Decompiler license is not available. Use `disassemble_function` "
                "to get the assembly code instead.",
                IDAErrorKind.DECOMPILER_UNAVAILABLE,
            )
        if error.code in (ida_hexrays.MERR_BADARCH, ida_hexrays.MERR_BITNESS):
            message = "The decompiler does not support this architecture or bitness"
            _record(address, "unsupported_architecture", message)
            raise IDAError(message, IDAErrorKind.DECOMPILER_UNAVAILABLE)
        message = f"Decompilation failed at {format_ea(address)}"
        if error.str:
            message += f": {error.str}"
        if error.errea != idaapi.BADADDR:
            message += f" (address: {format_ea(error.errea)})"
        _record(address, "failed", message)
        raise IDAError(message, IDAErrorKind.OPERATION_FAILED)
    _record(address, "ready")
    return cfunc  # type: ignore[return-value] (SWIG)


def refresh_decompiler_widget() -> None:
    widget = ida_kernwin.get_current_widget()
    if widget is None:
        return
    vu = ida_hexrays.get_widget_vdui(widget)
    if vu is not None:
        vu.refresh_ctext()


def refresh_decompiler_ctext(function_address: int) -> None:
    """Best-effort refresh of the pseudocode view; silent on decompiler failure."""
    with contextlib.suppress(IDAError):
        decompile_checked(function_address).refresh_func_ctext()
