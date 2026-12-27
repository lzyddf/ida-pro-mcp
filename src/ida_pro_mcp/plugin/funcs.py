"""Function lookup helpers.

Wraps the ``idaapi.get_func`` call shape into the typed :class:`Function`
schema that we expose on the wire, plus a strict ``raise-on-missing`` variant
used by every write-side tool.
"""
from __future__ import annotations

from typing import Literal, overload

import ida_funcs
import idaapi

from . import entries
from .errors import IDAError, IDAErrorKind
from .format import format_ea, format_hex, parse_ea
from .models import Function
from .names import resolve_function_target


@overload
def get_function(address: int, *, raise_error: Literal[True]) -> Function: ...
@overload
def get_function(address: int) -> Function: ...
@overload
def get_function(address: int, *, raise_error: Literal[False]) -> Function | None: ...


def get_function(address: int, *, raise_error: bool = True) -> Function | None:
    """Build the wire-shaped :class:`Function` payload for *address*.

    With ``raise_error=False`` returns ``None`` when no function exists at
    *address*; the default raises :class:`IDAError` so callers don't need to
    repeat the null check.
    """
    if span := entries.symbol_range(address):
        result = Function(
            address=format_ea(span.start_ea), name=idaapi.get_name(span.start_ea),
            size=format_hex(span.end_ea - span.start_ea), source="elf",
        )
        if (local := entries.entry_map().local.get(span.start_ea)) is not None:
            result["local_entry"] = format_ea(local)
        return result
    fn = idaapi.get_func(address)
    if fn is None:
        if raise_error:
            raise IDAError(
                f"No function found at address {format_ea(address)}",
                IDAErrorKind.NOT_FOUND,
            )
        return None
    # IDA 9.0 dropped the ``func_t.get_name`` shortcut; the canonical
    # name lookup is ``ida_funcs.get_func_name(ea)`` which works on
    # every supported version. Use ``start_ea`` (not the caller's
    # ``address``, which may point mid-function) so the returned name
    # always matches what IDA shows in the function list.
    start = entries.canonical(fn.start_ea)
    size = ida_funcs.calc_func_size(fn)
    for part in entries.parts(start):
        if part != fn.start_ea:
            size += ida_funcs.calc_func_size(ida_funcs.get_func(part))
    result = Function(address=format_ea(start), name=ida_funcs.get_func_name(start) or "", size=format_hex(size))
    local = entries.entry_map().local.get(start)
    if local is not None:
        result["local_entry"] = format_ea(local)
    return result


def get_analysis_func(target: str | int) -> ida_funcs.func_t | entries.SymbolRange:
    """Read-only handlers may use a verified ELF entry without editing the IDB."""
    ea = target if isinstance(target, int) else resolve_function_target(target)
    return entries.symbol_range(ea) or get_func_or_raise(ea)


def get_func_or_raise(target: str | int) -> ida_funcs.func_t:
    """Resolve a function name/address or raise :class:`IDAError` if missing.

    Centralises the ``get_func + None check`` pattern used by every write-side tool.
    """
    ea = parse_ea(target) if isinstance(target, int) else resolve_function_target(target)
    func = idaapi.get_func(ea)
    if not func:
        raise IDAError(
            f"No function found at address {format_ea(ea)}",
            IDAErrorKind.NOT_FOUND,
        )
    return func
