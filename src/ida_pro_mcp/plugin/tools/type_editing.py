"""High-risk C type declaration and type-application tools."""
from __future__ import annotations

from typing import Annotated

import ida_hexrays
import ida_typeinf

from ..decomp import decompile_checked, invalidate_decompiler_cache, refresh_decompiler_ctext
from ..doc import Doc
from ..errors import IDAError, IDAErrorKind, ensure_ok
from ..format import format_ea
from ..funcs import get_func_or_raise
from ..ida_sync import idawrite
from ..names import resolve_name_or_address
from ..params import FunctionTargetParam, GlobalTargetParam, TypeNameParam, VariableNameParam
from ..registry import jsonrpc, unsafe
from ..types import get_type_by_name, parse_c_type
from ._decl_hook import diagnostics_supported, parse_decls_with_messages


@jsonrpc
@idawrite
@unsafe
def set_global_variable_type(target: GlobalTargetParam, new_type: TypeNameParam):
    """Set the type of a global selected by name or address."""
    ea = resolve_name_or_address(target, kind="global variable")
    tif = get_type_by_name(new_type)
    ensure_ok(
        ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE),
        f"Failed to apply type {new_type} at {format_ea(ea)}",
    )
    invalidate_decompiler_cache()


@jsonrpc
@idawrite
@unsafe
def set_function_prototype(
    function: FunctionTargetParam,
    prototype: Annotated[str, Doc("New function prototype")],
):
    """Set a function's prototype."""
    func = get_func_or_raise(function)
    tif = parse_c_type(prototype, expect="function")
    ensure_ok(
        ida_typeinf.apply_tinfo(func.start_ea, tif, ida_typeinf.TINFO_DEFINITE),
        "Failed to apply type",
    )
    refresh_decompiler_ctext(func.start_ea)


_NO_DIAGNOSTICS_HINT = "(parser diagnostics unavailable in this environment, check the IDA output)"


@jsonrpc
@idawrite
@unsafe
def declare_c_type(
    c_declaration: Annotated[
        str,
        Doc(
            "C declaration, e.g. 'typedef int foo_t;' or "
            "'struct bar { int a; bool b; };'"
        ),
    ],
):
    """Create or update a local type from a C declaration."""
    flags = ida_typeinf.PT_SIL | ida_typeinf.PT_EMPTY | ida_typeinf.PT_TYP
    errors, messages = parse_decls_with_messages(c_declaration, flags)
    pretty = "\n".join(messages) if messages else ""
    if errors > 0:
        detail = pretty if pretty else _NO_DIAGNOSTICS_HINT
        raise IDAError(
            f"Failed to parse type:\n{c_declaration}\n\nErrors:\n{detail}",
            IDAErrorKind.PARSE_FAILED,
        )
    if pretty:
        return f"success\n\nInfo:\n{pretty}"
    if not diagnostics_supported():
        return f"success {_NO_DIAGNOSTICS_HINT}"
    return "success"


@jsonrpc
@idawrite
@unsafe
def set_local_variable_type(
    function: FunctionTargetParam,
    variable_name: VariableNameParam,
    new_type: TypeNameParam,
):
    """Set the type of a local selected by its current decompiler name."""
    new_tif = parse_c_type(new_type)
    ea = get_func_or_raise(function).start_ea
    # Reacquire the decompiler view after a prototype or layout change.
    decompile_checked(ea)
    locator = ida_hexrays.lvar_locator_t()
    ensure_ok(
        ida_hexrays.locate_lvar(locator, ea, variable_name),
        f"Failed to find local variable: {variable_name}",
        IDAErrorKind.NOT_FOUND,
    )
    info = ida_hexrays.lvar_saved_info_t()
    info.ll = locator
    info.type = new_tif
    ensure_ok(
        ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_TYPE, info),
        f"Failed to modify local variable: {variable_name}",
    )
    ida_hexrays.mark_cfunc_dirty(ea)
    refresh_decompiler_ctext(ea)
