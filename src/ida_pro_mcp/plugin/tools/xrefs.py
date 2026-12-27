"""Cross-reference tools."""
from __future__ import annotations

from typing import Annotated

import ida_bytes
import ida_idaapi
import ida_typeinf
import ida_xref
import idautils

from .. import entries
from ..doc import Doc
from ..errors import IDAErrorKind, ensure_ok
from ..format import format_ea, parse_ea
from ..funcs import get_function
from ..ida_sync import idaread
from ..models import Xref
from ..params import AddressParam, FieldNameParam, StructureNameParam
from ..ranges import validate_range
from ..registry import jsonrpc
from .functions import avr_calls, call_targets


def _xref_for(addr: int, iscode: bool) -> Xref:
    result = Xref(
        address=format_ea(addr),
        type="code" if iscode else "data",
        function=get_function(addr, raise_error=False),
    )
    if iscode and len(parents := entries.containing_functions(addr)) > 1:
        result["parents"] = [get_function(ea) for ea in parents]
    return result


@jsonrpc
@idaread
def get_xrefs_to(address: AddressParam) -> list[Xref]:
    """Get references to an address and calls to its ABI-defined local entry, if any."""
    target = parse_ea(address)
    refs = [_xref_for(xref.frm, bool(xref.iscode)) for xref in idautils.XrefsTo(target)]
    local = entries.entry_map().local.get(target)
    if local is not None:
        for xref in idautils.XrefsTo(local, ida_xref.XREF_FAR):
            if xref.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                item = _xref_for(xref.frm, True)
                item["target"] = format_ea(local)
                refs.append(item)
    if entries.has_avr_mapping():
        known = {ref["address"] for ref in refs if ref["type"] == "code"}
        for site in avr_calls().get(target, ()):
            if format_ea(site) not in known:
                refs.append(_xref_for(site, True))
    return refs


@jsonrpc
@idaread
def get_xrefs_from(
    address: AddressParam,
    include_flow: Annotated[bool, Doc("Include ordinary flow to the next instruction")] = False,
) -> list[Xref]:
    """Get outgoing code and data references from an instruction or data item address."""
    source = parse_ea(address)
    validate_range(source, source + 1)
    flags = ida_xref.XREF_ALL if include_flow else ida_xref.XREF_FAR
    refs = [_xref_for(xref.to, bool(xref.iscode)) for xref in idautils.XrefsFrom(source, flags)]
    if entries.has_avr_mapping():
        known = {ref["address"] for ref in refs if ref["type"] == "code"}
        for target in call_targets(source):
            if format_ea(target) not in known and ida_bytes.is_code(ida_bytes.get_flags(target)):
                refs.append(_xref_for(target, True))
    return refs


@jsonrpc
@idaread
def get_xrefs_to_field(
    struct_name: StructureNameParam,
    field_name: FieldNameParam,
) -> list[Xref]:
    """Get all cross references to a named struct field (member)"""
    til = ida_typeinf.get_idati()
    ensure_ok(til, "Failed to retrieve type library.")

    tif = ida_typeinf.tinfo_t()
    ensure_ok(
        tif.get_named_type(til, struct_name, ida_typeinf.BTF_STRUCT, True, False),
        f"Structure '{struct_name}' not found",
        IDAErrorKind.NOT_FOUND,
    )

    idx = ida_typeinf.get_udm_by_fullname(None, f"{struct_name}.{field_name}")  # type: ignore[arg-type]
    ensure_ok(
        idx != -1,
        f"Field '{field_name}' not found in structure '{struct_name}'",
        IDAErrorKind.NOT_FOUND,
    )

    tid = tif.get_udm_tid(idx)
    ensure_ok(
        tid != ida_idaapi.BADADDR,
        f"Unable to get tid for structure '{struct_name}' and field '{field_name}'",
    )

    return [_xref_for(xref.frm, bool(xref.iscode)) for xref in idautils.XrefsTo(tid)]  # type: ignore[attr-defined]
